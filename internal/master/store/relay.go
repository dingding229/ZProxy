package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"zproxy/internal/wire"
)

const (
	ForwardKindGeneric = "generic"
	ForwardKindRelay   = "relay"
)

var (
	ErrRelayUnsupported    = errors.New("store: relay unsupported for this inbound")
	ErrRelaySameNode       = errors.New("store: relay node cannot be the same as landing node")
	ErrRelayConvertTarget  = errors.New("store: forward target does not match landing inbound")
	ErrNoFreePort          = errors.New("store: no free port available on node")
	ErrRelayPortConflict   = errors.New("store: relay port block conflict")
	ErrRelayInvalidNetwork = errors.New("store: invalid relay network")
)

// RelayPortConflictError 表示入站端口范围或网络协议变化时，关联中转节点上的端口块与其他配置冲突。
type RelayPortConflictError struct {
	RelayNodeID   int64
	RelayNodeName string
	ForwardID     int64
	ForwardName   string
	Start         int
	End           int
	Network       string
	Conflict      PortAllocation
}

func (e *RelayPortConflictError) Error() string {
	portDesc := fmt.Sprintf("%d", e.Start)
	if e.End > e.Start {
		portDesc = fmt.Sprintf("%d-%d", e.Start, e.End)
	}
	if e.Conflict.Owner != "" {
		return fmt.Sprintf("relay node %s (id=%d) port %s/%s conflicts with %s",
			e.RelayNodeName, e.RelayNodeID, portDesc, e.Network, e.Conflict.Owner)
	}
	return fmt.Sprintf("relay node %s (id=%d) port range %s exceeds valid port limit (1-65535)",
		e.RelayNodeName, e.RelayNodeID, portDesc)
}

func (e *RelayPortConflictError) Unwrap() error {
	return ErrRelayPortConflict
}

// RelayCreateItem 是批量创建中转入口时的单条输入。
type RelayCreateItem struct {
	NodeID      int64
	Port        int    // 0 表示默认取入站端口，冲突时自动往上顺延
	Listen      string // 空表示 "::"
	Name        string // 空表示自动生成
	Network     string // 可选：tcp | tcp_udp | tcp+udp | udp；空表示默认（Hysteria2 为 udp，其余为 tcp）
	HealthCheck *bool  // nil 表示默认 true
	ConnLog     *bool  // nil 表示默认 false
	UDPIdleSec  int
	Enabled     *bool // nil 表示默认 true
	Remark      string
}

// RelayPortSuggestion 是端口建议接口的单节点结果。
type RelayPortSuggestion struct {
	NodeID          int64  `json:"node_id"`
	NodeName        string `json:"node_name"`
	Port            int    `json:"port"`
	PortEnd         int    `json:"port_end"`
	ConflictAvoided bool   `json:"conflict_avoided"`
}

// RelayEntry 提供给 M7 订阅生成器的中转入口信息。
type RelayEntry struct {
	ForwardID        int64  `json:"forward_id"`
	ForwardName      string `json:"forward_name"`
	InboundID        int64  `json:"inbound_id"`
	RelayNodeID      int64  `json:"relay_node_id"`
	RelayNodeName    string `json:"relay_node_name"`
	RelayNodeAddress string `json:"relay_node_address"`
	ListenPort       int    `json:"listen_port"`
	PortSpan         int    `json:"port_span"`
	Network          string `json:"network"`
	EffectiveEnabled bool   `json:"effective_enabled"`
}

// RelayInboundPortRange 返回落地入站的端口区间 [start, end]、块长度 span 及是否为端口范围类入站。
func RelayInboundPortRange(inb Inbound) (start, end, span int, isRange bool) {
	if s, e, ok := InboundPortRange(inb.Protocol, inb.SettingsJSON); ok {
		return s, e, e - s + 1, true
	}
	if inb.Port >= 1 && inb.Port <= 65535 {
		return inb.Port, inb.Port, 1, false
	}
	return 0, 0, 0, false
}

// RelayForwardSpec 是纯函数：按 docs/design/extensions.md §2.2 及 RL2 从落地入站与落地节点推导
// 中转入口的 targets 与 network。端口范围类入站（Snell、SS2022 chacha20）的 targets 以范围起点端口占位，
// 实际逐用户转发规则在 configbuild 下发时按 user_ports 展开。
func RelayForwardSpec(inb Inbound, landingNode Node) ([]wire.ForwardTarget, string, error) {
	if inb.Protocol == wire.ProtoVLESS {
		var vs wire.VLESSSettings
		if json.Unmarshal([]byte(inb.SettingsJSON), &vs) == nil &&
			vs.Transport.Type == "xhttp" &&
			(vs.Security.Type == "" || vs.Security.Type == "none") &&
			IsLoopbackListen(inb.Listen) {
			return nil, "", fmt.Errorf("%w: plaintext loopback xhttp inbound cannot be relayed", ErrRelayUnsupported)
		}
	}
	startPort, _, _, _ := RelayInboundPortRange(inb)
	if startPort < 1 || startPort > 65535 {
		return nil, "", fmt.Errorf("%w: inbound has no valid listen port or port range", ErrRelayUnsupported)
	}

	host := strings.TrimSpace(landingNode.RelayAddress)
	if host == "" {
		host = strings.TrimSpace(landingNode.Address)
	}
	if host == "" {
		return nil, "", fmt.Errorf("store: landing node %d has empty address", landingNode.ID)
	}
	targetAddr := net.JoinHostPort(host, strconv.Itoa(startPort))
	targets := []wire.ForwardTarget{{Addr: targetAddr, Weight: 1}}

	network := deriveRelayNetwork(inb.Protocol, inb.SettingsJSON)
	return targets, network, nil
}

func deriveRelayNetwork(protocol, _ string) string {
	if protocol == wire.ProtoHysteria2 {
		return wire.ForwardNetUDP
	}
	return wire.ForwardNetTCP
}

// NormalizeRelayNetwork 校验并规范化中转入口的 network 参数：
// - Hysteria2 落地强制且默认为 udp，传其他值返回 ErrRelayInvalidNetwork；
// - 其余协议默认 tcp，允许 tcp 或 tcp_udp / tcp+udp，传 udp 或其他值返回 ErrRelayInvalidNetwork；
// - 返回值始终使用 wire 规范常量（tcp | udp | tcp+udp）。
func NormalizeRelayNetwork(inb Inbound, requested string) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(requested))
	if raw == "tcp_udp" {
		raw = wire.ForwardNetTCPUDP
	}
	if inb.Protocol == wire.ProtoHysteria2 {
		if raw == "" || raw == wire.ForwardNetUDP {
			return wire.ForwardNetUDP, nil
		}
		return "", fmt.Errorf("%w: hysteria2 relay only supports udp", ErrRelayInvalidNetwork)
	}
	if raw == "" {
		return wire.ForwardNetTCP, nil
	}
	if raw == wire.ForwardNetTCP || raw == wire.ForwardNetTCPUDP {
		return raw, nil
	}
	return "", fmt.Errorf("%w: network must be tcp or tcp_udp", ErrRelayInvalidNetwork)
}

func findFreePortBlock(ports *NodePorts, network string, startPort, span int, extraClaimed []PortAllocation) (int, error) {
	if span < 1 {
		span = 1
	}
	if startPort < 1 || startPort+span-1 > 65535 {
		startPort = 10000
	}
	if startPort+span-1 > 65535 {
		startPort = 1
	}
	for p := startPort; p+span-1 <= 65535; {
		end := p + span - 1
		jumped := false
		for _, c := range extraClaimed {
			if p <= c.End && c.Start <= end {
				p = c.End + 1
				jumped = true
				break
			}
		}
		if jumped {
			continue
		}
		if _, conflict := ports.Conflict(network, p, end, "", 0); conflict != nil {
			next := conflict.End + 1
			if next <= p {
				next = p + 1
			}
			p = next
			continue
		}
		return p, nil
	}
	return 0, ErrNoFreePort
}

// SuggestRelayPorts 为指定入站和一组中转节点计算建议端口/端口块（默认取入站端口或范围起点，冲突时顺延）。
// 可选传入目标 network（tcp | tcp_udp | udp），为空时按入站默认协议（Hysteria2 为 udp，其余为 tcp）。
func (s *Store) SuggestRelayPorts(ctx context.Context, inboundID int64, nodeIDs []int64, reqNetwork ...string) ([]RelayPortSuggestion, error) {
	inb, err := s.GetInbound(ctx, inboundID)
	if err != nil {
		return nil, err
	}
	landingNode, err := s.GetNode(ctx, inb.NodeID)
	if err != nil {
		return nil, err
	}
	_, _, err = RelayForwardSpec(inb, landingNode)
	if err != nil {
		return nil, err
	}
	var rawNet string
	if len(reqNetwork) > 0 {
		rawNet = reqNetwork[0]
	}
	network, err := NormalizeRelayNetwork(inb, rawNet)
	if err != nil {
		return nil, err
	}
	startPort, _, span, _ := RelayInboundPortRange(inb)

	out := make([]RelayPortSuggestion, 0, len(nodeIDs))
	for _, nid := range nodeIDs {
		node, err := s.GetNode(ctx, nid)
		if err != nil {
			return nil, err
		}
		ports, err := s.NodePortUsage(ctx, nid)
		if err != nil {
			return nil, err
		}
		p, err := findFreePortBlock(ports, network, startPort, span, nil)
		if err != nil {
			return nil, fmt.Errorf("store: suggest port for node %d: %w", nid, err)
		}
		out = append(out, RelayPortSuggestion{
			NodeID:          nid,
			NodeName:        node.Name,
			Port:            p,
			PortEnd:         p + span - 1,
			ConflictAvoided: p != startPort,
		})
	}
	return out, nil
}

// CreateRelayForwards 在单个事务中批量为入站创建中转入口（全成功或全失败），并递增所有受影响中转节点的 revision。
func (s *Store) CreateRelayForwards(ctx context.Context, inboundID int64, items []RelayCreateItem) ([]Forward, []int64, error) {
	if len(items) == 0 {
		return nil, nil, fmt.Errorf("store: items cannot be empty")
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("store: begin create relays: %w", err)
	}
	defer tx.Rollback()

	inb, err := getInboundTx(ctx, tx, inboundID)
	if err != nil {
		return nil, nil, err
	}
	landingNode, err := getNodeTx(ctx, tx, inb.NodeID)
	if err != nil {
		return nil, nil, err
	}
	targets, _, err := RelayForwardSpec(inb, landingNode)
	if err != nil {
		return nil, nil, err
	}
	startPort, _, span, _ := RelayInboundPortRange(inb)
	targetsBytes, err := json.Marshal(targets)
	if err != nil {
		return nil, nil, fmt.Errorf("store: marshal relay targets: %w", err)
	}
	targetsJSON := string(targetsBytes)

	// 同一批内按节点记录已占用的端口块，防止同节点多条批量创建撞端口
	claimedByNode := make(map[int64][]PortAllocation)
	portsByNode := make(map[int64]*NodePorts)
	affectedSet := make(map[int64]bool)
	created := make([]Forward, 0, len(items))
	now := Now()

	for _, it := range items {
		if it.NodeID == landingNode.ID {
			return nil, nil, fmt.Errorf("%w: node %d", ErrRelaySameNode, it.NodeID)
		}
		network, err := NormalizeRelayNetwork(inb, it.Network)
		if err != nil {
			return nil, nil, err
		}
		relayNode, err := getNodeTx(ctx, tx, it.NodeID)
		if err != nil {
			return nil, nil, err
		}
		ports, ok := portsByNode[it.NodeID]
		if !ok {
			ports, err = nodePortUsageQuery(ctx, tx, it.NodeID)
			if err != nil {
				return nil, nil, err
			}
			portsByNode[it.NodeID] = ports
		}

		port := it.Port
		if port == 0 {
			port, err = findFreePortBlock(ports, network, startPort, span, claimedByNode[it.NodeID])
			if err != nil {
				return nil, nil, err
			}
		} else {
			portEnd := port + span - 1
			if port < 1 || portEnd > 65535 {
				return nil, nil, fmt.Errorf("store: port range %d-%d out of 1-65535: %w", port, portEnd, ErrNoFreePort)
			}
			for _, c := range claimedByNode[it.NodeID] {
				if port <= c.End && c.Start <= portEnd {
					return nil, nil, &PortConflictError{
						NodeID:   it.NodeID,
						Start:    port,
						End:      portEnd,
						Network:  network,
						Conflict: c,
					}
				}
			}
			if netName, conflict := ports.Conflict(network, port, portEnd, "", 0); conflict != nil {
				return nil, nil, &PortConflictError{
					NodeID:   it.NodeID,
					Start:    port,
					End:      portEnd,
					Network:  netName,
					Conflict: *conflict,
				}
			}
		}
		portEnd := port + span - 1
		claimedByNode[it.NodeID] = append(claimedByNode[it.NodeID], PortAllocation{
			Start: port,
			End:   portEnd,
			Kind:  "forward",
			Owner: "duplicate port in batch request",
		})

		listen := strings.TrimSpace(it.Listen)
		if listen == "" {
			listen = "::"
		}
		name := strings.TrimSpace(it.Name)
		if name == "" {
			if span > 1 {
				name = fmt.Sprintf("%s -> %s:%d-%d", relayNode.Name, inb.Tag, port, portEnd)
			} else {
				name = fmt.Sprintf("%s -> %s:%d", relayNode.Name, inb.Tag, port)
			}
		}

		hc := true
		if it.HealthCheck != nil {
			hc = *it.HealthCheck
		}
		connLog := false
		if it.ConnLog != nil {
			connLog = *it.ConnLog
		}
		enabled := true
		if it.Enabled != nil {
			enabled = *it.Enabled
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO forwards (node_id, name, listen, port, port_span, network, targets, balance, health_check, conn_log, udp_idle_sec, enabled, remark, kind, relay_inbound_id, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'relay', ?, ?, ?)`,
			it.NodeID, name, listen, port, span, network, targetsJSON, wire.BalanceRoundRobin,
			boolToInt(hc), boolToInt(connLog), it.UDPIdleSec, boolToInt(enabled), it.Remark, inboundID, now, now,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("store: insert relay forward: %w", err)
		}
		fid, err := res.LastInsertId()
		if err != nil {
			return nil, nil, fmt.Errorf("store: relay last insert id: %w", err)
		}
		createdFwd, ferr := getForwardTx(ctx, tx, fid)
		if ferr != nil {
			return nil, nil, ferr
		}
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "forward",
			ObjectID:   strconv.FormatInt(fid, 10),
			ObjectName: createdFwd.Name,
			Action:     HistoryActionCreate,
			After:      makeForwardSnapshot(createdFwd),
		}); herr != nil {
			return nil, nil, herr
		}
		created = append(created, createdFwd)
		affectedSet[it.NodeID] = true
	}

	affectedNodes := sortedKeys(affectedSet)
	for _, nid := range affectedNodes {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid); err != nil {
			return nil, nil, fmt.Errorf("store: bump relay node %d revision: %w", nid, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit create relays: %w", err)
	}
	return created, affectedNodes, nil
}

// ConvertForwardToRelay 将单目标且指向目标入站的 generic 转发转换为 relay 中转入口。
func (s *Store) ConvertForwardToRelay(ctx context.Context, forwardID, inboundID int64) (Forward, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Forward{}, fmt.Errorf("store: begin convert forward: %w", err)
	}
	defer tx.Rollback()

	fwd, err := getForwardTx(ctx, tx, forwardID)
	if err != nil {
		return Forward{}, err
	}
	if fwd.Kind == ForwardKindRelay {
		return Forward{}, fmt.Errorf("%w: forward is already a relay entry", ErrConflict)
	}
	if len(fwd.Targets) != 1 {
		return Forward{}, fmt.Errorf("%w: forward must have exactly 1 target", ErrRelayConvertTarget)
	}

	inb, err := getInboundTx(ctx, tx, inboundID)
	if err != nil {
		return Forward{}, err
	}
	if fwd.NodeID == inb.NodeID {
		return Forward{}, ErrRelaySameNode
	}
	landingNode, err := getNodeTx(ctx, tx, inb.NodeID)
	if err != nil {
		return Forward{}, err
	}
	targets, _, err := RelayForwardSpec(inb, landingNode)
	if err != nil {
		return Forward{}, err
	}
	if _, _, isRange := InboundPortRange(inb.Protocol, inb.SettingsJSON); isRange {
		return Forward{}, fmt.Errorf("%w: single-port forward cannot be converted into a port-range relay", ErrRelayConvertTarget)
	}
	network, err := NormalizeRelayNetwork(inb, fwd.Network)
	if err != nil {
		network = deriveRelayNetwork(inb.Protocol, inb.SettingsJSON)
	}

	// 校验单目标是否与入站的落地地址（relay_address 或 address）及端口一致
	if !targetMatchesLanding(fwd.Targets[0].Addr, inb.Port, landingNode) {
		return Forward{}, fmt.Errorf("%w: target %q does not match inbound %s (%s:%d)",
			ErrRelayConvertTarget, fwd.Targets[0].Addr, inb.Tag, landingNode.Address, inb.Port)
	}

	// 若转换后 network 变化，需检查该中转节点上是否与其他端口冲突
	if fwd.Network != network {
		ports, err := nodePortUsageQuery(ctx, tx, fwd.NodeID)
		if err != nil {
			return Forward{}, err
		}
		if netName, conflict := ports.Conflict(network, fwd.Port, fwd.Port, "forward", fwd.ID); conflict != nil {
			return Forward{}, &PortConflictError{
				NodeID:   fwd.NodeID,
				Start:    fwd.Port,
				End:      fwd.Port,
				Network:  netName,
				Conflict: *conflict,
			}
		}
	}

	targetsBytes, _ := json.Marshal(targets)
	now := Now()
	if _, err := tx.ExecContext(ctx,
		`UPDATE forwards
		    SET kind = 'relay', relay_inbound_id = ?, targets = ?, network = ?, balance = ?, updated_at = ?
		  WHERE id = ?`,
		inboundID, string(targetsBytes), network, wire.BalanceRoundRobin, now, forwardID,
	); err != nil {
		return Forward{}, fmt.Errorf("store: convert forward %d to relay: %w", forwardID, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, fwd.NodeID); err != nil {
		return Forward{}, fmt.Errorf("store: bump node revision on convert: %w", err)
	}
	newFwd, err := getForwardTx(ctx, tx, forwardID)
	if err != nil {
		return Forward{}, fmt.Errorf("store: reload converted forward %d for history: %w", forwardID, err)
	}
	if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "forward",
		ObjectID:   strconv.FormatInt(forwardID, 10),
		ObjectName: newFwd.Name,
		Action:     HistoryActionUpdate,
		Before:     makeForwardSnapshot(fwd),
		After:      makeForwardSnapshot(newFwd),
	}); herr != nil {
		return Forward{}, herr
	}

	if err := tx.Commit(); err != nil {
		return Forward{}, fmt.Errorf("store: commit convert forward: %w", err)
	}
	return s.GetForward(ctx, forwardID)
}

func targetMatchesLanding(targetAddr string, inboundPort int, landingNode Node) bool {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(targetAddr))
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p != inboundPort {
		return false
	}
	candidates := []string{strings.TrimSpace(landingNode.Address)}
	if ra := strings.TrimSpace(landingNode.RelayAddress); ra != "" {
		candidates = append(candidates, ra)
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		if strings.EqualFold(host, cand) {
			return true
		}
		if a, err1 := netip.ParseAddr(host); err1 == nil {
			if b, err2 := netip.ParseAddr(cand); err2 == nil && a.Unmap() == b.Unmap() {
				return true
			}
		}
	}
	return false
}

// ListRelaysByInbound 返回指向某个落地入站的全部中转入口（含多层转发链路）。
