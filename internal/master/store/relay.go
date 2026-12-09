package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

const (
	ForwardKindGeneric = "generic"
	ForwardKindRelay   = "relay"
)

var (
	ErrRelayUnsupported   = errors.New("store: relay unsupported for this inbound")
	ErrRelaySameNode      = errors.New("store: relay node cannot be the same as landing node")
	ErrRelayConvertTarget = errors.New("store: forward target does not match landing inbound")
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
	NodeID  int64
	Port    int    // 0 表示默认取入站端口，冲突时自动往上顺延
	Listen  string // 空表示 "::"
	Name    string // 空表示自动生成
	Network string // 可选：tcp | tcp_udp | tcp+udp | udp；空表示默认（Hysteria2 为 udp，其余为 tcp）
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
	createdIDs := make([]int64, 0, len(items))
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
			if portEnd > 65535 {
				return nil, nil, fmt.Errorf("store: port range %d-%d exceeds 65535: %w", port, portEnd, ErrNoFreePort)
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

		res, err := tx.ExecContext(ctx,
			`INSERT INTO forwards (node_id, name, listen, port, port_span, network, targets, balance, health_check, conn_log, udp_idle_sec, enabled, remark, kind, relay_inbound_id, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, 0, 1, '', 'relay', ?, ?, ?)`,
			it.NodeID, name, listen, port, span, network, targetsJSON, wire.BalanceRoundRobin, inboundID, now, now,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("store: insert relay forward: %w", err)
		}
		fid, err := res.LastInsertId()
		if err != nil {
			return nil, nil, fmt.Errorf("store: relay last insert id: %w", err)
		}
		if createdFwd, ferr := getForwardTx(ctx, tx, fid); ferr == nil {
			if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
				ObjectType: "forward",
				ObjectID:   strconv.FormatInt(fid, 10),
				ObjectName: createdFwd.Name,
				Action:     HistoryActionCreate,
				After:      makeForwardSnapshot(createdFwd),
			}); herr != nil {
				return nil, nil, herr
			}
		}
		createdIDs = append(createdIDs, fid)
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

	created := make([]Forward, 0, len(createdIDs))
	for _, id := range createdIDs {
		f, err := s.GetForward(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		created = append(created, f)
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
	if newFwd, ferr := getForwardTx(ctx, tx, forwardID); ferr == nil {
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
func (s *Store) ListRelaysByInbound(ctx context.Context, inboundID int64) ([]Forward, error) {
	byInb, err := s.ListRelaysByInboundIDs(ctx, []int64{inboundID})
	if err != nil {
		return nil, err
	}
	if list := byInb[inboundID]; list != nil {
		return list, nil
	}
	return []Forward{}, nil
}

// ListRelaysByInboundIDs 批量返回多个入站的中转入口映射（inbound_id -> []Forward，含多层转发）。
func (s *Store) ListRelaysByInboundIDs(ctx context.Context, inboundIDs []int64) (map[int64][]Forward, error) {
	out := make(map[int64][]Forward)
	if len(inboundIDs) == 0 {
		return out, nil
	}
	want := make(map[int64]bool, len(inboundIDs))
	for _, id := range inboundIDs {
		want[id] = true
	}
	chains, err := s.ResolveForwardChainsBatch(ctx)
	if err != nil {
		return nil, err
	}
	var matchedIDs []int64
	for fid, ch := range chains {
		if want[ch.LandingInbound.ID] {
			matchedIDs = append(matchedIDs, fid)
		}
	}
	if len(matchedIDs) == 0 {
		return out, nil
	}
	sort.Slice(matchedIDs, func(i, j int) bool { return matchedIDs[i] < matchedIDs[j] })
	placeholders := make([]string, len(matchedIDs))
	args := make([]any, len(matchedIDs))
	for i, id := range matchedIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		forwardSelectJoined+` WHERE f.id IN (`+strings.Join(placeholders, ",")+`) ORDER BY f.id ASC`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list relays by inbound ids: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		f, err := scanForwardJoined(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan relay forward: %w", err)
		}
		if ch, ok := chains[f.ID]; ok {
			out[ch.LandingInbound.ID] = append(out[ch.LandingInbound.ID], f)
		}
	}
	return out, rows.Err()
}

// ListRelaysInboundToNode 返回所有指向某落地节点入站的中转入口（含多层转发，用于节点详情 relays_inbound）。
func (s *Store) ListRelaysInboundToNode(ctx context.Context, landingNodeID int64) ([]Forward, error) {
	chains, err := s.ResolveForwardChainsBatch(ctx)
	if err != nil {
		return nil, err
	}
	var matchedIDs []int64
	for fid, ch := range chains {
		if ch.LandingNode.ID == landingNodeID {
			matchedIDs = append(matchedIDs, fid)
		}
	}
	if len(matchedIDs) == 0 {
		return []Forward{}, nil
	}
	sort.Slice(matchedIDs, func(i, j int) bool { return matchedIDs[i] < matchedIDs[j] })
	placeholders := make([]string, len(matchedIDs))
	args := make([]any, len(matchedIDs))
	for i, id := range matchedIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		forwardSelectJoined+` WHERE f.id IN (`+strings.Join(placeholders, ",")+`) ORDER BY f.id ASC`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list relays inbound to node %d: %w", landingNodeID, err)
	}
	defer rows.Close()
	out := make([]Forward, 0)
	for rows.Next() {
		f, err := scanForwardJoined(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan relay inbound to node: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListRelayEntriesForInbounds 供 M7 订阅生成器查询指定入站列表的全部中转入口信息（含多层转发链路）。
// 多层链路 A -> B -> 落地 时，RelayNodeName 为 "A → B"，RelayNodeAddress 为最外层入口 A 的地址。
func (s *Store) ListRelayEntriesForInbounds(ctx context.Context, inboundIDs []int64) (map[int64][]RelayEntry, error) {
	out := make(map[int64][]RelayEntry)
	if len(inboundIDs) == 0 {
		return out, nil
	}
	want := make(map[int64]bool, len(inboundIDs))
	for _, id := range inboundIDs {
		want[id] = true
	}
	chains, err := s.ResolveForwardChainsBatch(ctx)
	if err != nil {
		return nil, err
	}
	var matchedIDs []int64
	for fid, ch := range chains {
		if want[ch.LandingInbound.ID] {
			matchedIDs = append(matchedIDs, fid)
		}
	}
	if len(matchedIDs) == 0 {
		return out, nil
	}
	sort.Slice(matchedIDs, func(i, j int) bool { return matchedIDs[i] < matchedIDs[j] })
	placeholders := make([]string, len(matchedIDs))
	args := make([]any, len(matchedIDs))
	for i, id := range matchedIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT f.id, f.name, f.node_id, rn.address, f.port, f.port_span, f.network
		   FROM forwards f
		   JOIN nodes rn ON rn.id = f.node_id
		  WHERE f.id IN (`+strings.Join(placeholders, ",")+`)
		  ORDER BY f.id ASC`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list relay entries for inbounds: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var e RelayEntry
		if err := rows.Scan(
			&e.ForwardID, &e.ForwardName, &e.RelayNodeID, &e.RelayNodeAddress,
			&e.ListenPort, &e.PortSpan, &e.Network,
		); err != nil {
			return nil, fmt.Errorf("store: scan relay entry: %w", err)
		}
		if e.PortSpan < 1 {
			e.PortSpan = 1
		}
		ch, ok := chains[e.ForwardID]
		if !ok {
			continue
		}
		e.InboundID = ch.LandingInbound.ID
		e.EffectiveEnabled = ch.EffectiveEnabled
		hopNames := make([]string, 0, len(ch.Hops))
		for _, h := range ch.Hops {
			if h.NodeName != "" {
				hopNames = append(hopNames, h.NodeName)
			}
		}
		e.RelayNodeName = strings.Join(hopNames, " → ")
		out[e.InboundID] = append(out[e.InboundID], e)
	}
	return out, rows.Err()
}

// syncRelaysForInboundTx 在同一事务中同步更新指向该入站的所有中转入口，并递增受影响中转节点的 revision。
// 若入站端口范围变化导致任一中转节点端口块冲突或越界，返回 RelayPortConflictError。
func syncRelaysForInboundTx(ctx context.Context, tx *sql.Tx, inb Inbound, landingNode Node, now int64) ([]int64, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT f.id, f.node_id, n.name, f.name, f.port, f.port_span, f.network
		   FROM forwards f
		   JOIN nodes n ON n.id = f.node_id
		  WHERE f.kind = 'relay' AND f.relay_inbound_id = ? AND f.relay_forward_id IS NULL
		  ORDER BY f.id ASC`,
		inb.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query relays for inbound %d: %w", inb.ID, err)
	}
	type relayRef struct {
		id        int64
		nodeID    int64
		nodeName  string
		name      string
		port      int
		portSpan  int
		network   string
	}
	var refs []relayRef
	for rows.Next() {
		var r relayRef
		if err := rows.Scan(&r.id, &r.nodeID, &r.nodeName, &r.name, &r.port, &r.portSpan, &r.network); err != nil {
			rows.Close()
			return nil, err
		}
		if r.portSpan < 1 {
			r.portSpan = 1
		}
		refs = append(refs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return nil, nil
	}

	targets, _, err := RelayForwardSpec(inb, landingNode)
	if err != nil {
		return nil, err
	}
	_, _, newSpan, _ := RelayInboundPortRange(inb)
	if newSpan < 1 {
		newSpan = 1
	}

	// NF1：保留每条中转入口用户已选择的 network；仅当落地为 Hysteria2 时强制 udp，
	// 或落地从 Hysteria2 改为其他协议且原 network 为 udp 时回退为 tcp。
	nextNetFor := func(curNet string) string {
		if inb.Protocol == wire.ProtoHysteria2 {
			return wire.ForwardNetUDP
		}
		if curNet == wire.ForwardNetTCP || curNet == wire.ForwardNetTCPUDP {
			return curNet
		}
		return wire.ForwardNetTCP
	}

	portsByNode := make(map[int64]*NodePorts)
	newBlocksByNode := make(map[int64][]PortAllocation)
	nextNets := make(map[int64]string, len(refs))
	for _, r := range refs {
		targetNet := nextNetFor(r.network)
		nextNets[r.id] = targetNet
		if newSpan != r.portSpan || targetNet != r.network {
			newEnd := r.port + newSpan - 1
			if newEnd > 65535 {
				return nil, &RelayPortConflictError{
					RelayNodeID:   r.nodeID,
					RelayNodeName: r.nodeName,
					ForwardID:     r.id,
					ForwardName:   r.name,
					Start:         r.port,
					End:           newEnd,
					Network:       targetNet,
				}
			}
			ports, ok := portsByNode[r.nodeID]
			if !ok {
				ports, err = nodePortUsageQuery(ctx, tx, r.nodeID)
				if err != nil {
					return nil, err
				}
				portsByNode[r.nodeID] = ports
			}
			if netName, conflict := ports.Conflict(targetNet, r.port, newEnd, "forward", r.id); conflict != nil {
				return nil, &RelayPortConflictError{
					RelayNodeID:   r.nodeID,
					RelayNodeName: r.nodeName,
					ForwardID:     r.id,
					ForwardName:   r.name,
					Start:         r.port,
					End:           newEnd,
					Network:       netName,
					Conflict:      *conflict,
				}
			}
			for _, prev := range newBlocksByNode[r.nodeID] {
				if r.port <= prev.End && prev.Start <= newEnd {
					return nil, &RelayPortConflictError{
						RelayNodeID:   r.nodeID,
						RelayNodeName: r.nodeName,
						ForwardID:     r.id,
						ForwardName:   r.name,
						Start:         r.port,
						End:           newEnd,
						Network:       targetNet,
						Conflict:      prev,
					}
				}
			}
			newBlocksByNode[r.nodeID] = append(newBlocksByNode[r.nodeID], PortAllocation{
				Start:  r.port,
				End:    newEnd,
				Kind:   "forward",
				Owner:  fmt.Sprintf("forward %s (id=%d)", r.name, r.id),
				ItemID: r.id,
			})
		}
	}

	targetsBytes, _ := json.Marshal(targets)
	targetsJSON := string(targetsBytes)

	for _, r := range refs {
		if _, err := tx.ExecContext(ctx,
			`UPDATE forwards SET targets = ?, network = ?, port_span = ?, updated_at = ? WHERE id = ?`,
			targetsJSON, nextNets[r.id], newSpan, now, r.id,
		); err != nil {
			return nil, fmt.Errorf("store: update relay %d for inbound %d: %w", r.id, inb.ID, err)
		}
	}

	affectedSet := make(map[int64]bool, len(refs))
	for _, r := range refs {
		affectedSet[r.nodeID] = true
	}
	for _, nid := range sortedKeys(affectedSet) {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid); err != nil {
			return nil, fmt.Errorf("store: bump relay node %d revision: %w", nid, err)
		}
	}
	// 级联更新指向这些中转的下游多层转发
	for _, r := range refs {
		downNodes, err := syncDownstreamForwardsTx(ctx, tx, r.id, now)
		if err != nil {
			return nil, err
		}
		for _, dn := range downNodes {
			affectedSet[dn] = true
		}
	}
	return sortedKeys(affectedSet), nil
}

// ListRangeRelayNodeIDsForLandingNodes 返回托管了指向指定落地节点的端口范围中转（含多层链路）的所有中转节点 ID。
func (s *Store) ListRangeRelayNodeIDsForLandingNodes(ctx context.Context, landingNodeIDs []int64) ([]int64, error) {
	if len(landingNodeIDs) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(landingNodeIDs))
	args := make([]any, len(landingNodeIDs))
	for i, id := range landingNodeIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		`WITH RECURSIVE chain(id, node_id, port_span) AS (
		    SELECT f.id, f.node_id, f.port_span
		      FROM forwards f
		      JOIN inbounds i ON i.id = f.relay_inbound_id
		     WHERE f.kind = 'relay' AND f.port_span > 1 AND i.node_id IN (`+strings.Join(placeholders, ",")+`)
		    UNION ALL
		    SELECT f.id, f.node_id, f.port_span
		      FROM forwards f
		      JOIN chain c ON f.relay_forward_id = c.id
		     WHERE f.kind = 'relay' AND f.port_span > 1
		 )
		 SELECT DISTINCT node_id FROM chain ORDER BY node_id ASC`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list range relay nodes for landing nodes: %w", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var nid int64
		if err := rows.Scan(&nid); err != nil {
			return nil, fmt.Errorf("store: scan range relay node id: %w", err)
		}
		out = append(out, nid)
	}
	return out, rows.Err()
}

// bumpRangeRelayNodesForInboundsTx 在同一事务内递增指向指定端口范围入站的所有中转节点（含多层链路）revision。
func bumpRangeRelayNodesForInboundsTx(ctx context.Context, tx *sql.Tx, inboundIDs []int64, now int64) ([]int64, error) {
	if len(inboundIDs) == 0 {
		return nil, nil
	}
	placeholders := make([]string, len(inboundIDs))
	args := make([]any, len(inboundIDs))
	for i, id := range inboundIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := tx.QueryContext(ctx,
		`WITH RECURSIVE chain(id, node_id) AS (
		    SELECT id, node_id
		      FROM forwards
		     WHERE kind = 'relay' AND port_span > 1 AND relay_inbound_id IN (`+strings.Join(placeholders, ",")+`)
		    UNION ALL
		    SELECT f.id, f.node_id
		      FROM forwards f
		      JOIN chain c ON f.relay_forward_id = c.id
		     WHERE f.kind = 'relay' AND f.port_span > 1
		 )
		 SELECT DISTINCT node_id FROM chain ORDER BY node_id ASC`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query range relay nodes for inbounds: %w", err)
	}
	var nodeIDs []int64
	for rows.Next() {
		var nid int64
		if err := rows.Scan(&nid); err != nil {
			rows.Close()
			return nil, err
		}
		nodeIDs = append(nodeIDs, nid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, nid := range nodeIDs {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid); err != nil {
			return nil, fmt.Errorf("store: bump range relay node %d revision: %w", nid, err)
		}
	}
	return nodeIDs, nil
}

// syncRelaysForLandingNodeTx 当落地节点地址或启用状态变化时，同步更新所有指向该节点入站的中转入口并递增中转节点 revision。
func syncRelaysForLandingNodeTx(ctx context.Context, tx *sql.Tx, landingNode Node, now int64) ([]int64, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT DISTINCT i.id, i.node_id, i.tag, i.name, i.protocol, i.listen, i.port, i.settings_json,
		        i.access_log, i.all_users, i.enabled, i.sort, i.created_at, i.updated_at
		   FROM inbounds i
		   JOIN forwards f ON f.relay_inbound_id = i.id AND f.kind = 'relay'
		  WHERE i.node_id = ?`,
		landingNode.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query relayed inbounds for node %d: %w", landingNode.ID, err)
	}
	var inbs []Inbound
	for rows.Next() {
		inb, err := scanInbound(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, err
		}
		inbs = append(inbs, inb)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	affectedSet := make(map[int64]bool)
	for _, inb := range inbs {
		nodes, err := syncRelaysForInboundTx(ctx, tx, inb, landingNode, now)
		if err != nil {
			return nil, err
		}
		for _, nid := range nodes {
			affectedSet[nid] = true
		}
	}

	// 若该节点本身托管了上游中转，则地址/启用状态变更也要级联更新指向它的下游多层转发。
	fRows, err := tx.QueryContext(ctx,
		`SELECT id FROM forwards WHERE kind = 'relay' AND node_id = ? ORDER BY id ASC`,
		landingNode.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query hosted relays for node %d: %w", landingNode.ID, err)
	}
	var hostedIDs []int64
	for fRows.Next() {
		var fid int64
		if err := fRows.Scan(&fid); err != nil {
			fRows.Close()
			return nil, err
		}
		hostedIDs = append(hostedIDs, fid)
	}
	fRows.Close()
	if err := fRows.Err(); err != nil {
		return nil, err
	}
	for _, fid := range hostedIDs {
		downNodes, err := syncDownstreamForwardsTx(ctx, tx, fid, now)
		if err != nil {
			return nil, err
		}
		for _, nid := range downNodes {
			affectedSet[nid] = true
		}
	}
	return sortedKeys(affectedSet), nil
}

func getInboundTx(ctx context.Context, tx *sql.Tx, id int64) (Inbound, error) {
	inb, err := scanInbound(tx.QueryRowContext(ctx, `SELECT `+inboundColumns+` FROM inbounds WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Inbound{}, ErrNotFound
	}
	if err != nil {
		return Inbound{}, fmt.Errorf("store: get inbound tx %d: %w", id, err)
	}
	return inb, nil
}

func getNodeTx(ctx context.Context, tx *sql.Tx, id int64) (Node, error) {
	n, err := scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("store: get node tx %d: %w", id, err)
	}
	return n, nil
}

func getForwardTx(ctx context.Context, tx *sql.Tx, id int64) (Forward, error) {
	f, err := scanForwardJoined(tx.QueryRowContext(ctx, forwardSelectJoined+` WHERE f.id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Forward{}, ErrNotFound
	}
	if err != nil {
		return Forward{}, fmt.Errorf("store: get forward tx %d: %w", id, err)
	}
	return f, nil
}

func sortedKeys(m map[int64]bool) []int64 {
	if len(m) == 0 {
		return nil
	}
	out := make([]int64, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
