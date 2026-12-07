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
	ErrNoFreePort         = errors.New("store: no free port available on node")
)

// RelayCreateItem 是批量创建中转入口时的单条输入。
type RelayCreateItem struct {
	NodeID int64
	Port   int    // 0 表示默认取入站端口，冲突时自动往上顺延
	Listen string // 空表示 "::"
	Name   string // 空表示自动生成
}

// RelayPortSuggestion 是端口建议接口的单节点结果。
type RelayPortSuggestion struct {
	NodeID          int64  `json:"node_id"`
	NodeName        string `json:"node_name"`
	Port            int    `json:"port"`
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
	Network          string `json:"network"`
	EffectiveEnabled bool   `json:"effective_enabled"`
}

// RelayForwardSpec 是纯函数：按 docs/design/extensions.md §2.2 从落地入站与落地节点推导
// 中转入口的 targets 与 network。端口范围类入站（Snell、SS2022 chacha20）返回 ErrRelayUnsupported。
func RelayForwardSpec(inb Inbound, landingNode Node) ([]wire.ForwardTarget, string, error) {
	switch inb.Protocol {
	case wire.ProtoSnell:
		return nil, "", fmt.Errorf("%w: snell uses per-user port range", ErrRelayUnsupported)
	case wire.ProtoSS2022:
		var ss wire.SS2022Settings
		_ = json.Unmarshal([]byte(inb.SettingsJSON), &ss)
		if ss.Method == "2022-blake3-chacha20-poly1305" || ss.PortRangeStart > 0 {
			return nil, "", fmt.Errorf("%w: ss2022 chacha20 uses per-user port range", ErrRelayUnsupported)
		}
	case wire.ProtoVLESS:
		var vs wire.VLESSSettings
		if json.Unmarshal([]byte(inb.SettingsJSON), &vs) == nil &&
			vs.Transport.Type == "xhttp" &&
			(vs.Security.Type == "" || vs.Security.Type == "none") &&
			IsLoopbackListen(inb.Listen) {
			return nil, "", fmt.Errorf("%w: plaintext loopback xhttp inbound cannot be relayed", ErrRelayUnsupported)
		}
	}
	if inb.Port < 1 || inb.Port > 65535 {
		return nil, "", fmt.Errorf("%w: inbound has no single listen port", ErrRelayUnsupported)
	}

	host := strings.TrimSpace(landingNode.RelayAddress)
	if host == "" {
		host = strings.TrimSpace(landingNode.Address)
	}
	if host == "" {
		return nil, "", fmt.Errorf("store: landing node %d has empty address", landingNode.ID)
	}
	targetAddr := net.JoinHostPort(host, strconv.Itoa(inb.Port))
	targets := []wire.ForwardTarget{{Addr: targetAddr, Weight: 1}}

	network := deriveRelayNetwork(inb.Protocol, inb.SettingsJSON)
	return targets, network, nil
}

func deriveRelayNetwork(protocol, settingsJSON string) string {
	switch protocol {
	case wire.ProtoHysteria2:
		return wire.ForwardNetUDP
	case wire.ProtoSS2022, wire.ProtoShadowsocks, wire.ProtoSocks5:
		var udpCfg struct {
			UDP bool `json:"udp"`
		}
		if json.Unmarshal([]byte(settingsJSON), &udpCfg) == nil && udpCfg.UDP {
			return wire.ForwardNetTCPUDP
		}
		return wire.ForwardNetTCP
	default:
		// VLESS / Trojan / VMess / AnyTLS 等协议的 UDP 走 TCP 隧道或 UoT，仅需转发 TCP
		return wire.ForwardNetTCP
	}
}

func findFreePort(ports *NodePorts, network string, startPort int, extraClaimed map[int]bool) (int, error) {
	if startPort < 1 || startPort > 65535 {
		startPort = 10000
	}
	for p := startPort; p <= 65535; p++ {
		if extraClaimed[p] {
			continue
		}
		if _, conflict := ports.Conflict(network, p, p, "", 0); conflict == nil {
			return p, nil
		}
	}
	return 0, ErrNoFreePort
}

// SuggestRelayPorts 为指定入站和一组中转节点计算建议端口（默认取入站端口，冲突时顺延）。
func (s *Store) SuggestRelayPorts(ctx context.Context, inboundID int64, nodeIDs []int64) ([]RelayPortSuggestion, error) {
	inb, err := s.GetInbound(ctx, inboundID)
	if err != nil {
		return nil, err
	}
	landingNode, err := s.GetNode(ctx, inb.NodeID)
	if err != nil {
		return nil, err
	}
	_, network, err := RelayForwardSpec(inb, landingNode)
	if err != nil {
		return nil, err
	}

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
		p, err := findFreePort(ports, network, inb.Port, nil)
		if err != nil {
			return nil, fmt.Errorf("store: suggest port for node %d: %w", nid, err)
		}
		out = append(out, RelayPortSuggestion{
			NodeID:          nid,
			NodeName:        node.Name,
			Port:            p,
			ConflictAvoided: p != inb.Port,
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
	targets, network, err := RelayForwardSpec(inb, landingNode)
	if err != nil {
		return nil, nil, err
	}
	targetsBytes, err := json.Marshal(targets)
	if err != nil {
		return nil, nil, fmt.Errorf("store: marshal relay targets: %w", err)
	}
	targetsJSON := string(targetsBytes)

	// 同一批内按节点记录已占用的端口，防止同节点多条批量创建撞端口
	claimedByNode := make(map[int64]map[int]bool)
	portsByNode := make(map[int64]*NodePorts)
	affectedSet := make(map[int64]bool)
	createdIDs := make([]int64, 0, len(items))
	now := Now()

	for _, it := range items {
		if it.NodeID == landingNode.ID {
			return nil, nil, fmt.Errorf("%w: node %d", ErrRelaySameNode, it.NodeID)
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
			claimedByNode[it.NodeID] = make(map[int]bool)
		}

		port := it.Port
		if port == 0 {
			port, err = findFreePort(ports, network, inb.Port, claimedByNode[it.NodeID])
			if err != nil {
				return nil, nil, err
			}
		} else {
			if claimedByNode[it.NodeID][port] {
				return nil, nil, &PortConflictError{
					NodeID:  it.NodeID,
					Start:   port,
					End:     port,
					Network: network,
					Conflict: PortAllocation{
						Start: port,
						End:   port,
						Kind:  "forward",
						Owner: "duplicate port in batch request",
					},
				}
			}
			if netName, conflict := ports.Conflict(network, port, port, "", 0); conflict != nil {
				return nil, nil, &PortConflictError{
					NodeID:   it.NodeID,
					Start:    port,
					End:      port,
					Network:  netName,
					Conflict: *conflict,
				}
			}
		}
		claimedByNode[it.NodeID][port] = true

		listen := strings.TrimSpace(it.Listen)
		if listen == "" {
			listen = "::"
		}
		name := strings.TrimSpace(it.Name)
		if name == "" {
			name = fmt.Sprintf("%s -> %s:%d", relayNode.Name, inb.Tag, port)
		}

		res, err := tx.ExecContext(ctx,
			`INSERT INTO forwards (node_id, name, listen, port, network, targets, balance, health_check, conn_log, udp_idle_sec, enabled, remark, kind, relay_inbound_id, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, 0, 1, '', 'relay', ?, ?, ?)`,
			it.NodeID, name, listen, port, network, targetsJSON, wire.BalanceRoundRobin, inboundID, now, now,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("store: insert relay forward: %w", err)
		}
		fid, err := res.LastInsertId()
		if err != nil {
			return nil, nil, fmt.Errorf("store: relay last insert id: %w", err)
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
	targets, network, err := RelayForwardSpec(inb, landingNode)
	if err != nil {
		return Forward{}, err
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

// ListRelaysByInbound 返回指向某个落地入站的全部中转入口。
func (s *Store) ListRelaysByInbound(ctx context.Context, inboundID int64) ([]Forward, error) {
	rows, err := s.DB.QueryContext(ctx,
		forwardSelectJoined+` WHERE f.kind = 'relay' AND f.relay_inbound_id = ? ORDER BY f.id ASC`,
		inboundID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list relays for inbound %d: %w", inboundID, err)
	}
	defer rows.Close()
	out := make([]Forward, 0)
	for rows.Next() {
		f, err := scanForwardJoined(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan relay forward: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListRelaysByInboundIDs 批量返回多个入站的中转入口映射（inbound_id -> []Forward）。
func (s *Store) ListRelaysByInboundIDs(ctx context.Context, inboundIDs []int64) (map[int64][]Forward, error) {
	out := make(map[int64][]Forward)
	if len(inboundIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(inboundIDs))
	args := make([]any, len(inboundIDs))
	for i, id := range inboundIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx,
		forwardSelectJoined+` WHERE f.kind = 'relay' AND f.relay_inbound_id IN (`+strings.Join(placeholders, ",")+`) ORDER BY f.id ASC`,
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
		if f.RelayInboundID != nil {
			out[*f.RelayInboundID] = append(out[*f.RelayInboundID], f)
		}
	}
	return out, rows.Err()
}

// ListRelaysInboundToNode 返回所有指向某落地节点入站的中转入口（用于节点详情 relays_inbound）。
func (s *Store) ListRelaysInboundToNode(ctx context.Context, landingNodeID int64) ([]Forward, error) {
	rows, err := s.DB.QueryContext(ctx,
		forwardSelectJoined+` WHERE f.kind = 'relay' AND i.node_id = ? ORDER BY f.id ASC`,
		landingNodeID,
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

// ListRelayEntriesForInbounds 供 M7 订阅生成器查询指定入站列表的全部中转入口信息。
func (s *Store) ListRelayEntriesForInbounds(ctx context.Context, inboundIDs []int64) (map[int64][]RelayEntry, error) {
	out := make(map[int64][]RelayEntry)
	if len(inboundIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(inboundIDs))
	args := make([]any, len(inboundIDs))
	for i, id := range inboundIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	query := `
		SELECT f.id, f.name, f.relay_inbound_id, f.node_id, rn.name, rn.address,
		       f.port, f.network, f.enabled, rn.enabled, i.enabled, ln.enabled
		  FROM forwards f
		  JOIN nodes rn ON rn.id = f.node_id
		  JOIN inbounds i ON i.id = f.relay_inbound_id
		  JOIN nodes ln ON ln.id = i.node_id
		 WHERE f.kind = 'relay' AND f.relay_inbound_id IN (` + strings.Join(placeholders, ",") + `)
		 ORDER BY f.id ASC`

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list relay entries for inbounds: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var e RelayEntry
		var fEn, rnEn, iEn, lnEn int
		if err := rows.Scan(
			&e.ForwardID, &e.ForwardName, &e.InboundID, &e.RelayNodeID, &e.RelayNodeName, &e.RelayNodeAddress,
			&e.ListenPort, &e.Network, &fEn, &rnEn, &iEn, &lnEn,
		); err != nil {
			return nil, fmt.Errorf("store: scan relay entry: %w", err)
		}
		e.EffectiveEnabled = fEn != 0 && rnEn != 0 && iEn != 0 && lnEn != 0
		out[e.InboundID] = append(out[e.InboundID], e)
	}
	return out, rows.Err()
}

// syncRelaysForInboundTx 在同一事务中同步更新指向该入站的所有中转入口，并递增受影响中转节点的 revision。
func syncRelaysForInboundTx(ctx context.Context, tx *sql.Tx, inb Inbound, landingNode Node, now int64) ([]int64, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, node_id FROM forwards WHERE kind = 'relay' AND relay_inbound_id = ?`,
		inb.ID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query relays for inbound %d: %w", inb.ID, err)
	}
	type relayRef struct {
		id     int64
		nodeID int64
	}
	var refs []relayRef
	for rows.Next() {
		var r relayRef
		if err := rows.Scan(&r.id, &r.nodeID); err != nil {
			rows.Close()
			return nil, err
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

	targets, network, err := RelayForwardSpec(inb, landingNode)
	if err != nil {
		return nil, err
	}
	targetsBytes, _ := json.Marshal(targets)
	targetsJSON := string(targetsBytes)

	if _, err := tx.ExecContext(ctx,
		`UPDATE forwards SET targets = ?, network = ?, updated_at = ? WHERE kind = 'relay' AND relay_inbound_id = ?`,
		targetsJSON, network, now, inb.ID,
	); err != nil {
		return nil, fmt.Errorf("store: update relays for inbound %d: %w", inb.ID, err)
	}

	affectedSet := make(map[int64]bool, len(refs))
	for _, r := range refs {
		affectedSet[r.nodeID] = true
	}
	affected := sortedKeys(affectedSet)
	for _, nid := range affected {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid); err != nil {
			return nil, fmt.Errorf("store: bump relay node %d revision: %w", nid, err)
		}
	}
	return affected, nil
}

// syncRelaysForLandingNodeTx 当落地节点地址或启用状态变化时，同步更新所有指向该节点入站的中转入口并递增中转节点 revision。
func syncRelaysForLandingNodeTx(ctx context.Context, tx *sql.Tx, landingNode Node, now int64) ([]int64, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT DISTINCT i.id, i.node_id, i.tag, i.protocol, i.listen, i.port, i.settings_json,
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
