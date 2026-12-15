package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"zproxy/internal/wire"
)

// MaxForwardChainHops 是多层转发允许的最大总跳数（含本层，A -> B -> 入站 为 2 跳）。
const MaxForwardChainHops = 5

var (
	ErrForwardChainTooLong = errors.New("store: forward chain exceeds max 5 hops")
	ErrForwardChainCycle   = errors.New("store: forward chain cycle detected")
	ErrForwardInUse        = errors.New("store: forward is referenced by downstream forwards")
)

// ForwardRef 描述引用当前转发的一条下游转发（用于 409 forward_in_use 响应）。
type ForwardRef struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
}

// ForwardInUseError 在删除被下游转发引用的转发时返回，unwrap 为 ErrForwardInUse。
type ForwardInUseError struct {
	ForwardID   int64
	Downstreams []ForwardRef
}

func (e *ForwardInUseError) Error() string {
	return fmt.Sprintf("forward %d is referenced by %d downstream forward(s)", e.ForwardID, len(e.Downstreams))
}

func (e *ForwardInUseError) Unwrap() error {
	return ErrForwardInUse
}

// ChainHop 是多层转发链路中的单跳摘要（从本层到落地顺序排列）。
type ChainHop struct {
	ForwardID int64  `json:"forward_id"`
	NodeID    int64  `json:"node_id"`
	NodeName  string `json:"node_name"`
	Port      int    `json:"port"`
	PortEnd   int    `json:"port_end"`
}

// ForwardChain 描述一条 relay 转发从本层到最终落地入站的完整链路。
type ForwardChain struct {
	Hops             []ChainHop
	LandingInbound   Inbound
	LandingNode      Node
	UpstreamForward  *Forward // 直接上游转发（多跳时非空）
	UpstreamNode     *Node    // 直接上游转发所在节点（多跳时非空）
	EffectiveEnabled bool     // 链路所有跳、所有节点、落地入站及落地节点均启用
	UpstreamDisabled bool     // 本层以外的任意上游跳/节点或落地入站/节点停用
}

// ForwardTargetUpdate 用于 PUT /api/forwards/{id} 可选切换 relay 目标（二选一）。
type ForwardTargetUpdate struct {
	RelayInboundID *int64
	RelayForwardID *int64
}

// ValidateNetworkSubset 校验并规范化多层转发的 network，必须为上游转发 network 的子集：
//   - 上游为 udp（Hysteria2）：本层只能且默认为 udp；
//   - 上游为 tcp：本层只能且默认为 tcp；
//   - 上游为 tcp+udp：本层默认 tcp，允许 tcp 或 tcp_udp / tcp+udp，禁止 udp。
func ValidateNetworkSubset(upstreamNet, requested string) (string, error) {
	up := strings.ToLower(strings.TrimSpace(upstreamNet))
	if up == "tcp_udp" {
		up = wire.ForwardNetTCPUDP
	}
	raw := strings.ToLower(strings.TrimSpace(requested))
	if raw == "tcp_udp" {
		raw = wire.ForwardNetTCPUDP
	}
	switch up {
	case wire.ForwardNetUDP:
		if raw == "" || raw == wire.ForwardNetUDP {
			return wire.ForwardNetUDP, nil
		}
		return "", fmt.Errorf("%w: upstream forward is udp, downstream must be udp", ErrRelayInvalidNetwork)
	case wire.ForwardNetTCP:
		if raw == "" || raw == wire.ForwardNetTCP {
			return wire.ForwardNetTCP, nil
		}
		return "", fmt.Errorf("%w: upstream forward is tcp, downstream must be tcp", ErrRelayInvalidNetwork)
	case wire.ForwardNetTCPUDP:
		if raw == "" {
			return wire.ForwardNetTCP, nil
		}
		if raw == wire.ForwardNetTCP || raw == wire.ForwardNetTCPUDP {
			return raw, nil
		}
		return "", fmt.Errorf("%w: upstream forward is tcp+udp, downstream must be tcp or tcp_udp", ErrRelayInvalidNetwork)
	default:
		return "", fmt.Errorf("%w: unsupported upstream network %q", ErrRelayInvalidNetwork, upstreamNet)
	}
}

// ResolveForwardChainsBatch 批量解析所有 relay 转发的完整链路（无 N+1 查询）。
func (s *Store) ResolveForwardChainsBatch(ctx context.Context) (map[int64]ForwardChain, error) {
	return resolveForwardChainsBatchQuery(ctx, s.DB)
}

func resolveForwardChainsBatchQuery(ctx context.Context, q queryRunner) (map[int64]ForwardChain, error) {
	// 1. 批量加载所有中转转发
	fRows, err := q.QueryContext(ctx, forwardSelectJoined+` WHERE (f.relay_inbound_id IS NOT NULL OR f.relay_forward_id IS NOT NULL) ORDER BY f.id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list relay forwards for chains: %w", err)
	}
	byID := make(map[int64]Forward)
	for fRows.Next() {
		f, err := scanForwardJoined(fRows.Scan)
		if err != nil {
			fRows.Close()
			return nil, fmt.Errorf("store: scan relay forward for chain: %w", err)
		}
		byID[f.ID] = f
	}
	fRows.Close()
	if err := fRows.Err(); err != nil {
		return nil, err
	}
	if len(byID) == 0 {
		return map[int64]ForwardChain{}, nil
	}

	// 2. 批量加载所有节点
	nRows, err := q.QueryContext(ctx, `SELECT `+nodeColumns+` FROM nodes`)
	if err != nil {
		return nil, fmt.Errorf("store: list nodes for chains: %w", err)
	}
	nodeByID := make(map[int64]Node)
	for nRows.Next() {
		n, err := scanNode(nRows.Scan)
		if err != nil {
			nRows.Close()
			return nil, err
		}
		nodeByID[n.ID] = n
	}
	nRows.Close()
	if err := nRows.Err(); err != nil {
		return nil, err
	}

	// 3. 批量加载所有被引用的落地入站
	inbIDSet := make(map[int64]bool)
	for _, f := range byID {
		if f.RelayInboundID != nil && *f.RelayInboundID > 0 {
			inbIDSet[*f.RelayInboundID] = true
		}
	}
	inbByID := make(map[int64]Inbound)
	if len(inbIDSet) > 0 {
		ids := sortedKeys(inbIDSet)
		placeholders := make([]string, len(ids))
		args := make([]any, len(ids))
		for i, id := range ids {
			placeholders[i] = "?"
			args[i] = id
		}
		iRows, err := q.QueryContext(ctx,
			`SELECT `+inboundColumns+` FROM inbounds WHERE id IN (`+strings.Join(placeholders, ",")+`)`,
			args...,
		)
		if err != nil {
			return nil, fmt.Errorf("store: list landing inbounds for chains: %w", err)
		}
		for iRows.Next() {
			inb, err := scanInbound(iRows.Scan)
			if err != nil {
				iRows.Close()
				return nil, err
			}
			inbByID[inb.ID] = inb
		}
		iRows.Close()
		if err := iRows.Err(); err != nil {
			return nil, err
		}
	}

	// 4. 逐条向上解析链路
	out := make(map[int64]ForwardChain, len(byID))
	for id, startFwd := range byID {
		var hops []ChainHop
		visited := make(map[int64]bool)
		cur := startFwd
		effective := true
		upstreamDisabled := false
		var landingInb Inbound
		var landingNode Node
		valid := false

		for step := 0; step <= MaxForwardChainHops+2; step++ {
			if visited[cur.ID] {
				valid = false
				break
			}
			visited[cur.ID] = true
			curNode := nodeByID[cur.NodeID]
			hops = append(hops, ChainHop{
				ForwardID: cur.ID,
				NodeID:    cur.NodeID,
				NodeName:  curNode.Name,
				Port:      cur.Port,
				PortEnd:   cur.PortEnd(),
			})
			if !cur.Enabled || !curNode.Enabled {
				effective = false
				if step > 0 {
					upstreamDisabled = true
				}
			}

			if cur.RelayForwardID != nil && *cur.RelayForwardID > 0 {
				next, ok := byID[*cur.RelayForwardID]
				if !ok {
					break
				}
				cur = next
				continue
			}
			if cur.RelayInboundID != nil && *cur.RelayInboundID > 0 {
				inb, ok := inbByID[*cur.RelayInboundID]
				if !ok {
					break
				}
				ln, ok := nodeByID[inb.NodeID]
				if !ok {
					break
				}
				landingInb = inb
				landingNode = ln
				if !inb.Enabled || !ln.Enabled {
					effective = false
					upstreamDisabled = true
				}
				valid = true
				break
			}
			break
		}

		if !valid {
			continue
		}
		fc := ForwardChain{
			Hops:             hops,
			LandingInbound:   landingInb,
			LandingNode:      landingNode,
			EffectiveEnabled: effective,
			UpstreamDisabled: upstreamDisabled,
		}
		if startFwd.RelayForwardID != nil {
			if up, ok := byID[*startFwd.RelayForwardID]; ok {
				upCopy := up
				fc.UpstreamForward = &upCopy
				if un, ok := nodeByID[up.NodeID]; ok {
					unCopy := un
					fc.UpstreamNode = &unCopy
				}
			}
		}
		out[id] = fc
	}
	return out, nil
}

// resolveUpstreamChainTx 在事务内向上解析上游转发链路，同时检测成环（若 excludeID > 0 且遇到 excludeID 则报错）。
func resolveUpstreamChainTx(ctx context.Context, tx *sql.Tx, upstreamForwardID, selfForwardID int64) (Forward, Node, Inbound, int, error) {
	visited := make(map[int64]bool)
	if selfForwardID > 0 {
		visited[selfForwardID] = true
	}

	var firstUp Forward
	var firstUpNode Node
	curID := upstreamForwardID
	depth := 0

	for {
		if visited[curID] {
			return Forward{}, Node{}, Inbound{}, 0, ErrForwardChainCycle
		}
		visited[curID] = true

		f, err := getForwardTx(ctx, tx, curID)
		if err != nil {
			return Forward{}, Node{}, Inbound{}, 0, err
		}
		if f.RelayInboundID == nil && f.RelayForwardID == nil {
			return Forward{}, Node{}, Inbound{}, 0, fmt.Errorf("%w: upstream forward %d must be a relay forward", ErrRelayUnsupported, curID)
		}
		depth++
		if depth == 1 {
			firstUp = f
			firstUpNode, err = getNodeTx(ctx, tx, f.NodeID)
			if err != nil {
				return Forward{}, Node{}, Inbound{}, 0, err
			}
		}

		if f.RelayForwardID != nil && *f.RelayForwardID > 0 {
			curID = *f.RelayForwardID
			continue
		}
		if f.RelayInboundID != nil && *f.RelayInboundID > 0 {
			inb, err := getInboundTx(ctx, tx, *f.RelayInboundID)
			if err != nil {
				return Forward{}, Node{}, Inbound{}, 0, err
			}
			if firstUp.RelayInboundID == nil || *firstUp.RelayInboundID != inb.ID {
				return Forward{}, Node{}, Inbound{}, 0, fmt.Errorf("%w: upstream forward %d relay_inbound_id mismatch with landing inbound %d", ErrRelayUnsupported, firstUp.ID, inb.ID)
			}
			return firstUp, firstUpNode, inb, depth, nil
		}
		return Forward{}, Node{}, Inbound{}, 0, fmt.Errorf("%w: upstream forward %d has no target", ErrRelayUnsupported, curID)
	}
}

// SuggestChainedRelayPorts 为指向另一条上游转发的多层中转建议端口/端口块。
func (s *Store) SuggestChainedRelayPorts(ctx context.Context, upstreamForwardID int64, nodeIDs []int64, reqNetwork ...string) ([]RelayPortSuggestion, error) {
	upFwd, err := s.GetForward(ctx, upstreamForwardID)
	if err != nil {
		return nil, err
	}
	if upFwd.RelayInboundID == nil && upFwd.RelayForwardID == nil {
		return nil, fmt.Errorf("%w: upstream forward %d must be a relay forward", ErrRelayUnsupported, upstreamForwardID)
	}
	var rawNet string
	if len(reqNetwork) > 0 {
		rawNet = reqNetwork[0]
	}
	network, err := ValidateNetworkSubset(upFwd.Network, rawNet)
	if err != nil {
		return nil, err
	}
	span := upFwd.PortSpan
	if span < 1 {
		span = 1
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
		p, err := findFreePortBlock(ports, network, upFwd.Port, span, nil)
		if err != nil {
			return nil, fmt.Errorf("store: suggest chained relay port for node %d: %w", nid, err)
		}
		out = append(out, RelayPortSuggestion{
			NodeID:          nid,
			NodeName:        node.Name,
			Port:            p,
			PortEnd:         p + span - 1,
			ConflictAvoided: p != upFwd.Port,
		})
	}
	return out, nil
}

// CreateChainedRelayForwards 在单事务内批量创建指向某条上游转发的多层中转入口。
func (s *Store) CreateChainedRelayForwards(ctx context.Context, upstreamForwardID int64, items []RelayCreateItem) ([]Forward, []int64, error) {
	if len(items) == 0 {
		return nil, nil, fmt.Errorf("store: items cannot be empty")
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("store: begin create chained relays: %w", err)
	}
	defer tx.Rollback()

	upFwd, upNode, landingInb, upDepth, err := resolveUpstreamChainTx(ctx, tx, upstreamForwardID, 0)
	if err != nil {
		return nil, nil, err
	}
	if upDepth+1 > MaxForwardChainHops {
		return nil, nil, fmt.Errorf("%w: chain would have %d hops (max %d)", ErrForwardChainTooLong, upDepth+1, MaxForwardChainHops)
	}

	span := upFwd.PortSpan
	if span < 1 {
		span = 1
	}

	claimedByNode := make(map[int64][]PortAllocation)
	portsByNode := make(map[int64]*NodePorts)
	affectedSet := make(map[int64]bool)
	created := make([]Forward, 0, len(items))
	now := Now()

	for _, it := range items {
		if it.NodeID == upFwd.NodeID {
			return nil, nil, fmt.Errorf("%w: node %d matches upstream forward node", ErrRelaySameNode, it.NodeID)
		}
		network, err := ValidateNetworkSubset(upFwd.Network, it.Network)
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
			port, err = findFreePortBlock(ports, network, upFwd.Port, span, claimedByNode[it.NodeID])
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
				name = fmt.Sprintf("%s -> %s:%d-%d", relayNode.Name, upNode.Name, port, portEnd)
			} else {
				name = fmt.Sprintf("%s -> %s:%d", relayNode.Name, upNode.Name, port)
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
		relayTargetHost := strings.TrimSpace(it.RelayTargetHost)
		host, targetPort := RelayForwardTargetHostPort(upNode, upFwd, relayTargetHost)
		if host == "" {
			return nil, nil, fmt.Errorf("store: upstream relay node %d has empty address", upNode.ID)
		}
		targetsBytes, err := json.Marshal([]wire.ForwardTarget{{Addr: net.JoinHostPort(host, strconv.Itoa(targetPort)), Weight: 1}})
		if err != nil {
			return nil, nil, fmt.Errorf("store: marshal chained relay targets: %w", err)
		}
		targetsJSON := string(targetsBytes)

		res, err := tx.ExecContext(ctx,
			`INSERT INTO forwards (node_id, name, listen, send_through, port, public_port, port_span, network, targets, health_check, conn_log, udp_idle_sec, enabled, remark, relay_inbound_id, relay_forward_id, relay_target_host, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			it.NodeID, name, listen, strings.TrimSpace(it.SendThrough), port, it.PublicPort, span, network, targetsJSON,
			boolToInt(hc), boolToInt(connLog), it.UDPIdleSec, boolToInt(enabled), it.Remark, landingInb.ID, upstreamForwardID, relayTargetHost, now, now,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("store: insert chained relay forward: %w", err)
		}
		fid, err := res.LastInsertId()
		if err != nil {
			return nil, nil, fmt.Errorf("store: chained relay last insert id: %w", err)
		}
		if _, err := ensureRelaySubNodeTx(ctx, tx, landingInb.ID, fid, now); err != nil {
			return nil, nil, err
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
		if enabled {
			affectedSet[it.NodeID] = true
		}
	}

	affectedNodes := sortedKeys(affectedSet)
	for _, nid := range affectedNodes {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid); err != nil {
			return nil, nil, fmt.Errorf("store: bump chained relay node %d revision: %w", nid, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit create chained relays: %w", err)
	}
	return created, affectedNodes, nil
}

// syncDownstreamForwardsTx 当一条上游转发的端口/端口段/network/地址变化时，
// 按 BFS 级联重建其所有下游转发，校验端口块冲突并在同一事务内递增受影响节点 revision。
