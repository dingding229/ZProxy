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

func nodeTargetHost(n Node) string {
	host := strings.TrimSpace(n.RelayAddress)
	if host == "" {
		host = strings.TrimSpace(n.Address)
	}
	return host
}

// ResolveForwardChainsBatch 批量解析所有 relay 转发的完整链路（无 N+1 查询）。
func (s *Store) ResolveForwardChainsBatch(ctx context.Context) (map[int64]ForwardChain, error) {
	return resolveForwardChainsBatchQuery(ctx, s.DB)
}

func resolveForwardChainsBatchQuery(ctx context.Context, q queryRunner) (map[int64]ForwardChain, error) {
	// 1. 批量加载所有 relay 转发
	fRows, err := q.QueryContext(ctx, forwardSelectJoined+` WHERE f.kind = 'relay' ORDER BY f.id ASC`)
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
		if f.Kind != ForwardKindRelay {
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
	if upFwd.Kind != ForwardKindRelay {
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

	host := nodeTargetHost(upNode)
	if host == "" {
		return nil, nil, fmt.Errorf("store: upstream relay node %d has empty address", upNode.ID)
	}
	targets := []wire.ForwardTarget{{Addr: net.JoinHostPort(host, strconv.Itoa(upFwd.Port)), Weight: 1}}
	targetsBytes, err := json.Marshal(targets)
	if err != nil {
		return nil, nil, fmt.Errorf("store: marshal chained relay targets: %w", err)
	}
	targetsJSON := string(targetsBytes)
	span := upFwd.PortSpan
	if span < 1 {
		span = 1
	}

	claimedByNode := make(map[int64][]PortAllocation)
	portsByNode := make(map[int64]*NodePorts)
	affectedSet := make(map[int64]bool)
	createdIDs := make([]int64, 0, len(items))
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
				name = fmt.Sprintf("%s -> %s:%d-%d", relayNode.Name, upNode.Name, port, portEnd)
			} else {
				name = fmt.Sprintf("%s -> %s:%d", relayNode.Name, upNode.Name, port)
			}
		}

		res, err := tx.ExecContext(ctx,
			`INSERT INTO forwards (node_id, name, listen, port, port_span, network, targets, balance, health_check, conn_log, udp_idle_sec, enabled, remark, kind, relay_inbound_id, relay_forward_id, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 0, 0, 1, '', 'relay', ?, ?, ?, ?)`,
			it.NodeID, name, listen, port, span, network, targetsJSON, wire.BalanceRoundRobin, landingInb.ID, upstreamForwardID, now, now,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("store: insert chained relay forward: %w", err)
		}
		fid, err := res.LastInsertId()
		if err != nil {
			return nil, nil, fmt.Errorf("store: chained relay last insert id: %w", err)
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
			return nil, nil, fmt.Errorf("store: bump chained relay node %d revision: %w", nid, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit create chained relays: %w", err)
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

// syncDownstreamForwardsTx 当一条上游转发的端口/端口段/network/地址变化时，
// 按 BFS 级联重建其所有下游转发，校验端口块冲突并在同一事务内递增受影响节点 revision。
func syncDownstreamForwardsTx(ctx context.Context, tx *sql.Tx, rootForwardID int64, now int64) ([]int64, error) {
	queue := []int64{rootForwardID}
	visited := map[int64]bool{rootForwardID: true}
	affectedSet := make(map[int64]bool)
	portsByNode := make(map[int64]*NodePorts)
	nodeCache := make(map[int64]Node)

	for len(queue) > 0 {
		parentID := queue[0]
		queue = queue[1:]

		parent, err := getForwardTx(ctx, tx, parentID)
		if err != nil {
			return nil, err
		}
		parentNode, ok := nodeCache[parent.NodeID]
		if !ok {
			parentNode, err = getNodeTx(ctx, tx, parent.NodeID)
			if err != nil {
				return nil, err
			}
			nodeCache[parent.NodeID] = parentNode
		}
		host := nodeTargetHost(parentNode)
		if host == "" {
			return nil, fmt.Errorf("store: upstream relay node %d has empty address", parentNode.ID)
		}
		newTargets := []wire.ForwardTarget{{Addr: net.JoinHostPort(host, strconv.Itoa(parent.Port)), Weight: 1}}
		targetsBytes, _ := json.Marshal(newTargets)
		targetsJSON := string(targetsBytes)
		newSpan := parent.PortSpan
		if newSpan < 1 {
			newSpan = 1
		}

		rows, err := tx.QueryContext(ctx,
			`SELECT f.id, f.node_id, n.name, f.name, f.port, f.port_span, f.network
			   FROM forwards f
			   JOIN nodes n ON n.id = f.node_id
			  WHERE f.kind = 'relay' AND f.relay_forward_id = ?
			  ORDER BY f.id ASC`,
			parentID,
		)
		if err != nil {
			return nil, fmt.Errorf("store: query downstream forwards of %d: %w", parentID, err)
		}
		type childRow struct {
			id       int64
			nodeID   int64
			nodeName string
			name     string
			port     int
			portSpan int
			network  string
		}
		var children []childRow
		for rows.Next() {
			var c childRow
			if err := rows.Scan(&c.id, &c.nodeID, &c.nodeName, &c.name, &c.port, &c.portSpan, &c.network); err != nil {
				rows.Close()
				return nil, err
			}
			if c.portSpan < 1 {
				c.portSpan = 1
			}
			children = append(children, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}

		for _, c := range children {
			if visited[c.id] {
				continue
			}
			visited[c.id] = true

			targetNet := c.network
			switch parent.Network {
			case wire.ForwardNetUDP:
				targetNet = wire.ForwardNetUDP
			case wire.ForwardNetTCP:
				targetNet = wire.ForwardNetTCP
			case wire.ForwardNetTCPUDP:
				if targetNet != wire.ForwardNetTCP && targetNet != wire.ForwardNetTCPUDP {
					targetNet = wire.ForwardNetTCP
				}
			}

			if newSpan != c.portSpan || targetNet != c.network {
				newEnd := c.port + newSpan - 1
				if newEnd > 65535 {
					return nil, &RelayPortConflictError{
						RelayNodeID:   c.nodeID,
						RelayNodeName: c.nodeName,
						ForwardID:     c.id,
						ForwardName:   c.name,
						Start:         c.port,
						End:           newEnd,
						Network:       targetNet,
					}
				}
				ports, ok := portsByNode[c.nodeID]
				if !ok {
					ports, err = nodePortUsageQuery(ctx, tx, c.nodeID)
					if err != nil {
						return nil, err
					}
					portsByNode[c.nodeID] = ports
				}
				if netName, conflict := ports.Conflict(targetNet, c.port, newEnd, "forward", c.id); conflict != nil {
					return nil, &RelayPortConflictError{
						RelayNodeID:   c.nodeID,
						RelayNodeName: c.nodeName,
						ForwardID:     c.id,
						ForwardName:   c.name,
						Start:         c.port,
						End:           newEnd,
						Network:       netName,
						Conflict:      *conflict,
					}
				}
			}

			var parentInbVal any
			if parent.RelayInboundID != nil {
				parentInbVal = *parent.RelayInboundID
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE forwards SET targets = ?, network = ?, port_span = ?, relay_inbound_id = COALESCE(?, relay_inbound_id), updated_at = ? WHERE id = ?`,
				targetsJSON, targetNet, newSpan, parentInbVal, now, c.id,
			); err != nil {
				return nil, fmt.Errorf("store: cascade update downstream forward %d: %w", c.id, err)
			}
			affectedSet[c.nodeID] = true
			queue = append(queue, c.id)
		}
	}

	affected := sortedKeys(affectedSet)
	for _, nid := range affected {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid); err != nil {
			return nil, fmt.Errorf("store: bump downstream node %d revision: %w", nid, err)
		}
	}
	return affected, nil
}

// maxDescendantDepthTx 返回某条转发向下的最大下游深度（无下游返回 0）。
func maxDescendantDepthTx(ctx context.Context, tx *sql.Tx, forwardID int64) (int, error) {
	rows, err := tx.QueryContext(ctx,
		`WITH RECURSIVE down(id, depth) AS (
		    SELECT id, 1 FROM forwards WHERE relay_forward_id = ?
		    UNION ALL
		    SELECT f.id, d.depth + 1
		      FROM forwards f
		      JOIN down d ON f.relay_forward_id = d.id
		     WHERE d.depth < 16
		 )
		 SELECT COALESCE(MAX(depth), 0) FROM down`,
		forwardID,
	)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var d int
	if rows.Next() {
		if err := rows.Scan(&d); err != nil {
			return 0, err
		}
	}
	return d, rows.Err()
}

// UpdateForwardWithCascade 更新转发规则（支持中转切换目标与协议），并在同一事务内级联重建所有下游转发。
func (s *Store) UpdateForwardWithCascade(ctx context.Context, f Forward, targetOpt *ForwardTargetUpdate) (Forward, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Forward{}, nil, fmt.Errorf("store: begin update forward: %w", err)
	}
	defer tx.Rollback()

	existing, err := getForwardTx(ctx, tx, f.ID)
	if err != nil {
		return Forward{}, nil, err
	}

	portSpan := existing.PortSpan
	if portSpan < 1 {
		portSpan = 1
	}
	relayInbID := existing.RelayInboundID
	relayFwdID := existing.RelayForwardID
	targets := f.Targets
	network := f.Network

	// 若请求显式切换 relay 目标（二选一），重新校验并派生 targets / port_span / network
	if existing.Kind == ForwardKindRelay && targetOpt != nil && (targetOpt.RelayInboundID != nil || targetOpt.RelayForwardID != nil) {
		if targetOpt.RelayInboundID != nil && targetOpt.RelayForwardID != nil {
			return Forward{}, nil, fmt.Errorf("%w: relay_inbound_id and relay_forward_id are mutually exclusive", ErrRelayUnsupported)
		}
		if targetOpt.RelayInboundID != nil {
			inbID := *targetOpt.RelayInboundID
			inb, err := getInboundTx(ctx, tx, inbID)
			if err != nil {
				return Forward{}, nil, err
			}
			if existing.NodeID == inb.NodeID {
				return Forward{}, nil, fmt.Errorf("%w: node %d", ErrRelaySameNode, existing.NodeID)
			}
			ln, err := getNodeTx(ctx, tx, inb.NodeID)
			if err != nil {
				return Forward{}, nil, err
			}
			derivedTargets, _, err := RelayForwardSpec(inb, ln)
			if err != nil {
				return Forward{}, nil, err
			}
			normNet, err := NormalizeRelayNetwork(inb, network)
			if err != nil {
				return Forward{}, nil, err
			}
			_, _, newSpan, _ := RelayInboundPortRange(inb)
			if newSpan < 1 {
				newSpan = 1
			}
			targets = derivedTargets
			network = normNet
			portSpan = newSpan
			relayInbID = &inbID
			relayFwdID = nil
		} else if targetOpt.RelayForwardID != nil {
			upID := *targetOpt.RelayForwardID
			upFwd, upNode, landingInb, upDepth, err := resolveUpstreamChainTx(ctx, tx, upID, existing.ID)
			if err != nil {
				return Forward{}, nil, err
			}
			if existing.NodeID == upFwd.NodeID {
				return Forward{}, nil, fmt.Errorf("%w: node %d matches upstream forward node", ErrRelaySameNode, existing.NodeID)
			}
			downDepth, err := maxDescendantDepthTx(ctx, tx, existing.ID)
			if err != nil {
				return Forward{}, nil, err
			}
			if upDepth+1+downDepth > MaxForwardChainHops {
				return Forward{}, nil, fmt.Errorf("%w: chain would have %d hops (max %d)", ErrForwardChainTooLong, upDepth+1+downDepth, MaxForwardChainHops)
			}
			normNet, err := ValidateNetworkSubset(upFwd.Network, network)
			if err != nil {
				return Forward{}, nil, err
			}
			host := nodeTargetHost(upNode)
			if host == "" {
				return Forward{}, nil, fmt.Errorf("store: upstream relay node %d has empty address", upNode.ID)
			}
			targets = []wire.ForwardTarget{{Addr: net.JoinHostPort(host, strconv.Itoa(upFwd.Port)), Weight: 1}}
			network = normNet
			portSpan = upFwd.PortSpan
			if portSpan < 1 {
				portSpan = 1
			}
			landID := landingInb.ID
			relayInbID = &landID
			relayFwdID = &upID
		}
	}

	portEnd := f.Port + portSpan - 1
	if f.Port < 1 || portEnd > 65535 {
		return Forward{}, nil, fmt.Errorf("store: port range %d-%d exceeds 65535: %w", f.Port, portEnd, ErrNoFreePort)
	}

	ports, err := nodePortUsageQuery(ctx, tx, existing.NodeID)
	if err != nil {
		return Forward{}, nil, err
	}
	if netName, conflict := ports.Conflict(network, f.Port, portEnd, "forward", f.ID); conflict != nil {
		return Forward{}, nil, &PortConflictError{
			NodeID:   existing.NodeID,
			Start:    f.Port,
			End:      portEnd,
			Network:  netName,
			Conflict: *conflict,
		}
	}

	f.Targets = targets
	targetsJSON, err := marshalForwardTargets(f)
	if err != nil {
		return Forward{}, nil, err
	}

	now := Now()
	var inbVal, fwdVal any
	if relayInbID != nil {
		inbVal = *relayInbID
	}
	if relayFwdID != nil {
		fwdVal = *relayFwdID
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE forwards
		    SET name = ?, listen = ?, port = ?, port_span = ?, network = ?, targets = ?, balance = ?,
		        health_check = ?, conn_log = ?, udp_idle_sec = ?, enabled = ?, remark = ?,
		        relay_inbound_id = ?, relay_forward_id = ?, updated_at = ?
		  WHERE id = ?`,
		f.Name, f.Listen, f.Port, portSpan, network, targetsJSON, f.Balance,
		boolToInt(f.HealthCheck), boolToInt(f.ConnLog), f.UDPIdleSec,
		boolToInt(f.Enabled), f.Remark, inbVal, fwdVal, now, f.ID,
	)
	if err != nil {
		return Forward{}, nil, fmt.Errorf("store: update forward %d: %w", f.ID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Forward{}, nil, fmt.Errorf("store: update forward rows affected: %w", err)
	}
	if n == 0 {
		return Forward{}, nil, ErrNotFound
	}

	var affectedDownstream []int64
	if existing.Kind == ForwardKindRelay {
		affectedDownstream, err = syncDownstreamForwardsTx(ctx, tx, f.ID, now)
		if err != nil {
			return Forward{}, nil, err
		}
	}
	if newFwd, ferr := getForwardTx(ctx, tx, f.ID); ferr == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "forward",
			ObjectID:   strconv.FormatInt(f.ID, 10),
			ObjectName: newFwd.Name,
			Action:     HistoryActionUpdate,
			Before:     makeForwardSnapshot(existing),
			After:      makeForwardSnapshot(newFwd),
		}); herr != nil {
			return Forward{}, nil, herr
		}
	}

	if err := tx.Commit(); err != nil {
		return Forward{}, nil, fmt.Errorf("store: commit update forward: %w", err)
	}
	updated, err := s.GetForward(ctx, f.ID)
	if err != nil {
		return Forward{}, nil, err
	}
	return updated, affectedDownstream, nil
}

// SetForwardEnabledWithCascade 启停转发规则，并在同一事务内递增所有下游中转节点的 revision。
func (s *Store) SetForwardEnabledWithCascade(ctx context.Context, id int64, enabled bool) (Forward, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Forward{}, nil, fmt.Errorf("store: begin set forward enabled: %w", err)
	}
	defer tx.Rollback()

	oldFwd, err := getForwardTx(ctx, tx, id)
	if err != nil {
		return Forward{}, nil, err
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE forwards SET enabled = ?, updated_at = ? WHERE id = ?`,
		boolToInt(enabled), now, id,
	)
	if err != nil {
		return Forward{}, nil, fmt.Errorf("store: set forward %d enabled: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Forward{}, nil, fmt.Errorf("store: set forward enabled rows: %w", err)
	}
	if n == 0 {
		return Forward{}, nil, ErrNotFound
	}

	// 找出所有下游转发所在节点并递增其 revision
	rows, err := tx.QueryContext(ctx,
		`WITH RECURSIVE down(id, node_id) AS (
		    SELECT id, node_id FROM forwards WHERE relay_forward_id = ?
		    UNION ALL
		    SELECT f.id, f.node_id FROM forwards f JOIN down d ON f.relay_forward_id = d.id
		 )
		 SELECT DISTINCT node_id FROM down ORDER BY node_id ASC`,
		id,
	)
	if err != nil {
		return Forward{}, nil, fmt.Errorf("store: query downstream nodes on enable toggle: %w", err)
	}
	var downNodes []int64
	for rows.Next() {
		var nid int64
		if err := rows.Scan(&nid); err != nil {
			rows.Close()
			return Forward{}, nil, err
		}
		downNodes = append(downNodes, nid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Forward{}, nil, err
	}
	for _, nid := range downNodes {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid); err != nil {
			return Forward{}, nil, fmt.Errorf("store: bump downstream node %d revision: %w", nid, err)
		}
	}
	if newFwd, ferr := getForwardTx(ctx, tx, id); ferr == nil {
		if _, herr := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "forward",
			ObjectID:   strconv.FormatInt(id, 10),
			ObjectName: newFwd.Name,
			Action:     HistoryActionUpdate,
			Before:     makeForwardSnapshot(oldFwd),
			After:      makeForwardSnapshot(newFwd),
		}); herr != nil {
			return Forward{}, nil, herr
		}
	}

	if err := tx.Commit(); err != nil {
		return Forward{}, nil, fmt.Errorf("store: commit set forward enabled: %w", err)
	}
	updated, err := s.GetForward(ctx, id)
	if err != nil {
		return Forward{}, nil, err
	}
	return updated, downNodes, nil
}
