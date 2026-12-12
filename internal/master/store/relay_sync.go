package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"zproxy/internal/wire"
)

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
		id       int64
		nodeID   int64
		nodeName string
		name     string
		port     int
		portSpan int
		network  string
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
		`WITH RECURSIVE chain(id, node_id, port_span, depth) AS (
		    SELECT f.id, f.node_id, f.port_span, 1
		      FROM forwards f
		      JOIN inbounds i ON i.id = f.relay_inbound_id
		     WHERE f.kind = 'relay' AND f.port_span > 1 AND f.relay_forward_id IS NULL AND i.node_id IN (`+strings.Join(placeholders, ",")+`)
		    UNION ALL
		    SELECT f.id, f.node_id, f.port_span, c.depth + 1
		      FROM forwards f
		      JOIN chain c ON f.relay_forward_id = c.id
		     WHERE f.kind = 'relay' AND f.port_span > 1 AND c.depth < 16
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
		`WITH RECURSIVE chain(id, node_id, depth) AS (
		    SELECT id, node_id, 1
		      FROM forwards
		     WHERE kind = 'relay' AND port_span > 1 AND relay_forward_id IS NULL AND relay_inbound_id IN (`+strings.Join(placeholders, ",")+`)
		    UNION ALL
		    SELECT f.id, f.node_id, c.depth + 1
		      FROM forwards f
		      JOIN chain c ON f.relay_forward_id = c.id
		     WHERE f.kind = 'relay' AND f.port_span > 1 AND c.depth < 16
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
