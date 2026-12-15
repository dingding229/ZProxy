package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"zproxy/internal/wire"
)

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
		newSpan := parent.PortSpan
		if newSpan < 1 {
			newSpan = 1
		}

		rows, err := tx.QueryContext(ctx,
			`SELECT f.id, f.node_id, n.name, f.name, f.port, f.port_span, f.network, f.relay_target_host
			   FROM forwards f
			   JOIN nodes n ON n.id = f.node_id
			  WHERE f.relay_forward_id = ?
			  ORDER BY f.id ASC`,
			parentID,
		)
		if err != nil {
			return nil, fmt.Errorf("store: query downstream forwards of %d: %w", parentID, err)
		}
		type childRow struct {
			id              int64
			nodeID          int64
			nodeName        string
			name            string
			port            int
			portSpan        int
			network         string
			relayTargetHost string
		}
		var children []childRow
		for rows.Next() {
			var c childRow
			if err := rows.Scan(&c.id, &c.nodeID, &c.nodeName, &c.name, &c.port, &c.portSpan, &c.network, &c.relayTargetHost); err != nil {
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

			host, targetPort := RelayForwardTargetHostPort(parentNode, parent, c.relayTargetHost)
			if host == "" {
				return nil, fmt.Errorf("store: upstream relay node %d has empty address", parentNode.ID)
			}
			newTargets := []wire.ForwardTarget{{Addr: net.JoinHostPort(host, strconv.Itoa(targetPort)), Weight: 1}}
			targetsBytes, _ := json.Marshal(newTargets)
			targetsJSON := string(targetsBytes)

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
			if parent.RelayInboundID != nil {
				if err := updateRelaySubNodeInboundTx(ctx, tx, c.id, *parent.RelayInboundID, now); err != nil {
					return nil, err
				}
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
	relayTargetHost := f.RelayTargetHost
	targets := f.Targets
	network := f.Network

	if (existing.RelayInboundID != nil || existing.RelayForwardID != nil) && targetOpt != nil && (targetOpt.RelayInboundID != nil || targetOpt.RelayForwardID != nil) {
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
			relayTargetHost = ""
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
			host, targetPort := RelayForwardTargetHostPort(upNode, upFwd, relayTargetHost)
			if host == "" {
				return Forward{}, nil, fmt.Errorf("store: upstream relay node %d has empty address", upNode.ID)
			}
			targets = []wire.ForwardTarget{{Addr: net.JoinHostPort(host, strconv.Itoa(targetPort)), Weight: 1}}
			network = normNet
			portSpan = upFwd.PortSpan
			if portSpan < 1 {
				portSpan = 1
			}
			landID := landingInb.ID
			relayInbID = &landID
			relayFwdID = &upID
		}
	} else if relayFwdID != nil && relayTargetHost != existing.RelayTargetHost {
		upFwd, err := getForwardTx(ctx, tx, *relayFwdID)
		if err != nil {
			return Forward{}, nil, err
		}
		upNode, err := getNodeTx(ctx, tx, upFwd.NodeID)
		if err != nil {
			return Forward{}, nil, err
		}
		host, targetPort := RelayForwardTargetHostPort(upNode, upFwd, relayTargetHost)
		if host == "" {
			return Forward{}, nil, fmt.Errorf("store: upstream relay node %d has empty address", upNode.ID)
		}
		targets = []wire.ForwardTarget{{Addr: net.JoinHostPort(host, strconv.Itoa(targetPort)), Weight: 1}}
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
		    SET name = ?, listen = ?, send_through = ?, port = ?, public_port = ?, port_span = ?, network = ?, targets = ?,
		        health_check = ?, conn_log = ?, udp_idle_sec = ?, enabled = ?, remark = ?,
		        relay_inbound_id = ?, relay_forward_id = ?, relay_target_host = ?, updated_at = ?
		  WHERE id = ?`,
		f.Name, f.Listen, f.SendThrough, f.Port, f.PublicPort, portSpan, network, targetsJSON,
		boolToInt(f.HealthCheck), boolToInt(f.ConnLog), f.UDPIdleSec,
		boolToInt(f.Enabled), f.Remark, inbVal, fwdVal, relayTargetHost, now, f.ID,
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
	if relayInbID != nil {
		if err := updateRelaySubNodeInboundTx(ctx, tx, f.ID, *relayInbID, now); err != nil {
			return Forward{}, nil, err
		}
	}
	if relayInbID != nil || relayFwdID != nil || existing.Listen != f.Listen || existing.Port != f.Port || existing.PublicPort != f.PublicPort {
		affectedDownstream, err = syncDownstreamForwardsTx(ctx, tx, f.ID, now)
		if err != nil {
			return Forward{}, nil, err
		}
	}
	// 若中转切换了落地入站，同步旧/新落地入站的 user_ports 并递增其节点 revision。
	if !int64PtrEqual(existing.RelayInboundID, relayInbID) {
		landingNodeSet := make(map[int64]bool)
		for _, nid := range affectedDownstream {
			landingNodeSet[nid] = true
		}
		for _, inbIDPtr := range []*int64{existing.RelayInboundID, relayInbID} {
			if inbIDPtr == nil || *inbIDPtr <= 0 {
				continue
			}
			if err := syncInboundUserPortsTx(ctx, tx, *inbIDPtr); err != nil {
				return Forward{}, nil, err
			}
			if inb, err := getInboundTx(ctx, tx, *inbIDPtr); err == nil {
				if !landingNodeSet[inb.NodeID] {
					if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, inb.NodeID); err != nil {
						return Forward{}, nil, fmt.Errorf("store: bump landing node %d revision: %w", inb.NodeID, err)
					}
					landingNodeSet[inb.NodeID] = true
				}
			}
		}
		affectedDownstream = sortedKeys(landingNodeSet)
	}
	newFwd, err := getForwardTx(ctx, tx, f.ID)
	if err != nil {
		return Forward{}, nil, fmt.Errorf("store: reload updated forward %d for history: %w", f.ID, err)
	}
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

	// 找出所有下游转发所在节点并递增其 revision（限制递归深度防异常成环，FA-D L10）
	rows, err := tx.QueryContext(ctx,
		`WITH RECURSIVE down(id, node_id, depth) AS (
		    SELECT id, node_id, 1 FROM forwards WHERE relay_forward_id = ?
		    UNION ALL
		    SELECT f.id, f.node_id, d.depth + 1 FROM forwards f JOIN down d ON f.relay_forward_id = d.id WHERE d.depth < 16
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
	newFwd, err := getForwardTx(ctx, tx, id)
	if err != nil {
		return Forward{}, nil, fmt.Errorf("store: reload toggled forward %d for history: %w", id, err)
	}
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

	if err := tx.Commit(); err != nil {
		return Forward{}, nil, fmt.Errorf("store: commit set forward enabled: %w", err)
	}
	updated, err := s.GetForward(ctx, id)
	if err != nil {
		return Forward{}, nil, err
	}
	return updated, downNodes, nil
}

// ReconcileChainedForwardTargets 在主控启动时幂等重算存量链式转发的 targets（FWDHOP）：
// 若上游转发设置了具体的公网 listen IP，确保下游转发 targets 指向该 IP:port 并递增受影响节点 revision。
func (s *Store) ReconcileChainedForwardTargets(ctx context.Context) (int, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("store: begin reconcile chained forward targets: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx,
		`SELECT id, node_id, relay_forward_id, relay_target_host, targets
		   FROM forwards
		  WHERE relay_forward_id IS NOT NULL
		  ORDER BY id ASC`,
	)
	if err != nil {
		return 0, nil, fmt.Errorf("store: list chained forwards for reconcile: %w", err)
	}
	type row struct {
		id              int64
		nodeID          int64
		upstreamID      int64
		relayTargetHost string
		targets         string
	}
	var chained []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.nodeID, &r.upstreamID, &r.relayTargetHost, &r.targets); err != nil {
			rows.Close()
			return 0, nil, fmt.Errorf("store: scan chained forward for reconcile: %w", err)
		}
		chained = append(chained, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	if len(chained) == 0 {
		return 0, nil, nil
	}

	fwdCache := make(map[int64]Forward)
	nodeCache := make(map[int64]Node)
	affectedSet := make(map[int64]bool)
	updated := 0
	now := Now()

	for _, r := range chained {
		upFwd, ok := fwdCache[r.upstreamID]
		if !ok {
			loaded, err := getForwardTx(ctx, tx, r.upstreamID)
			if err != nil {
				continue
			}
			upFwd = loaded
			fwdCache[r.upstreamID] = upFwd
		}
		upNode, ok := nodeCache[upFwd.NodeID]
		if !ok {
			loaded, err := getNodeTx(ctx, tx, upFwd.NodeID)
			if err != nil {
				continue
			}
			upNode = loaded
			nodeCache[upFwd.NodeID] = upNode
		}
		host, targetPort := RelayForwardTargetHostPort(upNode, upFwd, r.relayTargetHost)
		if host == "" {
			continue
		}
		wantBytes, err := json.Marshal([]wire.ForwardTarget{{Addr: net.JoinHostPort(host, strconv.Itoa(targetPort)), Weight: 1}})
		if err != nil {
			return 0, nil, fmt.Errorf("store: marshal reconciled target for forward %d: %w", r.id, err)
		}
		wantJSON := string(wantBytes)
		if r.targets == wantJSON {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE forwards SET targets = ?, updated_at = ? WHERE id = ?`, wantJSON, now, r.id); err != nil {
			return 0, nil, fmt.Errorf("store: update reconciled target for forward %d: %w", r.id, err)
		}
		affectedSet[r.nodeID] = true
		updated++
	}

	affectedNodes := sortedKeys(affectedSet)
	for _, nid := range affectedNodes {
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id = ?`, now, nid); err != nil {
			return 0, nil, fmt.Errorf("store: bump node %d revision for chained target reconcile: %w", nid, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, fmt.Errorf("store: commit reconcile chained forward targets: %w", err)
	}
	return updated, affectedNodes, nil
}
