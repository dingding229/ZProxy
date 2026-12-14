package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"zproxy/internal/wire"
)

// UserPort 表示端口范围类入站（SS2022 chacha20、Snell）中单个用户的独占端口分配。
type UserPort struct {
	UserID   int64  `json:"user_id"`
	UserName string `json:"user_name"`
	Port     int    `json:"port"`
}

// InboundPortRange 判断入站是否使用逐用户端口范围；若是则返回 [start, end] 与 true。
func InboundPortRange(protocol, settingsJSON string) (start, end int, ok bool) {
	switch protocol {
	case wire.ProtoSS2022:
		var ss wire.SS2022Settings
		if json.Unmarshal([]byte(settingsJSON), &ss) == nil &&
			ss.Method == "2022-blake3-chacha20-poly1305" &&
			ss.PortRangeStart > 0 && ss.PortRangeEnd >= ss.PortRangeStart {
			return ss.PortRangeStart, ss.PortRangeEnd, true
		}
	case wire.ProtoSnell:
		var sn wire.SnellSettings
		if json.Unmarshal([]byte(settingsJSON), &sn) == nil &&
			sn.PortRangeStart > 0 && sn.PortRangeEnd >= sn.PortRangeStart {
			return sn.PortRangeStart, sn.PortRangeEnd, true
		}
	}
	return 0, 0, false
}

// UserPortReconcileResult 记录全量端口范围入站 user_ports 对账结果。
type UserPortReconcileResult struct {
	Reclaimed     int
	Allocated     int
	AffectedNodes []int64
}

// ListUserPortsByInbound 列出指定入站的逐用户端口分配（仅返回当前仍具备有效套餐授权的启用用户，按 port 升序）。
func (s *Store) ListUserPortsByInbound(ctx context.Context, inboundID int64) ([]UserPort, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT up.user_id, u.name, up.port
		   FROM user_ports up
		   JOIN users u ON u.id = up.user_id
		  WHERE up.inbound_id = ?
		    AND u.enabled = 1
		    AND EXISTS (
		          SELECT 1
		            FROM user_plans upl
		            JOIN plan_sub_nodes psn ON psn.plan_id = upl.plan_id
		            JOIN sub_nodes sn ON sn.id = psn.sub_node_id
		           WHERE upl.user_id = up.user_id
		             AND upl.status = 'active'
		             AND sn.inbound_id = up.inbound_id
		        )
		  ORDER BY up.port ASC`,
		inboundID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list user_ports for inbound %d: %w", inboundID, err)
	}
	defer rows.Close()
	out := make([]UserPort, 0)
	for rows.Next() {
		var up UserPort
		if err := rows.Scan(&up.UserID, &up.UserName, &up.Port); err != nil {
			return nil, fmt.Errorf("store: scan user_port: %w", err)
		}
		out = append(out, up)
	}
	return out, rows.Err()
}

// ListUserPortsByNode 返回节点上所有已启用入站的逐用户端口映射（inbound_id -> user_id -> port）。
func (s *Store) ListUserPortsByNode(ctx context.Context, nodeID int64) (map[int64]map[int64]int, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT up.inbound_id, up.user_id, up.port
		   FROM user_ports up
		   JOIN inbounds i ON i.id = up.inbound_id
		  WHERE i.node_id = ? AND i.enabled = 1`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list user_ports for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	out := make(map[int64]map[int64]int)
	for rows.Next() {
		var inbID, userID int64
		var port int
		if err := rows.Scan(&inbID, &userID, &port); err != nil {
			return nil, fmt.Errorf("store: scan user_port: %w", err)
		}
		if out[inbID] == nil {
			out[inbID] = make(map[int64]int)
		}
		out[inbID][userID] = port
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list user_ports rows: %w", err)
	}
	return out, nil
}

// SyncInboundUserPorts 在独立事务中同步指定入站的逐用户端口分配（保留已有、回收失效、分配新增），
// 若端口分配发生变化则在同一事务内递增关联端口范围中转节点的 revision。
func (s *Store) SyncInboundUserPorts(ctx context.Context, inboundID int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin sync user_ports: %w", err)
	}
	defer tx.Rollback()
	changed, err := syncInboundUserPortsWithDiffTx(ctx, tx, inboundID)
	if err != nil {
		return err
	}
	if changed {
		if _, err := bumpRangeRelayNodesForInboundsTx(ctx, tx, []int64{inboundID}, Now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func syncInboundUserPortsTx(ctx context.Context, tx *sql.Tx, inboundID int64) error {
	_, err := syncInboundUserPortsWithDiffTx(ctx, tx, inboundID)
	return err
}

func syncInboundUserPortsWithDiffTx(ctx context.Context, tx *sql.Tx, inboundID int64) (bool, error) {
	reclaimed, allocated, _, err := syncInboundUserPortsDetailedTx(ctx, tx, inboundID)
	if err != nil {
		return false, err
	}
	return reclaimed > 0 || allocated > 0, nil
}

func syncInboundUserPortsDetailedTx(ctx context.Context, tx *sql.Tx, inboundID int64) (reclaimed int, allocated int, nodeID int64, err error) {
	var proto, settingsJSON string
	err = tx.QueryRowContext(ctx,
		`SELECT node_id, protocol, settings_json FROM inbounds WHERE id = ?`,
		inboundID,
	).Scan(&nodeID, &proto, &settingsJSON)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("store: load inbound %d for user_ports: %w", inboundID, err)
	}

	rangeStart, rangeEnd, isRange := InboundPortRange(proto, settingsJSON)
	if !isRange {
		// 非端口范围入站：清除可能残留的 user_ports（例如 ss2022 从 chacha20 改为 aes）
		res, err := tx.ExecContext(ctx, `DELETE FROM user_ports WHERE inbound_id = ?`, inboundID)
		if err != nil {
			return 0, 0, nodeID, fmt.Errorf("store: clear user_ports for inbound %d: %w", inboundID, err)
		}
		n, _ := res.RowsAffected()
		return int(n), 0, nodeID, nil
	}

	// 1. 计算目标启用用户列表（统一复用套餐 plan_sub_nodes 授权查询，按 user_id 升序）
	targetUsers, err := listAuthorizedUserIDsForInboundTx(ctx, tx, inboundID)
	if err != nil {
		return 0, 0, nodeID, err
	}
	targetSet := make(map[int64]bool, len(targetUsers))
	for _, uid := range targetUsers {
		targetSet[uid] = true
	}

	// 2. 读取该入站现有分配
	exRows, err := tx.QueryContext(ctx,
		`SELECT user_id, port FROM user_ports WHERE inbound_id = ?`,
		inboundID,
	)
	if err != nil {
		return 0, 0, nodeID, fmt.Errorf("store: query existing user_ports for inbound %d: %w", inboundID, err)
	}
	existing := make(map[int64]int)
	for exRows.Next() {
		var uid int64
		var p int
		if err := exRows.Scan(&uid, &p); err != nil {
			exRows.Close()
			return 0, 0, nodeID, fmt.Errorf("store: scan existing user_port: %w", err)
		}
		existing[uid] = p
	}
	if err := exRows.Err(); err != nil {
		exRows.Close()
		return 0, 0, nodeID, fmt.Errorf("store: existing user_ports rows: %w", err)
	}
	exRows.Close()

	// 3. 回收不再属于目标集合或超出新端口范围的端口（已有合法用户保持原端口不变）
	for uid, p := range existing {
		if !targetSet[uid] || p < rangeStart || p > rangeEnd {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM user_ports WHERE inbound_id = ? AND user_id = ?`,
				inboundID, uid,
			); err != nil {
				return reclaimed, allocated, nodeID, fmt.Errorf("store: reclaim user_port (%d,%d): %w", inboundID, uid, err)
			}
			delete(existing, uid)
			reclaimed++
		}
	}

	// 4. 收集同节点已占用的全部 user_ports
	usedRows, err := tx.QueryContext(ctx,
		`SELECT port FROM user_ports WHERE node_id = ?`,
		nodeID,
	)
	if err != nil {
		return reclaimed, allocated, nodeID, fmt.Errorf("store: query used ports on node %d: %w", nodeID, err)
	}
	usedPorts := make(map[int]bool)
	for usedRows.Next() {
		var p int
		if err := usedRows.Scan(&p); err != nil {
			usedRows.Close()
			return reclaimed, allocated, nodeID, fmt.Errorf("store: scan used port: %w", err)
		}
		usedPorts[p] = true
	}
	if err := usedRows.Err(); err != nil {
		usedRows.Close()
		return reclaimed, allocated, nodeID, fmt.Errorf("store: used ports rows: %w", err)
	}
	usedRows.Close()

	// 5. 为尚未分配端口的目标用户从最小空闲端口起依次分配
	nextPort := rangeStart
	for _, uid := range targetUsers {
		if _, ok := existing[uid]; ok {
			continue
		}
		for nextPort <= rangeEnd && usedPorts[nextPort] {
			nextPort++
		}
		if nextPort > rangeEnd {
			return reclaimed, allocated, nodeID, fmt.Errorf("store: inbound %d port range %d-%d: %w", inboundID, rangeStart, rangeEnd, ErrPortRangeExhausted)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_ports (inbound_id, node_id, user_id, port) VALUES (?, ?, ?, ?)`,
			inboundID, nodeID, uid, nextPort,
		); err != nil {
			return reclaimed, allocated, nodeID, fmt.Errorf("store: insert user_port (%d,%d,%d): %w", inboundID, uid, nextPort, err)
		}
		usedPorts[nextPort] = true
		nextPort++
		allocated++
	}
	return reclaimed, allocated, nodeID, nil
}

// ReconcileAllRangeInboundUserPorts 在主控启动或恢复库后执行一次幂等全量对账：
// 同步全部端口范围入站（及清理非端口范围入站残留）的 user_ports；
// 仅在有实际变化时递增受影响落地节点与关联中转节点的 revision，平时无变化不触碰 revision。
func (s *Store) ReconcileAllRangeInboundUserPorts(ctx context.Context) (UserPortReconcileResult, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPortReconcileResult{}, fmt.Errorf("store: begin reconcile user_ports: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx, `
		SELECT DISTINCT i.id
		  FROM inbounds i
		 WHERE i.protocol IN (?, ?)
		    OR EXISTS (SELECT 1 FROM user_ports up WHERE up.inbound_id = i.id)
		 ORDER BY i.id ASC`,
		wire.ProtoSS2022, wire.ProtoSnell,
	)
	if err != nil {
		return UserPortReconcileResult{}, fmt.Errorf("store: list inbounds for user_ports reconcile: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return UserPortReconcileResult{}, fmt.Errorf("store: scan inbound for user_ports reconcile: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return UserPortReconcileResult{}, fmt.Errorf("store: iterate inbounds for user_ports reconcile: %w", err)
	}
	rows.Close()

	var res UserPortReconcileResult
	var changedInboundIDs []int64
	var changedLandingNodeIDs []int64
	for _, id := range ids {
		rec, alloc, nodeID, err := syncInboundUserPortsDetailedTx(ctx, tx, id)
		if err != nil {
			return UserPortReconcileResult{}, err
		}
		if rec > 0 || alloc > 0 {
			res.Reclaimed += rec
			res.Allocated += alloc
			changedInboundIDs = append(changedInboundIDs, id)
			if nodeID > 0 {
				changedLandingNodeIDs = append(changedLandingNodeIDs, nodeID)
			}
		}
	}

	if len(changedInboundIDs) > 0 {
		now := Now()
		bumpedLanding, err := bumpNodesRevisionTx(ctx, tx, dedupPositiveIDs(changedLandingNodeIDs), now)
		if err != nil {
			return UserPortReconcileResult{}, err
		}
		bumpedRelays, err := bumpRangeRelayNodesForInboundsTx(ctx, tx, changedInboundIDs, now)
		if err != nil {
			return UserPortReconcileResult{}, err
		}
		res.AffectedNodes = mergeNodeIDs(bumpedLanding, bumpedRelays)
	}

	if err := tx.Commit(); err != nil {
		return UserPortReconcileResult{}, fmt.Errorf("store: commit reconcile user_ports: %w", err)
	}
	return res, nil
}

// syncAllRangeInboundsTx 在用户创建/启停时同步所有端口范围入站的端口分配，
// 并对发生端口分配变化的入站递增其关联端口范围中转节点的 revision。
func syncAllRangeInboundsTx(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, protocol, settings_json FROM inbounds WHERE protocol IN (?, ?) ORDER BY id ASC`,
		wire.ProtoSS2022, wire.ProtoSnell,
	)
	if err != nil {
		return fmt.Errorf("store: list range inbounds: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		var proto, settingsJSON string
		if err := rows.Scan(&id, &proto, &settingsJSON); err != nil {
			rows.Close()
			return fmt.Errorf("store: scan range inbound: %w", err)
		}
		if _, _, ok := InboundPortRange(proto, settingsJSON); ok {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("store: range inbounds rows: %w", err)
	}
	rows.Close()

	var changedIDs []int64
	for _, id := range ids {
		changed, err := syncInboundUserPortsWithDiffTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if changed {
			changedIDs = append(changedIDs, id)
		}
	}
	if len(changedIDs) > 0 {
		if _, err := bumpRangeRelayNodesForInboundsTx(ctx, tx, changedIDs, Now()); err != nil {
			return err
		}
	}
	return nil
}
