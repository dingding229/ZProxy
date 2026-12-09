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

// ListUserPortsByInbound 列出指定入站的逐用户端口分配（按 port 升序）。
func (s *Store) ListUserPortsByInbound(ctx context.Context, inboundID int64) ([]UserPort, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT up.user_id, u.name, up.port
		   FROM user_ports up
		   JOIN users u ON u.id = up.user_id
		  WHERE up.inbound_id = ?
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
	var nodeID int64
	var proto, settingsJSON string
	var allUsersInt int
	err := tx.QueryRowContext(ctx,
		`SELECT node_id, protocol, settings_json, all_users FROM inbounds WHERE id = ?`,
		inboundID,
	).Scan(&nodeID, &proto, &settingsJSON, &allUsersInt)
	if err != nil {
		return false, fmt.Errorf("store: load inbound %d for user_ports: %w", inboundID, err)
	}

	rangeStart, rangeEnd, isRange := InboundPortRange(proto, settingsJSON)
	if !isRange {
		// 非端口范围入站：清除可能残留的 user_ports（例如 ss2022 从 chacha20 改为 aes）
		res, err := tx.ExecContext(ctx, `DELETE FROM user_ports WHERE inbound_id = ?`, inboundID)
		if err != nil {
			return false, fmt.Errorf("store: clear user_ports for inbound %d: %w", inboundID, err)
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	}

	// 1. 计算目标启用用户列表（按 user_id 升序，确保分配顺序确定）
	var targetUsers []int64
	var uRows *sql.Rows
	if allUsersInt != 0 {
		uRows, err = tx.QueryContext(ctx, `SELECT id FROM users WHERE enabled = 1 ORDER BY id ASC`)
	} else {
		uRows, err = tx.QueryContext(ctx,
			`SELECT u.id
			   FROM inbound_users iu
			   JOIN users u ON u.id = iu.user_id
			  WHERE iu.inbound_id = ? AND u.enabled = 1
			  ORDER BY u.id ASC`,
			inboundID,
		)
	}
	if err != nil {
		return false, fmt.Errorf("store: query target users for inbound %d: %w", inboundID, err)
	}
	targetSet := make(map[int64]bool)
	for uRows.Next() {
		var uid int64
		if err := uRows.Scan(&uid); err != nil {
			uRows.Close()
			return false, fmt.Errorf("store: scan target user: %w", err)
		}
		targetUsers = append(targetUsers, uid)
		targetSet[uid] = true
	}
	if err := uRows.Err(); err != nil {
		uRows.Close()
		return false, fmt.Errorf("store: target users rows: %w", err)
	}
	uRows.Close()

	// 2. 读取该入站现有分配
	exRows, err := tx.QueryContext(ctx,
		`SELECT user_id, port FROM user_ports WHERE inbound_id = ?`,
		inboundID,
	)
	if err != nil {
		return false, fmt.Errorf("store: query existing user_ports for inbound %d: %w", inboundID, err)
	}
	existing := make(map[int64]int)
	for exRows.Next() {
		var uid int64
		var p int
		if err := exRows.Scan(&uid, &p); err != nil {
			exRows.Close()
			return false, fmt.Errorf("store: scan existing user_port: %w", err)
		}
		existing[uid] = p
	}
	if err := exRows.Err(); err != nil {
		exRows.Close()
		return false, fmt.Errorf("store: existing user_ports rows: %w", err)
	}
	exRows.Close()

	changed := false

	// 3. 回收不再属于目标集合或超出新端口范围的端口（已有合法用户保持原端口不变）
	for uid, p := range existing {
		if !targetSet[uid] || p < rangeStart || p > rangeEnd {
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM user_ports WHERE inbound_id = ? AND user_id = ?`,
				inboundID, uid,
			); err != nil {
				return false, fmt.Errorf("store: reclaim user_port (%d,%d): %w", inboundID, uid, err)
			}
			delete(existing, uid)
			changed = true
		}
	}

	// 4. 收集同节点已占用的全部 user_ports
	usedRows, err := tx.QueryContext(ctx,
		`SELECT port FROM user_ports WHERE node_id = ?`,
		nodeID,
	)
	if err != nil {
		return false, fmt.Errorf("store: query used ports on node %d: %w", nodeID, err)
	}
	usedPorts := make(map[int]bool)
	for usedRows.Next() {
		var p int
		if err := usedRows.Scan(&p); err != nil {
			usedRows.Close()
			return false, fmt.Errorf("store: scan used port: %w", err)
		}
		usedPorts[p] = true
	}
	if err := usedRows.Err(); err != nil {
		usedRows.Close()
		return false, fmt.Errorf("store: used ports rows: %w", err)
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
			return false, fmt.Errorf("store: inbound %d port range %d-%d: %w", inboundID, rangeStart, rangeEnd, ErrPortRangeExhausted)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_ports (inbound_id, node_id, user_id, port) VALUES (?, ?, ?, ?)`,
			inboundID, nodeID, uid, nextPort,
		); err != nil {
			return false, fmt.Errorf("store: insert user_port (%d,%d,%d): %w", inboundID, uid, nextPort, err)
		}
		usedPorts[nextPort] = true
		nextPort++
		changed = true
	}
	return changed, nil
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
