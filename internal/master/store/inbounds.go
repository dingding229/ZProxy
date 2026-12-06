package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type Inbound struct {
	ID           int64
	NodeID       int64
	NodeName     string
	Tag          string
	Protocol     string
	Listen       string
	Port         int
	SettingsJSON string
	AccessLog    bool
	AllUsers     bool
	Enabled      bool
	Sort         int
	CreatedAt    int64
	UpdatedAt    int64
	UserIDs      []int64
}

type User struct {
	ID           int64
	Name         string
	Enabled      bool
	SubToken     string
	UUID         string
	SSKey        string
	AnyTLSPass   string
	SocksUser    string
	SocksPass    string
	SnellPSK     string
	Note         string
	LastActiveAt int64
	CreatedAt    int64
	UpdatedAt    int64
}

const inboundColumns = `id, node_id, tag, protocol, listen, port, settings_json, access_log, all_users, enabled, sort, created_at, updated_at`

func scanInbound(scan func(dest ...any) error) (Inbound, error) {
	var inb Inbound
	var accessLog, allUsers, enabled int
	if err := scan(
		&inb.ID, &inb.NodeID, &inb.Tag, &inb.Protocol, &inb.Listen, &inb.Port,
		&inb.SettingsJSON, &accessLog, &allUsers, &enabled, &inb.Sort, &inb.CreatedAt, &inb.UpdatedAt,
	); err != nil {
		return Inbound{}, err
	}
	inb.AccessLog = accessLog != 0
	inb.AllUsers = allUsers != 0
	inb.Enabled = enabled != 0
	return inb, nil
}

func (s *Store) GetInbound(ctx context.Context, id int64) (Inbound, error) {
	inb, err := scanInbound(s.DB.QueryRowContext(ctx, `SELECT `+inboundColumns+` FROM inbounds WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Inbound{}, ErrNotFound
	}
	if err != nil {
		return Inbound{}, fmt.Errorf("store: get inbound %d: %w", id, err)
	}
	uids, err := s.listInboundUserIDs(ctx, id)
	if err != nil {
		return Inbound{}, err
	}
	inb.UserIDs = uids
	return inb, nil
}

func (s *Store) ListInboundsByNode(ctx context.Context, nodeID int64) ([]Inbound, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+inboundColumns+` FROM inbounds WHERE node_id = ? ORDER BY sort ASC, id ASC`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list inbounds for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		inb, err := scanInbound(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan inbound: %w", err)
		}
		out = append(out, inb)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list inbounds rows: %w", err)
	}
	for i := range out {
		uids, err := s.listInboundUserIDs(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].UserIDs = uids
	}
	return out, nil
}

// ListAllInbounds 跨节点列出入站（附带 node_name），支持按 node_id 和 protocol 筛选。
func (s *Store) ListAllInbounds(ctx context.Context, nodeID int64, protocol string) ([]Inbound, error) {
	query := `SELECT i.id, i.node_id, n.name, i.tag, i.protocol, i.listen, i.port, i.settings_json,
	                 i.access_log, i.all_users, i.enabled, i.sort, i.created_at, i.updated_at
	            FROM inbounds i
	            JOIN nodes n ON n.id = i.node_id
	           WHERE 1 = 1`
	var args []any
	if nodeID > 0 {
		query += ` AND i.node_id = ?`
		args = append(args, nodeID)
	}
	if protocol != "" {
		query += ` AND i.protocol = ?`
		args = append(args, protocol)
	}
	query += ` ORDER BY n.sort ASC, n.id ASC, i.sort ASC, i.id ASC`

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list all inbounds: %w", err)
	}
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		var inb Inbound
		var accessLog, allUsers, enabled int
		if err := rows.Scan(
			&inb.ID, &inb.NodeID, &inb.NodeName, &inb.Tag, &inb.Protocol, &inb.Listen, &inb.Port,
			&inb.SettingsJSON, &accessLog, &allUsers, &enabled, &inb.Sort, &inb.CreatedAt, &inb.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan all inbound: %w", err)
		}
		inb.AccessLog = accessLog != 0
		inb.AllUsers = allUsers != 0
		inb.Enabled = enabled != 0
		out = append(out, inb)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list all inbounds rows: %w", err)
	}
	for i := range out {
		uids, err := s.listInboundUserIDs(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].UserIDs = uids
	}
	return out, nil
}

func (s *Store) listInboundUserIDs(ctx context.Context, inboundID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT user_id FROM inbound_users WHERE inbound_id = ? ORDER BY user_id ASC`,
		inboundID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list inbound %d user_ids: %w", inboundID, err)
	}
	defer rows.Close()
	out := make([]int64, 0)
	for rows.Next() {
		var uid int64
		if err := rows.Scan(&uid); err != nil {
			return nil, fmt.Errorf("store: scan inbound user_id: %w", err)
		}
		out = append(out, uid)
	}
	return out, rows.Err()
}

func (s *Store) CreateInbound(ctx context.Context, inb Inbound, userIDs []int64) (Inbound, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Inbound{}, fmt.Errorf("store: begin create inbound: %w", err)
	}
	defer tx.Rollback()

	if inb.Port > 0 {
		var dup int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM inbounds WHERE node_id = ? AND port = ?`,
			inb.NodeID, inb.Port,
		).Scan(&dup); err != nil {
			return Inbound{}, fmt.Errorf("store: check inbound port: %w", err)
		}
		if dup > 0 {
			return Inbound{}, fmt.Errorf("store: node %d port %d: %w", inb.NodeID, inb.Port, ErrPortConflict)
		}
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO inbounds (node_id, tag, protocol, listen, port, settings_json, access_log, all_users, enabled, sort, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		inb.NodeID, inb.Tag, inb.Protocol, inb.Listen, inb.Port, inb.SettingsJSON,
		boolToInt(inb.AccessLog), boolToInt(inb.AllUsers), boolToInt(inb.Enabled), inb.Sort, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Inbound{}, fmt.Errorf("store: create inbound %q: %w", inb.Tag, ErrConflict)
		}
		return Inbound{}, fmt.Errorf("store: create inbound %q: %w", inb.Tag, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Inbound{}, fmt.Errorf("store: create inbound last insert id: %w", err)
	}

	if !inb.AllUsers {
		if err := replaceInboundUsersTx(ctx, tx, id, userIDs); err != nil {
			return Inbound{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return Inbound{}, fmt.Errorf("store: commit create inbound: %w", err)
	}
	return s.GetInbound(ctx, id)
}

func (s *Store) UpdateInbound(ctx context.Context, inb Inbound, userIDs []int64) (Inbound, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Inbound{}, fmt.Errorf("store: begin update inbound: %w", err)
	}
	defer tx.Rollback()

	if inb.Port > 0 {
		var dup int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM inbounds WHERE node_id = ? AND port = ? AND id <> ?`,
			inb.NodeID, inb.Port, inb.ID,
		).Scan(&dup); err != nil {
			return Inbound{}, fmt.Errorf("store: check inbound port: %w", err)
		}
		if dup > 0 {
			return Inbound{}, fmt.Errorf("store: node %d port %d: %w", inb.NodeID, inb.Port, ErrPortConflict)
		}
	}

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE inbounds
		    SET tag = ?, protocol = ?, listen = ?, port = ?, settings_json = ?,
		        access_log = ?, all_users = ?, enabled = ?, sort = ?, updated_at = ?
		  WHERE id = ?`,
		inb.Tag, inb.Protocol, inb.Listen, inb.Port, inb.SettingsJSON,
		boolToInt(inb.AccessLog), boolToInt(inb.AllUsers), boolToInt(inb.Enabled), inb.Sort, now, inb.ID,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Inbound{}, fmt.Errorf("store: update inbound %d: %w", inb.ID, ErrConflict)
		}
		return Inbound{}, fmt.Errorf("store: update inbound %d: %w", inb.ID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Inbound{}, fmt.Errorf("store: update inbound rows affected: %w", err)
	}
	if n == 0 {
		return Inbound{}, ErrNotFound
	}

	if inb.AllUsers {
		if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_users WHERE inbound_id = ?`, inb.ID); err != nil {
			return Inbound{}, fmt.Errorf("store: clear inbound_users: %w", err)
		}
	} else {
		if err := replaceInboundUsersTx(ctx, tx, inb.ID, userIDs); err != nil {
			return Inbound{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return Inbound{}, fmt.Errorf("store: commit update inbound: %w", err)
	}
	return s.GetInbound(ctx, inb.ID)
}

func replaceInboundUsersTx(ctx context.Context, tx *sql.Tx, inboundID int64, userIDs []int64) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM inbound_users WHERE inbound_id = ?`, inboundID); err != nil {
		return fmt.Errorf("store: delete inbound_users: %w", err)
	}
	seen := make(map[int64]bool, len(userIDs))
	for _, uid := range userIDs {
		if uid <= 0 || seen[uid] {
			continue
		}
		seen[uid] = true
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO inbound_users (inbound_id, user_id) VALUES (?, ?)`,
			inboundID, uid,
		); err != nil {
			return fmt.Errorf("store: insert inbound_user (%d,%d): %w", inboundID, uid, err)
		}
	}
	return nil
}

func (s *Store) DeleteInbound(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM inbounds WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete inbound %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete inbound rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListEnabledInboundsByNode(ctx context.Context, nodeID int64) ([]Inbound, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+inboundColumns+`
		   FROM inbounds
		  WHERE node_id = ? AND enabled = 1
		  ORDER BY sort ASC, id ASC`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled inbounds for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	var out []Inbound
	for rows.Next() {
		inb, err := scanInbound(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan inbound: %w", err)
		}
		out = append(out, inb)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list enabled inbounds rows: %w", err)
	}
	return out, nil
}

func (s *Store) ListEnabledUsers(ctx context.Context) ([]User, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+userColumns+`
		   FROM users
		  WHERE enabled = 1
		  ORDER BY id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled users: %w", err)
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan user: %w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list enabled users rows: %w", err)
	}
	return out, nil
}

func (s *Store) ListInboundUserIDsByNode(ctx context.Context, nodeID int64) (map[int64]map[int64]bool, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT iu.inbound_id, iu.user_id
		   FROM inbound_users iu
		   JOIN inbounds i ON i.id = iu.inbound_id
		  WHERE i.node_id = ? AND i.enabled = 1`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list inbound users for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	out := make(map[int64]map[int64]bool)
	for rows.Next() {
		var inbID, userID int64
		if err := rows.Scan(&inbID, &userID); err != nil {
			return nil, fmt.Errorf("store: scan inbound_user: %w", err)
		}
		if out[inbID] == nil {
			out[inbID] = make(map[int64]bool)
		}
		out[inbID][userID] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list inbound users rows: %w", err)
	}
	return out, nil
}

func (s *Store) ListSnellPortsByNode(ctx context.Context, nodeID int64) (map[int64]map[int64]int, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT sp.inbound_id, sp.user_id, sp.port
		   FROM snell_ports sp
		   JOIN inbounds i ON i.id = sp.inbound_id
		  WHERE i.node_id = ? AND i.enabled = 1`,
		nodeID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list snell ports for node %d: %w", nodeID, err)
	}
	defer rows.Close()
	out := make(map[int64]map[int64]int)
	for rows.Next() {
		var inbID, userID int64
		var port int
		if err := rows.Scan(&inbID, &userID, &port); err != nil {
			return nil, fmt.Errorf("store: scan snell_port: %w", err)
		}
		if out[inbID] == nil {
			out[inbID] = make(map[int64]int)
		}
		out[inbID][userID] = port
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list snell ports rows: %w", err)
	}
	return out, nil
}
