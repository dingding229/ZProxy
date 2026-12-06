package store

import (
	"context"
	"fmt"
)

type Inbound struct {
	ID           int64
	NodeID       int64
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
}

type User struct {
	ID         int64
	Name       string
	Enabled    bool
	SubToken   string
	UUID       string
	SSKey      string
	AnyTLSPass string
	SocksUser  string
	SocksPass  string
	SnellPSK   string
	Note       string
	CreatedAt  int64
	UpdatedAt  int64
}

func (s *Store) ListEnabledInboundsByNode(ctx context.Context, nodeID int64) ([]Inbound, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, node_id, tag, protocol, listen, port, settings_json, access_log, all_users, enabled, sort, created_at, updated_at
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
		var inb Inbound
		var accessLog, allUsers, enabled int
		if err := rows.Scan(
			&inb.ID, &inb.NodeID, &inb.Tag, &inb.Protocol, &inb.Listen, &inb.Port,
			&inb.SettingsJSON, &accessLog, &allUsers, &enabled, &inb.Sort, &inb.CreatedAt, &inb.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan inbound: %w", err)
		}
		inb.AccessLog = accessLog != 0
		inb.AllUsers = allUsers != 0
		inb.Enabled = enabled != 0
		out = append(out, inb)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list enabled inbounds rows: %w", err)
	}
	return out, nil
}

func (s *Store) ListEnabledUsers(ctx context.Context) ([]User, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, name, enabled, sub_token, uuid, ss_key, anytls_pass, socks_user, socks_pass, snell_psk, note, created_at, updated_at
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
		var u User
		var enabled int
		if err := rows.Scan(
			&u.ID, &u.Name, &enabled, &u.SubToken, &u.UUID, &u.SSKey,
			&u.AnyTLSPass, &u.SocksUser, &u.SocksPass, &u.SnellPSK, &u.Note,
			&u.CreatedAt, &u.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan user: %w", err)
		}
		u.Enabled = enabled != 0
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
