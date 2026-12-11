package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"zproxy/internal/wire"
)

const (
	PortGuardStateOff      = "off"
	PortGuardStatePending  = "pending"
	PortGuardStateActive   = "active"
	PortGuardStateReverted = "reverted"
	PortGuardStateOffLocal = "off_local"
	PortGuardStateError    = "error"

	maxPortGuardDropsPerNode = 500
)

// PortGuardConfig 是节点端口防护的持久化配置结构。
type PortGuardConfig struct {
	Enabled  bool                 `json:"enabled"`
	Ports    []wire.PortGuardPort `json:"ports"`
	SSHPorts []int                `json:"ssh_ports"`
}

func (c PortGuardConfig) normalized() PortGuardConfig {
	out := c
	if out.Ports == nil {
		out.Ports = []wire.PortGuardPort{}
	}
	if out.SSHPorts == nil {
		out.SSHPorts = []int{}
	}
	return out
}

// NodePortGuard 对应 node_port_guard 表的单节点状态与配置。
type NodePortGuard struct {
	NodeID            int64
	Enabled           bool
	Config            PortGuardConfig
	Revision          int64
	ConfirmedRevision int64
	ConfirmedConfig   PortGuardConfig
	LastState         string
	LastReason        string
	UpdatedAt         int64
}

// PortGuardDropRecord 对应 node_port_guard_drops 表的单条拦截统计。
type PortGuardDropRecord struct {
	Proto  string `json:"proto"`
	Port   int    `json:"port"`
	IP     string `json:"ip"`
	Count  int64  `json:"count"`
	LastAt int64  `json:"last_at"`
}

func defaultNodePortGuard(nodeID int64) NodePortGuard {
	return NodePortGuard{
		NodeID:          nodeID,
		Config:          PortGuardConfig{Ports: []wire.PortGuardPort{}, SSHPorts: []int{}},
		ConfirmedConfig: PortGuardConfig{Ports: []wire.PortGuardPort{}, SSHPorts: []int{}},
		LastState:       PortGuardStateOff,
	}
}

// GetNodePortGuard 查询单个节点的端口防护记录；无记录时返回默认 off 结构与 exists=false。
func (s *Store) GetNodePortGuard(ctx context.Context, nodeID int64) (NodePortGuard, bool, error) {
	var rec NodePortGuard
	var enabled int
	var cfgJSON, confCfgJSON string
	err := s.DB.QueryRowContext(ctx,
		`SELECT node_id, enabled, config_json, revision, confirmed_revision, confirmed_config_json, last_state, last_reason, updated_at
		   FROM node_port_guard
		  WHERE node_id = ?`,
		nodeID,
	).Scan(
		&rec.NodeID, &enabled, &cfgJSON, &rec.Revision,
		&rec.ConfirmedRevision, &confCfgJSON, &rec.LastState, &rec.LastReason, &rec.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return defaultNodePortGuard(nodeID), false, nil
		}
		return NodePortGuard{}, false, fmt.Errorf("store: get node_port_guard %d: %w", nodeID, err)
	}
	rec.Enabled = enabled != 0
	if strings.TrimSpace(cfgJSON) != "" {
		_ = json.Unmarshal([]byte(cfgJSON), &rec.Config)
	}
	rec.Config = rec.Config.normalized()
	if strings.TrimSpace(confCfgJSON) != "" {
		_ = json.Unmarshal([]byte(confCfgJSON), &rec.ConfirmedConfig)
	}
	rec.ConfirmedConfig = rec.ConfirmedConfig.normalized()
	if rec.LastState == "" {
		rec.LastState = PortGuardStateOff
	}
	return rec, true, nil
}

// ListAllNodePortGuardStates 批量返回所有已配置过端口防护的节点最近状态（用于节点列表徽标）。
func (s *Store) ListAllNodePortGuardStates(ctx context.Context) (map[int64]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT node_id, last_state FROM node_port_guard`)
	if err != nil {
		return nil, fmt.Errorf("store: list node_port_guard states: %w", err)
	}
	defer rows.Close()
	out := make(map[int64]string)
	for rows.Next() {
		var nid int64
		var state string
		if err := rows.Scan(&nid, &state); err != nil {
			return nil, fmt.Errorf("store: scan node_port_guard state: %w", err)
		}
		if state != "" {
			out[nid] = state
		}
	}
	return out, rows.Err()
}

// SaveNodePortGuard 写入或更新单节点的端口防护记录。
func (s *Store) SaveNodePortGuard(ctx context.Context, rec NodePortGuard) error {
	rec.Config = rec.Config.normalized()
	rec.ConfirmedConfig = rec.ConfirmedConfig.normalized()
	cfgBytes, err := json.Marshal(rec.Config)
	if err != nil {
		return fmt.Errorf("store: marshal port_guard config: %w", err)
	}
	confBytes, err := json.Marshal(rec.ConfirmedConfig)
	if err != nil {
		return fmt.Errorf("store: marshal port_guard confirmed_config: %w", err)
	}
	if rec.LastState == "" {
		rec.LastState = PortGuardStateOff
	}
	if len(rec.LastReason) > 300 {
		rec.LastReason = rec.LastReason[:300]
	}
	now := Now()
	if rec.UpdatedAt <= 0 {
		rec.UpdatedAt = now
	}

	_, err = s.DB.ExecContext(ctx,
		`INSERT INTO node_port_guard (
			node_id, enabled, config_json, revision, confirmed_revision, confirmed_config_json,
			last_state, last_reason, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(node_id) DO UPDATE SET
			enabled               = excluded.enabled,
			config_json           = excluded.config_json,
			revision              = excluded.revision,
			confirmed_revision    = excluded.confirmed_revision,
			confirmed_config_json = excluded.confirmed_config_json,
			last_state            = excluded.last_state,
			last_reason           = excluded.last_reason,
			updated_at            = excluded.updated_at`,
		rec.NodeID, boolToInt(rec.Enabled), string(cfgBytes), rec.Revision,
		rec.ConfirmedRevision, string(confBytes), rec.LastState, rec.LastReason, rec.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("store: save node_port_guard %d: %w", rec.NodeID, err)
	}
	return nil
}

// AddPortGuardDropsBatch 批量累加节点端口防护丢弃统计，并按 last_at 裁剪每节点保留最近 500 条。
func (s *Store) AddPortGuardDropsBatch(ctx context.Context, nodeID int64, drops []wire.PortGuardDrop) error {
	if nodeID <= 0 || len(drops) == 0 {
		return nil
	}
	type dropKey struct {
		proto string
		port  int
		ip    string
	}
	merged := make(map[dropKey]wire.PortGuardDrop, len(drops))
	now := Now()
	for _, d := range drops {
		proto := strings.ToLower(strings.TrimSpace(d.Proto))
		if (proto != "tcp" && proto != "udp") || d.Port < 1 || d.Port > 65535 {
			continue
		}
		ip := strings.TrimSpace(d.IP)
		if ip == "" || d.Count <= 0 {
			continue
		}
		ts := d.Time
		if ts <= 0 {
			ts = now
		}
		k := dropKey{proto: proto, port: d.Port, ip: ip}
		cur := merged[k]
		cur.Proto = proto
		cur.Port = d.Port
		cur.IP = ip
		cur.Count += d.Count
		if ts > cur.Time {
			cur.Time = ts
		}
		merged[k] = cur
	}
	if len(merged) == 0 {
		return nil
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin add port_guard drops %d: %w", nodeID, err)
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO node_port_guard_drops (node_id, proto, port, ip, count, last_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(node_id, proto, port, ip) DO UPDATE SET
		   count   = node_port_guard_drops.count + excluded.count,
		   last_at = CASE WHEN excluded.last_at > node_port_guard_drops.last_at THEN excluded.last_at ELSE node_port_guard_drops.last_at END`,
	)
	if err != nil {
		return fmt.Errorf("store: prepare add port_guard drops: %w", err)
	}
	defer stmt.Close()

	for _, d := range merged {
		if _, err := stmt.ExecContext(ctx, nodeID, d.Proto, d.Port, d.IP, d.Count, d.Time); err != nil {
			return fmt.Errorf("store: upsert port_guard drop (%d,%s,%d,%s): %w", nodeID, d.Proto, d.Port, d.IP, err)
		}
	}

	// 每节点仅保留最近 500 条（按 last_at DESC, count DESC）
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM node_port_guard_drops
		  WHERE node_id = ?
		    AND rowid NOT IN (
		        SELECT rowid FROM node_port_guard_drops
		         WHERE node_id = ?
		         ORDER BY last_at DESC, count DESC
		         LIMIT ?
		    )`,
		nodeID, nodeID, maxPortGuardDropsPerNode,
	); err != nil {
		return fmt.Errorf("store: prune port_guard drops %d: %w", nodeID, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit add port_guard drops %d: %w", nodeID, err)
	}
	return nil
}

// ListNodePortGuardDrops 返回节点最近被拦截的端口统计（按 last_at DESC, count DESC，默认前 20 条）。
func (s *Store) ListNodePortGuardDrops(ctx context.Context, nodeID int64, limit int) ([]PortGuardDropRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT proto, port, ip, count, last_at
		   FROM node_port_guard_drops
		  WHERE node_id = ?
		  ORDER BY last_at DESC, count DESC
		  LIMIT ?`,
		nodeID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list port_guard drops %d: %w", nodeID, err)
	}
	defer rows.Close()
	out := make([]PortGuardDropRecord, 0)
	for rows.Next() {
		var r PortGuardDropRecord
		if err := rows.Scan(&r.Proto, &r.Port, &r.IP, &r.Count, &r.LastAt); err != nil {
			return nil, fmt.Errorf("store: scan port_guard drop: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
