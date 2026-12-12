package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	EventPlanQuota80        = "plan.quota_80"
	EventPlanQuota100       = "plan.quota_100"
	EventPlanExpiringSoon   = "plan.expiring_soon"
	EventPlanExpired        = "plan.expired"
	EventPlanStatusChanged  = "plan.status_changed"
	EventInboundCertSkipped = "inbound.cert_skipped"
)

type Event struct {
	ID         int64           `json:"id"`
	Type       string          `json:"type"`
	UserID     int64           `json:"user_id"`
	UserPlanID int64           `json:"user_plan_id"`
	NodeID     int64           `json:"node_id"`
	Payload    json.RawMessage `json:"payload"`
	CreatedAt  int64           `json:"created_at"`
}

type EventFilter struct {
	Type   string
	UserID int64
	NodeID int64
	Limit  int
	Offset int
}

func (s *Store) CreateEvent(ctx context.Context, evType string, userID, userPlanID, nodeID int64, payload any) error {
	return s.CreateEventForInstance(ctx, "", evType, userID, userPlanID, nodeID, payload)
}

// CreateEventForInstance 在写事务内校验 db_instance_id 后插入系统事件（H08）。
func (s *Store) CreateEventForInstance(ctx context.Context, expectedDBInstanceID, evType string, userID, userPlanID, nodeID int64, payload any) error {
	raw := "{}"
	if payload != nil {
		if b, err := json.Marshal(payload); err == nil {
			raw = string(b)
		}
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin create event %s: %w", evType, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO events (type, user_id, user_plan_id, node_id, payload_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		evType, userID, userPlanID, nodeID, raw, Now(),
	); err != nil {
		return fmt.Errorf("store: create event %s: %w", evType, err)
	}
	return tx.Commit()
}

func (s *Store) ListEvents(ctx context.Context, f EventFilter) ([]Event, int, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}

	var conds []string
	var args []any
	if f.Type != "" {
		conds = append(conds, "type = ?")
		args = append(args, f.Type)
	}
	if f.UserID > 0 {
		conds = append(conds, "user_id = ?")
		args = append(args, f.UserID)
	}
	if f.NodeID > 0 {
		conds = append(conds, "node_id = ?")
		args = append(args, f.NodeID)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM events "+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count events: %w", err)
	}

	query := "SELECT id, type, user_id, user_plan_id, node_id, payload_json, created_at FROM events " + where + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
	qargs := append(append([]any{}, args...), limit, offset)
	rows, err := s.DB.QueryContext(ctx, query, qargs...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list events: %w", err)
	}
	defer rows.Close()

	out := make([]Event, 0)
	for rows.Next() {
		var e Event
		var raw string
		if err := rows.Scan(&e.ID, &e.Type, &e.UserID, &e.UserPlanID, &e.NodeID, &raw, &e.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("store: scan event: %w", err)
		}
		if raw == "" || !json.Valid([]byte(raw)) {
			raw = "{}"
		}
		e.Payload = json.RawMessage(raw)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("store: iterate events: %w", err)
	}
	return out, total, nil
}

// CleanupOldEvents 分批删除早于 cutoffUnix 的事件记录。
func (s *Store) CleanupOldEvents(ctx context.Context, cutoffUnix int64) (int64, error) {
	n, err := s.deleteBatched(ctx, "events", "created_at < ?", cutoffUnix)
	if err != nil {
		return n, fmt.Errorf("store: cleanup events: %w", err)
	}
	return n, nil
}
