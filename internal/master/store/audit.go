package store

import (
	"context"
	"encoding/json"
	"fmt"
)

type AuditLog struct {
	ID         int64
	Actor      string
	Action     string
	Target     string
	DetailJSON string
	IP         string
	CreatedAt  int64
}

func (s *Store) CreateAuditLog(ctx context.Context, actor, action, target string, detail any, ip string) error {
	detailJSON := "{}"
	if detail != nil {
		b, err := json.Marshal(detail)
		if err != nil {
			return fmt.Errorf("store: marshal audit detail: %w", err)
		}
		detailJSON = string(b)
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO audit_logs (actor, action, target, detail_json, ip, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		actor, action, target, detailJSON, ip, Now(),
	)
	if err != nil {
		return fmt.Errorf("store: create audit log %s: %w", action, err)
	}
	return nil
}

func (s *Store) ListAuditLogs(ctx context.Context, limit int, beforeID int64) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	var (
		query string
		args  []any
	)
	if beforeID > 0 {
		query = `SELECT id, actor, action, target, detail_json, ip, created_at
		           FROM audit_logs
		          WHERE id < ?
		          ORDER BY id DESC
		          LIMIT ?`
		args = []any{beforeID, limit}
	} else {
		query = `SELECT id, actor, action, target, detail_json, ip, created_at
		           FROM audit_logs
		          ORDER BY id DESC
		          LIMIT ?`
		args = []any{limit}
	}
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list audit logs: %w", err)
	}
	defer rows.Close()
	var out []AuditLog
	for rows.Next() {
		var l AuditLog
		if err := rows.Scan(&l.ID, &l.Actor, &l.Action, &l.Target, &l.DetailJSON, &l.IP, &l.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: scan audit log: %w", err)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list audit logs rows: %w", err)
	}
	return out, nil
}

// CleanupOldAuditLogs 删除早于 cutoffUnix 的历史审计日志。
func (s *Store) CleanupOldAuditLogs(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM audit_logs WHERE created_at < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup audit_logs: %w", err)
	}
	return res.RowsAffected()
}
