package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

func marshalAuditDetail(detail any) (string, error) {
	if detail == nil {
		return "{}", nil
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return "", fmt.Errorf("store: marshal audit detail: %w", err)
	}
	return string(b), nil
}

// insertAuditTx 在已有事务内写入一条审计日志，避免业务写与审计写分多次抢写锁。
func insertAuditTx(ctx context.Context, tx *sql.Tx, actor, action, target string, detail any, ip string, at int64) error {
	detailJSON, err := marshalAuditDetail(detail)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO audit_logs (actor, action, target, detail_json, ip, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		actor, action, target, detailJSON, ip, at,
	)
	if err != nil {
		return fmt.Errorf("store: create audit log %s: %w", action, err)
	}
	return nil
}

func (s *Repository) CreateAuditLog(ctx context.Context, actor, action, target string, detail any, ip string) error {
	detailJSON, err := marshalAuditDetail(detail)
	if err != nil {
		return err
	}
	_, err = s.base.DB.ExecContext(ctx,
		`INSERT INTO audit_logs (actor, action, target, detail_json, ip, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		actor, action, target, detailJSON, ip, s.now(),
	)
	if err != nil {
		return fmt.Errorf("store: create audit log %s: %w", action, err)
	}
	return nil
}

func (s *Repository) ListAuditLogs(ctx context.Context, limit int, beforeID int64) ([]AuditLog, error) {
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
	rows, err := s.base.DB.QueryContext(ctx, query, args...)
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

// CleanupOldAuditLogs 分批删除早于 cutoffUnix 的历史审计日志。
func (s *Repository) CleanupOldAuditLogs(ctx context.Context, cutoffUnix int64) (int64, error) {
	n, err := s.base.DeleteBatched(ctx, "audit_logs", "created_at < ?", cutoffUnix)
	if err != nil {
		return n, fmt.Errorf("store: cleanup audit_logs: %w", err)
	}
	return n, nil
}

// ListAdminLoginHistory 从 audit_logs 中分页查询登录与 TOTP 相关事件。
func (s *Repository) ListAdminLoginHistory(ctx context.Context, limit int, beforeID int64) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	const actionFilter = `action IN ('auth.login', 'auth.login_failed', 'auth.totp_enable', 'auth.totp_disable', 'auth.totp_recovery_regenerate', 'auth.totp_reset')`
	var (
		query string
		args  []any
	)
	if beforeID > 0 {
		query = `SELECT id, actor, action, target, detail_json, ip, created_at
		           FROM audit_logs
		          WHERE ` + actionFilter + ` AND id < ?
		          ORDER BY id DESC
		          LIMIT ?`
		args = []any{beforeID, limit}
	} else {
		query = `SELECT id, actor, action, target, detail_json, ip, created_at
		           FROM audit_logs
		          WHERE ` + actionFilter + `
		          ORDER BY id DESC
		          LIMIT ?`
		args = []any{limit}
	}
	rows, err := s.base.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list login history: %w", err)
	}
	defer rows.Close()
	out := make([]AuditLog, 0)
	for rows.Next() {
		var l AuditLog
		if err := rows.Scan(&l.ID, &l.Actor, &l.Action, &l.Target, &l.DetailJSON, &l.IP, &l.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: scan login history: %w", err)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list login history rows: %w", err)
	}
	return out, nil
}
