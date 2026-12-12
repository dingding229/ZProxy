package store

import (
	"context"
	"fmt"
	"time"
)

const (
	// NodeScopeRetentionDays 是节点已下发授权历史在数据库的保留天数（H13）。
	// Agent 离线流量缓存补报上限约 7 天，保留窗口设为 8 天（多留 1 天余量）防止重启或断线补报丢失计费。
	NodeScopeRetentionDays   = 8
	NodeScopeRetentionWindow = NodeScopeRetentionDays * 24 * time.Hour
)

// NodeIssuedUserScope 表示某节点曾成功应用过的 (inbound_tag, user_id) 授权记录。
type NodeIssuedUserScope struct {
	InboundTag   string
	UserID       int64
	LastIssuedAt int64
}

// NodeIssuedRuleScope 表示某节点曾成功应用过的分流规则 ID 授权记录。
type NodeIssuedRuleScope struct {
	RuleID       int64
	LastIssuedAt int64
}

// UpsertNodeIssuedScopes 在单事务内批量 upsert 节点已成功应用的入站/用户与规则授权历史（last_issued_at 只增不减）。
func (s *Store) UpsertNodeIssuedScopes(
	ctx context.Context,
	nodeID int64,
	users []NodeIssuedUserScope,
	rules []NodeIssuedRuleScope,
	issuedAt int64,
) error {
	if nodeID <= 0 || (len(users) == 0 && len(rules) == 0) {
		return nil
	}
	if issuedAt <= 0 {
		issuedAt = Now()
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin upsert node issued scopes %d: %w", nodeID, err)
	}
	defer func() { _ = tx.Rollback() }()

	if len(users) > 0 {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT INTO node_issued_user_scopes (node_id, inbound_tag, user_id, last_issued_at)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(node_id, inbound_tag, user_id) DO UPDATE SET
			   last_issued_at = MAX(node_issued_user_scopes.last_issued_at, excluded.last_issued_at)`,
		)
		if err != nil {
			return fmt.Errorf("store: prepare upsert node issued user scopes: %w", err)
		}
		for _, u := range users {
			if u.InboundTag == "" || u.UserID <= 0 {
				continue
			}
			ts := u.LastIssuedAt
			if ts <= 0 {
				ts = issuedAt
			}
			if _, err := stmt.ExecContext(ctx, nodeID, u.InboundTag, u.UserID, ts); err != nil {
				stmt.Close()
				return fmt.Errorf("store: upsert node %d user scope (%s,%d): %w", nodeID, u.InboundTag, u.UserID, err)
			}
		}
		stmt.Close()
	}

	if len(rules) > 0 {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT INTO node_issued_rule_scopes (node_id, rule_id, last_issued_at)
			 VALUES (?, ?, ?)
			 ON CONFLICT(node_id, rule_id) DO UPDATE SET
			   last_issued_at = MAX(node_issued_rule_scopes.last_issued_at, excluded.last_issued_at)`,
		)
		if err != nil {
			return fmt.Errorf("store: prepare upsert node issued rule scopes: %w", err)
		}
		for _, r := range rules {
			if r.RuleID <= 0 {
				continue
			}
			ts := r.LastIssuedAt
			if ts <= 0 {
				ts = issuedAt
			}
			if _, err := stmt.ExecContext(ctx, nodeID, r.RuleID, ts); err != nil {
				stmt.Close()
				return fmt.Errorf("store: upsert node %d rule scope %d: %w", nodeID, r.RuleID, err)
			}
		}
		stmt.Close()
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit upsert node issued scopes %d: %w", nodeID, err)
	}
	return nil
}

// ListNodeIssuedScopes 读取某节点在 minIssuedAt（含）之后仍有效的持久化授权历史。
func (s *Store) ListNodeIssuedScopes(ctx context.Context, nodeID int64, minIssuedAt int64) ([]NodeIssuedUserScope, []NodeIssuedRuleScope, error) {
	if nodeID <= 0 {
		return nil, nil, nil
	}
	urows, err := s.DB.QueryContext(ctx,
		`SELECT inbound_tag, user_id, last_issued_at
		   FROM node_issued_user_scopes
		  WHERE node_id = ? AND last_issued_at >= ?`,
		nodeID, minIssuedAt,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("store: list node %d issued user scopes: %w", nodeID, err)
	}
	var users []NodeIssuedUserScope
	for urows.Next() {
		var u NodeIssuedUserScope
		if err := urows.Scan(&u.InboundTag, &u.UserID, &u.LastIssuedAt); err != nil {
			urows.Close()
			return nil, nil, fmt.Errorf("store: scan node issued user scope: %w", err)
		}
		users = append(users, u)
	}
	if err := urows.Err(); err != nil {
		urows.Close()
		return nil, nil, fmt.Errorf("store: iterate node issued user scopes: %w", err)
	}
	urows.Close()

	rrows, err := s.DB.QueryContext(ctx,
		`SELECT rule_id, last_issued_at
		   FROM node_issued_rule_scopes
		  WHERE node_id = ? AND last_issued_at >= ?`,
		nodeID, minIssuedAt,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("store: list node %d issued rule scopes: %w", nodeID, err)
	}
	var rules []NodeIssuedRuleScope
	for rrows.Next() {
		var r NodeIssuedRuleScope
		if err := rrows.Scan(&r.RuleID, &r.LastIssuedAt); err != nil {
			rrows.Close()
			return nil, nil, fmt.Errorf("store: scan node issued rule scope: %w", err)
		}
		rules = append(rules, r)
	}
	if err := rrows.Err(); err != nil {
		rrows.Close()
		return nil, nil, fmt.Errorf("store: iterate node issued rule scopes: %w", err)
	}
	rrows.Close()

	return users, rules, nil
}

// CleanupOldNodeIssuedScopes 清理超过保留窗口（last_issued_at < cutoffUnix）的历史授权记录。
func (s *Store) CleanupOldNodeIssuedScopes(ctx context.Context, cutoffUnix int64) (int64, error) {
	res1, err := s.DB.ExecContext(ctx,
		`DELETE FROM node_issued_user_scopes WHERE last_issued_at < ?`, cutoffUnix,
	)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup old node_issued_user_scopes: %w", err)
	}
	n1, _ := res1.RowsAffected()

	res2, err := s.DB.ExecContext(ctx,
		`DELETE FROM node_issued_rule_scopes WHERE last_issued_at < ?`, cutoffUnix,
	)
	if err != nil {
		return n1, fmt.Errorf("store: cleanup old node_issued_rule_scopes: %w", err)
	}
	n2, _ := res2.RowsAffected()
	return n1 + n2, nil
}
