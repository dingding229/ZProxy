package store

import (
	"context"
	"fmt"
	"time"
)

const (
	// NodeScopeRetentionDays 是已撤销节点授权区间在数据库的保留天数（H13 + N12）。
	// Agent 离线流量缓存补报上限约 7 天，保留窗口设为 8 天（多留 1 天余量）从撤销时刻起算，
	// 当前仍有效的授权（revoked_at = 0）不随最后一次下发自然过期。
	NodeScopeRetentionDays   = 8
	NodeScopeRetentionWindow = NodeScopeRetentionDays * 24 * time.Hour
)

// NodeIssuedUserScope 表示某节点曾成功应用过的 (inbound_tag, user_id) 授权生效区间（N12）。
type NodeIssuedUserScope struct {
	InboundTag   string
	UserID       int64
	Revision     int64
	GrantedAt    int64
	RevokedAt    int64 // 0 表示当前仍有效；>0 表示撤销时刻 unix 秒
	LastIssuedAt int64 // 兼容字段：写入时若 GrantedAt==0 则回退取 LastIssuedAt
}

// NodeIssuedRuleScope 表示某节点曾成功应用过的分流规则 ID 授权生效区间（N12）。
type NodeIssuedRuleScope struct {
	RuleID       int64
	Revision     int64
	GrantedAt    int64
	RevokedAt    int64 // 0 表示当前仍有效；>0 表示撤销时刻 unix 秒
	LastIssuedAt int64 // 兼容字段：写入时若 GrantedAt==0 则回退取 LastIssuedAt
}

type nodeUserScopeKey struct {
	tag    string
	userID int64
}

// UpsertNodeIssuedScopes 兼容旧签名，委托给 SyncNodeIssuedScopes(revision=0)。
func (s *Store) UpsertNodeIssuedScopes(
	ctx context.Context,
	nodeID int64,
	users []NodeIssuedUserScope,
	rules []NodeIssuedRuleScope,
	issuedAt int64,
) error {
	return s.SyncNodeIssuedScopes(ctx, nodeID, 0, users, rules, issuedAt)
}

// SyncNodeIssuedScopes 在单事务内按最新已确认配置（revision, appliedAt）对账节点的授权生效区间（N12）：
//   - 新出现在配置中的 (inbound_tag, user_id) / rule_id 开启一条新区间（granted_at = appliedAt, revoked_at = 0）；
//   - 仍在配置中的保持原开放区间不变（保留原始 granted_at，revoked_at = 0，永不自然过期）；
//   - 从配置中移除的将原开放区间关闭（revoked_at = appliedAt），8 天尾账窗口从此刻起算。
func (s *Store) SyncNodeIssuedScopes(
	ctx context.Context,
	nodeID int64,
	revision int64,
	users []NodeIssuedUserScope,
	rules []NodeIssuedRuleScope,
	appliedAt int64,
) error {
	if nodeID <= 0 {
		return nil
	}
	if appliedAt <= 0 {
		appliedAt = Now()
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin sync node issued scopes %d: %w", nodeID, err)
	}
	defer func() { _ = tx.Rollback() }()

	// 1. 对账用户/入站授权区间
	activeUsers := make(map[nodeUserScopeKey][]int64)
	urows, err := tx.QueryContext(ctx,
		`SELECT id, inbound_tag, user_id FROM node_scope_user_intervals WHERE node_id = ? AND revoked_at = 0`,
		nodeID,
	)
	if err != nil {
		return fmt.Errorf("store: query active user scope intervals %d: %w", nodeID, err)
	}
	for urows.Next() {
		var id, uid int64
		var tag string
		if err := urows.Scan(&id, &tag, &uid); err != nil {
			urows.Close()
			return fmt.Errorf("store: scan active user scope interval: %w", err)
		}
		k := nodeUserScopeKey{tag: tag, userID: uid}
		activeUsers[k] = append(activeUsers[k], id)
	}
	if err := urows.Err(); err != nil {
		urows.Close()
		return fmt.Errorf("store: iterate active user scope intervals: %w", err)
	}
	urows.Close()

	desiredUsers := make(map[nodeUserScopeKey]int64, len(users))
	for _, u := range users {
		if u.InboundTag == "" || u.UserID <= 0 {
			continue
		}
		ts := u.GrantedAt
		if ts <= 0 {
			ts = u.LastIssuedAt
		}
		if ts <= 0 {
			ts = appliedAt
		}
		k := nodeUserScopeKey{tag: u.InboundTag, userID: u.UserID}
		if _, exists := desiredUsers[k]; !exists {
			desiredUsers[k] = ts
		}
	}

	var revokeUserIDs []int64
	for k, ids := range activeUsers {
		if _, keep := desiredUsers[k]; !keep {
			revokeUserIDs = append(revokeUserIDs, ids...)
		} else if len(ids) > 1 {
			// 若历史迁移存在重复开放行，仅保留最早一条，其余收口
			revokeUserIDs = append(revokeUserIDs, ids[1:]...)
		}
	}
	if len(revokeUserIDs) > 0 {
		stmt, err := tx.PrepareContext(ctx, `UPDATE node_scope_user_intervals SET revoked_at = ? WHERE id = ?`)
		if err != nil {
			return fmt.Errorf("store: prepare revoke user scope interval: %w", err)
		}
		for _, id := range revokeUserIDs {
			if _, err := stmt.ExecContext(ctx, appliedAt, id); err != nil {
				stmt.Close()
				return fmt.Errorf("store: revoke user scope interval %d: %w", id, err)
			}
		}
		stmt.Close()
	}

	var toInsertUsers []NodeIssuedUserScope
	for k, grantedAt := range desiredUsers {
		if _, exists := activeUsers[k]; !exists {
			toInsertUsers = append(toInsertUsers, NodeIssuedUserScope{
				InboundTag: k.tag,
				UserID:     k.userID,
				Revision:   revision,
				GrantedAt:  grantedAt,
			})
		}
	}
	if len(toInsertUsers) > 0 {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT INTO node_scope_user_intervals (node_id, inbound_tag, user_id, revision, granted_at, revoked_at)
			 VALUES (?, ?, ?, ?, ?, 0)`,
		)
		if err != nil {
			return fmt.Errorf("store: prepare insert user scope interval: %w", err)
		}
		for _, u := range toInsertUsers {
			if _, err := stmt.ExecContext(ctx, nodeID, u.InboundTag, u.UserID, u.Revision, u.GrantedAt); err != nil {
				stmt.Close()
				return fmt.Errorf("store: insert user scope interval (%s,%d): %w", u.InboundTag, u.UserID, err)
			}
		}
		stmt.Close()
	}

	// 2. 对账路由规则授权区间
	activeRules := make(map[int64][]int64)
	rrows, err := tx.QueryContext(ctx,
		`SELECT id, rule_id FROM node_scope_rule_intervals WHERE node_id = ? AND revoked_at = 0`,
		nodeID,
	)
	if err != nil {
		return fmt.Errorf("store: query active rule scope intervals %d: %w", nodeID, err)
	}
	for rrows.Next() {
		var id, rid int64
		if err := rrows.Scan(&id, &rid); err != nil {
			rrows.Close()
			return fmt.Errorf("store: scan active rule scope interval: %w", err)
		}
		activeRules[rid] = append(activeRules[rid], id)
	}
	if err := rrows.Err(); err != nil {
		rrows.Close()
		return fmt.Errorf("store: iterate active rule scope intervals: %w", err)
	}
	rrows.Close()

	desiredRules := make(map[int64]int64, len(rules))
	for _, r := range rules {
		if r.RuleID <= 0 {
			continue
		}
		ts := r.GrantedAt
		if ts <= 0 {
			ts = r.LastIssuedAt
		}
		if ts <= 0 {
			ts = appliedAt
		}
		if _, exists := desiredRules[r.RuleID]; !exists {
			desiredRules[r.RuleID] = ts
		}
	}

	var revokeRuleIDs []int64
	for rid, ids := range activeRules {
		if _, keep := desiredRules[rid]; !keep {
			revokeRuleIDs = append(revokeRuleIDs, ids...)
		} else if len(ids) > 1 {
			revokeRuleIDs = append(revokeRuleIDs, ids[1:]...)
		}
	}
	if len(revokeRuleIDs) > 0 {
		stmt, err := tx.PrepareContext(ctx, `UPDATE node_scope_rule_intervals SET revoked_at = ? WHERE id = ?`)
		if err != nil {
			return fmt.Errorf("store: prepare revoke rule scope interval: %w", err)
		}
		for _, id := range revokeRuleIDs {
			if _, err := stmt.ExecContext(ctx, appliedAt, id); err != nil {
				stmt.Close()
				return fmt.Errorf("store: revoke rule scope interval %d: %w", id, err)
			}
		}
		stmt.Close()
	}

	var toInsertRules []NodeIssuedRuleScope
	for rid, grantedAt := range desiredRules {
		if _, exists := activeRules[rid]; !exists {
			toInsertRules = append(toInsertRules, NodeIssuedRuleScope{
				RuleID:    rid,
				Revision:  revision,
				GrantedAt: grantedAt,
			})
		}
	}
	if len(toInsertRules) > 0 {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT INTO node_scope_rule_intervals (node_id, rule_id, revision, granted_at, revoked_at)
			 VALUES (?, ?, ?, ?, 0)`,
		)
		if err != nil {
			return fmt.Errorf("store: prepare insert rule scope interval: %w", err)
		}
		for _, r := range toInsertRules {
			if _, err := stmt.ExecContext(ctx, nodeID, r.RuleID, r.Revision, r.GrantedAt); err != nil {
				stmt.Close()
				return fmt.Errorf("store: insert rule scope interval %d: %w", r.RuleID, err)
			}
		}
		stmt.Close()
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit sync node issued scopes %d: %w", nodeID, err)
	}
	return nil
}

// ListNodeIssuedScopes 读取某节点所有当前有效（revoked_at = 0）以及在 minRevokedAt（含）之后撤销的授权区间（N12）。
func (s *Store) ListNodeIssuedScopes(ctx context.Context, nodeID int64, minRevokedAt int64) ([]NodeIssuedUserScope, []NodeIssuedRuleScope, error) {
	if nodeID <= 0 {
		return nil, nil, nil
	}
	urows, err := s.DB.QueryContext(ctx,
		`SELECT inbound_tag, user_id, revision, granted_at, revoked_at
		   FROM node_scope_user_intervals
		  WHERE node_id = ? AND (revoked_at = 0 OR revoked_at >= ?)`,
		nodeID, minRevokedAt,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("store: list node %d issued user scopes: %w", nodeID, err)
	}
	var users []NodeIssuedUserScope
	for urows.Next() {
		var u NodeIssuedUserScope
		if err := urows.Scan(&u.InboundTag, &u.UserID, &u.Revision, &u.GrantedAt, &u.RevokedAt); err != nil {
			urows.Close()
			return nil, nil, fmt.Errorf("store: scan node issued user scope: %w", err)
		}
		u.LastIssuedAt = u.GrantedAt
		users = append(users, u)
	}
	if err := urows.Err(); err != nil {
		urows.Close()
		return nil, nil, fmt.Errorf("store: iterate node issued user scopes: %w", err)
	}
	urows.Close()

	rrows, err := s.DB.QueryContext(ctx,
		`SELECT rule_id, revision, granted_at, revoked_at
		   FROM node_scope_rule_intervals
		  WHERE node_id = ? AND (revoked_at = 0 OR revoked_at >= ?)`,
		nodeID, minRevokedAt,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("store: list node %d issued rule scopes: %w", nodeID, err)
	}
	var rules []NodeIssuedRuleScope
	for rrows.Next() {
		var r NodeIssuedRuleScope
		if err := rrows.Scan(&r.RuleID, &r.Revision, &r.GrantedAt, &r.RevokedAt); err != nil {
			rrows.Close()
			return nil, nil, fmt.Errorf("store: scan node issued rule scope: %w", err)
		}
		r.LastIssuedAt = r.GrantedAt
		rules = append(rules, r)
	}
	if err := rrows.Err(); err != nil {
		rrows.Close()
		return nil, nil, fmt.Errorf("store: iterate node issued rule scopes: %w", err)
	}
	rrows.Close()

	return users, rules, nil
}

// CleanupOldNodeIssuedScopes 仅清理已撤销且撤销时间早于 cutoffUnix 的历史授权区间（N12）。
// 当前仍有效的区间（revoked_at = 0）永不因自然时间流逝被清理。
func (s *Store) CleanupOldNodeIssuedScopes(ctx context.Context, cutoffUnix int64) (int64, error) {
	res1, err := s.DB.ExecContext(ctx,
		`DELETE FROM node_scope_user_intervals WHERE revoked_at > 0 AND revoked_at < ?`, cutoffUnix,
	)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup old node_scope_user_intervals: %w", err)
	}
	n1, _ := res1.RowsAffected()

	res2, err := s.DB.ExecContext(ctx,
		`DELETE FROM node_scope_rule_intervals WHERE revoked_at > 0 AND revoked_at < ?`, cutoffUnix,
	)
	if err != nil {
		return n1, fmt.Errorf("store: cleanup old node_scope_rule_intervals: %w", err)
	}
	n2, _ := res2.RowsAffected()

	// 顺带清理 00052 旧表残留行，避免长期膨胀
	_, _ = s.DB.ExecContext(ctx, `DELETE FROM node_issued_user_scopes WHERE last_issued_at < ?`, cutoffUnix)
	_, _ = s.DB.ExecContext(ctx, `DELETE FROM node_issued_rule_scopes WHERE last_issued_at < ?`, cutoffUnix)

	return n1 + n2, nil
}
