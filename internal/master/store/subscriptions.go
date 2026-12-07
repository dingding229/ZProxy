package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const (
	SubEntriesDirect = "direct"
	SubEntriesRelay  = "relay"
	SubEntriesBoth   = "both"

	maxSubFetchesPerUser = 20
)

// ValidSubEntries 校验用户订阅入口开关取值。
func ValidSubEntries(v string) bool {
	return v == SubEntriesDirect || v == SubEntriesRelay || v == SubEntriesBoth
}

// SubFetch 表示一次订阅拉取记录。
type SubFetch struct {
	ID        int64  `json:"id"`
	UserID    int64  `json:"user_id"`
	FetchedAt int64  `json:"fetched_at"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	Target    string `json:"target"`
}

// GetUserBySubToken 按订阅令牌查询用户。
func (s *Store) GetUserBySubToken(ctx context.Context, token string) (User, error) {
	u, err := scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE sub_token = ?`, token).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: get user by sub_token: %w", err)
	}
	return u, nil
}

// ListEnabledNodes 返回全部启用节点，按 sort ASC, id ASC 排序。
func (s *Store) ListEnabledNodes(ctx context.Context) ([]Node, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE enabled = 1 ORDER BY sort ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled nodes: %w", err)
	}
	defer rows.Close()
	out := make([]Node, 0)
	for rows.Next() {
		n, err := scanNode(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan enabled node: %w", err)
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ListEnabledInboundsForUser 返回某用户有权限访问的全部启用入站（且所属节点也启用），
// 单条 SQL 无 N+1，按节点 sort/id 及入站 id 排序。
// 权限规则（plans.md §1.3 / §1.6）：
// - 若用户存在任意 user_plans 记录（不论状态），仅返回其所有 active 套餐的 inbounds 并集；
// - 若用户无套餐记录，保持原有 all_users / inbound_users 行为。
func (s *Store) ListEnabledInboundsForUser(ctx context.Context, userID int64) ([]Inbound, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT i.id, i.node_id, i.tag, i.protocol, i.listen, i.port, i.settings_json,
		        i.access_log, i.all_users, i.enabled, i.sort, i.created_at, i.updated_at, n.name
		   FROM inbounds i
		   JOIN nodes n ON n.id = i.node_id
		  WHERE n.enabled = 1
		    AND i.enabled = 1
		    AND (
		          (EXISTS (SELECT 1 FROM user_plans up0 WHERE up0.user_id = ?)
		           AND EXISTS (
		                 SELECT 1
		                   FROM user_plans up
		                   JOIN plan_inbounds pi ON pi.plan_id = up.plan_id
		                  WHERE up.user_id = ? AND up.status = 'active' AND pi.inbound_id = i.id
		               ))
		          OR
		          (NOT EXISTS (SELECT 1 FROM user_plans up0 WHERE up0.user_id = ?)
		           AND (i.all_users = 1 OR EXISTS (
		                 SELECT 1 FROM inbound_users iu
		                  WHERE iu.inbound_id = i.id AND iu.user_id = ?
		               )))
		        )
		  ORDER BY n.sort ASC, n.id ASC, i.id ASC`,
		userID, userID, userID, userID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled inbounds for user %d: %w", userID, err)
	}
	defer rows.Close()
	out := make([]Inbound, 0)
	for rows.Next() {
		var inb Inbound
		var accessLog, allUsers, enabled int
		if err := rows.Scan(
			&inb.ID, &inb.NodeID, &inb.Tag, &inb.Protocol, &inb.Listen, &inb.Port,
			&inb.SettingsJSON, &accessLog, &allUsers, &enabled, &inb.Sort, &inb.CreatedAt, &inb.UpdatedAt, &inb.NodeName,
		); err != nil {
			return nil, fmt.Errorf("store: scan enabled inbound for user: %w", err)
		}
		inb.AccessLog = accessLog != 0
		inb.AllUsers = allUsers != 0
		inb.Enabled = enabled != 0
		inb.CertID = ExtractCertIDFromSettings(inb.Protocol, inb.SettingsJSON)
		out = append(out, inb)
	}
	return out, rows.Err()
}

// ListUserPortsByUser 返回某用户在各端口范围类入站上分配的独占端口（inbound_id -> port）。
func (s *Store) ListUserPortsByUser(ctx context.Context, userID int64) (map[int64]int, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT inbound_id, port FROM user_ports WHERE user_id = ?`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list user ports for user %d: %w", userID, err)
	}
	defer rows.Close()
	out := make(map[int64]int)
	for rows.Next() {
		var inbID int64
		var port int
		if err := rows.Scan(&inbID, &port); err != nil {
			return nil, fmt.Errorf("store: scan user port: %w", err)
		}
		out[inbID] = port
	}
	return out, rows.Err()
}

// ListCertificatesByIDs 批量按 ID 查询证书（复用 certColumns 与 scanCertificate），避免 N+1。
func (s *Store) ListCertificatesByIDs(ctx context.Context, ids []int64) (map[int64]Certificate, error) {
	out := make(map[int64]Certificate)
	if len(ids) == 0 {
		return out, nil
	}
	seen := make(map[int64]bool, len(ids))
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	if len(placeholders) == 0 {
		return out, nil
	}
	query := `SELECT ` + certColumns + `
	            FROM certificates c
	           WHERE c.id IN (` + strings.Join(placeholders, ",") + `)`
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list certificates by ids: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		c, err := scanCertificate(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan certificate for sub: %w", err)
		}
		out[c.ID] = c
	}
	return out, rows.Err()
}

// GetUserTotalTraffic 返回某用户的累计上行和下行流量（字节）。
func (s *Store) GetUserTotalTraffic(ctx context.Context, userID int64) (up int64, down int64, err error) {
	err = s.DB.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(up), 0), COALESCE(SUM(down), 0) FROM traffic_daily WHERE user_id = ?`,
		userID,
	).Scan(&up, &down)
	if err != nil {
		return 0, 0, fmt.Errorf("store: get user total traffic %d: %w", userID, err)
	}
	return up, down, nil
}

// RecordSubFetch 记录一次订阅拉取，每个用户仅保留最近 20 条。
func (s *Store) RecordSubFetch(ctx context.Context, userID int64, ip, userAgent, target string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin record sub fetch: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO sub_fetches (user_id, fetched_at, ip, user_agent, target) VALUES (?, ?, ?, ?, ?)`,
		userID, Now(), ip, userAgent, target,
	); err != nil {
		return fmt.Errorf("store: insert sub fetch: %w", err)
	}

	if _, err := tx.ExecContext(ctx,
		`DELETE FROM sub_fetches
		  WHERE user_id = ?
		    AND id NOT IN (
		          SELECT id FROM sub_fetches WHERE user_id = ? ORDER BY id DESC LIMIT ?
		        )`,
		userID, userID, maxSubFetchesPerUser,
	); err != nil {
		return fmt.Errorf("store: prune sub fetches: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit record sub fetch: %w", err)
	}
	return nil
}

// ListSubFetches 返回某用户最近 N 条订阅拉取记录（按时间倒序）。
func (s *Store) ListSubFetches(ctx context.Context, userID int64, limit int) ([]SubFetch, error) {
	if limit <= 0 || limit > maxSubFetchesPerUser {
		limit = maxSubFetchesPerUser
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, user_id, fetched_at, ip, user_agent, target
		   FROM sub_fetches
		  WHERE user_id = ?
		  ORDER BY id DESC
		  LIMIT ?`,
		userID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list sub fetches for user %d: %w", userID, err)
	}
	defer rows.Close()
	out := make([]SubFetch, 0)
	for rows.Next() {
		var f SubFetch
		if err := rows.Scan(&f.ID, &f.UserID, &f.FetchedAt, &f.IP, &f.UserAgent, &f.Target); err != nil {
			return nil, fmt.Errorf("store: scan sub fetch: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
