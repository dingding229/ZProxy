package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
)

const (
	CandidateVerdictWouldBlock = "would_block"
	CandidateVerdictKnownUser  = "known_user"
)

// KnownClientIPRecord 描述一条待批量写入的已知用户来源 IP 记录（来自已认证在线 IP 上报）。
type KnownClientIPRecord struct {
	IP       string
	UserID   int64
	LastSeen int64
}

// KnownUserBrief 描述候选条目中关联的已知用户信息。
type KnownUserBrief struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// IPBlockCandidate 表示自动屏蔽试运行或命中已知用户 IP 后记录的候选条目（IPBLOCK2）。
type IPBlockCandidate struct {
	ID           int64            `json:"id"`
	Prefix       string           `json:"prefix"`
	NodeID       int64            `json:"node_id"`
	NodeName     string           `json:"node_name"`
	Verdict      string           `json:"verdict"`
	FailCount    int              `json:"fail_count"`
	PortCount    int              `json:"port_count"`
	TriggerCount int              `json:"trigger_count"`
	Users        []KnownUserBrief `json:"users,omitempty"`
	Reason       string           `json:"reason"`
	FirstSeen    int64            `json:"first_seen"`
	LastSeen     int64            `json:"last_seen"`
}

func computeIPv6Prefix64(a netip.Addr) string {
	a = a.Unmap()
	if !a.IsValid() || !a.Is6() {
		return ""
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}

// UpsertKnownClientIPsBatch 在单个事务内批量更新 known_client_ips（不写入配置变更历史）。
func (s *Store) UpsertKnownClientIPsBatch(ctx context.Context, records []KnownClientIPRecord) error {
	if len(records) == 0 {
		return nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin upsert known_client_ips: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO known_client_ips (ip, user_id, ip_prefix64, last_seen)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(ip, user_id) DO UPDATE SET
		   ip_prefix64 = excluded.ip_prefix64,
		   last_seen = CASE WHEN excluded.last_seen > known_client_ips.last_seen THEN excluded.last_seen ELSE known_client_ips.last_seen END`,
	)
	if err != nil {
		return fmt.Errorf("store: prepare upsert known_client_ips: %w", err)
	}
	defer stmt.Close()

	for _, r := range records {
		if r.UserID <= 0 || r.IP == "" {
			continue
		}
		addr, err := netip.ParseAddr(r.IP)
		if err != nil || addr.Zone() != "" {
			continue
		}
		addr = addr.Unmap()
		normIP := addr.String()
		pfx64 := computeIPv6Prefix64(addr)
		seen := r.LastSeen
		if seen <= 0 {
			seen = Now()
		}
		if _, err := stmt.ExecContext(ctx, normIP, r.UserID, pfx64, seen); err != nil {
			// 若用户恰巧在并发中被删导致外键错误，跳过该条避免整批失败
			continue
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit upsert known_client_ips: %w", err)
	}
	return nil
}

// FindKnownUsersForPrefix 查找在 sinceUnix 之后于指定前缀内活跃过的已知用户（按最近活跃降序，最多返回 limit 个）。
// 支持 IPv4 /32、IPv6 /128 与 IPv6 /64。
func (s *Store) FindKnownUsersForPrefix(ctx context.Context, pfx netip.Prefix, sinceUnix int64, limit int) ([]KnownUserBrief, error) {
	if limit <= 0 {
		limit = 5
	}
	pfx = pfx.Masked()
	var (
		rows *sql.Rows
		err  error
	)
	if pfx.Addr().Is6() && pfx.Bits() == 64 {
		rows, err = s.DB.QueryContext(ctx,
			`SELECT u.id, u.name
			   FROM known_client_ips k
			   JOIN users u ON u.id = k.user_id
			  WHERE k.ip_prefix64 = ? AND k.last_seen >= ?
			  GROUP BY u.id, u.name
			  ORDER BY MAX(k.last_seen) DESC, u.id ASC
			  LIMIT ?`,
			pfx.String(), sinceUnix, limit,
		)
	} else {
		rows, err = s.DB.QueryContext(ctx,
			`SELECT u.id, u.name
			   FROM known_client_ips k
			   JOIN users u ON u.id = k.user_id
			  WHERE k.ip = ? AND k.last_seen >= ?
			  GROUP BY u.id, u.name
			  ORDER BY MAX(k.last_seen) DESC, u.id ASC
			  LIMIT ?`,
			pfx.Addr().Unmap().String(), sinceUnix, limit,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("store: find known users for %s: %w", pfx.String(), err)
	}
	defer rows.Close()

	out := make([]KnownUserBrief, 0)
	for rows.Next() {
		var u KnownUserBrief
		if err := rows.Scan(&u.ID, &u.Name); err != nil {
			return nil, fmt.Errorf("store: scan known user: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// CleanupOldKnownClientIPs 清理超过保留期的已知用户 IP 记录（默认 90 天）。
func (s *Store) CleanupOldKnownClientIPs(ctx context.Context, olderThanUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM known_client_ips WHERE last_seen < ?`, olderThanUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup known_client_ips: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// UpsertIPBlockCandidate 写入或合并候选记录（同一 prefix + node_id 累加 trigger_count），并维护 1000 条上限。
func (s *Store) UpsertIPBlockCandidate(ctx context.Context, c IPBlockCandidate) error {
	now := c.LastSeen
	if now <= 0 {
		now = Now()
	}
	firstSeen := c.FirstSeen
	if firstSeen <= 0 {
		firstSeen = now
	}
	users := c.Users
	if len(users) > 5 {
		users = users[:5]
	}
	usersJSON := "[]"
	if c.Verdict == CandidateVerdictKnownUser && len(users) > 0 {
		if b, err := json.Marshal(users); err == nil {
			usersJSON = string(b)
		}
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin upsert ip_block_candidate: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO ip_block_candidates
		   (prefix, node_id, node_name, verdict, fail_count, port_count, trigger_count, users_json, reason, first_seen, last_seen)
		 VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
		 ON CONFLICT(prefix, node_id) DO UPDATE SET
		   node_name     = CASE WHEN excluded.node_name != '' THEN excluded.node_name ELSE ip_block_candidates.node_name END,
		   verdict       = excluded.verdict,
		   fail_count    = excluded.fail_count,
		   port_count    = excluded.port_count,
		   trigger_count = ip_block_candidates.trigger_count + 1,
		   users_json    = excluded.users_json,
		   reason        = excluded.reason,
		   last_seen     = excluded.last_seen`,
		c.Prefix, c.NodeID, c.NodeName, c.Verdict, c.FailCount, c.PortCount, usersJSON, c.Reason, firstSeen, now,
	); err != nil {
		return fmt.Errorf("store: upsert ip_block_candidate %s: %w", c.Prefix, err)
	}

	// 维持最多 1000 条候选（按 last_seen 降序保留最新 1000 条）
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM ip_block_candidates
		  WHERE id NOT IN (
		    SELECT id FROM ip_block_candidates ORDER BY last_seen DESC, id DESC LIMIT ?
		  )`,
		IPBlockCandidateMaxRows,
	); err != nil {
		return fmt.Errorf("store: cap ip_block_candidates: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit upsert ip_block_candidate: %w", err)
	}
	return nil
}

// ListIPBlockCandidates 分页查询候选列表（按 last_seen DESC, id DESC 排序）。
func (s *Store) ListIPBlockCandidates(ctx context.Context, page, pageSize int) ([]IPBlockCandidate, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > 200 {
		pageSize = 200
	}

	var total int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_block_candidates`).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count ip_block_candidates: %w", err)
	}

	offset := (page - 1) * pageSize
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, prefix, node_id, node_name, verdict, fail_count, port_count, trigger_count, users_json, reason, first_seen, last_seen
		   FROM ip_block_candidates
		  ORDER BY last_seen DESC, id DESC
		  LIMIT ? OFFSET ?`,
		pageSize, offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("store: list ip_block_candidates: %w", err)
	}
	defer rows.Close()

	items := make([]IPBlockCandidate, 0)
	for rows.Next() {
		var c IPBlockCandidate
		var usersJSON string
		if err := rows.Scan(
			&c.ID, &c.Prefix, &c.NodeID, &c.NodeName, &c.Verdict,
			&c.FailCount, &c.PortCount, &c.TriggerCount, &usersJSON, &c.Reason,
			&c.FirstSeen, &c.LastSeen,
		); err != nil {
			return nil, 0, fmt.Errorf("store: scan ip_block_candidate: %w", err)
		}
		if c.Verdict == CandidateVerdictKnownUser && usersJSON != "" && usersJSON != "[]" {
			var u []KnownUserBrief
			if err := json.Unmarshal([]byte(usersJSON), &u); err == nil && len(u) > 0 {
				c.Users = u
			}
		}
		items = append(items, c)
	}
	return items, total, rows.Err()
}

// FindIPBlockCandidatesForAddr 按地址直接查库，返回所有前缀包含 addr 的待确认候选（不受分页上限截断）。
func (s *Store) FindIPBlockCandidatesForAddr(ctx context.Context, addr netip.Addr) ([]IPBlockCandidate, error) {
	if !addr.IsValid() {
		return []IPBlockCandidate{}, nil
	}
	addr = addr.Unmap()
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, prefix, node_id, node_name, verdict, fail_count, port_count, trigger_count, users_json, reason, first_seen, last_seen
		   FROM ip_block_candidates
		  ORDER BY last_seen DESC, id DESC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: find ip_block_candidates for %s: %w", addr.String(), err)
	}
	defer rows.Close()

	out := make([]IPBlockCandidate, 0)
	for rows.Next() {
		var c IPBlockCandidate
		var usersJSON string
		if err := rows.Scan(
			&c.ID, &c.Prefix, &c.NodeID, &c.NodeName, &c.Verdict,
			&c.FailCount, &c.PortCount, &c.TriggerCount, &usersJSON, &c.Reason,
			&c.FirstSeen, &c.LastSeen,
		); err != nil {
			return nil, fmt.Errorf("store: scan ip_block_candidate: %w", err)
		}
		pfx, _, perr := NormalizeIPBlockPrefix(c.Prefix)
		if perr != nil || !pfx.Contains(addr) {
			continue
		}
		if c.Verdict == CandidateVerdictKnownUser && usersJSON != "" && usersJSON != "[]" {
			var u []KnownUserBrief
			if err := json.Unmarshal([]byte(usersJSON), &u); err == nil && len(u) > 0 {
				c.Users = u
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteIPBlockCandidate 按 ID 删除单条候选记录，返回被删前缀用于审计。
func (s *Store) DeleteIPBlockCandidate(ctx context.Context, id int64) (string, error) {
	var prefix string
	err := s.DB.QueryRowContext(ctx, `SELECT prefix FROM ip_block_candidates WHERE id = ?`, id).Scan(&prefix)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: lookup ip_block_candidate %d: %w", id, err)
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM ip_block_candidates WHERE id = ?`, id); err != nil {
		return "", fmt.Errorf("store: delete ip_block_candidate %d: %w", id, err)
	}
	return prefix, nil
}

// ClearIPBlockCandidates 清空全部候选记录，返回删除条数。
func (s *Store) ClearIPBlockCandidates(ctx context.Context) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM ip_block_candidates`)
	if err != nil {
		return 0, fmt.Errorf("store: clear ip_block_candidates: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// CleanupOldIPBlockCandidates 清理超过保留期的候选记录（默认 7 天）。
func (s *Store) CleanupOldIPBlockCandidates(ctx context.Context, olderThanUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM ip_block_candidates WHERE last_seen < ?`, olderThanUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup ip_block_candidates: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
