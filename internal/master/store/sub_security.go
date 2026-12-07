package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// SubIPBan 表示订阅防暴力破解的持久化 IP 封禁记录。
type SubIPBan struct {
	ID        int64  `json:"id"`
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	Source    string `json:"source"`     // auto | manual
	Attempts  int    `json:"attempts"`
	BannedAt  int64  `json:"banned_at"`
	ExpiresAt int64  `json:"expires_at"` // 0 表示永久封禁
	CreatedBy string `json:"created_by"`
}

// GetUserShortCode 返回用户当前的订阅短码；未生成过返回 "", nil。
func (s *Store) GetUserShortCode(ctx context.Context, userID int64) (string, error) {
	var code string
	err := s.DB.QueryRowContext(ctx, `SELECT code FROM sub_short_codes WHERE user_id = ?`, userID).Scan(&code)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store: get user short code %d: %w", userID, err)
	}
	return code, nil
}

// SetUserShortCode 为用户设置或更换订阅短码。
func (s *Store) SetUserShortCode(ctx context.Context, userID int64, code string) error {
	now := Now()
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO sub_short_codes (user_id, code, created_at, updated_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET code = excluded.code, updated_at = excluded.updated_at`,
		userID, code, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return fmt.Errorf("store: set short code for user %d: %w", userID, ErrConflict)
		}
		return fmt.Errorf("store: set short code for user %d: %w", userID, err)
	}
	return nil
}

// GetUserByShortCode 按订阅短码查询用户（复用 userColumns 与 scanUser，避免列变更漂移）。
func (s *Store) GetUserByShortCode(ctx context.Context, code string) (User, error) {
	q := `SELECT ` + userColumns + `
	        FROM users
	       WHERE id = (SELECT user_id FROM sub_short_codes WHERE code = ?)`
	u, err := scanUser(s.DB.QueryRowContext(ctx, q, code).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: get user by short code: %w", err)
	}
	return u, nil
}

// ResetUserSubLinks 在单事务内同时更换用户的长订阅令牌与短码（旧令牌和旧短码立即失效）。
func (s *Store) ResetUserSubLinks(ctx context.Context, userID int64, newToken, newShortCode string) (User, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("store: begin reset sub links: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE users SET sub_token = ?, updated_at = ? WHERE id = ?`,
		newToken, now, userID,
	)
	if err != nil {
		if isUniqueErr(err) {
			return User{}, fmt.Errorf("store: reset sub_token user %d: %w", userID, ErrConflict)
		}
		return User{}, fmt.Errorf("store: reset sub_token user %d: %w", userID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return User{}, fmt.Errorf("store: reset sub_token rows affected: %w", err)
	}
	if n == 0 {
		return User{}, ErrNotFound
	}

	if newShortCode != "" {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sub_short_codes (user_id, code, created_at, updated_at)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(user_id) DO UPDATE SET code = excluded.code, updated_at = excluded.updated_at`,
			userID, newShortCode, now, now,
		); err != nil {
			if isUniqueErr(err) {
				return User{}, fmt.Errorf("store: reset short code user %d: %w", userID, ErrConflict)
			}
			return User{}, fmt.Errorf("store: reset short code user %d: %w", userID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("store: commit reset sub links: %w", err)
	}
	return s.GetUser(ctx, userID)
}

// UpsertSubIPBan 写入或刷新一条订阅 IP 封禁记录。
func (s *Store) UpsertSubIPBan(ctx context.Context, ban SubIPBan) (SubIPBan, error) {
	if ban.BannedAt == 0 {
		ban.BannedAt = Now()
	}
	if ban.Source == "" {
		ban.Source = "auto"
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO sub_ip_bans (ip, reason, source, attempts, banned_at, expires_at, created_by)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(ip) DO UPDATE SET
		   reason     = excluded.reason,
		   source     = excluded.source,
		   attempts   = excluded.attempts,
		   banned_at  = excluded.banned_at,
		   expires_at = excluded.expires_at,
		   created_by = excluded.created_by`,
		ban.IP, ban.Reason, ban.Source, ban.Attempts, ban.BannedAt, ban.ExpiresAt, ban.CreatedBy,
	)
	if err != nil {
		return SubIPBan{}, fmt.Errorf("store: upsert sub ip ban %q: %w", ban.IP, err)
	}
	var out SubIPBan
	err = s.DB.QueryRowContext(ctx,
		`SELECT id, ip, reason, source, attempts, banned_at, expires_at, created_by
		   FROM sub_ip_bans WHERE ip = ?`,
		ban.IP,
	).Scan(&out.ID, &out.IP, &out.Reason, &out.Source, &out.Attempts, &out.BannedAt, &out.ExpiresAt, &out.CreatedBy)
	if err != nil {
		return SubIPBan{}, fmt.Errorf("store: reload sub ip ban %q: %w", ban.IP, err)
	}
	return out, nil
}

// ListActiveSubIPBans 返回当前生效的封禁列表（永久或 expires_at > now）。
func (s *Store) ListActiveSubIPBans(ctx context.Context, now int64) ([]SubIPBan, error) {
	if now == 0 {
		now = Now()
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, ip, reason, source, attempts, banned_at, expires_at, created_by
		   FROM sub_ip_bans
		  WHERE expires_at = 0 OR expires_at > ?
		  ORDER BY banned_at DESC, id DESC`,
		now,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list active sub ip bans: %w", err)
	}
	defer rows.Close()
	out := make([]SubIPBan, 0)
	for rows.Next() {
		var b SubIPBan
		if err := rows.Scan(&b.ID, &b.IP, &b.Reason, &b.Source, &b.Attempts, &b.BannedAt, &b.ExpiresAt, &b.CreatedBy); err != nil {
			return nil, fmt.Errorf("store: scan sub ip ban: %w", err)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetSubIPBanByID 按 ID 查询封禁记录。
func (s *Store) GetSubIPBanByID(ctx context.Context, id int64) (SubIPBan, error) {
	var b SubIPBan
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, ip, reason, source, attempts, banned_at, expires_at, created_by
		   FROM sub_ip_bans WHERE id = ?`,
		id,
	).Scan(&b.ID, &b.IP, &b.Reason, &b.Source, &b.Attempts, &b.BannedAt, &b.ExpiresAt, &b.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return SubIPBan{}, ErrNotFound
	}
	if err != nil {
		return SubIPBan{}, fmt.Errorf("store: get sub ip ban %d: %w", id, err)
	}
	return b, nil
}

// DeleteSubIPBan 按 ID 解除封禁。
func (s *Store) DeleteSubIPBan(ctx context.Context, id int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM sub_ip_bans WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete sub ip ban %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete sub ip ban rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteSubIPBanByIP 按 IP 解除封禁。
func (s *Store) DeleteSubIPBanByIP(ctx context.Context, ip string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM sub_ip_bans WHERE ip = ?`, ip)
	if err != nil {
		return fmt.Errorf("store: delete sub ip ban by ip %q: %w", ip, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: delete sub ip ban by ip rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// PruneExpiredSubIPBans 清理已过期的临时封禁记录。
func (s *Store) PruneExpiredSubIPBans(ctx context.Context, now int64) (int64, error) {
	if now == 0 {
		now = Now()
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM sub_ip_bans WHERE expires_at > 0 AND expires_at <= ?`, now)
	if err != nil {
		return 0, fmt.Errorf("store: prune expired sub ip bans: %w", err)
	}
	return res.RowsAffected()
}
