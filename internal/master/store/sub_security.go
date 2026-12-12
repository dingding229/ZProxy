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
	Source    string `json:"source"` // auto | manual
	Attempts  int    `json:"attempts"`
	BannedAt  int64  `json:"banned_at"`
	ExpiresAt int64  `json:"expires_at"` // 0 表示永久封禁
	CreatedBy string `json:"created_by"`
}

// ResetUserSubToken 更换用户的订阅令牌（旧令牌立即失效），并在同一事务内清空历史订阅拉取来源记录。
func (s *Store) ResetUserSubToken(ctx context.Context, userID int64, newToken string) (User, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("store: begin reset sub_token user %d: %w", userID, err)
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
	if _, err := tx.ExecContext(ctx, `DELETE FROM sub_fetch_ips WHERE user_id = ?`, userID); err != nil {
		return User{}, fmt.Errorf("store: clear sub_fetch_ips on reset user %d: %w", userID, err)
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("store: commit reset sub_token user %d: %w", userID, err)
	}
	return s.GetUser(ctx, userID)
}

const subIPBanColumns = `id, ip, reason, source, attempts, banned_at, expires_at, created_by`

func scanSubIPBan(scan func(dest ...any) error) (SubIPBan, error) {
	var b SubIPBan
	if err := scan(&b.ID, &b.IP, &b.Reason, &b.Source, &b.Attempts, &b.BannedAt, &b.ExpiresAt, &b.CreatedBy); err != nil {
		return SubIPBan{}, err
	}
	return b, nil
}

// UpsertSubIPBan 写入或刷新一条订阅 IP 封禁记录。
func (s *Store) UpsertSubIPBan(ctx context.Context, ban SubIPBan) (SubIPBan, error) {
	return s.UpsertSubIPBanForInstance(ctx, "", ban)
}

// UpsertSubIPBanForInstance 在写事务内校验 db_instance_id 后写入或刷新订阅 IP 封禁记录（H08）。
func (s *Store) UpsertSubIPBanForInstance(ctx context.Context, expectedDBInstanceID string, ban SubIPBan) (SubIPBan, error) {
	if ban.BannedAt == 0 {
		ban.BannedAt = Now()
	}
	if ban.Source == "" {
		ban.Source = "auto"
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return SubIPBan{}, fmt.Errorf("store: begin upsert sub ip ban %q: %w", ban.IP, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
		return SubIPBan{}, err
	}
	_, err = tx.ExecContext(ctx,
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
	out, err := scanSubIPBan(tx.QueryRowContext(ctx,
		`SELECT `+subIPBanColumns+` FROM sub_ip_bans WHERE ip = ?`,
		ban.IP,
	).Scan)
	if err != nil {
		return SubIPBan{}, fmt.Errorf("store: reload sub ip ban %q: %w", ban.IP, err)
	}
	if err := tx.Commit(); err != nil {
		return SubIPBan{}, fmt.Errorf("store: commit upsert sub ip ban %q: %w", ban.IP, err)
	}
	return out, nil
}

// ListActiveSubIPBans 返回当前生效的封禁列表（永久或 expires_at > now）。
func (s *Store) ListActiveSubIPBans(ctx context.Context, now int64) ([]SubIPBan, error) {
	if now == 0 {
		now = Now()
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+subIPBanColumns+`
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
		b, err := scanSubIPBan(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan sub ip ban: %w", err)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetSubIPBanByID 按 ID 查询封禁记录。
func (s *Store) GetSubIPBanByID(ctx context.Context, id int64) (SubIPBan, error) {
	b, err := scanSubIPBan(s.DB.QueryRowContext(ctx,
		`SELECT `+subIPBanColumns+` FROM sub_ip_bans WHERE id = ?`,
		id,
	).Scan)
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
