package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type Admin struct {
	ID                int64
	Username          string
	PasswordHash      string
	TOTPEnabled       bool
	TOTPSecretEnc     string
	TOTPLastStep      int64
	CredentialVersion int64
	CreatedAt         int64
	UpdatedAt         int64
}

func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count admins: %w", err)
	}
	return n, nil
}

func (s *Store) CreateAdmin(ctx context.Context, username, passwordHash string) (Admin, error) {
	now := Now()
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO admins (username, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?)`,
		username, passwordHash, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Admin{}, fmt.Errorf("store: create admin %q: %w", username, ErrConflict)
		}
		return Admin{}, fmt.Errorf("store: create admin %q: %w", username, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Admin{}, fmt.Errorf("store: create admin last insert id: %w", err)
	}
	return Admin{
		ID:                id,
		Username:          username,
		PasswordHash:      passwordHash,
		TOTPLastStep:      -1,
		CredentialVersion: 1,
		CreatedAt:         now,
		UpdatedAt:         now,
	}, nil
}

// CreateInitialAdmin 在单事务内原子创建首位管理员；若库中已存在任意管理员则返回 ErrConflict，
// 保证并发初始化注册请求严格只有一个成功。
func (s *Store) CreateInitialAdmin(ctx context.Context, username, passwordHash string) (Admin, error) {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Admin{}, fmt.Errorf("store: create initial admin begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`INSERT INTO admins (username, password_hash, created_at, updated_at)
		 SELECT ?, ?, ?, ?
		  WHERE NOT EXISTS (SELECT 1 FROM admins)`,
		username, passwordHash, now, now,
	)
	if err != nil {
		if isUniqueErr(err) {
			return Admin{}, fmt.Errorf("store: create initial admin %q: %w", username, ErrConflict)
		}
		return Admin{}, fmt.Errorf("store: create initial admin %q: %w", username, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Admin{}, fmt.Errorf("store: create initial admin rows affected: %w", err)
	}
	if n == 0 {
		return Admin{}, fmt.Errorf("store: create initial admin: %w", ErrConflict)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Admin{}, fmt.Errorf("store: create initial admin last insert id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Admin{}, fmt.Errorf("store: create initial admin commit: %w", err)
	}
	return Admin{
		ID:                id,
		Username:          username,
		PasswordHash:      passwordHash,
		TOTPLastStep:      -1,
		CredentialVersion: 1,
		CreatedAt:         now,
		UpdatedAt:         now,
	}, nil
}

// GetFirstAdmin 返回按 ID 升序的首个管理员账号（供 CLI 应急重置使用）。
func (s *Store) GetFirstAdmin(ctx context.Context) (Admin, error) {
	a, err := scanAdmin(s.DB.QueryRowContext(ctx, `SELECT `+adminColumns+` FROM admins ORDER BY id ASC LIMIT 1`).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Admin{}, ErrNotFound
	}
	if err != nil {
		return Admin{}, fmt.Errorf("store: get first admin: %w", err)
	}
	return a, nil
}

// DeleteAllAdmins 在事务中清空全部管理员账号、会话与恢复码并递增 auth_epoch（供 CLI 应急重置进入重新注册状态）。
func (s *Store) DeleteAllAdmins(ctx context.Context) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: delete all admins begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_recovery_codes`); err != nil {
		return 0, fmt.Errorf("store: delete admin recovery codes: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		return 0, fmt.Errorf("store: delete admin sessions: %w", err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM admins`)
	if err != nil {
		return 0, fmt.Errorf("store: delete admins: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete admins rows affected: %w", err)
	}
	if err := bumpAuthEpochTx(ctx, tx); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: delete all admins commit: %w", err)
	}
	s.InvalidateSettingsCache()
	return n, nil
}

const adminColumns = `id, username, password_hash, totp_enabled, totp_secret_enc, totp_last_step, credential_version, created_at, updated_at`

func scanAdmin(scan func(dest ...any) error) (Admin, error) {
	var a Admin
	var totpEnabled int
	if err := scan(&a.ID, &a.Username, &a.PasswordHash, &totpEnabled, &a.TOTPSecretEnc, &a.TOTPLastStep, &a.CredentialVersion, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return Admin{}, err
	}
	a.TOTPEnabled = totpEnabled != 0
	return a, nil
}

func (s *Store) GetAdminByUsername(ctx context.Context, username string) (Admin, error) {
	a, err := scanAdmin(s.DB.QueryRowContext(ctx, `SELECT `+adminColumns+` FROM admins WHERE username = ?`, username).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Admin{}, ErrNotFound
	}
	if err != nil {
		return Admin{}, fmt.Errorf("store: get admin %q: %w", username, err)
	}
	return a, nil
}

func (s *Store) GetAdminByID(ctx context.Context, id int64) (Admin, error) {
	a, err := scanAdmin(s.DB.QueryRowContext(ctx, `SELECT `+adminColumns+` FROM admins WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Admin{}, ErrNotFound
	}
	if err != nil {
		return Admin{}, fmt.Errorf("store: get admin %d: %w", id, err)
	}
	return a, nil
}

func (s *Store) UpdateAdminPassword(ctx context.Context, id int64, passwordHash string) error {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: update admin password begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`UPDATE admins SET password_hash = ?, credential_version = credential_version + 1, updated_at = ? WHERE id = ?`,
		passwordHash, now, id,
	)
	if err != nil {
		return fmt.Errorf("store: update admin password %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update admin password rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if err := bumpAuthEpochTx(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: update admin password commit: %w", err)
	}
	s.InvalidateSettingsCache()
	return nil
}

// EnableAdminTOTP 在事务中启用管理员 TOTP 并写入一次性恢复码哈希。
func (s *Store) EnableAdminTOTP(ctx context.Context, adminID int64, secretEnc string, lastStep int64, codeHashes []string) error {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: enable totp begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`UPDATE admins SET totp_enabled = 1, totp_secret_enc = ?, totp_last_step = ?, credential_version = credential_version + 1, updated_at = ? WHERE id = ?`,
		secretEnc, lastStep, now, adminID,
	)
	if err != nil {
		return fmt.Errorf("store: enable totp update admin %d: %w", adminID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: enable totp rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_recovery_codes WHERE admin_id = ?`, adminID); err != nil {
		return fmt.Errorf("store: enable totp clear recovery codes: %w", err)
	}
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO admin_recovery_codes (admin_id, code_hash, used_at, created_at) VALUES (?, ?, 0, ?)`,
			adminID, h, now,
		); err != nil {
			return fmt.Errorf("store: enable totp insert recovery code: %w", err)
		}
	}

	if err := bumpAuthEpochTx(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: enable totp commit: %w", err)
	}
	s.InvalidateSettingsCache()
	return nil
}

// DisableAdminTOTP 在事务中关闭管理员 TOTP 并清空密钥与恢复码。
func (s *Store) DisableAdminTOTP(ctx context.Context, adminID int64) error {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: disable totp begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`UPDATE admins SET totp_enabled = 0, totp_secret_enc = '', totp_last_step = -1, credential_version = credential_version + 1, updated_at = ? WHERE id = ?`,
		now, adminID,
	)
	if err != nil {
		return fmt.Errorf("store: disable totp update admin %d: %w", adminID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: disable totp rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_recovery_codes WHERE admin_id = ?`, adminID); err != nil {
		return fmt.Errorf("store: disable totp clear recovery codes: %w", err)
	}

	if err := bumpAuthEpochTx(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: disable totp commit: %w", err)
	}
	s.InvalidateSettingsCache()
	return nil
}

// ReplaceAdminRecoveryCodes 在事务中作废全部旧恢复码并写入新恢复码哈希。
func (s *Store) ReplaceAdminRecoveryCodes(ctx context.Context, adminID int64, codeHashes []string) error {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: replace recovery codes begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM admin_recovery_codes WHERE admin_id = ?`, adminID); err != nil {
		return fmt.Errorf("store: replace recovery codes clear: %w", err)
	}
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO admin_recovery_codes (admin_id, code_hash, used_at, created_at) VALUES (?, ?, 0, ?)`,
			adminID, h, now,
		); err != nil {
			return fmt.Errorf("store: replace recovery codes insert: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: replace recovery codes commit: %w", err)
	}
	return nil
}

// CountUnusedRecoveryCodes 返回管理员剩余未使用的恢复码数量。
func (s *Store) CountUnusedRecoveryCodes(ctx context.Context, adminID int64) (int, error) {
	var n int
	if err := s.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM admin_recovery_codes WHERE admin_id = ? AND used_at = 0`,
		adminID,
	).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count unused recovery codes %d: %w", adminID, err)
	}
	return n, nil
}

// ConsumeAdminTOTPStep 原子推进管理员最后使用的 TOTP 步长以防重放。
// 仅当 totp_enabled=1 且 totp_last_step < step 时更新并返回 true。
func (s *Store) ConsumeAdminTOTPStep(ctx context.Context, adminID int64, step int64) (bool, error) {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE admins SET totp_last_step = ?, updated_at = ? WHERE id = ? AND totp_enabled = 1 AND totp_last_step < ?`,
		step, Now(), adminID, step,
	)
	if err != nil {
		return false, fmt.Errorf("store: consume totp step %d: %w", adminID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: consume totp step rows affected: %w", err)
	}
	return n > 0, nil
}

// ConsumeAdminRecoveryCode 原子消费一条未使用的恢复码，并返回是否成功消费以及剩余数量。
func (s *Store) ConsumeAdminRecoveryCode(ctx context.Context, adminID int64, codeHash string) (bool, int, error) {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, fmt.Errorf("store: consume recovery code begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`UPDATE admin_recovery_codes SET used_at = ? WHERE admin_id = ? AND code_hash = ? AND used_at = 0`,
		now, adminID, codeHash,
	)
	if err != nil {
		return false, 0, fmt.Errorf("store: consume recovery code %d: %w", adminID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, 0, fmt.Errorf("store: consume recovery code rows affected: %w", err)
	}
	if n == 0 {
		return false, 0, nil
	}

	var remaining int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM admin_recovery_codes WHERE admin_id = ? AND used_at = 0`,
		adminID,
	).Scan(&remaining); err != nil {
		return false, 0, fmt.Errorf("store: count remaining recovery codes: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return false, 0, fmt.Errorf("store: consume recovery code commit: %w", err)
	}
	return true, remaining, nil
}

// ListAdminsWithTOTP 返回所有已启用 TOTP 的管理员。
func (s *Store) ListAdminsWithTOTP(ctx context.Context) ([]Admin, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT `+adminColumns+`
		   FROM admins
		  WHERE totp_enabled = 1
		  ORDER BY id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list admins with totp: %w", err)
	}
	defer rows.Close()
	out := make([]Admin, 0)
	for rows.Next() {
		a, err := scanAdmin(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan admin with totp: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAdminLoginHistory 从 audit_logs 中分页查询登录与 TOTP 相关事件。
func (s *Store) ListAdminLoginHistory(ctx context.Context, limit int, beforeID int64) ([]AuditLog, error) {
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
	rows, err := s.DB.QueryContext(ctx, query, args...)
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
