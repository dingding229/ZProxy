package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type UserSession struct {
	ID         int64
	TokenHash  string
	UserID     int64
	IP         string
	UserAgent  string
	CreatedAt  int64
	ExpiresAt  int64
	LastSeenAt int64
}

func (s *Store) GetUserByName(ctx context.Context, name string) (User, error) {
	u, err := scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE name = ?`, name).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("store: get user by name %q: %w", name, err)
	}
	return u, nil
}

// UpdateUserPortalConfig 更新用户门户登录开关与可选密码哈希；关闭登录或修改密码时吊销全部门户会话。
func (s *Store) UpdateUserPortalConfig(ctx context.Context, userID int64, loginEnabled *bool, passwordHash *string, resetTOTP bool) (User, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return User{}, fmt.Errorf("store: begin update user portal: %w", err)
	}
	defer tx.Rollback()

	if err := updateUserPortalTx(ctx, tx, userID, loginEnabled, passwordHash, resetTOTP); err != nil {
		return User{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("store: commit update user portal: %w", err)
	}
	return s.GetUser(ctx, userID)
}

func (s *Store) SetUserPasswordHash(ctx context.Context, userID int64, passwordHash, keepTokenHash string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin set user password: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, credential_version = credential_version + 1, updated_at = ? WHERE id = ?`,
		passwordHash, now, userID,
	)
	if err != nil {
		return fmt.Errorf("store: update user password: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if keepTokenHash != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ? AND token_hash != ?`, userID, keepTokenHash); err != nil {
			return fmt.Errorf("store: delete other user sessions: %w", err)
		}
	} else {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("store: delete all user sessions: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) CreateUserSession(ctx context.Context, sess UserSession) (UserSession, error) {
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO user_sessions (token_hash, user_id, ip, user_agent, created_at, expires_at, last_seen_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sess.TokenHash, sess.UserID, sess.IP, sess.UserAgent, sess.CreatedAt, sess.ExpiresAt, sess.LastSeenAt,
	)
	if err != nil {
		return UserSession{}, fmt.Errorf("store: create user session: %w", err)
	}
	id, _ := res.LastInsertId()
	sess.ID = id
	return sess, nil
}

// CreateUserSessionIfCredentialMatches 在写事务内校验数据库实例 ID、用户启用状态、门户登录开关、
// 二步验证状态与凭据版本均仍匹配后再签发会话（M02/R2-06）。
func (s *Store) CreateUserSessionIfCredentialMatches(ctx context.Context, sess UserSession, expectedCredVersion int64, expectedTOTPEnabled bool, expectedDBInstanceID string) (UserSession, bool, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserSession{}, false, fmt.Errorf("store: begin create user session: %w", err)
	}
	defer tx.Rollback()

	if expectedDBInstanceID != "" {
		var curInstID string
		err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, SettingDBInstanceID).Scan(&curInstID)
		if errors.Is(err, sql.ErrNoRows) {
			return UserSession{}, false, nil
		}
		if err != nil {
			return UserSession{}, false, fmt.Errorf("store: check db_instance_id: %w", err)
		}
		if curInstID != expectedDBInstanceID {
			return UserSession{}, false, nil
		}
	}

	var enabled, loginEnabled, totpEnabled int
	var credVer int64
	err = tx.QueryRowContext(ctx,
		`SELECT enabled, login_enabled, totp_enabled, credential_version FROM users WHERE id = ?`,
		sess.UserID,
	).Scan(&enabled, &loginEnabled, &totpEnabled, &credVer)
	if errors.Is(err, sql.ErrNoRows) {
		return UserSession{}, false, nil
	}
	if err != nil {
		return UserSession{}, false, fmt.Errorf("store: check user credential version: %w", err)
	}
	if enabled == 0 || loginEnabled == 0 || (totpEnabled != 0) != expectedTOTPEnabled || credVer != expectedCredVersion {
		return UserSession{}, false, nil
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO user_sessions (token_hash, user_id, ip, user_agent, created_at, expires_at, last_seen_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sess.TokenHash, sess.UserID, sess.IP, sess.UserAgent, sess.CreatedAt, sess.ExpiresAt, sess.LastSeenAt,
	)
	if err != nil {
		return UserSession{}, false, fmt.Errorf("store: create user session: %w", err)
	}
	id, _ := res.LastInsertId()
	sess.ID = id
	if err := tx.Commit(); err != nil {
		return UserSession{}, false, fmt.Errorf("store: commit create user session: %w", err)
	}
	return sess, true, nil
}

func (s *Store) GetUserSessionByHash(ctx context.Context, tokenHash string) (UserSession, error) {
	var sess UserSession
	err := s.DB.QueryRowContext(ctx,
		`SELECT id, token_hash, user_id, ip, user_agent, created_at, expires_at, last_seen_at
		 FROM user_sessions WHERE token_hash = ?`,
		tokenHash,
	).Scan(&sess.ID, &sess.TokenHash, &sess.UserID, &sess.IP, &sess.UserAgent, &sess.CreatedAt, &sess.ExpiresAt, &sess.LastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return UserSession{}, ErrNotFound
	}
	if err != nil {
		return UserSession{}, fmt.Errorf("store: get user session: %w", err)
	}
	return sess, nil
}

func (s *Store) TouchUserSession(ctx context.Context, id, lastSeenAt int64) error {
	return s.TouchUserSessionForInstance(ctx, "", id, lastSeenAt)
}

// TouchUserSessionForInstance 在写事务内校验 db_instance_id 后更新门户会话活跃时间（N07）。
func (s *Store) TouchUserSessionForInstance(ctx context.Context, expectedDBInstanceID string, id, lastSeenAt int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin touch user session: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_sessions SET last_seen_at = ? WHERE id = ?`, lastSeenAt, id); err != nil {
		return fmt.Errorf("store: touch user session: %w", err)
	}
	return tx.Commit()
}

func (s *Store) ListUserSessions(ctx context.Context, userID int64) ([]UserSession, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, token_hash, user_id, ip, user_agent, created_at, expires_at, last_seen_at
		 FROM user_sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_seen_at DESC`,
		userID, Now(),
	)
	if err != nil {
		return nil, fmt.Errorf("store: list user sessions: %w", err)
	}
	defer rows.Close()
	var out []UserSession
	for rows.Next() {
		var sess UserSession
		if err := rows.Scan(&sess.ID, &sess.TokenHash, &sess.UserID, &sess.IP, &sess.UserAgent, &sess.CreatedAt, &sess.ExpiresAt, &sess.LastSeenAt); err != nil {
			return nil, fmt.Errorf("store: scan user session: %w", err)
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *Store) DeleteUserSession(ctx context.Context, userID, sessionID int64) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM user_sessions WHERE id = ? AND user_id = ?`, sessionID, userID)
	if err != nil {
		return fmt.Errorf("store: delete user session: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteUserSessionByHash(ctx context.Context, tokenHash string) error {
	return s.DeleteUserSessionByHashForInstance(ctx, "", tokenHash)
}

// DeleteUserSessionByHashForInstance 在写事务内校验 db_instance_id 后删除指定门户会话（H08）。
func (s *Store) DeleteUserSessionByHashForInstance(ctx context.Context, expectedDBInstanceID, tokenHash string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete user session: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := verifyDBInstanceTx(ctx, tx, expectedDBInstanceID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE token_hash = ?`, tokenHash); err != nil {
		return fmt.Errorf("store: delete user session: %w", err)
	}
	return tx.Commit()
}

func (s *Store) DeleteOtherUserSessions(ctx context.Context, userID int64, keepTokenHash string) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: begin delete other user sessions: %w", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ? AND token_hash != ?`, userID, keepTokenHash)
	if err != nil {
		return 0, fmt.Errorf("store: delete other user sessions: %w", err)
	}
	n, _ := res.RowsAffected()
	if _, err := tx.ExecContext(ctx, `UPDATE users SET credential_version = credential_version + 1, updated_at = ? WHERE id = ?`, Now(), userID); err != nil {
		return 0, fmt.Errorf("store: bump user credential version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit delete other user sessions: %w", err)
	}
	return n, nil
}

func (s *Store) DeleteExpiredUserSessions(ctx context.Context, now int64) error {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM user_sessions WHERE expires_at <= ?`, now); err != nil {
		return fmt.Errorf("store: delete expired user sessions: %w", err)
	}
	return nil
}

func (s *Store) EnableUserTOTP(ctx context.Context, userID int64, secretEnc string, recoveryHashes []string) error {
	return s.EnableUserTOTPWithStep(ctx, userID, secretEnc, recoveryHashes, 0)
}

// EnableUserTOTPWithStep 启用用户门户 2FA 并记录绑定确认时的 TOTP 时间步长，防止绑定验证码在同一 30s 窗口内被重放登录（FA-D M4）。
func (s *Store) EnableUserTOTPWithStep(ctx context.Context, userID int64, secretEnc string, recoveryHashes []string, lastStep int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin enable user totp: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	res, err := tx.ExecContext(ctx,
		`UPDATE users SET totp_secret_enc = ?, totp_enabled = 1, totp_last_step = ?, credential_version = credential_version + 1, updated_at = ? WHERE id = ?`,
		secretEnc, lastStep, now, userID,
	)
	if err != nil {
		return fmt.Errorf("store: enable user totp: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: clear user recovery codes: %w", err)
	}
	for _, h := range recoveryHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_recovery_codes (user_id, code_hash, used_at) VALUES (?, ?, 0)`, userID, h); err != nil {
			return fmt.Errorf("store: insert user recovery code: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) DisableUserTOTP(ctx context.Context, userID int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin disable user totp: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	res, err := tx.ExecContext(ctx, `UPDATE users SET totp_secret_enc = '', totp_enabled = 0, totp_last_step = 0, credential_version = credential_version + 1, updated_at = ? WHERE id = ?`, now, userID)
	if err != nil {
		return fmt.Errorf("store: disable user totp: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: delete user recovery codes: %w", err)
	}
	return tx.Commit()
}

func (s *Store) ConsumeUserRecoveryCode(ctx context.Context, userID int64, codeHash string) (bool, int, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, fmt.Errorf("store: begin consume user recovery code: %w", err)
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`UPDATE user_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at = 0`,
		Now(), userID, codeHash,
	)
	if err != nil {
		return false, 0, fmt.Errorf("store: consume user recovery code: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, 0, nil
	}
	var left int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = ? AND used_at = 0`, userID).Scan(&left); err != nil {
		return false, 0, err
	}
	if err := tx.Commit(); err != nil {
		return false, 0, err
	}
	return true, left, nil
}

// ConsumeUserTOTPStep 原子推进用户的 TOTP 防重放步长；若 step <= 当前已记录步长则返回 false（防跨重启重放）。
func (s *Store) ConsumeUserTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_enabled = 1 AND totp_last_step < ?`,
		step, userID, step,
	)
	if err != nil {
		return false, fmt.Errorf("store: consume user totp step: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func updateUserPortalTx(ctx context.Context, tx *sql.Tx, userID int64, loginEnabled *bool, passwordHash *string, resetTOTP bool) error {
	now := Now()
	revokeSessions := false
	bumpCred := false
	if loginEnabled != nil {
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET login_enabled = ?, updated_at = ? WHERE id = ?`,
			boolToInt(*loginEnabled), now, userID,
		)
		if err != nil {
			return fmt.Errorf("store: update user login_enabled: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		bumpCred = true
		if !*loginEnabled {
			revokeSessions = true
		}
	}
	if passwordHash != nil {
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
			*passwordHash, now, userID,
		)
		if err != nil {
			return fmt.Errorf("store: update user password_hash: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		bumpCred = true
		revokeSessions = true
	}
	if resetTOTP {
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET totp_enabled = 0, totp_secret_enc = '', totp_last_step = 0, updated_at = ? WHERE id = ?`,
			now, userID,
		); err != nil {
			return fmt.Errorf("store: reset user totp: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("store: delete user recovery codes: %w", err)
		}
		bumpCred = true
		revokeSessions = true
	}
	if bumpCred {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET credential_version = credential_version + 1, updated_at = ? WHERE id = ?`, now, userID); err != nil {
			return fmt.Errorf("store: bump user credential version: %w", err)
		}
	}
	if revokeSessions {
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_sessions WHERE user_id = ?`, userID); err != nil {
			return fmt.Errorf("store: revoke user sessions: %w", err)
		}
	}
	return nil
}
