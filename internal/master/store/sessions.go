package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type Session struct {
	TokenHash string
	AdminID   int64
	IP        string
	UserAgent string
	CreatedAt int64
	ExpiresAt int64
}

func (s *Store) CreateSession(ctx context.Context, sess Session) error {
	if sess.CreatedAt == 0 {
		sess.CreatedAt = Now()
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, admin_id, ip, user_agent, created_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		sess.TokenHash, sess.AdminID, sess.IP, sess.UserAgent, sess.CreatedAt, sess.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("store: create session: %w", err)
	}
	return nil
}

func (s *Store) GetSessionWithAdmin(ctx context.Context, tokenHash string, now int64) (Session, Admin, error) {
	var sess Session
	var admin Admin
	var totpEnabled int
	err := s.DB.QueryRowContext(ctx,
		`SELECT s.token_hash, s.admin_id, s.ip, s.user_agent, s.created_at, s.expires_at,
		        a.id, a.username, a.password_hash, a.totp_enabled, a.totp_secret_enc, a.totp_last_step, a.created_at, a.updated_at
		   FROM sessions s
		   JOIN admins a ON a.id = s.admin_id
		  WHERE s.token_hash = ? AND s.expires_at > ?`,
		tokenHash, now,
	).Scan(
		&sess.TokenHash, &sess.AdminID, &sess.IP, &sess.UserAgent, &sess.CreatedAt, &sess.ExpiresAt,
		&admin.ID, &admin.Username, &admin.PasswordHash, &totpEnabled, &admin.TOTPSecretEnc, &admin.TOTPLastStep, &admin.CreatedAt, &admin.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, Admin{}, ErrNotFound
	}
	if err != nil {
		return Session{}, Admin{}, fmt.Errorf("store: get session: %w", err)
	}
	admin.TOTPEnabled = totpEnabled != 0
	return sess, admin, nil
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash); err != nil {
		return fmt.Errorf("store: delete session: %w", err)
	}
	return nil
}

func (s *Store) DeleteSessionsByAdmin(ctx context.Context, adminID int64) error {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE admin_id = ?`, adminID); err != nil {
		return fmt.Errorf("store: delete sessions for admin %d: %w", adminID, err)
	}
	return nil
}

func (s *Store) DeleteOtherSessions(ctx context.Context, adminID int64, keepTokenHash string) error {
	if _, err := s.DB.ExecContext(ctx,
		`DELETE FROM sessions WHERE admin_id = ? AND token_hash <> ?`,
		adminID, keepTokenHash,
	); err != nil {
		return fmt.Errorf("store: delete other sessions for admin %d: %w", adminID, err)
	}
	return nil
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now)
	if err != nil {
		return 0, fmt.Errorf("store: delete expired sessions: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: delete expired sessions rows affected: %w", err)
	}
	return n, nil
}

func (s *Store) ListSessionsByAdmin(ctx context.Context, adminID int64, now int64) ([]Session, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT token_hash, admin_id, ip, user_agent, created_at, expires_at
		   FROM sessions
		  WHERE admin_id = ? AND expires_at > ?
		  ORDER BY created_at DESC`,
		adminID, now,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list sessions for admin %d: %w", adminID, err)
	}
	defer rows.Close()
	out := make([]Session, 0)
	for rows.Next() {
		var sess Session
		if err := rows.Scan(&sess.TokenHash, &sess.AdminID, &sess.IP, &sess.UserAgent, &sess.CreatedAt, &sess.ExpiresAt); err != nil {
			return nil, fmt.Errorf("store: scan session: %w", err)
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSessionByPrefix(ctx context.Context, adminID int64, prefix string) (bool, error) {
	res, err := s.DB.ExecContext(ctx,
		`DELETE FROM sessions WHERE admin_id = ? AND substr(token_hash, 1, 8) = ?`,
		adminID, prefix,
	)
	if err != nil {
		return false, fmt.Errorf("store: delete session by prefix: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: delete session by prefix rows: %w", err)
	}
	return n > 0, nil
}
