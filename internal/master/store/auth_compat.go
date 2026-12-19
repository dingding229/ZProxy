package store

import (
	"context"

	"zproxy/internal/master/mod/auth"
)

func (s *Store) AuthRepository() *auth.Repository {
	if s == nil {
		return nil
	}
	return &auth.Repository{Database: s.Database, Now: func() int64 { return Now() }, BumpAuthEpochTx: bumpAuthEpochTx, BumpAuthEpoch: s.BumpAuthEpoch, ReadAuthEpoch: s.ReadAuthEpoch, DeleteExpiredUserSessions: s.DeleteExpiredUserSessions, CreateAuditLog: s.CreateAuditLog}
}

// Deprecated: 使用 mod/auth。
type Admin = auth.Admin

// Deprecated: 使用 mod/auth。
func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	return s.AuthRepository().CountAdmins(ctx)
}

// Deprecated: 使用 mod/auth。
func (s *Store) CreateAdmin(ctx context.Context, username, passwordHash string) (Admin, error) {
	return s.AuthRepository().CreateAdmin(ctx, username, passwordHash)
}

// Deprecated: 使用 mod/auth。
func (s *Store) CreateInitialAdmin(ctx context.Context, username, passwordHash string) (Admin, error) {
	return s.AuthRepository().CreateInitialAdmin(ctx, username, passwordHash)
}

// Deprecated: 使用 mod/auth。
func (s *Store) GetFirstAdmin(ctx context.Context) (Admin, error) {
	return s.AuthRepository().GetFirstAdmin(ctx)
}

// Deprecated: 使用 mod/auth。
func (s *Store) DeleteAllAdmins(ctx context.Context) (int64, error) {
	return s.AuthRepository().DeleteAllAdmins(ctx)
}

// Deprecated: 使用 mod/auth。
func (s *Store) GetAdminByUsername(ctx context.Context, username string) (Admin, error) {
	return s.AuthRepository().GetAdminByUsername(ctx, username)
}

// Deprecated: 使用 mod/auth。
func (s *Store) GetAdminByID(ctx context.Context, id int64) (Admin, error) {
	return s.AuthRepository().GetAdminByID(ctx, id)
}

// Deprecated: 使用 mod/auth。
func (s *Store) UpdateAdminPassword(ctx context.Context, id int64, passwordHash string) error {
	return s.AuthRepository().UpdateAdminPassword(ctx, id, passwordHash)
}

// Deprecated: 使用 mod/auth。
func (s *Store) EnableAdminTOTP(ctx context.Context, adminID int64, secretEnc string, lastStep int64, codeHashes []string) error {
	return s.AuthRepository().EnableAdminTOTP(ctx, adminID, secretEnc, lastStep, codeHashes)
}

// Deprecated: 使用 mod/auth。
func (s *Store) DisableAdminTOTP(ctx context.Context, adminID int64) error {
	return s.AuthRepository().DisableAdminTOTP(ctx, adminID)
}

// Deprecated: 使用 mod/auth。
func (s *Store) ReplaceAdminRecoveryCodes(ctx context.Context, adminID int64, codeHashes []string) error {
	return s.AuthRepository().ReplaceAdminRecoveryCodes(ctx, adminID, codeHashes)
}

// Deprecated: 使用 mod/auth。
func (s *Store) CountUnusedRecoveryCodes(ctx context.Context, adminID int64) (int, error) {
	return s.AuthRepository().CountUnusedRecoveryCodes(ctx, adminID)
}

// Deprecated: 使用 mod/auth。
func (s *Store) ConsumeAdminTOTPStep(ctx context.Context, adminID int64, step int64) (bool, error) {
	return s.AuthRepository().ConsumeAdminTOTPStep(ctx, adminID, step)
}

// Deprecated: 使用 mod/auth。
func (s *Store) ConsumeAdminRecoveryCode(ctx context.Context, adminID int64, codeHash string) (bool, int, error) {
	return s.AuthRepository().ConsumeAdminRecoveryCode(ctx, adminID, codeHash)
}

// Deprecated: 使用 mod/auth。
func (s *Store) ListAdminsWithTOTP(ctx context.Context) ([]Admin, error) {
	return s.AuthRepository().ListAdminsWithTOTP(ctx)
}

// Deprecated: 使用 mod/auth。
type Session = auth.Session

// Deprecated: 使用 mod/auth。
func (s *Store) CreateSessionIfCredentialMatches(ctx context.Context, sess Session, expectedCredVersion int64, expectedTOTPEnabled bool, expectedDBInstanceID string) (bool, error) {
	return s.AuthRepository().CreateSessionIfCredentialMatches(ctx, sess, expectedCredVersion, expectedTOTPEnabled, expectedDBInstanceID)
}

// Deprecated: 使用 mod/auth。
func (s *Store) GetSessionWithAdmin(ctx context.Context, tokenHash string, now int64) (Session, Admin, error) {
	return s.AuthRepository().GetSessionWithAdmin(ctx, tokenHash, now)
}

// Deprecated: 使用 mod/auth。
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	return s.AuthRepository().DeleteSession(ctx, tokenHash)
}

// Deprecated: 使用 mod/auth。
func (s *Store) DeleteSessionsByAdmin(ctx context.Context, adminID int64) error {
	return s.AuthRepository().DeleteSessionsByAdmin(ctx, adminID)
}

// Deprecated: 使用 mod/auth。
func (s *Store) DeleteOtherSessions(ctx context.Context, adminID int64, keepTokenHash string) error {
	return s.AuthRepository().DeleteOtherSessions(ctx, adminID, keepTokenHash)
}

// Deprecated: 使用 mod/auth。
func (s *Store) DeleteExpiredSessions(ctx context.Context, now int64) (int64, error) {
	return s.AuthRepository().DeleteExpiredSessions(ctx, now)
}

// Deprecated: 使用 mod/auth。
func (s *Store) ListSessionsByAdmin(ctx context.Context, adminID int64, now int64) ([]Session, error) {
	return s.AuthRepository().ListSessionsByAdmin(ctx, adminID, now)
}

// Deprecated: 使用 mod/auth。
func (s *Store) DeleteSessionByPrefix(ctx context.Context, adminID int64, prefix string) (bool, error) {
	return s.AuthRepository().DeleteSessionByPrefix(ctx, adminID, prefix)
}
