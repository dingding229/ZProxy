package store

import (
	"context"
	"database/sql"

	"zproxy/internal/master/mod/users"
)

func (s *Store) UsersRepository() *users.Repository {
	if s == nil {
		return nil
	}
	return &users.Repository{Database: s.Database, Now: func() int64 { return Now() }, TxHooks: userTxHooks(), InvalidateOnlineIPLimitsCache: s.InvalidateOnlineIPLimitsCache, ValidExtSourcesAllowed: ValidExtSourcesAllowed, ValidExtMergePosition: ValidExtMergePosition}
}

func userTxHooks() users.TxHooks {
	return users.TxHooks{
		BumpNodes: func(ctx context.Context, tx *sql.Tx, ids []int64, now int64) ([]int64, error) {
			return bumpNodesRevisionTx(ctx, tx, ids, now)
		},
		BumpRelays: bumpRangeRelayNodesForInboundsTx,
		AuthorizedUsers: func(ctx context.Context, tx *sql.Tx, id int64) ([]int64, error) {
			return listAuthorizedUserIDsForInboundTx(ctx, tx, id)
		},
		AuthorizedSQL: sqlUserAuthorizedForInbound, ScopeSQL: sqlUserAnyScopeForInbound,
		ClearAccessRules: func(ctx context.Context, tx *sql.Tx, id int64) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM access_rules WHERE scope_type = 'user' AND scope_id = ?`, id)
			return err
		},
		ClearSubFetchIPs: func(ctx context.Context, tx *sql.Tx, userID int64) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM sub_fetch_ips WHERE user_id = ?`, userID)
			return err
		},
	}
}

func syncInboundUserPortsTx(ctx context.Context, tx *sql.Tx, id int64) error {
	return users.SyncInboundUserPortsTx(ctx, tx, userTxHooks(), id)
}

func syncInboundUserPortsWithDiffTx(ctx context.Context, tx *sql.Tx, id int64) (bool, error) {
	return users.SyncInboundUserPortsWithDiffTx(ctx, tx, userTxHooks(), id)
}

func syncAllRangeInboundsTx(ctx context.Context, tx *sql.Tx) error {
	return users.SyncAllRangeInboundsTx(ctx, tx, userTxHooks(), func() int64 { return Now() })
}

func (s *Store) affectedNodeIDsForUserTx(ctx context.Context, tx *sql.Tx, userID int64) ([]int64, error) {
	return s.UsersRepository().AffectedNodeIDsForUserTx(ctx, tx, userID)
}

const userColumns = users.UserColumns

func scanUser(scan func(...any) error) (User, error) { return users.ScanUser(scan) }

// Deprecated: 使用 mod/users。
type InboundSocksAccount = users.InboundSocksAccount

// Deprecated: 使用 mod/users。
type UserIDName = users.UserIDName

// Deprecated: 使用 mod/users。
var (
	ErrSocksUserConflict = users.ErrSocksUserConflict
)

// Deprecated: 使用 mod/users。
func (s *Store) CreateUser(ctx context.Context, u User) (User, error) {
	return s.UsersRepository().CreateUser(ctx, u)
}

// Deprecated: 使用 mod/users。
func (s *Store) GetUser(ctx context.Context, id int64) (User, error) {
	return s.UsersRepository().GetUser(ctx, id)
}

// Deprecated: 使用 mod/users。
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	return s.UsersRepository().ListUsers(ctx)
}

// Deprecated: 使用 mod/users。
func (s *Store) UpdateUserWithSubEntries(ctx context.Context, id int64, name, note string, enabled bool, subEntries string) (User, error) {
	return s.UsersRepository().UpdateUserWithSubEntries(ctx, id, name, note, enabled, subEntries)
}

// Deprecated: 使用 mod/users。
func (s *Store) UpdateUserWithPortalPassword(ctx context.Context, id int64, name, note string, enabled bool, subEntries string, hash *string) (User, error) {
	return s.UsersRepository().UpdateUserWithPortalPassword(ctx, id, name, note, enabled, subEntries, hash)
}

// Deprecated: 使用 mod/users。
func (s *Store) UpdateUserCredentials(ctx context.Context, id int64, u User) (User, error) {
	return s.UsersRepository().UpdateUserCredentials(ctx, id, u)
}

// Deprecated: 使用 mod/users。
func (s *Store) UpdateUserSocksCredentials(ctx context.Context, id int64, username, password *string) (updated User, changed bool, affectedNodes []int64, err error) {
	return s.UsersRepository().UpdateUserSocksCredentials(ctx, id, username, password)
}

// Deprecated: 使用 mod/users。
func (s *Store) ListInboundSocksAccounts(ctx context.Context, inboundID int64) ([]InboundSocksAccount, error) {
	return s.UsersRepository().ListInboundSocksAccounts(ctx, inboundID)
}

// Deprecated: 使用 mod/users。
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	return s.UsersRepository().DeleteUser(ctx, id)
}

// Deprecated: 使用 mod/users。
func (s *Store) AffectedNodeIDsForUser(ctx context.Context, userID int64) ([]int64, error) {
	return s.UsersRepository().AffectedNodeIDsForUser(ctx, userID)
}

// Deprecated: 使用 mod/users。
func (s *Store) TouchUsersLastActive(ctx context.Context, userIDs []int64, activeAt int64) error {
	return s.UsersRepository().TouchUsersLastActive(ctx, userIDs, activeAt)
}

// Deprecated: 使用 mod/users。
func (s *Store) ListUserIDNames(ctx context.Context) ([]UserIDName, error) {
	return s.UsersRepository().ListUserIDNames(ctx)
}

// Deprecated: 使用 mod/users。
func (s *Store) UpdateUserOnlineIPLimit(ctx context.Context, userID int64, maxOnlineIPs *int, action string) error {
	return s.UsersRepository().UpdateUserOnlineIPLimit(ctx, userID, maxOnlineIPs, action)
}

// Deprecated: 使用 mod/users。
func (s *Store) UpdateUserExtSourcesAllowed(ctx context.Context, userID int64, allowed string) (User, error) {
	return s.UsersRepository().UpdateUserExtSourcesAllowed(ctx, userID, allowed)
}

// Deprecated: 使用 mod/users。
func (s *Store) UpdateUserExtMergeSettings(ctx context.Context, userID int64, mergeEnabled *bool, mergePosition *string) (User, error) {
	return s.UsersRepository().UpdateUserExtMergeSettings(ctx, userID, mergeEnabled, mergePosition)
}

// Deprecated: 使用 mod/users。
func (s *Store) ResetUserSubToken(ctx context.Context, userID int64, newToken string) (User, error) {
	return s.UsersRepository().ResetUserSubToken(ctx, userID, newToken)
}

// Deprecated: 使用 mod/users。
type UserSession = users.UserSession

// Deprecated: 使用 mod/users。
func (s *Store) GetUserByName(ctx context.Context, name string) (User, error) {
	return s.UsersRepository().GetUserByName(ctx, name)
}

// Deprecated: 使用 mod/users。
func (s *Store) UpdateUserPortalConfig(ctx context.Context, userID int64, loginEnabled *bool, passwordHash *string, resetTOTP bool) (User, error) {
	return s.UsersRepository().UpdateUserPortalConfig(ctx, userID, loginEnabled, passwordHash, resetTOTP)
}

// Deprecated: 使用 mod/users。
func (s *Store) SetUserPasswordHash(ctx context.Context, userID int64, passwordHash, keepTokenHash string) error {
	return s.UsersRepository().SetUserPasswordHash(ctx, userID, passwordHash, keepTokenHash)
}

// Deprecated: 使用 mod/users。
func (s *Store) CreateUserSessionIfCredentialMatches(ctx context.Context, sess UserSession, expectedCredVersion int64, expectedTOTPEnabled bool, expectedDBInstanceID string) (UserSession, bool, error) {
	return s.UsersRepository().CreateUserSessionIfCredentialMatches(ctx, sess, expectedCredVersion, expectedTOTPEnabled, expectedDBInstanceID)
}

// Deprecated: 使用 mod/users。
func (s *Store) GetUserSessionByHash(ctx context.Context, tokenHash string) (UserSession, error) {
	return s.UsersRepository().GetUserSessionByHash(ctx, tokenHash)
}

// Deprecated: 使用 mod/users。
func (s *Store) TouchUserSessionForInstance(ctx context.Context, expectedDBInstanceID string, id, lastSeenAt int64) error {
	return s.UsersRepository().TouchUserSessionForInstance(ctx, expectedDBInstanceID, id, lastSeenAt)
}

// Deprecated: 使用 mod/users。
func (s *Store) ListUserSessions(ctx context.Context, userID int64) ([]UserSession, error) {
	return s.UsersRepository().ListUserSessions(ctx, userID)
}

// Deprecated: 使用 mod/users。
func (s *Store) DeleteUserSession(ctx context.Context, userID, sessionID int64) error {
	return s.UsersRepository().DeleteUserSession(ctx, userID, sessionID)
}

// Deprecated: 使用 mod/users。
func (s *Store) DeleteUserSessionByHash(ctx context.Context, tokenHash string) error {
	return s.UsersRepository().DeleteUserSessionByHash(ctx, tokenHash)
}

// Deprecated: 使用 mod/users。
func (s *Store) DeleteUserSessionByHashForInstance(ctx context.Context, expectedDBInstanceID, tokenHash string) error {
	return s.UsersRepository().DeleteUserSessionByHashForInstance(ctx, expectedDBInstanceID, tokenHash)
}

// Deprecated: 使用 mod/users。
func (s *Store) DeleteOtherUserSessions(ctx context.Context, userID int64, keepTokenHash string) (int64, error) {
	return s.UsersRepository().DeleteOtherUserSessions(ctx, userID, keepTokenHash)
}

// Deprecated: 使用 mod/users。
func (s *Store) DeleteExpiredUserSessions(ctx context.Context, now int64) error {
	return s.UsersRepository().DeleteExpiredUserSessions(ctx, now)
}

// Deprecated: 使用 mod/users。
func (s *Store) EnableUserTOTPWithStep(ctx context.Context, userID int64, secretEnc string, recoveryHashes []string, lastStep int64) error {
	return s.UsersRepository().EnableUserTOTPWithStep(ctx, userID, secretEnc, recoveryHashes, lastStep)
}

// Deprecated: 使用 mod/users。
func (s *Store) DisableUserTOTP(ctx context.Context, userID int64) error {
	return s.UsersRepository().DisableUserTOTP(ctx, userID)
}

// Deprecated: 使用 mod/users。
func (s *Store) ConsumeUserRecoveryCode(ctx context.Context, userID int64, codeHash string) (bool, int, error) {
	return s.UsersRepository().ConsumeUserRecoveryCode(ctx, userID, codeHash)
}

// Deprecated: 使用 mod/users。
func (s *Store) ConsumeUserTOTPStep(ctx context.Context, userID, step int64) (bool, error) {
	return s.UsersRepository().ConsumeUserTOTPStep(ctx, userID, step)
}

// Deprecated: 使用 mod/users。
type UserPort = users.UserPort

// Deprecated: 使用 mod/users。
type UserPortReconcileResult = users.UserPortReconcileResult

// Deprecated: 使用 mod/users。
func InboundPortRange(protocol, settingsJSON string) (start, end int, ok bool) {
	return users.InboundPortRange(protocol, settingsJSON)
}

// Deprecated: 使用 mod/users。
func (s *Store) ListUserPortsByInbound(ctx context.Context, inboundID int64) ([]UserPort, error) {
	return s.UsersRepository().ListUserPortsByInbound(ctx, inboundID)
}

// Deprecated: 使用 mod/users。
func (s *Store) ListUserPortsByNode(ctx context.Context, nodeID int64) (map[int64]map[int64]int, error) {
	return s.UsersRepository().ListUserPortsByNode(ctx, nodeID)
}

// Deprecated: 使用 mod/users。
func (s *Store) ReconcileAllRangeInboundUserPorts(ctx context.Context) (UserPortReconcileResult, error) {
	return s.UsersRepository().ReconcileAllRangeInboundUserPorts(ctx)
}

// Deprecated: 使用 mod/users。
type UserBatchRequest = users.UserBatchRequest

// Deprecated: 使用 mod/users。
const (
	BatchReqStatusInProgress = users.BatchReqStatusInProgress
	BatchReqStatusCompleted  = users.BatchReqStatusCompleted
	BatchReqStatusUnknown    = users.BatchReqStatusUnknown
)

// Deprecated: 使用 mod/users。
var (
	ErrBatchIdempotencyCapacity = users.ErrBatchIdempotencyCapacity
)

// Deprecated: 使用 mod/users。
func (s *Store) GetUserBatchRequest(ctx context.Context, requestID string, nowUnix int64) (*UserBatchRequest, error) {
	return s.UsersRepository().GetUserBatchRequest(ctx, requestID, nowUnix)
}

// Deprecated: 使用 mod/users。
func (s *Store) ClaimUserBatchRequest(ctx context.Context, requestID, fingerprint string, nowUnix, ttlSec int64, maxCap int) (*UserBatchRequest, bool, error) {
	return s.UsersRepository().ClaimUserBatchRequest(ctx, requestID, fingerprint, nowUnix, ttlSec, maxCap)
}

// Deprecated: 使用 mod/users。
func (s *Store) CompleteUserBatchRequest(ctx context.Context, requestID, responseJSON string, nowUnix, ttlSec int64) error {
	return s.UsersRepository().CompleteUserBatchRequest(ctx, requestID, responseJSON, nowUnix, ttlSec)
}

// Deprecated: 使用 mod/users。
func (s *Store) MarkUserBatchRequestUnknown(ctx context.Context, requestID string, nowUnix, ttlSec int64) error {
	return s.UsersRepository().MarkUserBatchRequestUnknown(ctx, requestID, nowUnix, ttlSec)
}

// Deprecated: 使用 mod/users。
func (s *Store) MarkStaleInProgressBatchRequestsUnknown(ctx context.Context, nowUnix, ttlSec int64) (int64, error) {
	return s.UsersRepository().MarkStaleInProgressBatchRequestsUnknown(ctx, nowUnix, ttlSec)
}

// Deprecated: 使用 mod/users。
func (s *Store) CleanupExpiredUserBatchRequests(ctx context.Context, nowUnix int64) (int64, error) {
	return s.UsersRepository().CleanupExpiredUserBatchRequests(ctx, nowUnix)
}

// Deprecated: 使用 mod/users。
func (s *Store) ClearUserBatchRequests(ctx context.Context) error {
	return s.UsersRepository().ClearUserBatchRequests(ctx)
}
