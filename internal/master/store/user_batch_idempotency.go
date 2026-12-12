package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const (
	BatchReqStatusInProgress = "in_progress"
	BatchReqStatusCompleted  = "completed"
	BatchReqStatusUnknown    = "unknown"
)

// ErrBatchIdempotencyCapacity 表示未过期的幂等记录数已达上限，无法为新批量请求保证幂等性。
var ErrBatchIdempotencyCapacity = errors.New("store: batch idempotency capacity exceeded")

// UserBatchRequest 表示持久化的用户批量操作幂等记录。
type UserBatchRequest struct {
	RequestID    string
	Fingerprint  string
	Status       string
	ResponseJSON string
	CreatedAt    int64
	UpdatedAt    int64
	ExpiresAt    int64
}

// GetUserBatchRequest 查询指定 request_id 的有效幂等记录（已过期且非 in_progress 的视为不存在）。
func (s *Store) GetUserBatchRequest(ctx context.Context, requestID string, nowUnix int64) (*UserBatchRequest, error) {
	var rec UserBatchRequest
	err := s.DB.QueryRowContext(ctx, `
		SELECT request_id, fingerprint, status, response_json, created_at, updated_at, expires_at
		FROM user_batch_requests
		WHERE request_id = ?`, requestID,
	).Scan(&rec.RequestID, &rec.Fingerprint, &rec.Status, &rec.ResponseJSON, &rec.CreatedAt, &rec.UpdatedAt, &rec.ExpiresAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: get user_batch_request %q: %w", requestID, err)
	}
	if rec.Status != BatchReqStatusInProgress && rec.ExpiresAt <= nowUnix {
		return nil, nil
	}
	return &rec, nil
}

// ClaimUserBatchRequest 在单事务内按顺序执行：
// 1. 先查现有 request_id（若未过期或仍为 in_progress，直接返回已有记录，绝不淘汰或覆盖）；
// 2. 清理已过期的非 in_progress 记录；
// 3. 若当前记录数已达 maxCap，返回 ErrBatchIdempotencyCapacity 拒收新任务（绝不淘汰未过期记录）；
// 4. 写入 in_progress 记录并提交。
func (s *Store) ClaimUserBatchRequest(ctx context.Context, requestID, fingerprint string, nowUnix, ttlSec int64, maxCap int) (*UserBatchRequest, bool, error) {
	if ttlSec <= 0 {
		ttlSec = 600
	}
	if maxCap <= 0 {
		maxCap = 1000
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, fmt.Errorf("store: begin claim user_batch_request: %w", err)
	}
	defer tx.Rollback()

	var rec UserBatchRequest
	err = tx.QueryRowContext(ctx, `
		SELECT request_id, fingerprint, status, response_json, created_at, updated_at, expires_at
		FROM user_batch_requests
		WHERE request_id = ?`, requestID,
	).Scan(&rec.RequestID, &rec.Fingerprint, &rec.Status, &rec.ResponseJSON, &rec.CreatedAt, &rec.UpdatedAt, &rec.ExpiresAt)
	if err == nil {
		if rec.Status == BatchReqStatusInProgress || rec.ExpiresAt > nowUnix {
			return &rec, false, nil
		}
		// 已过期，先删除旧行再按新请求占位
		if _, derr := tx.ExecContext(ctx, `DELETE FROM user_batch_requests WHERE request_id = ?`, requestID); derr != nil {
			return nil, false, fmt.Errorf("store: delete expired user_batch_request %q: %w", requestID, derr)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, fmt.Errorf("store: lookup user_batch_request %q: %w", requestID, err)
	}

	if _, err := tx.ExecContext(ctx, `
		DELETE FROM user_batch_requests
		WHERE status != ? AND expires_at <= ?`,
		BatchReqStatusInProgress, nowUnix,
	); err != nil {
		return nil, false, fmt.Errorf("store: prune expired user_batch_requests: %w", err)
	}

	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_batch_requests`).Scan(&count); err != nil {
		return nil, false, fmt.Errorf("store: count user_batch_requests: %w", err)
	}
	if count >= maxCap {
		return nil, false, ErrBatchIdempotencyCapacity
	}

	expiresAt := nowUnix + ttlSec
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_batch_requests (request_id, fingerprint, status, response_json, created_at, updated_at, expires_at)
		VALUES (?, ?, ?, '', ?, ?, ?)`,
		requestID, fingerprint, BatchReqStatusInProgress, nowUnix, nowUnix, expiresAt,
	); err != nil {
		return nil, false, fmt.Errorf("store: insert user_batch_request %q: %w", requestID, err)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, fmt.Errorf("store: commit claim user_batch_request %q: %w", requestID, err)
	}
	return nil, true, nil
}

// CompleteUserBatchRequest 将指定批量请求标记为已完成并持久化响应 JSON。
func (s *Store) CompleteUserBatchRequest(ctx context.Context, requestID, responseJSON string, nowUnix, ttlSec int64) error {
	if ttlSec <= 0 {
		ttlSec = 600
	}
	_, err := s.DB.ExecContext(ctx, `
		UPDATE user_batch_requests
		SET status = ?, response_json = ?, updated_at = ?, expires_at = ?
		WHERE request_id = ?`,
		BatchReqStatusCompleted, responseJSON, nowUnix, nowUnix+ttlSec, requestID,
	)
	if err != nil {
		return fmt.Errorf("store: complete user_batch_request %q: %w", requestID, err)
	}
	return nil
}

// MarkUserBatchRequestUnknown 将中途异常中止的批量请求标记为结果未知。
func (s *Store) MarkUserBatchRequestUnknown(ctx context.Context, requestID string, nowUnix, ttlSec int64) error {
	if ttlSec <= 0 {
		ttlSec = 600
	}
	_, err := s.DB.ExecContext(ctx, `
		UPDATE user_batch_requests
		SET status = ?, updated_at = ?, expires_at = ?
		WHERE request_id = ?`,
		BatchReqStatusUnknown, nowUnix, nowUnix+ttlSec, requestID,
	)
	if err != nil {
		return fmt.Errorf("store: mark unknown user_batch_request %q: %w", requestID, err)
	}
	return nil
}

// MarkStaleInProgressBatchRequestsUnknown 在主控启动时将上次进程异常退出遗留的 in_progress 记录转为 unknown。
func (s *Store) MarkStaleInProgressBatchRequestsUnknown(ctx context.Context, nowUnix, ttlSec int64) (int64, error) {
	if ttlSec <= 0 {
		ttlSec = 600
	}
	res, err := s.DB.ExecContext(ctx, `
		UPDATE user_batch_requests
		SET status = ?, updated_at = ?, expires_at = ?
		WHERE status = ?`,
		BatchReqStatusUnknown, nowUnix, nowUnix+ttlSec, BatchReqStatusInProgress,
	)
	if err != nil {
		return 0, fmt.Errorf("store: mark stale user_batch_requests unknown: %w", err)
	}
	return res.RowsAffected()
}

// CleanupExpiredUserBatchRequests 清理已过期的非 in_progress 批量幂等记录。
func (s *Store) CleanupExpiredUserBatchRequests(ctx context.Context, nowUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `
		DELETE FROM user_batch_requests
		WHERE status != ? AND expires_at <= ?`,
		BatchReqStatusInProgress, nowUnix,
	)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup expired user_batch_requests: %w", err)
	}
	return res.RowsAffected()
}

// ClearUserBatchRequests 清空全部持久化批量幂等记录（数据库恢复后调用，避免旧库/快照中的历史幂等记录阻断新操作）。
func (s *Store) ClearUserBatchRequests(ctx context.Context) error {
	if s == nil || s.DB == nil {
		return nil
	}
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM user_batch_requests`); err != nil {
		return fmt.Errorf("store: clear user_batch_requests: %w", err)
	}
	return nil
}
