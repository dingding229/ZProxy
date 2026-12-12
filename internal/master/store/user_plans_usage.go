package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"zproxy/internal/wire"
)

type UpdateUserPlanRequest struct {
	ID         int64
	QuotaBytes *int64
	PeriodKind *string
	PeriodDays *int
	ResetDay   *int
	CountMode  *string
	Multiplier *float64
	RateMbps   *float64
	MaxConns   *int
	ExpiresAt  *int64
	Priority   *int
	Note       *string
}

func (s *Store) UpdateUserPlan(ctx context.Context, req UpdateUserPlanRequest, nowUnix int64, loc *time.Location) (UserPlan, []int64, error) {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin update user_plan %d: %w", req.ID, err)
	}
	defer tx.Rollback()

	cur, err := scanUserPlan(tx.QueryRowContext(ctx, `
		SELECT `+userPlanSelectCols+`
		FROM user_plans up
		JOIN plans p ON p.id = up.plan_id
		WHERE up.id = ?`, req.ID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserPlan{}, nil, ErrNotFound
		}
		return UserPlan{}, nil, fmt.Errorf("store: read user_plan %d for update: %w", req.ID, err)
	}

	setClauses := make([]string, 0, 13)
	args := make([]any, 0, 14)

	if req.QuotaBytes != nil {
		cur.QuotaBytes = *req.QuotaBytes
		setClauses = append(setClauses, "quota_bytes = ?")
		args = append(args, cur.QuotaBytes)
	}
	if req.PeriodKind != nil {
		cur.PeriodKind = *req.PeriodKind
		setClauses = append(setClauses, "period_kind = ?")
		args = append(args, cur.PeriodKind)
	}
	if req.PeriodDays != nil {
		cur.PeriodDays = *req.PeriodDays
		setClauses = append(setClauses, "period_days = ?")
		args = append(args, cur.PeriodDays)
	}
	if req.ResetDay != nil {
		cur.ResetDay = *req.ResetDay
		setClauses = append(setClauses, "reset_day = ?")
		args = append(args, cur.ResetDay)
	}
	if req.CountMode != nil {
		cur.CountMode = *req.CountMode
		setClauses = append(setClauses, "count_mode = ?")
		args = append(args, cur.CountMode)
	}
	if req.Multiplier != nil {
		cur.Multiplier = *req.Multiplier
		setClauses = append(setClauses, "multiplier = ?")
		args = append(args, cur.Multiplier)
	}
	if req.RateMbps != nil {
		cur.RateMbps = *req.RateMbps
		setClauses = append(setClauses, "rate_mbps = ?")
		args = append(args, cur.RateMbps)
	}
	if req.MaxConns != nil {
		cur.MaxConns = *req.MaxConns
		setClauses = append(setClauses, "max_conns = ?")
		args = append(args, cur.MaxConns)
	}
	if req.ExpiresAt != nil {
		if *req.ExpiresAt != cur.ExpiresAt {
			cur.WarnedExpiring = false
			setClauses = append(setClauses, "warned_expiring = 0")
		}
		cur.ExpiresAt = *req.ExpiresAt
		setClauses = append(setClauses, "expires_at = ?")
		args = append(args, cur.ExpiresAt)
	}
	if req.Priority != nil {
		cur.Priority = *req.Priority
		setClauses = append(setClauses, "priority = ?")
		args = append(args, cur.Priority)
	}
	if req.Note != nil {
		cur.Note = *req.Note
		setClauses = append(setClauses, "note = ?")
		args = append(args, cur.Note)
	}

	if err := ValidateUserPlanFields(cur); err != nil {
		return UserPlan{}, nil, err
	}

	setClauses = append(setClauses, "updated_at = ?")
	args = append(args, now, cur.ID)
	cur.UpdatedAt = now

	res, err := tx.ExecContext(ctx, `UPDATE user_plans SET `+strings.Join(setClauses, ", ")+` WHERE id = ?`, args...)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: update user_plan %d: %w", cur.ID, err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return UserPlan{}, nil, ErrNotFound
	}
	if err := recordUserPlanTermsHistoryTx(
		ctx, tx, cur.ID, cur.PlanID, now,
		cur.Priority, cur.CountMode, cur.Multiplier, cur.PeriodKind, cur.PeriodDays, cur.ResetDay, cur.Status,
	); err != nil {
		return UserPlan{}, nil, err
	}
	nodes, err := s.planNodeIDsTx(ctx, tx, cur.PlanID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, nodes, now); err != nil {
		return UserPlan{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit update user_plan %d: %w", cur.ID, err)
	}
	s.InvalidateOnlineIPLimitsCache()

	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	updated, err := s.GetUserPlan(readCtx, cur.ID, nowUnix, loc)
	if err != nil {
		slog.Default().Warn("store: post-commit readback failed after update user_plan", "user_plan_id", cur.ID, "err", err)
		return cur, nodes, nil
	}
	return updated, nodes, nil
}

func (s *Store) DeleteUserPlan(ctx context.Context, id int64) (UserPlan, []int64, error) {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin delete user_plan %d: %w", id, err)
	}
	defer tx.Rollback()

	cur, err := scanUserPlan(tx.QueryRowContext(ctx, `
		SELECT `+userPlanSelectCols+`
		FROM user_plans up
		JOIN plans p ON p.id = up.plan_id
		WHERE up.id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserPlan{}, nil, ErrNotFound
		}
		return UserPlan{}, nil, fmt.Errorf("store: read user_plan %d for delete: %w", id, err)
	}
	planNodes, err := s.planNodeIDsTx(ctx, tx, cur.PlanID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	userNodes, err := s.affectedNodeIDsForUserTx(ctx, tx, cur.UserID)
	if err != nil {
		return UserPlan{}, nil, err
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM user_plans WHERE id = ?`, id)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: delete user_plan %d: %w", id, err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return UserPlan{}, nil, ErrNotFound
	}
	affected := mergeNodeIDs(planNodes, userNodes)
	if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
		return UserPlan{}, nil, err
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, affected, now); err != nil {
		return UserPlan{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit delete user_plan %d: %w", id, err)
	}
	s.InvalidateOnlineIPLimitsCache()
	return cur, affected, nil
}

// RenewUserPlan 续期用户套餐。days > 0 按 days 延长；days == 0 按模板 duration_days 延长（若模板为 0 则设为永久）。

const (
	// MaxPlanTrafficBytes 是单套餐额度与追加流量的安全上限（1 EiB），防止 int64 累加溢出。
	MaxPlanTrafficBytes int64 = 1 << 60
)

// MaxPlanExpiryUnix 是套餐到期时间的绝对上限（2100-12-31 23:59:59 UTC）。
var MaxPlanExpiryUnix = time.Date(2100, 12, 31, 23, 59, 59, 0, time.UTC).Unix()

// ErrLimitExceeded 表示数值参数或累加结果超出允许上限。
var ErrLimitExceeded = errors.New("store: numeric limit exceeded")

func (s *Store) RenewUserPlan(ctx context.Context, id int64, days int, nowUnix int64, loc *time.Location) (UserPlan, []int64, error) {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin renew user_plan %d: %w", id, err)
	}
	defer tx.Rollback()

	cur, err := scanUserPlan(tx.QueryRowContext(ctx, `
		SELECT `+userPlanSelectCols+`
		FROM user_plans up
		JOIN plans p ON p.id = up.plan_id
		WHERE up.id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserPlan{}, nil, ErrNotFound
		}
		return UserPlan{}, nil, fmt.Errorf("store: read user_plan %d for renew: %w", id, err)
	}
	if days == 0 {
		var durDays int
		if err := tx.QueryRowContext(ctx, `SELECT duration_days FROM plans WHERE id = ?`, cur.PlanID).Scan(&durDays); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return UserPlan{}, nil, ErrNotFound
			}
			return UserPlan{}, nil, fmt.Errorf("store: read plan %d duration_days: %w", cur.PlanID, err)
		}
		days = durDays
	}

	var newExpires int64
	if days > 0 {
		base := nowUnix
		if cur.ExpiresAt > base {
			base = cur.ExpiresAt
		}
		var calcErr error
		newExpires, calcErr = CalcExpiryFromBase(base, days)
		if calcErr != nil {
			return UserPlan{}, nil, calcErr
		}
	} else {
		newExpires = 0 // 永久
	}

	newStatus := cur.Status
	if cur.Status == PlanStatusExpired {
		newStatus = PlanStatusActive
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE user_plans
		SET expires_at = ?, status = ?, warned_expiring = 0, updated_at = ?
		WHERE id = ?`,
		newExpires, newStatus, now, id,
	)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: renew user_plan %d: %w", id, err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return UserPlan{}, nil, ErrNotFound
	}
	nodes, err := s.planNodeIDsTx(ctx, tx, cur.PlanID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	if cur.Status != newStatus {
		if err := recordUserPlanTermsHistoryTx(
			ctx, tx, cur.ID, cur.PlanID, now,
			cur.Priority, cur.CountMode, cur.Multiplier, cur.PeriodKind, cur.PeriodDays, cur.ResetDay, newStatus,
		); err != nil {
			return UserPlan{}, nil, err
		}
		if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
			return UserPlan{}, nil, err
		}
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, nodes, now); err != nil {
		return UserPlan{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit renew user_plan %d: %w", id, err)
	}
	s.InvalidateOnlineIPLimitsCache()

	cur.ExpiresAt = newExpires
	cur.Status = newStatus
	cur.WarnedExpiring = false
	cur.UpdatedAt = now
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	updated, err := s.GetUserPlan(readCtx, id, nowUnix, loc)
	if err != nil {
		slog.Default().Warn("store: post-commit readback failed after renew user_plan", "user_plan_id", id, "err", err)
		return cur, nodes, nil
	}
	return updated, nodes, nil
}

// AddUserPlanTraffic 在当前周期累加临时附加额度 extra_bytes（单事务重读实例、校验上限、更新用量并递增节点 revision）。
func (s *Store) AddUserPlanTraffic(ctx context.Context, id int64, extraBytes int64, nowUnix int64, loc *time.Location) (UserPlan, []int64, error) {
	if extraBytes <= 0 || extraBytes > MaxPlanTrafficBytes {
		return UserPlan{}, nil, fmt.Errorf("%w: extra_bytes out of range", ErrLimitExceeded)
	}
	now := Now()

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin add traffic user_plan %d: %w", id, err)
	}
	defer tx.Rollback()

	cur, err := scanUserPlan(tx.QueryRowContext(ctx, `
		SELECT `+userPlanSelectCols+`
		FROM user_plans up
		JOIN plans p ON p.id = up.plan_id
		WHERE up.id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserPlan{}, nil, ErrNotFound
		}
		return UserPlan{}, nil, fmt.Errorf("store: read user_plan %d for add traffic: %w", id, err)
	}
	ps, pe := CalcPeriodWindow(cur, nowUnix, loc)

	var curExtra int64
	if err := tx.QueryRowContext(ctx,
		`SELECT extra_bytes FROM user_plan_usage WHERE user_plan_id = ? AND period_start = ?`,
		id, ps,
	).Scan(&curExtra); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return UserPlan{}, nil, fmt.Errorf("store: read extra_bytes user_plan %d: %w", id, err)
	}
	if curExtra > MaxPlanTrafficBytes-extraBytes {
		return UserPlan{}, nil, fmt.Errorf("%w: total extra_bytes exceeds limit", ErrLimitExceeded)
	}
	nextExtra := curExtra + extraBytes
	if cur.QuotaBytes > MaxPlanTrafficBytes-nextExtra {
		return UserPlan{}, nil, fmt.Errorf("%w: total effective quota exceeds limit", ErrLimitExceeded)
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
		VALUES (?, ?, ?, 0, ?, ?)
		ON CONFLICT(user_plan_id, period_start) DO UPDATE SET
		  period_end = excluded.period_end,
		  extra_bytes = extra_bytes + excluded.extra_bytes,
		  updated_at = excluded.updated_at`,
		id, ps, pe, extraBytes, now,
	); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: add traffic user_plan %d: %w", id, err)
	}
	// 加流量后清零 80%/100% 告警标记以便新额度重新告警
	res, err := tx.ExecContext(ctx, `UPDATE user_plans SET warned_80 = 0, warned_100 = 0, updated_at = ? WHERE id = ?`, now, id)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: reset warn flags user_plan %d: %w", id, err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return UserPlan{}, nil, ErrNotFound
	}
	nodes, err := s.planNodeIDsTx(ctx, tx, cur.PlanID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, nodes, now); err != nil {
		return UserPlan{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit add traffic user_plan %d: %w", id, err)
	}

	cur.PeriodStart = ps
	cur.PeriodEnd = pe
	cur.ExtraBytes = nextExtra
	cur.Warned80 = false
	cur.Warned100 = false
	cur.UpdatedAt = now
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	updated, err := s.GetUserPlan(readCtx, id, nowUnix, loc)
	if err != nil {
		slog.Default().Warn("store: post-commit readback failed after add traffic", "user_plan_id", id, "err", err)
		return cur, nodes, nil
	}
	return updated, nodes, nil
}

// ResetUserPlanUsage 重置当前周期已用流量并清除告警标记（单事务重读实例并递增节点 revision）。
func (s *Store) ResetUserPlanUsage(ctx context.Context, id int64, nowUnix int64, loc *time.Location) (UserPlan, []int64, error) {
	now := Now()

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin reset usage user_plan %d: %w", id, err)
	}
	defer tx.Rollback()

	cur, err := scanUserPlan(tx.QueryRowContext(ctx, `
		SELECT `+userPlanSelectCols+`
		FROM user_plans up
		JOIN plans p ON p.id = up.plan_id
		WHERE up.id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserPlan{}, nil, ErrNotFound
		}
		return UserPlan{}, nil, fmt.Errorf("store: read user_plan %d for reset usage: %w", id, err)
	}
	ps, pe, err := resetUserPlanUsageTx(ctx, tx, id, cur, nowUnix, now, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	nodes, err := s.planNodeIDsTx(ctx, tx, cur.PlanID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, nodes, now); err != nil {
		return UserPlan{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit reset usage user_plan %d: %w", id, err)
	}

	cur.PeriodStart = ps
	cur.PeriodEnd = pe
	cur.UsedBytes = 0
	cur.Warned80 = false
	cur.Warned100 = false
	cur.UpdatedAt = now
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	updated, err := s.GetUserPlan(readCtx, id, nowUnix, loc)
	if err != nil {
		slog.Default().Warn("store: post-commit readback failed after reset usage", "user_plan_id", id, "err", err)
		return cur, nodes, nil
	}
	return updated, nodes, nil
}

// SetUserPlanDisabled 在单写事务内手动停用或重新启用用户套餐，校验 RowsAffected 并递增受影响节点 revision（B-M12）。
func (s *Store) SetUserPlanDisabled(ctx context.Context, id int64, disabled bool, nowUnix int64, loc *time.Location) (UserPlan, string, []int64, error) {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, "", nil, fmt.Errorf("store: begin set user_plan %d disabled=%v: %w", id, disabled, err)
	}
	defer tx.Rollback()

	cur, err := scanUserPlan(tx.QueryRowContext(ctx, `
		SELECT `+userPlanSelectCols+`
		FROM user_plans up
		JOIN plans p ON p.id = up.plan_id
		WHERE up.id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserPlan{}, "", nil, ErrNotFound
		}
		return UserPlan{}, "", nil, fmt.Errorf("store: read user_plan %d for disable: %w", id, err)
	}
	oldStatus := cur.Status
	newStatus := PlanStatusActive
	var deactivatedAt int64
	if disabled {
		newStatus = PlanStatusDisabled
		deactivatedAt = nowUnix
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE user_plans SET status = ?, deactivated_at = ?, updated_at = ? WHERE id = ?`,
		newStatus, deactivatedAt, now, id,
	)
	if err != nil {
		return UserPlan{}, "", nil, fmt.Errorf("store: set user_plan %d disabled=%v: %w", id, disabled, err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return UserPlan{}, "", nil, ErrNotFound
	}
	nodes, err := s.planNodeIDsTx(ctx, tx, cur.PlanID)
	if err != nil {
		return UserPlan{}, "", nil, err
	}
	if oldStatus != newStatus {
		effTime := now
		if disabled && nowUnix > 0 {
			effTime = nowUnix
		}
		if err := recordUserPlanTermsHistoryTx(
			ctx, tx, cur.ID, cur.PlanID, effTime,
			cur.Priority, cur.CountMode, cur.Multiplier, cur.PeriodKind, cur.PeriodDays, cur.ResetDay, newStatus,
		); err != nil {
			return UserPlan{}, "", nil, err
		}
		if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
			return UserPlan{}, "", nil, err
		}
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, nodes, now); err != nil {
		return UserPlan{}, "", nil, err
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, "", nil, fmt.Errorf("store: commit set user_plan %d disabled=%v: %w", id, disabled, err)
	}
	s.InvalidateOnlineIPLimitsCache()

	cur.Status = newStatus
	cur.DeactivatedAt = deactivatedAt
	cur.UpdatedAt = now
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	updated, err := s.GetUserPlan(readCtx, id, nowUnix, loc)
	if err != nil {
		slog.Default().Warn("store: post-commit readback failed after set user_plan disabled", "user_plan_id", id, "err", err)
		return cur, oldStatus, nodes, nil
	}
	return updated, oldStatus, nodes, nil
}

// PlanEventInput 表示状态机事务内待写入 events 表的事件记录。
type PlanEventInput struct {
	Type       string
	UserID     int64
	UserPlanID int64
	NodeID     int64
	Payload    any
}

// UpdateUserPlanStateFlagsAndBumpNodesTx 在单事务内以条件更新写入 user_plans 状态、记录事件并递增受影响节点 revision。
// 若期间管理员修改了该套餐（状态/到期/配额/加流量/重置用量等任一变化），返回 applied=false 且不覆盖。
func (s *Store) UpdateUserPlanStateFlagsAndBumpNodesTx(
	ctx context.Context,
	prev UserPlan,
	next UserPlan,
	events []PlanEventInput,
	bumpNodeIDs []int64,
) (bool, []int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, nil, fmt.Errorf("store: begin user_plan %d state tx: %w", next.ID, err)
	}
	defer tx.Rollback()

	// 同秒加流量/重置用量可能不改变 user_plans.updated_at，额外核对当前周期用量表的 extra_bytes 与 used_bytes。
	var curUsed, curExtra int64
	err = tx.QueryRowContext(ctx,
		`SELECT used_bytes, extra_bytes FROM user_plan_usage WHERE user_plan_id = ? AND period_start = ?`,
		prev.ID, prev.PeriodStart,
	).Scan(&curUsed, &curExtra)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, nil, fmt.Errorf("store: check user_plan %d usage before state update: %w", prev.ID, err)
	}
	if curExtra != prev.ExtraBytes || curUsed < prev.UsedBytes {
		return false, nil, nil
	}

	now := Now()
	res, err := tx.ExecContext(ctx, `
		UPDATE user_plans
		SET status = ?, warned_80 = ?, warned_100 = ?, warned_expiring = ?,
		    last_period_start = ?, deactivated_at = ?, updated_at = ?
		WHERE id = ?
		  AND status = ?
		  AND expires_at = ?
		  AND last_period_start = ?
		  AND quota_bytes = ?
		  AND period_kind = ?
		  AND period_days = ?
		  AND reset_day = ?
		  AND warned_80 = ?
		  AND warned_100 = ?
		  AND warned_expiring = ?
		  AND updated_at = ?`,
		next.Status, boolToInt(next.Warned80), boolToInt(next.Warned100), boolToInt(next.WarnedExpiring),
		next.LastPeriodStart, next.DeactivatedAt, now,
		prev.ID,
		prev.Status,
		prev.ExpiresAt,
		prev.LastPeriodStart,
		prev.QuotaBytes,
		prev.PeriodKind,
		prev.PeriodDays,
		prev.ResetDay,
		boolToInt(prev.Warned80),
		boolToInt(prev.Warned100),
		boolToInt(prev.WarnedExpiring),
		prev.UpdatedAt,
	)
	if err != nil {
		return false, nil, fmt.Errorf("store: cas update user_plan %d state: %w", next.ID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, nil, fmt.Errorf("store: cas update user_plan %d rows affected: %w", next.ID, err)
	}
	if affected == 0 {
		return false, nil, nil
	}

	for _, ev := range events {
		raw := "{}"
		if ev.Payload != nil {
			if b, merr := json.Marshal(ev.Payload); merr == nil {
				raw = string(b)
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO events (type, user_id, user_plan_id, node_id, payload_json, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`,
			ev.Type, ev.UserID, ev.UserPlanID, ev.NodeID, raw, now,
		); err != nil {
			return false, nil, fmt.Errorf("store: create plan event %s in tx: %w", ev.Type, err)
		}
	}

	if prev.Status != next.Status {
		if err := recordUserPlanTermsHistoryTx(
			ctx, tx, next.ID, next.PlanID, now,
			next.Priority, next.CountMode, next.Multiplier, next.PeriodKind, next.PeriodDays, next.ResetDay, next.Status,
		); err != nil {
			return false, nil, err
		}
		if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
			return false, nil, err
		}
	}

	uniqNodes := dedupPositiveIDs(bumpNodeIDs)
	var bumped []int64
	if len(uniqNodes) > 0 {
		bumped = make([]int64, 0, len(uniqNodes))
		const chunkSize = 500
		for start := 0; start < len(uniqNodes); start += chunkSize {
			end := start + chunkSize
			if end > len(uniqNodes) {
				end = len(uniqNodes)
			}
			chunk := uniqNodes[start:end]
			args := make([]any, 0, len(chunk)+1)
			args = append(args, now)
			args = append(args, int64Args(chunk)...)
			rows, qerr := tx.QueryContext(ctx,
				`UPDATE nodes SET revision = revision + 1, updated_at = ? WHERE id IN (`+sqlPlaceholders(len(chunk))+`) RETURNING id`,
				args...,
			)
			if qerr != nil {
				return false, nil, fmt.Errorf("store: bump nodes revision in plan tx: %w", qerr)
			}
			for rows.Next() {
				var nid int64
				if serr := rows.Scan(&nid); serr != nil {
					rows.Close()
					return false, nil, fmt.Errorf("store: scan bumped node id in plan tx: %w", serr)
				}
				bumped = append(bumped, nid)
			}
			if rerr := rows.Err(); rerr != nil {
				rows.Close()
				return false, nil, fmt.Errorf("store: iterate bumped node ids in plan tx: %w", rerr)
			}
			rows.Close()
		}
	}

	if err := tx.Commit(); err != nil {
		return false, nil, fmt.Errorf("store: commit user_plan %d state tx: %w", next.ID, err)
	}
	s.InvalidateOnlineIPLimitsCache()
	return true, bumped, nil
}

// UpdateUserPlanStateFlags 由状态机更新 status / warned_* / last_period_start / deactivated_at。
func (s *Store) UpdateUserPlanStateFlags(ctx context.Context, up UserPlan) error {
	_, err := s.DB.ExecContext(ctx, `
		UPDATE user_plans
		SET status = ?, warned_80 = ?, warned_100 = ?, warned_expiring = ?,
		    last_period_start = ?, deactivated_at = ?, updated_at = ?
		WHERE id = ?`,
		up.Status, boolToInt(up.Warned80), boolToInt(up.Warned100), boolToInt(up.WarnedExpiring),
		up.LastPeriodStart, up.DeactivatedAt, Now(), up.ID,
	)
	if err != nil {
		return fmt.Errorf("store: update user_plan %d state: %w", up.ID, err)
	}
	s.InvalidateOnlineIPLimitsCache()
	return nil
}

func (s *Store) ListUserPlanPeriods(ctx context.Context, userPlanID int64) ([]UserPlanPeriod, error) {
	var exists int
	if err := s.DB.QueryRowContext(ctx, `SELECT 1 FROM user_plans WHERE id = ?`, userPlanID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at
		FROM user_plan_usage
		WHERE user_plan_id = ?
		ORDER BY period_start DESC`, userPlanID)
	if err != nil {
		return nil, fmt.Errorf("store: list periods for user_plan %d: %w", userPlanID, err)
	}
	defer rows.Close()
	out := make([]UserPlanPeriod, 0)
	for rows.Next() {
		var p UserPlanPeriod
		if err := rows.Scan(&p.UserPlanID, &p.PeriodStart, &p.PeriodEnd, &p.UsedBytes, &p.ExtraBytes, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetUserPlanSummaries 批量返回各用户的套餐摘要（供用户列表与用户详情使用）。
func (s *Store) GetUserPlanSummaries(ctx context.Context, nowUnix int64, loc *time.Location) (map[int64][]UserPlanSummary, error) {
	all, err := s.ListAllUserPlans(ctx, nowUnix, loc)
	if err != nil {
		return nil, err
	}
	out := make(map[int64][]UserPlanSummary)
	for _, up := range all {
		out[up.UserID] = append(out[up.UserID], UserPlanSummary{
			ID:          up.ID,
			PlanID:      up.PlanID,
			PlanName:    up.PlanName,
			UsedBytes:   up.UsedBytes,
			QuotaBytes:  up.QuotaBytes,
			ExtraBytes:  up.ExtraBytes,
			ExpiresAt:   up.ExpiresAt,
			Status:      up.Status,
			Priority:    up.Priority,
			PeriodStart: up.PeriodStart,
			PeriodEnd:   up.PeriodEnd,
		})
	}
	return out, nil
}

// LoadPlanAccessForNode 加载单个节点的套餐授权并集及 (inbound, user) 对应的最高优先级限速参数。
func (s *Store) LoadPlanAccessForNode(ctx context.Context, nodeID int64) (PlanAccessForNode, error) {
	res := PlanAccessForNode{
		UsersWithPlans: make(map[int64]bool),
		Allowed:        make(map[int64]map[int64]PlanRateLimit),
	}

	urows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT user_id FROM user_plans`)
	if err != nil {
		return res, fmt.Errorf("store: load users with plans: %w", err)
	}
	for urows.Next() {
		var uid int64
		if err := urows.Scan(&uid); err != nil {
			urows.Close()
			return res, err
		}
		res.UsersWithPlans[uid] = true
	}
	if err := urows.Err(); err != nil {
		urows.Close()
		return res, err
	}
	urows.Close()

	if len(res.UsersWithPlans) == 0 {
		return res, nil
	}

	// 按 priority ASC, up.id ASC 排序，首次命中 (inbound_id, user_id) 即为计费/限速套餐
	rows, err := s.DB.QueryContext(ctx, `
		SELECT pi.inbound_id, up.user_id, up.rate_mbps, up.max_conns
		FROM user_plans up
		JOIN plan_inbounds pi ON pi.plan_id = up.plan_id
		JOIN inbounds i ON i.id = pi.inbound_id
		WHERE i.node_id = ? AND i.enabled = 1 AND up.status = 'active'
		ORDER BY up.priority ASC, up.id ASC`, nodeID)
	if err != nil {
		return res, fmt.Errorf("store: load active plan access for node %d: %w", nodeID, err)
	}
	defer rows.Close()

	for rows.Next() {
		var inbID, uid int64
		var rateMbps float64
		var maxConns int
		if err := rows.Scan(&inbID, &uid, &rateMbps, &maxConns); err != nil {
			return res, err
		}
		m := res.Allowed[inbID]
		if m == nil {
			m = make(map[int64]PlanRateLimit)
			res.Allowed[inbID] = m
		}
		if _, exists := m[uid]; !exists {
			bps := rateMbpsToBps(rateMbps)
			m[uid] = PlanRateLimit{
				RateUpBps:   bps,
				RateDownBps: bps,
				MaxConns:    maxConns,
			}
		}
	}
	return res, rows.Err()
}

// UserHasActiveInboundOnNode 判断指定用户在某节点上是否还有任意可用（active 套餐覆盖）的启用入站。
func (s *Store) UserHasActiveInboundOnNode(ctx context.Context, userID, nodeID int64) (bool, error) {
	var cnt int
	err := s.DB.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM user_plans up
		JOIN plan_inbounds pi ON pi.plan_id = up.plan_id
		JOIN inbounds i ON i.id = pi.inbound_id
		WHERE up.user_id = ? AND i.node_id = ? AND i.enabled = 1 AND up.status = 'active'`,
		userID, nodeID,
	).Scan(&cnt)
	if err != nil {
		return false, err
	}
	return cnt > 0, nil
}

// chargeTrafficItemsTx 在 IngestTrafficReport 同一事务内完成套餐扣费（保证按 seq 去重不重不漏）。
// 通过一次批量 IN 查询加载本批流量涉及的 (user_id, inbound_id) 候选套餐，消除逐条 N+1 查询；
// 并按 (user_plan_id, period_start, node_id, hour) 最小计费单元执行差分扣费（R2-03）。
func (s *Store) chargeTrafficItemsTx(
	ctx context.Context,
	tx *sql.Tx,
	nodeID int64,
	reportTime int64,
	tagToID map[string]int64,
	items []wire.TrafficItem,
	loc *time.Location,
) error {
	if len(items) == 0 {
		return nil
	}

	type chargeItem struct {
		userID int64
		inbID  int64
		up     uint64
		down   uint64
	}
	valid := make([]chargeItem, 0, len(items))
	uidSeen := make(map[int64]struct{}, len(items))
	inbsByUser := make(map[int64][]int64, len(items))
	userInbSeen := make(map[[2]int64]struct{}, len(items))
	var userIDs []int64

	for _, it := range items {
		if it.Up == 0 && it.Down == 0 {
			continue
		}
		if it.Up > MaxSingleTrafficDelta || it.Down > MaxSingleTrafficDelta {
			continue
		}
		inbID, ok := tagToID[it.InboundTag]
		if !ok {
			continue
		}
		valid = append(valid, chargeItem{
			userID: it.UserID,
			inbID:  inbID,
			up:     it.Up,
			down:   it.Down,
		})
		if _, ok := uidSeen[it.UserID]; !ok {
			uidSeen[it.UserID] = struct{}{}
			userIDs = append(userIDs, it.UserID)
		}
		pair := [2]int64{it.UserID, inbID}
		if _, ok := userInbSeen[pair]; !ok {
			userInbSeen[pair] = struct{}{}
			inbsByUser[it.UserID] = append(inbsByUser[it.UserID], inbID)
		}
	}
	if len(valid) == 0 {
		return nil
	}

	hourStart := HourStartUnix(reportTime)
	hourEnd := hourStart + 3600

	type rawUserPlanRow struct {
		uid           int64
		up            UserPlan
		status        string
		hasHistStatus bool
		priority      int
		deactivatedAt int64
		updatedAt     int64
		termsVersion  int64
	}
	var allRows []rawUserPlanRow
	var upIDs []int64

	// 1. 批量读取涉及用户的全部 user_plans（不 join 当前 plan_inbounds，改按 hourStart 查条款与入站历史，N02）
	const maxUIDChunk = 400
	for uOff := 0; uOff < len(userIDs); uOff += maxUIDChunk {
		uEnd := uOff + maxUIDChunk
		if uEnd > len(userIDs) {
			uEnd = len(userIDs)
		}
		uChunk := userIDs[uOff:uEnd]
		args := make([]any, len(uChunk))
		uPh := make([]string, len(uChunk))
		for idx, id := range uChunk {
			uPh[idx] = "?"
			args[idx] = id
		}
		rows, err := tx.QueryContext(ctx, `
			SELECT user_id, id, plan_id, status, priority, deactivated_at, updated_at,
			       period_kind, period_days, reset_day, count_mode, multiplier, starts_at, expires_at
			  FROM user_plans
			 WHERE user_id IN (`+strings.Join(uPh, ",")+`)`, args...)
		if err != nil {
			return fmt.Errorf("store: batch find user_plans for charge: %w", err)
		}
		for rows.Next() {
			var r rawUserPlanRow
			if err := rows.Scan(
				&r.uid, &r.up.ID, &r.up.PlanID, &r.status, &r.priority, &r.deactivatedAt, &r.updatedAt,
				&r.up.PeriodKind, &r.up.PeriodDays, &r.up.ResetDay, &r.up.CountMode, &r.up.Multiplier, &r.up.StartsAt, &r.up.ExpiresAt,
			); err != nil {
				rows.Close()
				return fmt.Errorf("store: scan batch user_plan for charge: %w", err)
			}
			allRows = append(allRows, r)
			upIDs = append(upIDs, r.up.ID)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("store: iterate batch user_plans for charge: %w", err)
		}
		rows.Close()
	}
	if len(allRows) == 0 {
		return nil
	}

	// 2. 按 hourStart 时刻查各 user_plan 当时生效的条款与状态版本，以及各 plan_id 当时生效的入站集合（N02 / R4-H05 / R4-M10）
	termsByUP, err := loadUserPlanTermsAtHourTx(ctx, tx, upIDs, hourStart)
	if err != nil {
		return err
	}
	planIDSeen := make(map[int64]struct{}, len(allRows))
	var planIDs []int64
	for i := range allRows {
		if h, ok := termsByUP[allRows[i].up.ID]; ok {
			allRows[i].termsVersion = h.termsVersion
			allRows[i].up.PlanID = h.planID
			allRows[i].priority = h.priority
			allRows[i].up.CountMode = h.countMode
			allRows[i].up.Multiplier = h.multiplier
			allRows[i].up.PeriodKind = h.periodKind
			allRows[i].up.PeriodDays = h.periodDays
			allRows[i].up.ResetDay = h.resetDay
			if h.status != "" {
				allRows[i].status = h.status
				allRows[i].hasHistStatus = true
			}
		}
		if _, ok := planIDSeen[allRows[i].up.PlanID]; !ok {
			planIDSeen[allRows[i].up.PlanID] = struct{}{}
			planIDs = append(planIDs, allRows[i].up.PlanID)
		}
	}
	inbsByPlan, err := loadPlanInboundsAtHourTx(ctx, tx, planIDs, hourStart)
	if err != nil {
		return err
	}

	type pairKey struct {
		userID int64
		inbID  int64
	}
	type planCandidate struct {
		up             UserPlan
		termsVersion   int64
		active         bool
		effectiveStart bool // 在 hourStart 已开始且处于 active（优先于同小时中途新建实例，防止回溯改归，R4-H05）
		effectiveInHr  bool // 在 [hourStart, hourEnd) 内开始且处于 active（保障同小时新建唯一套餐不漏扣费）
		startedByTime  bool
		priority       int
		deactivatedAt  int64
		updatedAt      int64
	}
	bestByPair := make(map[pairKey]planCandidate, len(valid))
	for _, r := range allRows {
		userInbs := inbsByUser[r.uid]
		if len(userInbs) == 0 {
			continue
		}
		allowedInbs := inbsByPlan[r.up.PlanID]
		if len(allowedInbs) == 0 {
			continue
		}
		var effStart, effInHr bool
		if r.hasHistStatus {
			// 有历史状态快照时直接以 hourStart 时刻的历史状态判定（防止停用再启用重置 deactivated_at 后迟报改归，R4-H05）
			notExpired := r.up.ExpiresAt <= 0 || hourStart < r.up.ExpiresAt
			if r.status == PlanStatusActive && notExpired {
				effStart = r.up.StartsAt <= hourStart
				effInHr = r.up.StartsAt < hourEnd
			}
		} else {
			eff := planEffectiveAtHour(r.up.StartsAt, r.up.ExpiresAt, r.deactivatedAt, r.updatedAt, r.status, hourStart)
			effStart = eff && r.up.StartsAt <= hourStart
			effInHr = eff && r.up.StartsAt < hourEnd
		}
		cand := planCandidate{
			up:             r.up,
			termsVersion:   r.termsVersion,
			active:         r.status == PlanStatusActive,
			effectiveStart: effStart,
			effectiveInHr:  effInHr,
			startedByTime:  r.up.StartsAt <= 0 || hourStart >= HourStartUnix(r.up.StartsAt),
			priority:       r.priority,
			deactivatedAt:  r.deactivatedAt,
			updatedAt:      r.updatedAt,
		}
		// R4-M10：仅遍历本批报告中该用户实际出现的入站，消除全量入站交叉遍历
		for _, inbID := range userInbs {
			if _, ok := allowedInbs[inbID]; !ok {
				continue
			}
			k := pairKey{userID: r.uid, inbID: inbID}
			prev, exists := bestByPair[k]
			better := !exists
			if exists {
				if cand.effectiveStart != prev.effectiveStart {
					better = cand.effectiveStart
				} else if cand.effectiveInHr != prev.effectiveInHr {
					better = cand.effectiveInHr
				} else {
					better = isBetterChargeCandidateAt(
						cand.effectiveInHr, cand.startedByTime, cand.active, cand.priority, cand.deactivatedAt, cand.updatedAt, cand.up.ID,
						prev.effectiveInHr, prev.startedByTime, prev.active, prev.priority, prev.deactivatedAt, prev.updatedAt, prev.up.ID,
					)
				}
			}
			if better {
				bestByPair[k] = cand
			}
		}
	}

	if len(bestByPair) == 0 {
		return nil
	}

	const clockSkewToleranceSec = 300
	now := Now()

	type bucketAggKey struct {
		planID       int64
		periodStart  int64
		termsVersion int64
	}
	aggByBucket := make(map[bucketAggKey]*planBucketCharge, len(valid))
	for _, it := range valid {
		cand, found := bestByPair[pairKey{userID: it.userID, inbID: it.inbID}]
		if !found {
			continue
		}
		// R-10：若无对应历史有效套餐，且样本小时起点早于候选套餐 starts_at 所在小时超过 5 分钟（如旧套餐被硬删除），
		// 仅保留流量明细，不把旧流量误扣到新套餐额度上。
		if !cand.effectiveInHr && cand.up.StartsAt > 0 && hourStart < HourStartUnix(cand.up.StartsAt)-clockSkewToleranceSec {
			continue
		}
		// N02：统一按样本 UTC 小时起点（hour-floor）判定所属套餐周期，确保在线逐批与离线压缩严格等价。
		ps, pe := CalcPeriodWindow(cand.up, hourStart, loc)
		bk := bucketAggKey{planID: cand.up.ID, periodStart: ps, termsVersion: cand.termsVersion}
		cur := aggByBucket[bk]
		if cur == nil {
			aggByBucket[bk] = &planBucketCharge{
				plan:         cand.up,
				termsVersion: cand.termsVersion,
				periodStart:  ps,
				periodEnd:    pe,
				addUp:        it.up,
				addDown:      it.down,
			}
		} else {
			cur.addUp += it.up
			cur.addDown += it.down
		}
	}
	if len(aggByBucket) == 0 {
		return nil
	}
	charges := make([]planBucketCharge, 0, len(aggByBucket))
	for _, c := range aggByBucket {
		charges = append(charges, *c)
	}
	return s.applyPlanBucketChargesTx(ctx, tx, nodeID, hourStart, now, charges)
}

// planEffectiveAtHour 按样本 UTC 小时起点判定套餐是否处于生效窗口内（N02）。
// 若 starts_at 为非整点，同小时内的流量（hourStart == HourStartUnix(starts_at)）仍视为已开始。
func planEffectiveAtHour(startsAt, expiresAt, deactivatedAt, updatedAt int64, status string, hourStart int64) bool {
	if startsAt > 0 && hourStart < HourStartUnix(startsAt) {
		return false
	}
	if expiresAt > 0 && hourStart >= expiresAt {
		return false
	}
	if deactivatedAt > 0 {
		return hourStart < deactivatedAt
	}
	if status != "active" {
		return updatedAt > 0 && hourStart <= updatedAt
	}
	return true
}

// planEffectiveAt 判断套餐实例在指定历史采样时刻 t 是否处于生效窗口内（M15）。
func planEffectiveAt(startsAt, expiresAt, deactivatedAt, updatedAt int64, status string, t int64) bool {
	if startsAt > 0 && t < startsAt {
		return false
	}
	if expiresAt > 0 && t >= expiresAt {
		return false
	}
	if deactivatedAt > 0 {
		return t < deactivatedAt
	}
	if status != "active" {
		return updatedAt > 0 && t <= updatedAt
	}
	return true
}

// isBetterChargeCandidateAt 按采样时刻的生效归属选择扣费套餐（M15）：
// 1. 在 reportTime 时刻有效的套餐优先（同层按 priority ASC, id ASC）；
// 2. 均非严格有效时（如轻微时钟偏差），优先在 reportTime 前已开始的套餐，再回退到 isBetterChargeCandidate。
func isBetterChargeCandidateAt(
	aEff, aStarted, aActive bool, aPrio int, aDeact, aUpd, aID int64,
	bEff, bStarted, bActive bool, bPrio int, bDeact, bUpd, bID int64,
) bool {
	if aEff != bEff {
		return aEff
	}
	if aEff {
		if aPrio != bPrio {
			return aPrio < bPrio
		}
		return aID < bID
	}
	if aStarted != bStarted {
		return aStarted
	}
	return isBetterChargeCandidate(aActive, aPrio, aDeact, aUpd, aID, bActive, bPrio, bDeact, bUpd, bID)
}

// isBetterChargeCandidate 保持与原双查询完全一致的优先级：
// 1. active 优先于非 active；
// 2. active 间按 priority ASC, id ASC；
// 3. 非 active 间按 deactivated_at DESC, updated_at DESC, id DESC。
func isBetterChargeCandidate(
	aActive bool, aPrio int, aDeact, aUpd, aID int64,
	bActive bool, bPrio int, bDeact, bUpd, bID int64,
) bool {
	if aActive != bActive {
		return aActive
	}
	if aActive {
		if aPrio != bPrio {
			return aPrio < bPrio
		}
		return aID < bID
	}
	if aDeact != bDeact {
		return aDeact > bDeact
	}
	if aUpd != bUpd {
		return aUpd > bUpd
	}
	return aID > bID
}

// CleanupOldUserPlanUsage 删除已结束且早于 cutoffUnix 的历史套餐周期用量记录（730 天报表历史）。
// 计费差分桶由 CleanupOldUserPlanUsageBuckets 按独立短保留期（14 天）分块清理（N24）。
func (s *Store) CleanupOldUserPlanUsage(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM user_plan_usage WHERE period_end > 0 AND period_end < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup user_plan_usage: %w", err)
	}
	return res.RowsAffected()
}
