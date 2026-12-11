package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"
)

// ErrTrafficOverflow 表示累加附加流量超过 int64 安全上限。
var ErrTrafficOverflow = errors.New("store: traffic bytes overflow")

// MaxBatchTrafficBytes 单次批量加流量上限（1 PiB）。
const MaxBatchTrafficBytes int64 = 1 << 50

// CheckAddTrafficOverflow 检查 cur 的配额与附加流量加上 extraBytes 后是否溢出 int64。
func CheckAddTrafficOverflow(cur UserPlan, extraBytes int64) error {
	if extraBytes <= 0 || extraBytes > MaxBatchTrafficBytes {
		return ErrTrafficOverflow
	}
	if cur.ExtraBytes > math.MaxInt64-extraBytes {
		return ErrTrafficOverflow
	}
	nextExtra := cur.ExtraBytes + extraBytes
	if cur.QuotaBytes > math.MaxInt64-nextExtra {
		return ErrTrafficOverflow
	}
	return nil
}

// CalcRenewedExpiresAt 计算续期后的到期时间戳（与 RenewUserPlan 语义一致）。
// 永久套餐（cur.ExpiresAt == 0）调用方应先跳过。
func CalcRenewedExpiresAt(cur UserPlan, days int, nowUnix int64) int64 {
	base := nowUnix
	if cur.ExpiresAt > base {
		base = cur.ExpiresAt
	}
	return base + int64(days)*86400
}

// BatchRenewUserPlans 在单个事务内为用户的多份指定套餐续期。
// 事务内重新读取当前 expires_at 与 status，避免覆盖并发的单人续期。
func (s *Store) BatchRenewUserPlans(ctx context.Context, targets []UserPlan, days int, nowUnix int64, loc *time.Location) ([]UserPlan, []int64, error) {
	if len(targets) == 0 {
		return nil, nil, nil
	}
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("store: begin batch renew: %w", err)
	}
	defer tx.Rollback()

	for _, cur := range targets {
		var curExpires int64
		var curStatus string
		if err := tx.QueryRowContext(ctx, `SELECT expires_at, status FROM user_plans WHERE id = ?`, cur.ID).Scan(&curExpires, &curStatus); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil, ErrNotFound
			}
			return nil, nil, fmt.Errorf("store: read user_plan %d for renew: %w", cur.ID, err)
		}
		if curExpires == 0 {
			continue
		}
		newExpires := CalcRenewedExpiresAt(UserPlan{ExpiresAt: curExpires}, days, nowUnix)
		newStatus := curStatus
		if curStatus == PlanStatusExpired {
			newStatus = PlanStatusActive
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_plans
			SET expires_at = ?, status = ?, warned_expiring = 0, updated_at = ?
			WHERE id = ?`,
			newExpires, newStatus, now, cur.ID,
		); err != nil {
			return nil, nil, fmt.Errorf("store: batch renew user_plan %d: %w", cur.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit batch renew: %w", err)
	}

	updated := make([]UserPlan, 0, len(targets))
	var affected []int64
	for _, cur := range targets {
		u, err := s.GetUserPlan(ctx, cur.ID, nowUnix, loc)
		if err != nil {
			return nil, nil, err
		}
		updated = append(updated, u)
		nodes, _ := s.PlanNodeIDs(ctx, u.PlanID)
		affected = mergeNodeIDs(affected, nodes)
	}
	return updated, affected, nil
}

// BatchAddUserPlanTraffic 在单个事务内为用户的多份限量套餐累加附加流量（带事务内重读与溢出检查）。
func (s *Store) BatchAddUserPlanTraffic(ctx context.Context, targets []UserPlan, extraBytes int64, nowUnix int64, loc *time.Location) ([]UserPlan, []int64, error) {
	if len(targets) == 0 {
		return nil, nil, nil
	}
	if extraBytes <= 0 || extraBytes > MaxBatchTrafficBytes {
		return nil, nil, ErrTrafficOverflow
	}

	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("store: begin batch add traffic: %w", err)
	}
	defer tx.Rollback()

	for _, cur := range targets {
		var fresh UserPlan
		if err := tx.QueryRowContext(ctx, `
			SELECT up.starts_at, p.quota_bytes, p.period_kind, p.period_days, p.reset_day
			FROM user_plans up
			JOIN plans p ON p.id = up.plan_id
			WHERE up.id = ?`, cur.ID,
		).Scan(&fresh.StartsAt, &fresh.QuotaBytes, &fresh.PeriodKind, &fresh.PeriodDays, &fresh.ResetDay); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil, ErrNotFound
			}
			return nil, nil, fmt.Errorf("store: read user_plan %d for add traffic: %w", cur.ID, err)
		}
		ps, pe := CalcPeriodWindow(fresh, nowUnix, loc)
		var curExtra int64
		err := tx.QueryRowContext(ctx, `
			SELECT extra_bytes FROM user_plan_usage WHERE user_plan_id = ? AND period_start = ?`,
			cur.ID, ps,
		).Scan(&curExtra)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, nil, fmt.Errorf("store: read usage user_plan %d: %w", cur.ID, err)
		}
		fresh.ExtraBytes = curExtra
		if err := CheckAddTrafficOverflow(fresh, extraBytes); err != nil {
			return nil, nil, err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
			VALUES (?, ?, ?, 0, ?, ?)
			ON CONFLICT(user_plan_id, period_start) DO UPDATE SET
			  period_end = excluded.period_end,
			  extra_bytes = extra_bytes + excluded.extra_bytes,
			  updated_at = excluded.updated_at`,
			cur.ID, ps, pe, extraBytes, now,
		); err != nil {
			return nil, nil, fmt.Errorf("store: batch add traffic user_plan %d: %w", cur.ID, err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_plans SET warned_80 = 0, warned_100 = 0, updated_at = ? WHERE id = ?`,
			now, cur.ID,
		); err != nil {
			return nil, nil, fmt.Errorf("store: batch reset warn flags user_plan %d: %w", cur.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit batch add traffic: %w", err)
	}

	updated := make([]UserPlan, 0, len(targets))
	var affected []int64
	for _, cur := range targets {
		u, err := s.GetUserPlan(ctx, cur.ID, nowUnix, loc)
		if err != nil {
			return nil, nil, err
		}
		updated = append(updated, u)
		nodes, _ := s.PlanNodeIDs(ctx, u.PlanID)
		affected = mergeNodeIDs(affected, nodes)
	}
	return updated, affected, nil
}

// BatchResetUserPlanUsage 在单个事务内重置用户多份套餐的当前周期已用流量（事务内重读周期参数）。
func (s *Store) BatchResetUserPlanUsage(ctx context.Context, targets []UserPlan, nowUnix int64, loc *time.Location) ([]UserPlan, []int64, error) {
	if len(targets) == 0 {
		return nil, nil, nil
	}
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("store: begin batch reset usage: %w", err)
	}
	defer tx.Rollback()

	for _, cur := range targets {
		var fresh UserPlan
		if err := tx.QueryRowContext(ctx, `
			SELECT up.starts_at, p.period_kind, p.period_days, p.reset_day
			FROM user_plans up
			JOIN plans p ON p.id = up.plan_id
			WHERE up.id = ?`, cur.ID,
		).Scan(&fresh.StartsAt, &fresh.PeriodKind, &fresh.PeriodDays, &fresh.ResetDay); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil, ErrNotFound
			}
			return nil, nil, fmt.Errorf("store: read user_plan %d for reset usage: %w", cur.ID, err)
		}
		ps, pe := CalcPeriodWindow(fresh, nowUnix, loc)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
			VALUES (?, ?, ?, 0, 0, ?)
			ON CONFLICT(user_plan_id, period_start) DO UPDATE SET
			  period_end = excluded.period_end,
			  used_bytes = 0,
			  updated_at = excluded.updated_at`,
			cur.ID, ps, pe, now,
		); err != nil {
			return nil, nil, fmt.Errorf("store: batch reset usage user_plan %d: %w", cur.ID, err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE user_plans SET warned_80 = 0, warned_100 = 0, updated_at = ? WHERE id = ?`,
			now, cur.ID,
		); err != nil {
			return nil, nil, fmt.Errorf("store: batch reset warn flags user_plan %d: %w", cur.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit batch reset usage: %w", err)
	}

	updated := make([]UserPlan, 0, len(targets))
	var affected []int64
	for _, cur := range targets {
		u, err := s.GetUserPlan(ctx, cur.ID, nowUnix, loc)
		if err != nil {
			return nil, nil, err
		}
		updated = append(updated, u)
		nodes, _ := s.PlanNodeIDs(ctx, u.PlanID)
		affected = mergeNodeIDs(affected, nodes)
	}
	return updated, affected, nil
}

// CalcChangedPlanExpiry 计算更换套餐后新实例的到期时间戳。
// keepExpiry=true 时保留被替换实例中的最长有效期（若存在永久实例则保持 0）。
func CalcChangedPlanExpiry(replaced []UserPlan, toPlan Plan, keepExpiry bool, nowUnix int64) int64 {
	if keepExpiry && len(replaced) > 0 {
		var maxExp int64
		for _, r := range replaced {
			if r.ExpiresAt == 0 {
				return 0
			}
			if r.ExpiresAt > maxExp {
				maxExp = r.ExpiresAt
			}
		}
		return maxExp
	}
	if toPlan.DurationDays > 0 {
		return nowUnix + int64(toPlan.DurationDays)*86400
	}
	return 0
}

// ChangeUserPlans 在同一事务内删除用户的全部 fromPlanID 实例并创建一份 toPlanID 实例（用量从 0 开始）。
func (s *Store) ChangeUserPlans(ctx context.Context, userID int64, replaced []UserPlan, toPlan Plan, keepExpiry bool, nowUnix int64, loc *time.Location) (UserPlan, []int64, error) {
	if len(replaced) == 0 {
		return UserPlan{}, nil, ErrNotFound
	}
	fromPlanID := replaced[0].PlanID
	expiresAt := CalcChangedPlanExpiry(replaced, toPlan, keepExpiry, nowUnix)

	priority := replaced[0].Priority
	for _, r := range replaced[1:] {
		if r.Priority < priority {
			priority = r.Priority
		}
	}

	status := PlanStatusActive
	var deactivatedAt int64
	if expiresAt > 0 && nowUnix >= expiresAt {
		status = PlanStatusExpired
		deactivatedAt = nowUnix
	}

	tmp := UserPlan{
		PeriodKind: toPlan.PeriodKind,
		PeriodDays: toPlan.PeriodDays,
		ResetDay:   toPlan.ResetDay,
		StartsAt:   nowUnix,
	}
	pStart, _ := CalcPeriodWindow(tmp, nowUnix, loc)
	now := Now()

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin change_plan for user %d: %w", userID, err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_plans WHERE user_id = ? AND plan_id = ?`, userID, fromPlanID); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: delete old user_plans for user %d plan %d: %w", userID, fromPlanID, err)
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO user_plans (
			user_id, plan_id, quota_bytes, period_kind, period_days, reset_day,
			count_mode, multiplier, rate_mbps, max_conns,
			starts_at, expires_at, priority, status,
			warned_80, warned_100, warned_expiring, last_period_start, deactivated_at,
			note, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?, ?, '', ?, ?)`,
		userID, toPlan.ID, toPlan.QuotaBytes, toPlan.PeriodKind, toPlan.PeriodDays, toPlan.ResetDay,
		toPlan.CountMode, toPlan.Multiplier, toPlan.RateMbps, toPlan.MaxConns,
		nowUnix, expiresAt, priority, status,
		pStart, deactivatedAt, now, now,
	)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: insert replacement user_plan for user %d: %w", userID, err)
	}
	newID, err := res.LastInsertId()
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: get replacement user_plan id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit change_plan for user %d: %w", userID, err)
	}

	created, err := s.GetUserPlan(ctx, newID, nowUnix, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	userNodes, _ := s.AffectedNodeIDsForUser(ctx, userID)
	fromNodes, _ := s.PlanNodeIDs(ctx, fromPlanID)
	toNodes, _ := s.PlanNodeIDs(ctx, toPlan.ID)
	affected := mergeNodeIDs(mergeNodeIDs(userNodes, fromNodes), toNodes)
	return created, affected, nil
}
