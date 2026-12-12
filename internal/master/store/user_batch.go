package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"
)

// ErrTrafficOverflow 表示累加附加流量超过 int64 安全上限。
var ErrTrafficOverflow = errors.New("store: traffic bytes overflow")

// ErrUserPlanConflict 表示目标套餐已被并发开通，无法重复替换。
var ErrUserPlanConflict = errors.New("store: user already has target plan")

// MaxBatchTrafficBytes 单次批量加流量上限（1 PiB）。
const MaxBatchTrafficBytes int64 = 1 << 50

const postCommitReadTimeout = 5 * time.Second

// CheckAddTrafficOverflow 检查 cur 的配额与附加流量加上 extraBytes 后是否超过安全上限或溢出 int64。
func CheckAddTrafficOverflow(cur UserPlan, extraBytes int64) error {
	if extraBytes <= 0 || extraBytes > MaxBatchTrafficBytes {
		return ErrTrafficOverflow
	}
	if cur.ExtraBytes > MaxPlanTrafficBytes-extraBytes {
		return ErrTrafficOverflow
	}
	nextExtra := cur.ExtraBytes + extraBytes
	if cur.QuotaBytes > MaxPlanTrafficBytes-nextExtra {
		return ErrTrafficOverflow
	}
	if cur.ExtraBytes > math.MaxInt64-extraBytes || cur.QuotaBytes > math.MaxInt64-nextExtra {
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

// BatchRenewUserPlans 在单个事务内为用户的多份指定套餐续期，并在同一事务内递增受影响节点 revision。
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

	fallbacks := make([]UserPlan, len(targets))
	var affected []int64
	for i, cur := range targets {
		var (
			planID, curExpires int64
			curStatus          string
			curPrio            int
			curMode, curKind   string
			curMult            float64
			curDays, curReset  int
		)
		if err := tx.QueryRowContext(ctx,
			`SELECT plan_id, expires_at, status, priority, count_mode, multiplier, period_kind, period_days, reset_day FROM user_plans WHERE id = ?`, cur.ID,
		).Scan(&planID, &curExpires, &curStatus, &curPrio, &curMode, &curMult, &curKind, &curDays, &curReset); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil, ErrNotFound
			}
			return nil, nil, fmt.Errorf("store: read user_plan %d for renew: %w", cur.ID, err)
		}
		fb := cur
		fb.PlanID = planID
		fb.ExpiresAt = curExpires
		fb.Status = curStatus
		if curExpires != 0 {
			base := nowUnix
			if curExpires > base {
				base = curExpires
			}
			newExpires, calcErr := CalcExpiryFromBase(base, days)
			if calcErr != nil {
				return nil, nil, calcErr
			}
			newStatus := curStatus
			if curStatus == PlanStatusExpired {
				newStatus = PlanStatusActive
			}
			res, err := tx.ExecContext(ctx, `
				UPDATE user_plans
				SET expires_at = ?, status = ?, warned_expiring = 0, updated_at = ?
				WHERE id = ?`,
				newExpires, newStatus, now, cur.ID,
			)
			if err != nil {
				return nil, nil, fmt.Errorf("store: batch renew user_plan %d: %w", cur.ID, err)
			}
			if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
				return nil, nil, ErrNotFound
			}
			if curStatus != newStatus {
				if err := recordUserPlanTermsHistoryTx(
					ctx, tx, cur.ID, planID, now,
					curPrio, curMode, curMult, curKind, curDays, curReset, newStatus,
				); err != nil {
					return nil, nil, err
				}
			}
			fb.ExpiresAt = newExpires
			fb.Status = newStatus
		}
		fallbacks[i] = fb

		nodes, err := s.planNodeIDsTx(ctx, tx, planID)
		if err != nil {
			return nil, nil, err
		}
		affected = mergeNodeIDs(affected, nodes)
	}
	if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
		return nil, nil, err
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, affected, now); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit batch renew: %w", err)
	}
	s.InvalidateOnlineIPLimitsCache()

	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	updated := make([]UserPlan, 0, len(targets))
	for i, cur := range targets {
		u, err := s.GetUserPlan(readCtx, cur.ID, nowUnix, loc)
		if err != nil {
			slog.Default().Warn("store: post-commit readback failed after batch renew", "user_plan_id", cur.ID, "err", err)
			updated = append(updated, fallbacks[i])
			continue
		}
		updated = append(updated, u)
	}
	return updated, affected, nil
}

// BatchAddUserPlanTraffic 在单个事务内为用户的多份限量套餐累加附加流量（带事务内重读、溢出检查与节点 revision 递增）。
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

	fallbacks := make([]UserPlan, len(targets))
	var affected []int64
	for i, cur := range targets {
		var fresh UserPlan
		if err := tx.QueryRowContext(ctx, `
			SELECT up.plan_id, up.starts_at, up.quota_bytes, up.period_kind, up.period_days, up.reset_day
			FROM user_plans up
			WHERE up.id = ?`, cur.ID,
		).Scan(&fresh.PlanID, &fresh.StartsAt, &fresh.QuotaBytes, &fresh.PeriodKind, &fresh.PeriodDays, &fresh.ResetDay); err != nil {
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
		res, err := tx.ExecContext(ctx, `
			UPDATE user_plans SET warned_80 = 0, warned_100 = 0, updated_at = ? WHERE id = ?`,
			now, cur.ID,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("store: batch reset warn flags user_plan %d: %w", cur.ID, err)
		}
		if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
			return nil, nil, ErrNotFound
		}

		fb := cur
		fb.PlanID = fresh.PlanID
		fb.ExtraBytes = curExtra + extraBytes
		fallbacks[i] = fb

		nodes, err := s.planNodeIDsTx(ctx, tx, fresh.PlanID)
		if err != nil {
			return nil, nil, err
		}
		affected = mergeNodeIDs(affected, nodes)
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, affected, now); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit batch add traffic: %w", err)
	}

	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	updated := make([]UserPlan, 0, len(targets))
	for i, cur := range targets {
		u, err := s.GetUserPlan(readCtx, cur.ID, nowUnix, loc)
		if err != nil {
			slog.Default().Warn("store: post-commit readback failed after batch add traffic", "user_plan_id", cur.ID, "err", err)
			updated = append(updated, fallbacks[i])
			continue
		}
		updated = append(updated, u)
	}
	return updated, affected, nil
}

// BatchResetUserPlanUsage 在单个事务内重置用户多份套餐的当前周期已用流量（事务内重读周期参数并递增节点 revision）。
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

	fallbacks := make([]UserPlan, len(targets))
	var affected []int64
	for i, cur := range targets {
		var fresh UserPlan
		if err := tx.QueryRowContext(ctx, `
			SELECT up.plan_id, up.starts_at, up.period_kind, up.period_days, up.reset_day
			FROM user_plans up
			WHERE up.id = ?`, cur.ID,
		).Scan(&fresh.PlanID, &fresh.StartsAt, &fresh.PeriodKind, &fresh.PeriodDays, &fresh.ResetDay); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, nil, ErrNotFound
			}
			return nil, nil, fmt.Errorf("store: read user_plan %d for reset usage: %w", cur.ID, err)
		}
		if _, _, err := resetUserPlanUsageTx(ctx, tx, cur.ID, fresh, nowUnix, now, loc); err != nil {
			return nil, nil, err
		}

		fb := cur
		fb.PlanID = fresh.PlanID
		fb.UsedBytes = 0
		fallbacks[i] = fb

		nodes, err := s.planNodeIDsTx(ctx, tx, fresh.PlanID)
		if err != nil {
			return nil, nil, err
		}
		affected = mergeNodeIDs(affected, nodes)
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, affected, now); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit batch reset usage: %w", err)
	}

	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	updated := make([]UserPlan, 0, len(targets))
	for i, cur := range targets {
		u, err := s.GetUserPlan(readCtx, cur.ID, nowUnix, loc)
		if err != nil {
			slog.Default().Warn("store: post-commit readback failed after batch reset usage", "user_plan_id", cur.ID, "err", err)
			updated = append(updated, fallbacks[i])
			continue
		}
		updated = append(updated, u)
	}
	return updated, affected, nil
}

// CalcChangedPlanExpiry 计算更换套餐后新实例的到期时间戳，并统一校验 2100-12-31 上界（R2-18）。
// keepExpiry=true 时保留被替换实例中的最长有效期（若存在永久实例则保持 0）。
func CalcChangedPlanExpiry(replaced []UserPlan, toPlan Plan, keepExpiry bool, nowUnix int64) (int64, error) {
	if keepExpiry && len(replaced) > 0 {
		var maxExp int64
		for _, r := range replaced {
			if r.ExpiresAt == 0 {
				return 0, nil
			}
			if r.ExpiresAt > maxExp {
				maxExp = r.ExpiresAt
			}
		}
		if maxExp < 0 || maxExp > MaxPlanExpiryUnix {
			return 0, fmt.Errorf("%w: expiry exceeds 2100-12-31", ErrLimitExceeded)
		}
		return maxExp, nil
	}
	return CalcExpiryFromBase(nowUnix, toPlan.DurationDays)
}

// ChangeUserPlans 在同一事务内重读并删除用户的全部 fromPlanID 实例、创建一份 toPlanID 实例（用量从 0 开始），
// 并在同一事务内计算受影响节点并递增其 revision。
func (s *Store) ChangeUserPlans(ctx context.Context, userID int64, replaced []UserPlan, toPlan Plan, keepExpiry bool, nowUnix int64, loc *time.Location) (UserPlan, []int64, error) {
	if len(replaced) == 0 {
		return UserPlan{}, nil, ErrNotFound
	}
	fromPlanID := replaced[0].PlanID
	now := Now()

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin change_plan for user %d: %w", userID, err)
	}
	defer tx.Rollback()

	// 事务内重读要替换的实例，避免与单用户接口并发导致丢更新或凭空开通
	rows, err := tx.QueryContext(ctx, `
		SELECT id, plan_id, expires_at, priority
		FROM user_plans
		WHERE user_id = ? AND plan_id = ?
		ORDER BY id ASC`, userID, fromPlanID)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: read old user_plans for user %d plan %d: %w", userID, fromPlanID, err)
	}
	var freshReplaced []UserPlan
	for rows.Next() {
		var r UserPlan
		if err := rows.Scan(&r.ID, &r.PlanID, &r.ExpiresAt, &r.Priority); err != nil {
			rows.Close()
			return UserPlan{}, nil, fmt.Errorf("store: scan old user_plan for user %d: %w", userID, err)
		}
		freshReplaced = append(freshReplaced, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return UserPlan{}, nil, fmt.Errorf("store: iterate old user_plans for user %d: %w", userID, err)
	}
	rows.Close()
	if len(freshReplaced) == 0 {
		return UserPlan{}, nil, ErrNotFound
	}

	var existingTarget int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plans WHERE user_id = ? AND plan_id = ?`, userID, toPlan.ID).Scan(&existingTarget); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: check existing target plan for user %d: %w", userID, err)
	}
	if existingTarget > 0 {
		return UserPlan{}, nil, ErrUserPlanConflict
	}

	expiresAt, err := CalcChangedPlanExpiry(freshReplaced, toPlan, keepExpiry, nowUnix)
	if err != nil {
		return UserPlan{}, nil, err
	}
	priority := freshReplaced[0].Priority
	for _, r := range freshReplaced[1:] {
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

	if toPlan.PeriodKind == "" {
		toPlan.PeriodKind = PeriodMonthly
	}
	if toPlan.PeriodKind == PeriodDays && toPlan.PeriodDays <= 0 {
		toPlan.PeriodDays = 30
	}
	if toPlan.CountMode == "" {
		toPlan.CountMode = CountModeBoth
	}
	if toPlan.Multiplier == 0 {
		toPlan.Multiplier = 1
	}

	candidate := UserPlan{
		QuotaBytes: toPlan.QuotaBytes,
		PeriodKind: toPlan.PeriodKind,
		PeriodDays: toPlan.PeriodDays,
		ResetDay:   toPlan.ResetDay,
		CountMode:  toPlan.CountMode,
		Multiplier: toPlan.Multiplier,
		RateMbps:   toPlan.RateMbps,
		MaxConns:   toPlan.MaxConns,
		StartsAt:   nowUnix,
		ExpiresAt:  expiresAt,
		Priority:   priority,
	}
	if err := ValidateUserPlanFields(candidate); err != nil {
		return UserPlan{}, nil, err
	}
	pStart, _ := CalcPeriodWindow(candidate, nowUnix, loc)

	delRes, err := tx.ExecContext(ctx, `DELETE FROM user_plans WHERE user_id = ? AND plan_id = ?`, userID, fromPlanID)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: delete old user_plans for user %d plan %d: %w", userID, fromPlanID, err)
	}
	if deleted, rerr := delRes.RowsAffected(); rerr == nil && deleted == 0 {
		return UserPlan{}, nil, ErrNotFound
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
	if err := recordUserPlanTermsHistoryTx(
		ctx, tx, newID, toPlan.ID, 0,
		priority, toPlan.CountMode, toPlan.Multiplier, toPlan.PeriodKind, toPlan.PeriodDays, toPlan.ResetDay, status,
	); err != nil {
		return UserPlan{}, nil, err
	}

	userNodes, err := s.affectedNodeIDsForUserTx(ctx, tx, userID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	fromNodes, err := s.planNodeIDsTx(ctx, tx, fromPlanID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	toNodes, err := s.planNodeIDsTx(ctx, tx, toPlan.ID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	affected := mergeNodeIDs(mergeNodeIDs(userNodes, fromNodes), toNodes)
	if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
		return UserPlan{}, nil, err
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, affected, now); err != nil {
		return UserPlan{}, nil, err
	}

	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit change_plan for user %d: %w", userID, err)
	}
	s.InvalidateOnlineIPLimitsCache()

	fallback := UserPlan{
		ID:         newID,
		UserID:     userID,
		PlanID:     toPlan.ID,
		PlanName:   toPlan.Name,
		QuotaBytes: toPlan.QuotaBytes,
		PeriodKind: toPlan.PeriodKind,
		PeriodDays: toPlan.PeriodDays,
		ResetDay:   toPlan.ResetDay,
		CountMode:  toPlan.CountMode,
		Multiplier: toPlan.Multiplier,
		RateMbps:   toPlan.RateMbps,
		MaxConns:   toPlan.MaxConns,
		StartsAt:   nowUnix,
		ExpiresAt:  expiresAt,
		Priority:   priority,
		Status:     status,
	}

	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	created, err := s.GetUserPlan(readCtx, newID, nowUnix, loc)
	if err != nil {
		slog.Default().Warn("store: post-commit readback failed after change_plan", "user_id", userID, "user_plan_id", newID, "err", err)
		return fallback, affected, nil
	}
	return created, affected, nil
}
