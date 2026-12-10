package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	cur, err := s.GetUserPlan(ctx, req.ID, nowUnix, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	if req.QuotaBytes != nil {
		cur.QuotaBytes = *req.QuotaBytes
	}
	if req.PeriodKind != nil {
		cur.PeriodKind = *req.PeriodKind
	}
	if req.PeriodDays != nil {
		cur.PeriodDays = *req.PeriodDays
	}
	if req.ResetDay != nil {
		cur.ResetDay = *req.ResetDay
	}
	if req.CountMode != nil {
		cur.CountMode = *req.CountMode
	}
	if req.Multiplier != nil {
		cur.Multiplier = *req.Multiplier
	}
	if req.RateMbps != nil {
		cur.RateMbps = *req.RateMbps
	}
	if req.MaxConns != nil {
		cur.MaxConns = *req.MaxConns
	}
	warnedExp := cur.WarnedExpiring
	if req.ExpiresAt != nil {
		if *req.ExpiresAt != cur.ExpiresAt {
			warnedExp = false
		}
		cur.ExpiresAt = *req.ExpiresAt
	}
	if req.Priority != nil {
		cur.Priority = *req.Priority
	}
	if req.Note != nil {
		cur.Note = *req.Note
	}

	if _, err := s.DB.ExecContext(ctx, `
		UPDATE user_plans
		SET quota_bytes = ?, period_kind = ?, period_days = ?, reset_day = ?,
		    count_mode = ?, multiplier = ?, rate_mbps = ?, max_conns = ?,
		    expires_at = ?, priority = ?, warned_expiring = ?, note = ?, updated_at = ?
		WHERE id = ?`,
		cur.QuotaBytes, cur.PeriodKind, cur.PeriodDays, cur.ResetDay,
		cur.CountMode, cur.Multiplier, cur.RateMbps, cur.MaxConns,
		cur.ExpiresAt, cur.Priority, boolToInt(warnedExp), cur.Note, Now(), cur.ID,
	); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: update user_plan %d: %w", cur.ID, err)
	}
	updated, err := s.GetUserPlan(ctx, cur.ID, nowUnix, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	nodes, _ := s.PlanNodeIDs(ctx, updated.PlanID)
	return updated, nodes, nil
}

func (s *Store) DeleteUserPlan(ctx context.Context, id int64) (UserPlan, []int64, error) {
	cur, err := s.GetUserPlan(ctx, id, Now(), nil)
	if err != nil {
		return UserPlan{}, nil, err
	}
	planNodes, _ := s.PlanNodeIDs(ctx, cur.PlanID)
	userNodes, _ := s.AffectedNodeIDsForUser(ctx, cur.UserID)

	if _, err := s.DB.ExecContext(ctx, `DELETE FROM user_plans WHERE id = ?`, id); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: delete user_plan %d: %w", id, err)
	}
	return cur, mergeNodeIDs(planNodes, userNodes), nil
}

// RenewUserPlan 续期用户套餐。days > 0 按 days 延长；days == 0 按模板 duration_days 延长（若模板为 0 则设为永久）。

func (s *Store) RenewUserPlan(ctx context.Context, id int64, days int, nowUnix int64, loc *time.Location) (UserPlan, []int64, error) {
	cur, err := s.GetUserPlan(ctx, id, nowUnix, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	if days == 0 {
		plan, err := s.GetPlan(ctx, cur.PlanID)
		if err != nil {
			return UserPlan{}, nil, err
		}
		days = plan.DurationDays
	}

	var newExpires int64
	if days > 0 {
		base := nowUnix
		if cur.ExpiresAt > base {
			base = cur.ExpiresAt
		}
		newExpires = base + int64(days)*86400
	} else {
		newExpires = 0 // 永久
	}

	newStatus := cur.Status
	if cur.Status == PlanStatusExpired {
		newStatus = PlanStatusActive
	}
	if _, err := s.DB.ExecContext(ctx, `
		UPDATE user_plans
		SET expires_at = ?, status = ?, warned_expiring = 0, updated_at = ?
		WHERE id = ?`,
		newExpires, newStatus, Now(), id,
	); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: renew user_plan %d: %w", id, err)
	}
	updated, err := s.GetUserPlan(ctx, id, nowUnix, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	nodes, _ := s.PlanNodeIDs(ctx, updated.PlanID)
	return updated, nodes, nil
}

// AddUserPlanTraffic 在当前周期累加临时附加额度 extra_bytes（单事务更新用量并清零告警标记）。
func (s *Store) AddUserPlanTraffic(ctx context.Context, id int64, extraBytes int64, nowUnix int64, loc *time.Location) (UserPlan, []int64, error) {
	cur, err := s.GetUserPlan(ctx, id, nowUnix, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	ps, pe := CalcPeriodWindow(cur, nowUnix, loc)
	now := Now()

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin add traffic user_plan %d: %w", id, err)
	}
	defer tx.Rollback()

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
	if _, err := tx.ExecContext(ctx, `UPDATE user_plans SET warned_80 = 0, warned_100 = 0, updated_at = ? WHERE id = ?`, now, id); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: reset warn flags user_plan %d: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit add traffic user_plan %d: %w", id, err)
	}

	updated, err := s.GetUserPlan(ctx, id, nowUnix, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	nodes, _ := s.PlanNodeIDs(ctx, updated.PlanID)
	return updated, nodes, nil
}

// ResetUserPlanUsage 重置当前周期已用流量并清除告警标记（单事务）。
func (s *Store) ResetUserPlanUsage(ctx context.Context, id int64, nowUnix int64, loc *time.Location) (UserPlan, []int64, error) {
	cur, err := s.GetUserPlan(ctx, id, nowUnix, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	ps, pe := CalcPeriodWindow(cur, nowUnix, loc)
	now := Now()

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin reset usage user_plan %d: %w", id, err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
		VALUES (?, ?, ?, 0, 0, ?)
		ON CONFLICT(user_plan_id, period_start) DO UPDATE SET
		  period_end = excluded.period_end,
		  used_bytes = 0,
		  updated_at = excluded.updated_at`,
		id, ps, pe, now,
	); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: reset usage user_plan %d: %w", id, err)
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE user_plans SET warned_80 = 0, warned_100 = 0, updated_at = ? WHERE id = ?`, now, id,
	); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: reset warn flags user_plan %d: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit reset usage user_plan %d: %w", id, err)
	}

	updated, err := s.GetUserPlan(ctx, id, nowUnix, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	nodes, _ := s.PlanNodeIDs(ctx, updated.PlanID)
	return updated, nodes, nil
}

// SetUserPlanDisabled 手动停用或重新启用用户套餐。
func (s *Store) SetUserPlanDisabled(ctx context.Context, id int64, disabled bool, nowUnix int64, loc *time.Location) (UserPlan, string, []int64, error) {
	cur, err := s.GetUserPlan(ctx, id, nowUnix, loc)
	if err != nil {
		return UserPlan{}, "", nil, err
	}
	oldStatus := cur.Status
	newStatus := PlanStatusActive
	var deactivatedAt int64
	if disabled {
		newStatus = PlanStatusDisabled
		deactivatedAt = nowUnix
	}
	if _, err := s.DB.ExecContext(ctx, `
		UPDATE user_plans SET status = ?, deactivated_at = ?, updated_at = ? WHERE id = ?`,
		newStatus, deactivatedAt, Now(), id,
	); err != nil {
		return UserPlan{}, "", nil, fmt.Errorf("store: set user_plan %d disabled=%v: %w", id, disabled, err)
	}
	updated, err := s.GetUserPlan(ctx, id, nowUnix, loc)
	if err != nil {
		return UserPlan{}, "", nil, err
	}
	nodes, _ := s.PlanNodeIDs(ctx, updated.PlanID)
	return updated, oldStatus, nodes, nil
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
func (s *Store) chargeTrafficItemsTx(
	ctx context.Context,
	tx *sql.Tx,
	reportTime int64,
	tagToID map[string]int64,
	items []wire.TrafficItem,
	loc *time.Location,
) error {
	if len(items) == 0 {
		return nil
	}
	now := Now()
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

		// 优先匹配覆盖此入站的 active 套餐（priority ASC, id ASC）
		var up UserPlan
		var found bool
		row := tx.QueryRowContext(ctx, `
			SELECT up.id, up.period_kind, up.period_days, up.reset_day, up.count_mode, up.multiplier, up.starts_at
			FROM user_plans up
			JOIN plan_inbounds pi ON pi.plan_id = up.plan_id
			WHERE up.user_id = ? AND pi.inbound_id = ? AND up.status = 'active'
			ORDER BY up.priority ASC, up.id ASC
			LIMIT 1`, it.UserID, inbID)
		if err := row.Scan(&up.ID, &up.PeriodKind, &up.PeriodDays, &up.ResetDay, &up.CountMode, &up.Multiplier, &up.StartsAt); err == nil {
			found = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: find active user_plan for charge: %w", err)
		}

		// 找不到 active 套餐（如在途尾流量）：记到最近失效的覆盖套餐上，不丢
		if !found {
			row2 := tx.QueryRowContext(ctx, `
				SELECT up.id, up.period_kind, up.period_days, up.reset_day, up.count_mode, up.multiplier, up.starts_at
				FROM user_plans up
				JOIN plan_inbounds pi ON pi.plan_id = up.plan_id
				WHERE up.user_id = ? AND pi.inbound_id = ? AND up.status != 'active'
				ORDER BY up.deactivated_at DESC, up.updated_at DESC, up.id DESC
				LIMIT 1`, it.UserID, inbID)
			if err := row2.Scan(&up.ID, &up.PeriodKind, &up.PeriodDays, &up.ResetDay, &up.CountMode, &up.Multiplier, &up.StartsAt); err == nil {
				found = true
			} else if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("store: find fallback user_plan for charge: %w", err)
			}
		}

		if !found {
			continue
		}

		delta := CalcCountedBytes(it.Up, it.Down, up.CountMode, up.Multiplier)
		if delta <= 0 {
			continue
		}
		ps, pe := CalcPeriodWindow(up, reportTime, loc)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
			VALUES (?, ?, ?, ?, 0, ?)
			ON CONFLICT(user_plan_id, period_start) DO UPDATE SET
			  period_end = excluded.period_end,
			  used_bytes = used_bytes + excluded.used_bytes,
			  updated_at = excluded.updated_at`,
			up.ID, ps, pe, delta, now,
		); err != nil {
			return fmt.Errorf("store: upsert user_plan_usage for plan %d: %w", up.ID, err)
		}
	}
	return nil
}

// CleanupOldUserPlanUsage 删除已结束且早于 cutoffUnix 的历史套餐周期用量记录。
func (s *Store) CleanupOldUserPlanUsage(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM user_plan_usage WHERE period_end > 0 AND period_end < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup user_plan_usage: %w", err)
	}
	return res.RowsAffected()
}
