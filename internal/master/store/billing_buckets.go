package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
)

type planBucketCharge struct {
	plan        UserPlan
	periodStart int64
	periodEnd   int64
	addUp       uint64
	addDown     uint64
}

// applyPlanBucketChargesTx 按 (user_plan_id, period_start, node_id, hour) 最小计费单元执行增量差分扣费（R2-03）：
//   delta = f(old_up + add_up, old_down + add_down) - f(old_up, old_down)
// 其中 f 为当前入账时刻生效套餐条款（count_mode + multiplier 四舍五入）的 CalcCountedBytes。
// 同一流量轨迹在同桶内无论在线逐批、离线压缩或任意拆分/乱序入账，总扣费严格等于 f(total_up, total_down)。
func (s *Store) applyPlanBucketChargesTx(
	ctx context.Context,
	tx *sql.Tx,
	nodeID int64,
	hourStart int64,
	now int64,
	charges []planBucketCharge,
) error {
	if len(charges) == 0 {
		return nil
	}
	// 按 (user_plan_id, period_start) 确定性排序，避免并发事务潜在加锁顺序差异
	sort.Slice(charges, func(i, j int) bool {
		if charges[i].plan.ID != charges[j].plan.ID {
			return charges[i].plan.ID < charges[j].plan.ID
		}
		return charges[i].periodStart < charges[j].periodStart
	})

	readStmt, err := tx.PrepareContext(ctx, `
		SELECT up_bytes, down_bytes
		  FROM user_plan_usage_buckets
		 WHERE user_plan_id = ? AND period_start = ? AND node_id = ? AND hour = ?`)
	if err != nil {
		return fmt.Errorf("store: prepare read user_plan_usage_buckets: %w", err)
	}
	defer readStmt.Close()

	upsertBucketStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO user_plan_usage_buckets (user_plan_id, period_start, node_id, hour, up_bytes, down_bytes, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_plan_id, period_start, node_id, hour) DO UPDATE SET
		  up_bytes   = excluded.up_bytes,
		  down_bytes = excluded.down_bytes,
		  updated_at = excluded.updated_at`)
	if err != nil {
		return fmt.Errorf("store: prepare upsert user_plan_usage_buckets: %w", err)
	}
	defer upsertBucketStmt.Close()

	usageStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
		VALUES (?, ?, ?, ?, 0, ?)
		ON CONFLICT(user_plan_id, period_start) DO UPDATE SET
		  period_end = excluded.period_end,
		  used_bytes = used_bytes + excluded.used_bytes,
		  updated_at = excluded.updated_at`)
	if err != nil {
		return fmt.Errorf("store: prepare user_plan_usage upsert: %w", err)
	}
	defer usageStmt.Close()

	for _, c := range charges {
		if c.addUp == 0 && c.addDown == 0 {
			continue
		}
		var oldUp, oldDown int64
		if err := readStmt.QueryRowContext(ctx, c.plan.ID, c.periodStart, nodeID, hourStart).Scan(&oldUp, &oldDown); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: read usage bucket for plan %d: %w", c.plan.ID, err)
		}
		if oldUp < 0 {
			oldUp = 0
		}
		if oldDown < 0 {
			oldDown = 0
		}
		newUp := saturatingAddInt64(oldUp, int64(c.addUp))
		newDown := saturatingAddInt64(oldDown, int64(c.addDown))

		if _, err := upsertBucketStmt.ExecContext(ctx, c.plan.ID, c.periodStart, nodeID, hourStart, newUp, newDown, now); err != nil {
			return fmt.Errorf("store: upsert usage bucket for plan %d: %w", c.plan.ID, err)
		}

		oldCounted := CalcCountedBytes(uint64(oldUp), uint64(oldDown), c.plan.CountMode, c.plan.Multiplier)
		newCounted := CalcCountedBytes(uint64(newUp), uint64(newDown), c.plan.CountMode, c.plan.Multiplier)
		delta := newCounted - oldCounted
		if delta <= 0 {
			continue
		}
		if _, err := usageStmt.ExecContext(ctx, c.plan.ID, c.periodStart, c.periodEnd, delta, now); err != nil {
			return fmt.Errorf("store: upsert user_plan_usage for plan %d: %w", c.plan.ID, err)
		}
	}
	return nil
}

func deletePlanUsageBucketsForPeriodTx(ctx context.Context, tx *sql.Tx, userPlanID, periodStart int64) error {
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM user_plan_usage_buckets WHERE user_plan_id = ? AND period_start = ?`,
		userPlanID, periodStart,
	); err != nil {
		return fmt.Errorf("store: clear usage buckets for plan %d period %d: %w", userPlanID, periodStart, err)
	}
	return nil
}
