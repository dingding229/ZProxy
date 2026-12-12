package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

const (
	// BillingBucketRetentionDays 是计费差分桶（user_plan_usage_buckets）的保留天数（N24）。
	// Agent 最长离线补报窗口 7 天（主控 H13 授权历史 8 天），差分桶保留 14 天（留足 6 天余量），
	// 与 730 天套餐周期汇总表 user_plan_usage 解耦，避免长期堆积数百万行。
	BillingBucketRetentionDays = 14
	// BillingBucketCleanupBatchSize 是单次分块清理计费桶的最大行数，避免单条长写事务阻塞正常入账。
	BillingBucketCleanupBatchSize = 5000
)

type planBucketCharge struct {
	plan         UserPlan
	termsVersion int64
	periodStart  int64
	periodEnd    int64
	addUp        uint64
	addDown      uint64
}

// applyPlanBucketChargesTx 按 (user_plan_id, period_start, node_id, hour, terms_version) 最小计费单元执行增量差分扣费（R2-03 / N02）：
//   delta = f(old_up + add_up, old_down + add_down) - f(old_up, old_down)
// 其中 f 为该样本 UTC 小时起点（hour-floor）生效条款（count_mode + multiplier 四舍五入）的 CalcCountedBytes；
// 条款切换后 terms_version 变化，新流量进入新桶不与旧桶差分。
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
	// 按 (user_plan_id, period_start, terms_version) 确定性排序，避免并发事务潜在加锁顺序差异
	sort.Slice(charges, func(i, j int) bool {
		if charges[i].plan.ID != charges[j].plan.ID {
			return charges[i].plan.ID < charges[j].plan.ID
		}
		if charges[i].periodStart != charges[j].periodStart {
			return charges[i].periodStart < charges[j].periodStart
		}
		return charges[i].termsVersion < charges[j].termsVersion
	})

	readStmt, err := tx.PrepareContext(ctx, `
		SELECT up_bytes, down_bytes
		  FROM user_plan_usage_buckets
		 WHERE user_plan_id = ? AND period_start = ? AND node_id = ? AND hour = ? AND terms_version = ?`)
	if err != nil {
		return fmt.Errorf("store: prepare read user_plan_usage_buckets: %w", err)
	}
	defer readStmt.Close()

	upsertBucketStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO user_plan_usage_buckets (user_plan_id, period_start, node_id, hour, terms_version, up_bytes, down_bytes, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_plan_id, period_start, node_id, hour, terms_version) DO UPDATE SET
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

	resetCutoffStmt, err := tx.PrepareContext(ctx, `
		SELECT reset_before_hour FROM user_plan_usage WHERE user_plan_id = ? AND period_start = ?`)
	if err != nil {
		return fmt.Errorf("store: prepare read user_plan_usage reset_before_hour: %w", err)
	}
	defer resetCutoffStmt.Close()

	for _, c := range charges {
		if c.addUp == 0 && c.addDown == 0 {
			continue
		}
		// R4-H06：若该周期已记录清零截止小时水位且本样本早于清零所在 UTC 小时，跳过套餐扣费防止旧样本重建已清桶。
		var resetBeforeHour int64
		if err := resetCutoffStmt.QueryRowContext(ctx, c.plan.ID, c.periodStart).Scan(&resetBeforeHour); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: read reset_before_hour for plan %d: %w", c.plan.ID, err)
		}
		if resetBeforeHour > 0 && hourStart < resetBeforeHour {
			continue
		}
		var oldUp, oldDown int64
		if err := readStmt.QueryRowContext(ctx, c.plan.ID, c.periodStart, nodeID, hourStart, c.termsVersion).Scan(&oldUp, &oldDown); err != nil && !errors.Is(err, sql.ErrNoRows) {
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

		if _, err := upsertBucketStmt.ExecContext(ctx, c.plan.ID, c.periodStart, nodeID, hourStart, c.termsVersion, newUp, newDown, now); err != nil {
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

// resetUserPlanUsageTx 是单人与批量清零共用的事务内重置函数（N01 / R4-H06）：
// 原子清零当期 user_plan_usage.used_bytes、记录 reset_before_hour 截止水位、删除当期全部计费桶（含所有 terms_version），并重置告警标记。
func resetUserPlanUsageTx(ctx context.Context, tx *sql.Tx, userPlanID int64, up UserPlan, nowUnix, now int64, loc *time.Location) (int64, int64, error) {
	ps, pe := CalcPeriodWindow(up, nowUnix, loc)
	resetHour := HourStartUnix(nowUnix)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, reset_before_hour, updated_at)
		VALUES (?, ?, ?, 0, 0, ?, ?)
		ON CONFLICT(user_plan_id, period_start) DO UPDATE SET
		  period_end        = excluded.period_end,
		  used_bytes        = 0,
		  reset_before_hour = MAX(reset_before_hour, excluded.reset_before_hour),
		  updated_at        = excluded.updated_at`,
		userPlanID, ps, pe, resetHour, now,
	); err != nil {
		return 0, 0, fmt.Errorf("store: reset usage user_plan %d: %w", userPlanID, err)
	}
	if err := deletePlanUsageBucketsForPeriodTx(ctx, tx, userPlanID, ps); err != nil {
		return 0, 0, err
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE user_plans SET warned_80 = 0, warned_100 = 0, updated_at = ? WHERE id = ?`,
		now, userPlanID,
	)
	if err != nil {
		return 0, 0, fmt.Errorf("store: reset warn flags user_plan %d: %w", userPlanID, err)
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return 0, 0, ErrNotFound
	}
	return ps, pe, nil
}

// CleanupOldUserPlanUsageBuckets 分块清理早于 cutoffUnix 的计费差分桶（每批 <= BillingBucketCleanupBatchSize 行，N24）。
func (s *Store) CleanupOldUserPlanUsageBuckets(ctx context.Context, cutoffUnix int64) (int64, error) {
	var total int64
	for {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		res, err := s.DB.ExecContext(ctx, `
			DELETE FROM user_plan_usage_buckets
			 WHERE rowid IN (
			   SELECT rowid FROM user_plan_usage_buckets WHERE hour < ? LIMIT ?
			 )`, cutoffUnix, BillingBucketCleanupBatchSize)
		if err != nil {
			return total, fmt.Errorf("store: cleanup user_plan_usage_buckets: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, fmt.Errorf("store: cleanup user_plan_usage_buckets rows: %w", err)
		}
		total += n
		if n < BillingBucketCleanupBatchSize {
			break
		}
	}
	return total, nil
}
