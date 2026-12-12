package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// recordPlanInboundsHistoryTx 在模板创建或入站集合变更时追加一条生效历史（N02）。
// effectiveFrom=0 表示模板初始创建版本；变更时传 Now()，若入站集合未变化则不重复追加。
func recordPlanInboundsHistoryTx(ctx context.Context, tx *sql.Tx, planID int64, inboundIDs []int64, effectiveFrom int64) error {
	sorted := dedupPositiveIDs(inboundIDs)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	b, err := json.Marshal(sorted)
	if err != nil {
		return fmt.Errorf("store: marshal plan_inbounds_history: %w", err)
	}
	encoded := string(b)

	// 若与最新一条记录完全一致则跳过，避免无意义写入
	var prev string
	err = tx.QueryRowContext(ctx,
		`SELECT inbound_ids FROM plan_inbounds_history WHERE plan_id = ? ORDER BY effective_from DESC, id DESC LIMIT 1`,
		planID,
	).Scan(&prev)
	if err == nil && prev == encoded {
		return nil
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO plan_inbounds_history (plan_id, effective_from, inbound_ids) VALUES (?, ?, ?)`,
		planID, effectiveFrom, encoded,
	); err != nil {
		return fmt.Errorf("store: insert plan_inbounds_history for plan %d: %w", planID, err)
	}
	return nil
}

// recordUserPlanTermsHistoryTx 在用户套餐实例创建或条款变更时追加一条条款历史（N02）。
// effectiveFrom=0 表示实例初始创建版本；变更时传 Now()，若所有计费条款均未变化则跳过。
func recordUserPlanTermsHistoryTx(
	ctx context.Context,
	tx *sql.Tx,
	userPlanID, planID, effectiveFrom int64,
	priority int,
	countMode string,
	multiplier float64,
	periodKind string,
	periodDays, resetDay int,
) error {
	var (
		prevPlanID    int64
		prevPriority  int
		prevCountMode string
		prevMult      float64
		prevKind      string
		prevDays      int
		prevResetDay  int
	)
	err := tx.QueryRowContext(ctx, `
		SELECT plan_id, priority, count_mode, multiplier, period_kind, period_days, reset_day
		  FROM user_plan_terms_history
		 WHERE user_plan_id = ?
		 ORDER BY effective_from DESC, id DESC
		 LIMIT 1`, userPlanID,
	).Scan(&prevPlanID, &prevPriority, &prevCountMode, &prevMult, &prevKind, &prevDays, &prevResetDay)
	if err == nil &&
		prevPlanID == planID &&
		prevPriority == priority &&
		prevCountMode == countMode &&
		prevMult == multiplier &&
		prevKind == periodKind &&
		prevDays == periodDays &&
		prevResetDay == resetDay {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_plan_terms_history
		  (user_plan_id, plan_id, effective_from, priority, count_mode, multiplier, period_kind, period_days, reset_day)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userPlanID, planID, effectiveFrom, priority, countMode, multiplier, periodKind, periodDays, resetDay,
	); err != nil {
		return fmt.Errorf("store: insert user_plan_terms_history for user_plan %d: %w", userPlanID, err)
	}
	return nil
}

// recordUserPlanTermsHistoryForPlanTx 在模板同步（SyncPlanToUserPlans）或模板删除迁移（DeletePlan）后，
// 为该模板下的全部 user_plans 追加最新条款历史行（N02）。
func recordUserPlanTermsHistoryForPlanTx(ctx context.Context, tx *sql.Tx, planID, effectiveFrom int64) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, plan_id, priority, count_mode, multiplier, period_kind, period_days, reset_day
		  FROM user_plans
		 WHERE plan_id = ?`, planID)
	if err != nil {
		return fmt.Errorf("store: list user_plans for terms history (plan %d): %w", planID, err)
	}
	type rowItem struct {
		id         int64
		planID     int64
		priority   int
		countMode  string
		multiplier float64
		periodKind string
		periodDays int
		resetDay   int
	}
	var list []rowItem
	for rows.Next() {
		var it rowItem
		if err := rows.Scan(&it.id, &it.planID, &it.priority, &it.countMode, &it.multiplier, &it.periodKind, &it.periodDays, &it.resetDay); err != nil {
			rows.Close()
			return fmt.Errorf("store: scan user_plan for terms history: %w", err)
		}
		list = append(list, it)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, it := range list {
		if err := recordUserPlanTermsHistoryTx(
			ctx, tx, it.id, it.planID, effectiveFrom,
			it.priority, it.countMode, it.multiplier, it.periodKind, it.periodDays, it.resetDay,
		); err != nil {
			return err
		}
	}
	return nil
}

type historicalPlanTerms struct {
	termsVersion int64
	planID       int64
	priority     int
	countMode    string
	multiplier   float64
	periodKind   string
	periodDays   int
	resetDay     int
}

// loadPlanInboundsAtHourTx 批量查询一组 plan_id 在 hourStart 时刻生效的入站集合（N02）。
// 优先取 plan_inbounds_history 中 effective_from <= hourStart 的最新一条，若不存在则回退当前 plan_inbounds。
func loadPlanInboundsAtHourTx(ctx context.Context, tx *sql.Tx, planIDs []int64, hourStart int64) (map[int64]map[int64]struct{}, error) {
	out := make(map[int64]map[int64]struct{}, len(planIDs))
	if len(planIDs) == 0 {
		return out, nil
	}
	const chunkSize = 400
	for off := 0; off < len(planIDs); off += chunkSize {
		end := off + chunkSize
		if end > len(planIDs) {
			end = len(planIDs)
		}
		chunk := planIDs[off:end]
		ph := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		for i, id := range chunk {
			ph[i] = "?"
			args = append(args, id)
		}
		args = append(args, hourStart)
		rows, err := tx.QueryContext(ctx, `
			SELECT plan_id, inbound_ids
			  FROM plan_inbounds_history
			 WHERE plan_id IN (`+strings.Join(ph, ",")+`)
			   AND effective_from <= ?
			 ORDER BY plan_id ASC, effective_from DESC, id DESC`, args...)
		if err != nil {
			return nil, fmt.Errorf("store: query plan_inbounds_history: %w", err)
		}
		for rows.Next() {
			var pid int64
			var raw string
			if err := rows.Scan(&pid, &raw); err != nil {
				rows.Close()
				return nil, fmt.Errorf("store: scan plan_inbounds_history: %w", err)
			}
			if _, already := out[pid]; already {
				continue
			}
			var ids []int64
			_ = json.Unmarshal([]byte(raw), &ids)
			set := make(map[int64]struct{}, len(ids))
			for _, iid := range ids {
				if iid > 0 {
					set[iid] = struct{}{}
				}
			}
			out[pid] = set
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}

	// 对尚未写入历史表的 plan_id（极少数外部直接写库场景）回退当前 plan_inbounds
	var missing []int64
	for _, pid := range planIDs {
		if _, ok := out[pid]; !ok {
			missing = append(missing, pid)
		}
	}
	if len(missing) > 0 {
		ph := make([]string, len(missing))
		args := make([]any, len(missing))
		for i, id := range missing {
			ph[i] = "?"
			args[i] = id
			out[id] = make(map[int64]struct{})
		}
		rows, err := tx.QueryContext(ctx,
			`SELECT plan_id, inbound_id FROM plan_inbounds WHERE plan_id IN (`+strings.Join(ph, ",")+`)`,
			args...,
		)
		if err != nil {
			return nil, fmt.Errorf("store: fallback plan_inbounds: %w", err)
		}
		for rows.Next() {
			var pid, iid int64
			if err := rows.Scan(&pid, &iid); err != nil {
				rows.Close()
				return nil, err
			}
			out[pid][iid] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

// loadUserPlanTermsAtHourTx 批量查询一组 user_plan_id 在 hourStart 时刻生效的条款版本（N02）。
func loadUserPlanTermsAtHourTx(ctx context.Context, tx *sql.Tx, userPlanIDs []int64, hourStart int64) (map[int64]historicalPlanTerms, error) {
	out := make(map[int64]historicalPlanTerms, len(userPlanIDs))
	if len(userPlanIDs) == 0 {
		return out, nil
	}
	const chunkSize = 400
	for off := 0; off < len(userPlanIDs); off += chunkSize {
		end := off + chunkSize
		if end > len(userPlanIDs) {
			end = len(userPlanIDs)
		}
		chunk := userPlanIDs[off:end]
		ph := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		for i, id := range chunk {
			ph[i] = "?"
			args = append(args, id)
		}
		args = append(args, hourStart)
		rows, err := tx.QueryContext(ctx, `
			SELECT id, user_plan_id, plan_id, priority, count_mode, multiplier, period_kind, period_days, reset_day
			  FROM user_plan_terms_history
			 WHERE user_plan_id IN (`+strings.Join(ph, ",")+`)
			   AND effective_from <= ?
			 ORDER BY user_plan_id ASC, effective_from DESC, id DESC`, args...)
		if err != nil {
			return nil, fmt.Errorf("store: query user_plan_terms_history: %w", err)
		}
		for rows.Next() {
			var upID int64
			var h historicalPlanTerms
			if err := rows.Scan(&h.termsVersion, &upID, &h.planID, &h.priority, &h.countMode, &h.multiplier, &h.periodKind, &h.periodDays, &h.resetDay); err != nil {
				rows.Close()
				return nil, fmt.Errorf("store: scan user_plan_terms_history: %w", err)
			}
			if _, already := out[upID]; already {
				continue
			}
			out[upID] = h
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}
