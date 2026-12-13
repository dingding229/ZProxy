package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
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
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: read latest plan_inbounds_history for plan %d: %w", planID, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO plan_inbounds_history (plan_id, effective_from, inbound_ids) VALUES (?, ?, ?)`,
		planID, effectiveFrom, encoded,
	); err != nil {
		return fmt.Errorf("store: insert plan_inbounds_history for plan %d: %w", planID, err)
	}
	return nil
}

// recordUserPlanTermsHistoryTx 在用户套餐实例创建、条款或状态变更时追加一条条款历史（N02 / R4-H05）。
// effectiveFrom=0 表示实例初始创建版本；变更时传 Now()，若所有计费条款及状态均未变化则跳过。
func recordUserPlanTermsHistoryTx(
	ctx context.Context,
	tx *sql.Tx,
	userPlanID, planID, effectiveFrom int64,
	priority int,
	countMode string,
	multiplier float64,
	periodKind string,
	periodDays, resetDay int,
	status string,
) error {
	if status == "" {
		status = PlanStatusActive
	}
	var (
		prevPlanID    int64
		prevPriority  int
		prevCountMode string
		prevMult      float64
		prevKind      string
		prevDays      int
		prevResetDay  int
		prevStatus    string
	)
	err := tx.QueryRowContext(ctx, `
		SELECT plan_id, priority, count_mode, multiplier, period_kind, period_days, reset_day, status
		  FROM user_plan_terms_history
		 WHERE user_plan_id = ?
		 ORDER BY effective_from DESC, id DESC
		 LIMIT 1`, userPlanID,
	).Scan(&prevPlanID, &prevPriority, &prevCountMode, &prevMult, &prevKind, &prevDays, &prevResetDay, &prevStatus)
	if err == nil &&
		prevPlanID == planID &&
		prevPriority == priority &&
		prevCountMode == countMode &&
		prevMult == multiplier &&
		prevKind == periodKind &&
		prevDays == periodDays &&
		prevResetDay == resetDay &&
		prevStatus == status {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: read latest user_plan_terms_history for user_plan %d: %w", userPlanID, err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO user_plan_terms_history
		  (user_plan_id, plan_id, effective_from, priority, count_mode, multiplier, period_kind, period_days, reset_day, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userPlanID, planID, effectiveFrom, priority, countMode, multiplier, periodKind, periodDays, resetDay, status,
	); err != nil {
		return fmt.Errorf("store: insert user_plan_terms_history for user_plan %d: %w", userPlanID, err)
	}
	return nil
}

// recordUserPlanTermsHistoryForPlanTx 在模板同步（SyncPlanToUserPlans）或模板删除迁移（DeletePlan）后，
// 为该模板下的全部 user_plans 追加最新条款历史行（N02 / R4-H05）。
func recordUserPlanTermsHistoryForPlanTx(ctx context.Context, tx *sql.Tx, planID, effectiveFrom int64) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, plan_id, priority, count_mode, multiplier, period_kind, period_days, reset_day, status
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
		status     string
	}
	var list []rowItem
	for rows.Next() {
		var it rowItem
		if err := rows.Scan(&it.id, &it.planID, &it.priority, &it.countMode, &it.multiplier, &it.periodKind, &it.periodDays, &it.resetDay, &it.status); err != nil {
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
			it.priority, it.countMode, it.multiplier, it.periodKind, it.periodDays, it.resetDay, it.status,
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
	status       string
}

// loadPlanInboundsAtHourTx 使用索引点查 (plan_id, effective_from DESC, id DESC LIMIT 1) 定位每个 plan_id
// 在 hourStart 时刻生效的入站集合，并合并同小时内 [hourStart, hourStart+3600) 新增授权的入站（R4-H05 / R4-M10）：
//   - 避免扫描全量历史行（O(log N) 索引寻址）；
//   - 同小时新增入站立即放行时不会静默无候选漏计费，且仅依赖 hourStart 保证在线逐批与离线按小时压缩严格等价；
//   - inbound_ids JSON 解码失败返回显式错误（含 plan_id），禁止放行损坏账单。
func loadPlanInboundsAtHourTx(ctx context.Context, tx *sql.Tx, planIDs []int64, hourStart int64) (map[int64]map[int64]struct{}, error) {
	out := make(map[int64]map[int64]struct{}, len(planIDs))
	if len(planIDs) == 0 {
		return out, nil
	}

	baseStmt, err := tx.PrepareContext(ctx, `
		SELECT inbound_ids
		  FROM plan_inbounds_history
		 WHERE plan_id = ? AND effective_from <= ?
		 ORDER BY effective_from DESC, id DESC
		 LIMIT 1`)
	if err != nil {
		return nil, fmt.Errorf("store: prepare plan_inbounds_history base lookup: %w", err)
	}
	defer baseStmt.Close()

	midHourStmt, err := tx.PrepareContext(ctx, `
		SELECT inbound_ids
		  FROM plan_inbounds_history
		 WHERE plan_id = ? AND effective_from > ? AND effective_from < ?
		 ORDER BY effective_from ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: prepare plan_inbounds_history mid-hour lookup: %w", err)
	}
	defer midHourStmt.Close()

	hourEnd := hourStart + 3600
	var missing []int64
	for _, pid := range planIDs {
		var set map[int64]struct{}
		var raw string
		err := baseStmt.QueryRowContext(ctx, pid, hourStart).Scan(&raw)
		if err == nil {
			var ids []int64
			if jerr := json.Unmarshal([]byte(raw), &ids); jerr != nil {
				return nil, fmt.Errorf("store: decode plan_inbounds_history for plan %d: %w", pid, jerr)
			}
			set = make(map[int64]struct{}, len(ids))
			for _, iid := range ids {
				if iid > 0 {
					set[iid] = struct{}{}
				}
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("store: query plan_inbounds_history for plan %d: %w", pid, err)
		}

		// 合并该 UTC 小时内新增授权的入站（R4-H05：与即时配置下发一致，同时保持按 UTC 小时等价）
		mrows, merr := midHourStmt.QueryContext(ctx, pid, hourStart, hourEnd)
		if merr != nil {
			return nil, fmt.Errorf("store: query mid-hour plan_inbounds_history for plan %d: %w", pid, merr)
		}
		for mrows.Next() {
			var mraw string
			if serr := mrows.Scan(&mraw); serr != nil {
				mrows.Close()
				return nil, fmt.Errorf("store: scan mid-hour plan_inbounds_history for plan %d: %w", pid, serr)
			}
			var mids []int64
			if jerr := json.Unmarshal([]byte(mraw), &mids); jerr != nil {
				mrows.Close()
				return nil, fmt.Errorf("store: decode mid-hour plan_inbounds_history for plan %d: %w", pid, jerr)
			}
			if set == nil {
				set = make(map[int64]struct{}, len(mids))
			}
			for _, iid := range mids {
				if iid > 0 {
					set[iid] = struct{}{}
				}
			}
		}
		if rerr := mrows.Err(); rerr != nil {
			mrows.Close()
			return nil, fmt.Errorf("store: iterate mid-hour plan_inbounds_history for plan %d: %w", pid, rerr)
		}
		mrows.Close()

		if set != nil {
			out[pid] = set
		} else {
			missing = append(missing, pid)
		}
	}

	// 对尚未写入历史表的 plan_id（极少数外部直接写库场景）回退当前 plan_sub_nodes
	if len(missing) > 0 {
		fbStmt, err := tx.PrepareContext(ctx, `
			SELECT DISTINCT sn.inbound_id
			FROM plan_sub_nodes psn
			JOIN sub_nodes sn ON sn.id = psn.sub_node_id
			WHERE psn.plan_id = ?`)
		if err != nil {
			return nil, fmt.Errorf("store: prepare fallback plan_sub_nodes: %w", err)
		}
		defer fbStmt.Close()
		for _, pid := range missing {
			set := make(map[int64]struct{})
			rows, qerr := fbStmt.QueryContext(ctx, pid)
			if qerr != nil {
				return nil, fmt.Errorf("store: fallback plan_sub_nodes for plan %d: %w", pid, qerr)
			}
			for rows.Next() {
				var iid int64
				if serr := rows.Scan(&iid); serr != nil {
					rows.Close()
					return nil, serr
				}
				set[iid] = struct{}{}
			}
			if rerr := rows.Err(); rerr != nil {
				rows.Close()
				return nil, rerr
			}
			rows.Close()
			out[pid] = set
		}
	}
	return out, nil
}

// loadUserPlanTermsAtHourTx 使用索引点查 (user_plan_id, effective_from DESC, id DESC LIMIT 1)
// 为每个 user_plan_id 定位截至 hourStart 的唯一最新条款版本（N02 / R4-M10），避免全历史扫描。
func loadUserPlanTermsAtHourTx(ctx context.Context, tx *sql.Tx, userPlanIDs []int64, hourStart int64) (map[int64]historicalPlanTerms, error) {
	out := make(map[int64]historicalPlanTerms, len(userPlanIDs))
	if len(userPlanIDs) == 0 {
		return out, nil
	}
	stmt, err := tx.PrepareContext(ctx, `
		SELECT id, plan_id, priority, count_mode, multiplier, period_kind, period_days, reset_day, status
		  FROM user_plan_terms_history
		 WHERE user_plan_id = ? AND effective_from <= ?
		 ORDER BY effective_from DESC, id DESC
		 LIMIT 1`)
	if err != nil {
		return nil, fmt.Errorf("store: prepare user_plan_terms_history lookup: %w", err)
	}
	defer stmt.Close()

	for _, upID := range userPlanIDs {
		var h historicalPlanTerms
		err := stmt.QueryRowContext(ctx, upID, hourStart).Scan(
			&h.termsVersion, &h.planID, &h.priority, &h.countMode, &h.multiplier,
			&h.periodKind, &h.periodDays, &h.resetDay, &h.status,
		)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("store: query user_plan_terms_history for user_plan %d: %w", upID, err)
		}
		out[upID] = h
	}
	return out, nil
}

// CleanupOldPlanTermsHistory 分批压缩清理早于 cutoffUnix 的旧条款与入站历史行（R4-M10），
// 每个 user_plan_id / plan_id 始终保留截至 cutoffUnix 的最新一条基准版本，确保历史补报可查。
func (s *Store) CleanupOldPlanTermsHistory(ctx context.Context, cutoffUnix int64) (int64, error) {
	n1, err := s.deleteBatched(ctx, "user_plan_terms_history",
		`effective_from < ? AND id NOT IN (
		   SELECT h1.id
		     FROM user_plan_terms_history h1
		    WHERE h1.effective_from <= ?
		      AND NOT EXISTS (
		            SELECT 1 FROM user_plan_terms_history h2
		             WHERE h2.user_plan_id = h1.user_plan_id
		               AND h2.effective_from <= ?
		               AND (h2.effective_from > h1.effective_from
		                    OR (h2.effective_from = h1.effective_from AND h2.id > h1.id))
		          )
		 )`,
		cutoffUnix, cutoffUnix, cutoffUnix,
	)
	if err != nil {
		return n1, fmt.Errorf("store: cleanup user_plan_terms_history: %w", err)
	}
	n2, err := s.deleteBatched(ctx, "plan_inbounds_history",
		`effective_from < ? AND id NOT IN (
		   SELECT h1.id
		     FROM plan_inbounds_history h1
		    WHERE h1.effective_from <= ?
		      AND NOT EXISTS (
		            SELECT 1 FROM plan_inbounds_history h2
		             WHERE h2.plan_id = h1.plan_id
		               AND h2.effective_from <= ?
		               AND (h2.effective_from > h1.effective_from
		                    OR (h2.effective_from = h1.effective_from AND h2.id > h1.id))
		          )
		 )`,
		cutoffUnix, cutoffUnix, cutoffUnix,
	)
	if err != nil {
		return n1 + n2, fmt.Errorf("store: cleanup plan_inbounds_history: %w", err)
	}
	return n1 + n2, nil
}
