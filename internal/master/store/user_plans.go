package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"zproxy/internal/wire"
)

// UserPlan 表示某用户持有的一份套餐实例。
type UserPlan struct {
	ID              int64   `json:"id"`
	UserID          int64   `json:"user_id"`
	PlanID          int64   `json:"plan_id"`
	PlanName        string  `json:"plan_name"`
	QuotaBytes      int64   `json:"quota_bytes"`
	PeriodKind      string  `json:"period_kind"`
	PeriodDays      int     `json:"period_days"`
	ResetDay        int     `json:"reset_day"`
	CountMode       string  `json:"count_mode"`
	Multiplier      float64 `json:"multiplier"`
	RateMbps        float64 `json:"rate_mbps"`
	MaxConns        int     `json:"max_conns"`
	StartsAt        int64   `json:"starts_at"`
	ExpiresAt       int64   `json:"expires_at"`
	Priority        int     `json:"priority"`
	Status          string  `json:"status"`
	Warned80        bool    `json:"warned_80"`
	Warned100       bool    `json:"warned_100"`
	WarnedExpiring  bool    `json:"warned_expiring"`
	LastPeriodStart int64   `json:"last_period_start"`
	DeactivatedAt   int64   `json:"deactivated_at"`
	Note            string  `json:"note"`
	CreatedAt       int64   `json:"created_at"`
	UpdatedAt       int64   `json:"updated_at"`

	// 当前周期用量（查询时按当前周期实时填充）
	PeriodStart int64 `json:"period_start"`
	PeriodEnd   int64 `json:"period_end"`
	UsedBytes   int64 `json:"used_bytes"`
	ExtraBytes  int64 `json:"extra_bytes"`
}

// UserPlanPeriod 表示某份用户套餐的一个计量周期用量记录。
type UserPlanPeriod struct {
	UserPlanID  int64 `json:"user_plan_id"`
	PeriodStart int64 `json:"period_start"`
	PeriodEnd   int64 `json:"period_end"`
	UsedBytes   int64 `json:"used_bytes"`
	ExtraBytes  int64 `json:"extra_bytes"`
	UpdatedAt   int64 `json:"updated_at"`
}

// UserPlanSummary 用于用户列表和用户详情返回的套餐摘要。
type UserPlanSummary struct {
	ID          int64  `json:"id"`
	PlanID      int64  `json:"plan_id"`
	PlanName    string `json:"plan_name"`
	UsedBytes   int64  `json:"used_bytes"`
	QuotaBytes  int64  `json:"quota_bytes"`
	ExtraBytes  int64  `json:"extra_bytes"`
	ExpiresAt   int64  `json:"expires_at"`
	Status      string `json:"status"`
	Priority    int    `json:"priority"`
	PeriodStart int64  `json:"period_start"`
	PeriodEnd   int64  `json:"period_end"`
}

// PlanRateLimit 是 configbuild 下发给 UserCred 的限速参数。
type PlanRateLimit struct {
	RateUpBps   uint64
	RateDownBps uint64
	MaxConns    int
}

// PlanAccessForNode 是单个节点构建配置所需的套餐授权与限速快照。
type PlanAccessForNode struct {
	UsersWithPlans map[int64]bool
	Allowed        map[int64]map[int64]PlanRateLimit // inbound_id -> user_id -> limit
}

// CalcPeriodWindow 计算指定时刻在给定时区下所属的计量周期 [periodStart, periodEnd)。
// period_kind=none 时返回 (starts_at, 0)。
func CalcPeriodWindow(up UserPlan, nowUnix int64, loc *time.Location) (int64, int64) {
	if loc == nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	if up.StartsAt <= 0 {
		up.StartsAt = nowUnix
	}
	switch up.PeriodKind {
	case PeriodNone:
		return up.StartsAt, 0

	case PeriodDays:
		days := up.PeriodDays
		if days <= 0 {
			days = 30
		}
		base := time.Unix(up.StartsAt, 0).In(loc)
		if nowUnix < up.StartsAt {
			return up.StartsAt, base.AddDate(0, 0, days).Unix()
		}
		k := int((nowUnix - up.StartsAt) / int64(days*86400))
		if k < 0 {
			k = 0
		}
		for {
			s := base.AddDate(0, 0, k*days).Unix()
			e := base.AddDate(0, 0, (k+1)*days).Unix()
			if nowUnix < s && k > 0 {
				k--
				continue
			}
			if nowUnix >= e {
				k++
				continue
			}
			return s, e
		}

	default: // monthly
		resetDay := up.ResetDay
		if resetDay <= 0 {
			resetDay = time.Unix(up.StartsAt, 0).In(loc).Day()
		}
		if resetDay > 31 {
			resetDay = 31
		}
		t := time.Unix(nowUnix, 0).In(loc)
		cur := monthlyAnchor(t.Year(), t.Month(), resetDay, loc)
		if nowUnix >= cur {
			next := monthlyAnchor(t.Year(), t.Month()+1, resetDay, loc)
			return cur, next
		}
		prev := monthlyAnchor(t.Year(), t.Month()-1, resetDay, loc)
		return prev, cur
	}
}

func monthlyAnchor(year int, month time.Month, resetDay int, loc *time.Location) int64 {
	// 先规范化 year/month（处理 month=0 或 month=13）
	first := time.Date(year, month, 1, 0, 0, 0, 0, loc)
	lastDay := time.Date(first.Year(), first.Month()+1, 0, 0, 0, 0, 0, loc).Day()
	d := resetDay
	if d > lastDay {
		d = lastDay
	}
	return time.Date(first.Year(), first.Month(), d, 0, 0, 0, 0, loc).Unix()
}

// CalcCountedBytes 按计量方式与倍率折算流量字节数。
func CalcCountedBytes(up, down uint64, countMode string, multiplier float64) int64 {
	var base uint64
	switch countMode {
	case CountModeDown:
		base = down
	case CountModeUp:
		base = up
	case CountModeMax:
		if up >= down {
			base = up
		} else {
			base = down
		}
	default: // both
		base = up + down
	}
	if base == 0 {
		return 0
	}
	if multiplier <= 0 {
		multiplier = 1.0
	}
	v := math.Round(float64(base) * multiplier)
	if v <= 0 {
		return 0
	}
	if v >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(v)
}

func rateMbpsToBps(mbps float64) uint64 {
	if mbps <= 0 {
		return 0
	}
	return uint64(math.Round(mbps * 125000.0))
}

func scanUserPlan(row interface{ Scan(...any) error }) (UserPlan, error) {
	var up UserPlan
	var w80, w100, wexp int
	err := row.Scan(
		&up.ID, &up.UserID, &up.PlanID, &up.PlanName,
		&up.QuotaBytes, &up.PeriodKind, &up.PeriodDays, &up.ResetDay,
		&up.CountMode, &up.Multiplier, &up.RateMbps, &up.MaxConns,
		&up.StartsAt, &up.ExpiresAt, &up.Priority, &up.Status,
		&w80, &w100, &wexp, &up.LastPeriodStart, &up.DeactivatedAt,
		&up.Note, &up.CreatedAt, &up.UpdatedAt,
	)
	if err != nil {
		return UserPlan{}, err
	}
	up.Warned80 = w80 != 0
	up.Warned100 = w100 != 0
	up.WarnedExpiring = wexp != 0
	return up, nil
}

const userPlanSelectCols = `
	up.id, up.user_id, up.plan_id, p.name,
	up.quota_bytes, up.period_kind, up.period_days, up.reset_day,
	up.count_mode, up.multiplier, up.rate_mbps, up.max_conns,
	up.starts_at, up.expires_at, up.priority, up.status,
	up.warned_80, up.warned_100, up.warned_expiring, up.last_period_start, up.deactivated_at,
	up.note, up.created_at, up.updated_at`

func (s *Store) attachCurrentUsage(ctx context.Context, list []UserPlan, nowUnix int64, loc *time.Location) error {
	if len(list) == 0 {
		return nil
	}
	type usageKey struct {
		id int64
		ps int64
	}
	minPS := int64(math.MaxInt64)
	maxPS := int64(math.MinInt64)
	idSet := make(map[int64]struct{}, len(list))
	ids := make([]int64, 0, len(list))
	for i := range list {
		ps, pe := CalcPeriodWindow(list[i], nowUnix, loc)
		list[i].PeriodStart = ps
		list[i].PeriodEnd = pe
		if ps < minPS {
			minPS = ps
		}
		if ps > maxPS {
			maxPS = ps
		}
		if _, ok := idSet[list[i].ID]; !ok {
			idSet[list[i].ID] = struct{}{}
			ids = append(ids, list[i].ID)
		}
	}

	usageMap := make(map[usageKey][2]int64, len(list))
	const chunkSize = 500
	for start := 0; start < len(ids); start += chunkSize {
		end := start + chunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		placeholders := strings.Repeat("?,", len(chunk))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, 0, len(chunk)+2)
		for _, id := range chunk {
			args = append(args, id)
		}
		args = append(args, minPS, maxPS)

		rows, err := s.DB.QueryContext(ctx,
			`SELECT user_plan_id, period_start, used_bytes, extra_bytes
			 FROM user_plan_usage
			 WHERE user_plan_id IN (`+placeholders+`) AND period_start >= ? AND period_start <= ?`,
			args...,
		)
		if err != nil {
			return fmt.Errorf("store: batch query current usage: %w", err)
		}
		for rows.Next() {
			var upID, ps, used, extra int64
			if err := rows.Scan(&upID, &ps, &used, &extra); err != nil {
				rows.Close()
				return fmt.Errorf("store: scan batched current usage: %w", err)
			}
			usageMap[usageKey{id: upID, ps: ps}] = [2]int64{used, extra}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("store: iterate batched current usage: %w", err)
		}
		rows.Close()
	}

	for i := range list {
		if v, ok := usageMap[usageKey{id: list[i].ID, ps: list[i].PeriodStart}]; ok {
			list[i].UsedBytes = v[0]
			list[i].ExtraBytes = v[1]
		}
	}
	return nil
}

func (s *Store) ListUserPlans(ctx context.Context, userID int64, nowUnix int64, loc *time.Location) ([]UserPlan, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT `+userPlanSelectCols+`
		FROM user_plans up
		JOIN plans p ON p.id = up.plan_id
		WHERE up.user_id = ?
		ORDER BY up.priority ASC, up.id ASC`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list user_plans for user %d: %w", userID, err)
	}
	defer rows.Close()

	out := make([]UserPlan, 0)
	for rows.Next() {
		up, err := scanUserPlan(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan user_plan: %w", err)
		}
		out = append(out, up)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachCurrentUsage(ctx, out, nowUnix, loc); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) ListAllUserPlans(ctx context.Context, nowUnix int64, loc *time.Location) ([]UserPlan, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT `+userPlanSelectCols+`
		FROM user_plans up
		JOIN plans p ON p.id = up.plan_id
		ORDER BY up.user_id ASC, up.priority ASC, up.id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list all user_plans: %w", err)
	}
	defer rows.Close()

	out := make([]UserPlan, 0)
	for rows.Next() {
		up, err := scanUserPlan(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan user_plan: %w", err)
		}
		out = append(out, up)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachCurrentUsage(ctx, out, nowUnix, loc); err != nil {
		return nil, err
	}
	return out, nil
}

// ListUserPlansByUserIDs 批量查询多个用户的套餐实例并一次性附加当前周期用量。
func (s *Store) ListUserPlansByUserIDs(ctx context.Context, userIDs []int64, nowUnix int64, loc *time.Location) ([]UserPlan, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, len(userIDs))
	uniq := make([]int64, 0, len(userIDs))
	for _, uid := range userIDs {
		if uid <= 0 {
			continue
		}
		if _, ok := seen[uid]; ok {
			continue
		}
		seen[uid] = struct{}{}
		uniq = append(uniq, uid)
	}
	if len(uniq) == 0 {
		return nil, nil
	}

	out := make([]UserPlan, 0)
	const chunkSize = 500
	for start := 0; start < len(uniq); start += chunkSize {
		end := start + chunkSize
		if end > len(uniq) {
			end = len(uniq)
		}
		chunk := uniq[start:end]
		placeholders := strings.Repeat("?,", len(chunk))
		placeholders = placeholders[:len(placeholders)-1]
		args := make([]any, 0, len(chunk))
		for _, uid := range chunk {
			args = append(args, uid)
		}
		rows, err := s.DB.QueryContext(ctx, `
			SELECT `+userPlanSelectCols+`
			FROM user_plans up
			JOIN plans p ON p.id = up.plan_id
			WHERE up.user_id IN (`+placeholders+`)
			ORDER BY up.user_id ASC, up.priority ASC, up.id ASC`, args...)
		if err != nil {
			return nil, fmt.Errorf("store: list user_plans by user_ids: %w", err)
		}
		for rows.Next() {
			up, err := scanUserPlan(rows)
			if err != nil {
				rows.Close()
				return nil, fmt.Errorf("store: scan user_plan: %w", err)
			}
			out = append(out, up)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	if err := s.attachCurrentUsage(ctx, out, nowUnix, loc); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) GetUserPlan(ctx context.Context, id int64, nowUnix int64, loc *time.Location) (UserPlan, error) {
	up, err := scanUserPlan(s.DB.QueryRowContext(ctx, `
		SELECT `+userPlanSelectCols+`
		FROM user_plans up
		JOIN plans p ON p.id = up.plan_id
		WHERE up.id = ?`, id))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserPlan{}, ErrNotFound
		}
		return UserPlan{}, fmt.Errorf("store: get user_plan %d: %w", id, err)
	}
	list := []UserPlan{up}
	if err := s.attachCurrentUsage(ctx, list, nowUnix, loc); err != nil {
		return UserPlan{}, err
	}
	return list[0], nil
}

// CreateUserPlanRequest 开通一份用户套餐的参数（可覆写模板默认值）。
type CreateUserPlanRequest struct {
	UserID       int64
	PlanID       int64
	StartsAt     int64  // 0 表示 Now()
	ExpiresAt    *int64 // nil 表示按模板 duration_days 计算；0 表示永久
	DurationDays *int   // 可选覆盖默认时长
	Priority     int
	Note         string
}

func (s *Store) CreateUserPlan(ctx context.Context, req CreateUserPlanRequest, loc *time.Location) (UserPlan, []int64, error) {
	plan, err := s.GetPlan(ctx, req.PlanID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	if _, err := s.GetUser(ctx, req.UserID); err != nil {
		return UserPlan{}, nil, err
	}

	now := Now()
	startsAt := req.StartsAt
	if startsAt <= 0 {
		startsAt = now
	}
	var expiresAt int64
	if req.ExpiresAt != nil {
		expiresAt = *req.ExpiresAt
	} else {
		durDays := plan.DurationDays
		if req.DurationDays != nil {
			durDays = *req.DurationDays
		}
		if durDays > 0 {
			expiresAt = startsAt + int64(durDays)*86400
		}
	}

	status := PlanStatusActive
	var deactivatedAt int64
	if expiresAt > 0 && now >= expiresAt {
		status = PlanStatusExpired
		deactivatedAt = now
	}

	tmp := UserPlan{
		PeriodKind: plan.PeriodKind,
		PeriodDays: plan.PeriodDays,
		ResetDay:   plan.ResetDay,
		StartsAt:   startsAt,
	}
	pStart, _ := CalcPeriodWindow(tmp, now, loc)

	res, err := s.DB.ExecContext(ctx, `
		INSERT INTO user_plans (
			user_id, plan_id, quota_bytes, period_kind, period_days, reset_day,
			count_mode, multiplier, rate_mbps, max_conns,
			starts_at, expires_at, priority, status,
			warned_80, warned_100, warned_expiring, last_period_start, deactivated_at,
			note, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?, ?, ?, ?, ?)`,
		req.UserID, plan.ID, plan.QuotaBytes, plan.PeriodKind, plan.PeriodDays, plan.ResetDay,
		plan.CountMode, plan.Multiplier, plan.RateMbps, plan.MaxConns,
		startsAt, expiresAt, req.Priority, status,
		pStart, deactivatedAt, req.Note, now, now,
	)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: insert user_plan: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return UserPlan{}, nil, err
	}
	created, err := s.GetUserPlan(ctx, id, now, loc)
	if err != nil {
		return UserPlan{}, nil, err
	}
	nodes, _ := s.AffectedNodeIDsForUser(ctx, req.UserID)
	planNodes, _ := s.PlanNodeIDs(ctx, plan.ID)
	return created, mergeNodeIDs(nodes, planNodes), nil
}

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
