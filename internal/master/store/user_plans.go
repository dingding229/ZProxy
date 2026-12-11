package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"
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

// HasAnyUserPlans O(1) 判断 user_plans 表是否存在任意记录（供套餐状态机空载巡检跳过全表扫描）。
func (s *Store) HasAnyUserPlans(ctx context.Context) (bool, error) {
	var exists int
	err := s.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM user_plans LIMIT 1)`).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("store: check user_plans existence: %w", err)
	}
	return exists != 0, nil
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
	loc = defaultLocation(loc)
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
		args := make([]any, 0, len(chunk)+2)
		args = append(args, int64Args(chunk)...)
		args = append(args, minPS, maxPS)

		rows, err := s.DB.QueryContext(ctx,
			`SELECT user_plan_id, period_start, used_bytes, extra_bytes
			 FROM user_plan_usage
			 WHERE user_plan_id IN (`+sqlPlaceholders(len(chunk))+`) AND period_start >= ? AND period_start <= ?`,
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
	uniq := dedupPositiveIDs(userIDs)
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
		rows, err := s.DB.QueryContext(ctx, `
			SELECT `+userPlanSelectCols+`
			FROM user_plans up
			JOIN plans p ON p.id = up.plan_id
			WHERE up.user_id IN (`+sqlPlaceholders(len(chunk))+`)
			ORDER BY up.user_id ASC, up.priority ASC, up.id ASC`, int64Args(chunk)...)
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
	nodes, err := s.AffectedNodeIDsForUser(ctx, req.UserID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	planNodes, err := s.PlanNodeIDs(ctx, plan.ID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	s.InvalidateOnlineIPLimitsCache()
	return created, mergeNodeIDs(nodes, planNodes), nil
}
