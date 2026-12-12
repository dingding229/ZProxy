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

// ErrInvalidUserPlan 表示套餐实例字段违反枚举或边界约束。
var ErrInvalidUserPlan = errors.New("store: invalid user plan")

// ErrInvalidStartsAt 表示不支持预约开通（starts_at 晚于当前时间）。
var ErrInvalidStartsAt = errors.New("store: starts_at cannot be in the future")

// InvalidUserPlanIssue 表示启动巡检发现的异常套餐实例记录。
type InvalidUserPlanIssue struct {
	ID     int64
	UserID int64
	PlanID int64
	Reason string
}

// CalcExpiryFromBase 按起始时间戳与有效天数计算到期时间戳，统一校验 0..MaxPlanExpiryUnix（2100-12-31 UTC）上界（R2-18）。
// days == 0 表示永不过期（返回 0）；days < 0 或结果超出上界返回 ErrLimitExceeded。
func CalcExpiryFromBase(baseUnix int64, days int) (int64, error) {
	if days < 0 {
		return 0, fmt.Errorf("%w: duration days must be >= 0", ErrLimitExceeded)
	}
	if days == 0 {
		return 0, nil
	}
	if baseUnix < 0 || baseUnix > MaxPlanExpiryUnix {
		return 0, fmt.Errorf("%w: expiry exceeds 2100-12-31", ErrLimitExceeded)
	}
	const maxSafeDays = math.MaxInt64 / 86400
	if int64(days) > maxSafeDays {
		return 0, fmt.Errorf("%w: expiry exceeds 2100-12-31", ErrLimitExceeded)
	}
	addSec := int64(days) * 86400
	if baseUnix > MaxPlanExpiryUnix-addSec {
		return 0, fmt.Errorf("%w: expiry exceeds 2100-12-31", ErrLimitExceeded)
	}
	return baseUnix + addSec, nil
}

// ValidateUserPlanFields 按与套餐模板一致的枚举与边界规则校验用户套餐实例。
func ValidateUserPlanFields(up UserPlan) error {
	if up.QuotaBytes < 0 || up.QuotaBytes > MaxPlanTrafficBytes {
		return fmt.Errorf("%w: quota_bytes must be between 0 and 1 EiB", ErrInvalidUserPlan)
	}
	switch up.PeriodKind {
	case PeriodMonthly:
		if up.ResetDay < 0 || up.ResetDay > 31 {
			return fmt.Errorf("%w: reset_day must be between 0 and 31", ErrInvalidUserPlan)
		}
	case PeriodDays:
		if up.PeriodDays < 1 || up.PeriodDays > 3650 {
			return fmt.Errorf("%w: period_days must be between 1 and 3650", ErrInvalidUserPlan)
		}
	case PeriodNone:
	default:
		return fmt.Errorf("%w: unsupported period_kind %q", ErrInvalidUserPlan, up.PeriodKind)
	}
	switch up.CountMode {
	case CountModeBoth, CountModeDown, CountModeUp, CountModeMax:
	default:
		return fmt.Errorf("%w: unsupported count_mode %q", ErrInvalidUserPlan, up.CountMode)
	}
	if math.IsNaN(up.Multiplier) || math.IsInf(up.Multiplier, 0) || up.Multiplier < 0 || up.Multiplier > 100 {
		return fmt.Errorf("%w: multiplier must be between 0 and 100", ErrInvalidUserPlan)
	}
	if math.IsNaN(up.RateMbps) || math.IsInf(up.RateMbps, 0) || up.RateMbps < 0 || up.RateMbps > 100000 {
		return fmt.Errorf("%w: rate_mbps must be between 0 and 100000", ErrInvalidUserPlan)
	}
	if up.MaxConns < 0 || up.MaxConns > 100000 {
		return fmt.Errorf("%w: max_conns must be between 0 and 100000", ErrInvalidUserPlan)
	}
	if up.ExpiresAt < 0 || up.ExpiresAt > MaxPlanExpiryUnix {
		return fmt.Errorf("%w: expires_at must be between 0 and 2100-12-31", ErrInvalidUserPlan)
	}
	if up.Priority < 0 || up.Priority > 10000 {
		return fmt.Errorf("%w: priority must be between 0 and 10000", ErrInvalidUserPlan)
	}
	return nil
}

// SaturatingAddInt64 对两个非负 int64 做饱和加法，避免正溢出回绕为负数。
func SaturatingAddInt64(a, b int64) int64 {
	return saturatingAddInt64(a, b)
}

// SaturatingAddSignedInt64 对非负基值与可正可负的偏移量做饱和加法，结果下限为 0、上限为 math.MaxInt64。
func SaturatingAddSignedInt64(base, delta int64) int64 {
	if base < 0 {
		base = 0
	}
	if delta >= 0 {
		if base > math.MaxInt64-delta {
			return math.MaxInt64
		}
		return base + delta
	}
	// delta < 0：注意 delta == math.MinInt64 时 -delta 会溢出
	if delta == math.MinInt64 || base <= -delta {
		return 0
	}
	return base + delta
}

// CheckInvalidUserPlans 扫描现有 user_plans 表，返回违反枚举或边界约束的异常实例（供启动巡检入问题库）。
func (s *Store) CheckInvalidUserPlans(ctx context.Context) ([]InvalidUserPlanIssue, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, user_id, plan_id, quota_bytes, period_kind, period_days, reset_day,
		       count_mode, multiplier, rate_mbps, max_conns, expires_at, priority
		FROM user_plans
		ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: scan user_plans for validation: %w", err)
	}
	defer rows.Close()

	var issues []InvalidUserPlanIssue
	for rows.Next() {
		var up UserPlan
		if err := rows.Scan(
			&up.ID, &up.UserID, &up.PlanID, &up.QuotaBytes, &up.PeriodKind, &up.PeriodDays, &up.ResetDay,
			&up.CountMode, &up.Multiplier, &up.RateMbps, &up.MaxConns, &up.ExpiresAt, &up.Priority,
		); err != nil {
			return nil, fmt.Errorf("store: scan user_plan validation row: %w", err)
		}
		if verr := ValidateUserPlanFields(up); verr != nil {
			issues = append(issues, InvalidUserPlanIssue{
				ID:     up.ID,
				UserID: up.UserID,
				PlanID: up.PlanID,
				Reason: verr.Error(),
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate user_plans for validation: %w", err)
	}
	return issues, nil
}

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
		// R4-H06：按 UTC 小时起点对齐判定周期，确保计费、查询展示、额度控制、加量与清零始终落在同一周期。
		evalUnix := HourStartUnix(nowUnix)
		if evalUnix <= 0 {
			evalUnix = nowUnix
		}
		days := up.PeriodDays
		if days <= 0 {
			days = 30
		} else if days > 3650 {
			days = 3650
		}
		base := time.Unix(up.StartsAt, 0).In(loc)
		if evalUnix < up.StartsAt {
			return up.StartsAt, base.AddDate(0, 0, days).Unix()
		}
		stepSec := int64(days) * 86400
		k64 := (evalUnix - up.StartsAt) / stepSec
		// 将偏移天数钳位在安全日历范围内（约 ±1000 年），防止极端脏数据导致 AddDate 溢出或死循环。
		const maxOffsetDays int64 = 365000
		maxK := maxOffsetDays / int64(days)
		if k64 < 0 {
			k64 = 0
		} else if k64 > maxK {
			k64 = maxK
		}
		k := int(k64)
		var lastS, lastE int64
		for iter := 0; iter < 16; iter++ {
			s := base.AddDate(0, 0, k*days).Unix()
			e := base.AddDate(0, 0, (k+1)*days).Unix()
			lastS, lastE = s, e
			if e <= s {
				return up.StartsAt, 0
			}
			if evalUnix < s && k > 0 {
				k--
				continue
			}
			if evalUnix >= e && int64(k+1) <= maxK {
				k++
				continue
			}
			return s, e
		}
		return lastS, lastE

	case PeriodMonthly, "":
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

	default:
		// 未知 period_kind 降级为不周期重置，避免产生异常时间窗。
		return up.StartsAt, 0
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
	now := Now()
	startsAt := req.StartsAt
	if startsAt > now {
		return UserPlan{}, nil, ErrInvalidStartsAt
	}
	if startsAt <= 0 {
		startsAt = now
	}
	if req.Priority < 0 || req.Priority > 10000 {
		return UserPlan{}, nil, fmt.Errorf("%w: priority must be between 0 and 10000", ErrInvalidUserPlan)
	}
	if req.DurationDays != nil && (*req.DurationDays < 0 || *req.DurationDays > 36500) {
		return UserPlan{}, nil, fmt.Errorf("%w: duration_days must be between 0 and 36500", ErrInvalidUserPlan)
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: begin create user_plan: %w", err)
	}
	defer tx.Rollback()

	var plan Plan
	if err := tx.QueryRowContext(ctx, `
		SELECT id, name, quota_bytes, period_kind, period_days, reset_day,
		       count_mode, multiplier, rate_mbps, max_conns, duration_days
		FROM plans WHERE id = ?`, req.PlanID,
	).Scan(
		&plan.ID, &plan.Name, &plan.QuotaBytes, &plan.PeriodKind, &plan.PeriodDays, &plan.ResetDay,
		&plan.CountMode, &plan.Multiplier, &plan.RateMbps, &plan.MaxConns, &plan.DurationDays,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserPlan{}, nil, ErrNotFound
		}
		return UserPlan{}, nil, fmt.Errorf("store: get plan %d: %w", req.PlanID, err)
	}
	var userExists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = ?`, req.UserID).Scan(&userExists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return UserPlan{}, nil, ErrNotFound
		}
		return UserPlan{}, nil, fmt.Errorf("store: check user %d: %w", req.UserID, err)
	}

	var expiresAt int64
	if req.ExpiresAt != nil {
		expiresAt = *req.ExpiresAt
		if expiresAt < 0 || expiresAt > MaxPlanExpiryUnix {
			return UserPlan{}, nil, ErrLimitExceeded
		}
	} else {
		durDays := plan.DurationDays
		if req.DurationDays != nil {
			durDays = *req.DurationDays
		}
		var calcErr error
		expiresAt, calcErr = CalcExpiryFromBase(startsAt, durDays)
		if calcErr != nil {
			return UserPlan{}, nil, calcErr
		}
	}

	status := PlanStatusActive
	var deactivatedAt int64
	if expiresAt > 0 && now >= expiresAt {
		status = PlanStatusExpired
		deactivatedAt = now
	}

	if plan.PeriodKind == "" {
		plan.PeriodKind = PeriodMonthly
	}
	if plan.PeriodKind == PeriodDays && plan.PeriodDays <= 0 {
		plan.PeriodDays = 30
	}
	if plan.CountMode == "" {
		plan.CountMode = CountModeBoth
	}
	tmp := UserPlan{
		QuotaBytes: plan.QuotaBytes,
		PeriodKind: plan.PeriodKind,
		PeriodDays: plan.PeriodDays,
		ResetDay:   plan.ResetDay,
		CountMode:  plan.CountMode,
		Multiplier: plan.Multiplier,
		RateMbps:   plan.RateMbps,
		MaxConns:   plan.MaxConns,
		StartsAt:   startsAt,
		ExpiresAt:  expiresAt,
		Priority:   req.Priority,
	}
	if err := ValidateUserPlanFields(tmp); err != nil {
		return UserPlan{}, nil, err
	}
	pStart, pEnd := CalcPeriodWindow(tmp, now, loc)

	res, err := tx.ExecContext(ctx, `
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
	if err := recordUserPlanTermsHistoryTx(
		ctx, tx, id, plan.ID, 0,
		req.Priority, plan.CountMode, plan.Multiplier, plan.PeriodKind, plan.PeriodDays, plan.ResetDay, status,
	); err != nil {
		return UserPlan{}, nil, err
	}
	nodes, err := s.affectedNodeIDsForUserTx(ctx, tx, req.UserID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	planNodes, err := s.planNodeIDsTx(ctx, tx, plan.ID)
	if err != nil {
		return UserPlan{}, nil, err
	}
	affected := mergeNodeIDs(nodes, planNodes)
	if err := syncAllRangeInboundsTx(ctx, tx); err != nil {
		return UserPlan{}, nil, err
	}
	if _, err := bumpNodesRevisionTx(ctx, tx, affected, now); err != nil {
		return UserPlan{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return UserPlan{}, nil, fmt.Errorf("store: commit create user_plan: %w", err)
	}
	s.InvalidateOnlineIPLimitsCache()

	fallback := UserPlan{
		ID:              id,
		UserID:          req.UserID,
		PlanID:          plan.ID,
		PlanName:        plan.Name,
		QuotaBytes:      plan.QuotaBytes,
		PeriodKind:      plan.PeriodKind,
		PeriodDays:      plan.PeriodDays,
		ResetDay:        plan.ResetDay,
		CountMode:       plan.CountMode,
		Multiplier:      plan.Multiplier,
		RateMbps:        plan.RateMbps,
		MaxConns:        plan.MaxConns,
		StartsAt:        startsAt,
		ExpiresAt:       expiresAt,
		Priority:        req.Priority,
		Status:          status,
		LastPeriodStart: pStart,
		DeactivatedAt:   deactivatedAt,
		Note:            req.Note,
		CreatedAt:       now,
		UpdatedAt:       now,
		PeriodStart:     pStart,
		PeriodEnd:       pEnd,
	}
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), postCommitReadTimeout)
	defer cancel()
	created, err := s.GetUserPlan(readCtx, id, now, loc)
	if err != nil {
		slog.Default().Warn("store: post-commit readback failed after create user_plan", "user_plan_id", id, "err", err)
		return fallback, affected, nil
	}
	return created, affected, nil
}
