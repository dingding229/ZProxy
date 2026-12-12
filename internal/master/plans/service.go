// Package plans 实现套餐与用户套餐状态机（每分钟巡检 + 流量入库后增量判定）、事件记录及受影响节点热推送。
package plans

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
)

const (
	SettingExpiringWarnDays = "plan_expiring_warn_days"
	defaultExpiringWarnDays = 3
	defaultTickInterval     = 1 * time.Minute
	evaluateUsersTimeout    = 30 * time.Second
)

type Option func(*Service)

func WithNow(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

func WithOnNodeChanged(fn func(nodeID int64)) Option {
	return func(s *Service) {
		s.onNodeChanged = fn
	}
}

func WithOnKillUserOnNode(fn func(nodeID, userID int64)) Option {
	return func(s *Service) {
		s.onKillUserOnNode = fn
	}
}

func WithOnPlanStatusChanged(fn func()) Option {
	return func(s *Service) {
		s.onPlanStatusChanged = fn
	}
}

type Service struct {
	store               *store.Store
	log                 *slog.Logger
	now                 func() time.Time
	onNodeChanged       func(nodeID int64)
	onKillUserOnNode    func(nodeID, userID int64)
	onPlanStatusChanged func()

	mu              sync.Mutex
	pendingKills    map[userNodeKey]bool
	beforeWriteHook func(up store.UserPlan) // 仅单元测试注入，用于制造并发修改窗口
}

func NewService(st *store.Store, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		store:        st,
		log:          log,
		now:          time.Now,
		pendingKills: make(map[userNodeKey]bool),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) SetCallbacks(onNodeChanged func(nodeID int64), onKillUserOnNode func(nodeID, userID int64)) {
	s.mu.Lock()
	s.onNodeChanged = onNodeChanged
	s.onKillUserOnNode = onKillUserOnNode
	s.mu.Unlock()
}

func (s *Service) SetOnPlanStatusChanged(fn func()) {
	s.mu.Lock()
	s.onPlanStatusChanged = fn
	s.mu.Unlock()
}

// Start 启动每分钟一次的后台状态机巡检协程。
func (s *Service) Start(ctx context.Context) {
	go func() {
		runOnce := func() {
			safego.Run(s.log, "plans.evaluate_all", func() {
				done := watchdog.Begin("plan_evaluate")
				defer done(nil)
				s.EvaluateAll(ctx)
			})
		}
		// 启动后先执行一次巡检
		runOnce()
		ticker := time.NewTicker(defaultTickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runOnce()
			}
		}
	}()
}

// EvaluateAll 扫描所有用户套餐并执行状态机判定；若库中无任何用户套餐则直接跳过全表扫描。
func (s *Service) EvaluateAll(ctx context.Context) {
	has, err := s.store.HasAnyUserPlans(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("plans: check user plans existence failed", "err", err)
		}
		return
	}
	if !has {
		return
	}
	eff, onNodeChanged, onKillUserOnNode, onPlanStatusChanged, err := s.evaluateUnderLock(ctx, func(ctx context.Context, nowUnix int64, loc *time.Location) ([]store.UserPlan, error) {
		return s.store.ListAllUserPlans(ctx, nowUnix, loc)
	})
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("plans: list all user plans failed", "err", err)
		}
		return
	}
	s.dispatchEvaluateEffects(ctx, eff, onNodeChanged, onKillUserOnNode, onPlanStatusChanged)
}

// EvaluateUsers 仅对指定用户集合执行增量状态机判定（用于 traffic.report 入库后与管理操作后）。
func (s *Service) EvaluateUsers(ctx context.Context, userIDs []int64) {
	if len(userIDs) == 0 {
		return
	}
	seen := make(map[int64]bool, len(userIDs))
	uniq := make([]int64, 0, len(userIDs))
	for _, id := range userIDs {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return
	}

	if ctx == nil {
		ctx = context.Background()
	}
	evalCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), evaluateUsersTimeout)
	defer cancel()

	if has, err := s.store.HasAnyUserPlans(evalCtx); err == nil && !has {
		return
	}

	eff, onNodeChanged, onKillUserOnNode, onPlanStatusChanged, err := s.evaluateUnderLock(evalCtx, func(ctx context.Context, nowUnix int64, loc *time.Location) ([]store.UserPlan, error) {
		return s.store.ListUserPlansByUserIDs(ctx, uniq, nowUnix, loc)
	})
	if err != nil {
		if evalCtx.Err() == nil {
			s.log.Warn("plans: batch list user plans failed", "user_count", len(uniq), "err", err)
		}
		return
	}
	s.dispatchEvaluateEffects(evalCtx, eff, onNodeChanged, onKillUserOnNode, onPlanStatusChanged)
}

func (s *Service) evaluateUnderLock(
	ctx context.Context,
	load func(ctx context.Context, nowUnix int64, loc *time.Location) ([]store.UserPlan, error),
) (evaluateEffects, func(nodeID int64), func(nodeID, userID int64), func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nowUnix := s.now().Unix()
	loc := s.store.LoadTimezone(ctx)
	list, err := load(ctx, nowUnix, loc)
	if err != nil {
		return evaluateEffects{}, nil, nil, nil, err
	}
	if len(list) == 0 && len(s.pendingKills) == 0 {
		return evaluateEffects{}, nil, nil, nil, nil
	}
	return s.evaluateLocked(ctx, list, nowUnix), s.onNodeChanged, s.onKillUserOnNode, s.onPlanStatusChanged, nil
}

func (s *Service) loadExpiringWarnDays(ctx context.Context) int {
	raw, err := s.store.GetSetting(ctx, SettingExpiringWarnDays)
	if err != nil || raw == "" {
		return defaultExpiringWarnDays
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return defaultExpiringWarnDays
	}
	return n
}

type userNodeKey struct {
	userID int64
	nodeID int64
}

type evaluateEffects struct {
	pendingAlerts     []alerts.Event
	affectedNodes     []int64
	killPairs         []userNodeKey
	planStatusChanged bool
}

func (s *Service) dispatchEvaluateEffects(
	ctx context.Context,
	eff evaluateEffects,
	onNodeChanged func(nodeID int64),
	onKillUserOnNode func(nodeID, userID int64),
	onPlanStatusChanged func(),
) {
	for _, ev := range eff.pendingAlerts {
		alerts.Emit(ctx, ev)
	}
	if onNodeChanged != nil {
		for _, nid := range eff.affectedNodes {
			onNodeChanged(nid)
		}
	}
	if onKillUserOnNode != nil {
		for _, pair := range eff.killPairs {
			onKillUserOnNode(pair.nodeID, pair.userID)
		}
	}
	if eff.planStatusChanged && onPlanStatusChanged != nil {
		onPlanStatusChanged()
	}
}

func (s *Service) evaluateLocked(ctx context.Context, plans []store.UserPlan, nowUnix int64) evaluateEffects {
	warnDays := s.loadExpiringWarnDays(ctx)
	trafficPercents := []int{80, 100}
	if svc := alerts.DefaultService(); svc != nil {
		if th := svc.RuleThreshold(ctx, alerts.EventUserExpiring); th.Days > 0 {
			warnDays = th.Days
		}
		if th := svc.RuleThreshold(ctx, alerts.EventUserTraffic); len(th.Percents) > 0 {
			trafficPercents = th.Percents
		}
	}
	userNameCache := make(map[int64]string)
	resolveUserName := func(uid int64) string {
		if name, ok := userNameCache[uid]; ok {
			return name
		}
		name := fmt.Sprintf("user#%d", uid)
		if u, err := s.store.GetUser(ctx, uid); err == nil && u.Name != "" {
			name = u.Name
		}
		userNameCache[uid] = name
		return name
	}

	var eff evaluateEffects
	bumpedSet := make(map[int64]bool)
	deactivatedPairs := make(map[userNodeKey]bool)
	for pair := range s.pendingKills {
		deactivatedPairs[pair] = true
	}

	for _, up := range plans {
		if up.Status == store.PlanStatusDisabled {
			continue
		}

		prev := up
		oldStatus := up.Status
		changed := false
		var itemEvents []store.PlanEventInput
		var itemAlerts []alerts.Event

		// 1. 周期滚动重置
		if up.PeriodStart != up.LastPeriodStart {
			up.LastPeriodStart = up.PeriodStart
			up.Warned80 = false
			up.Warned100 = false
			changed = true
			if up.Status == store.PlanStatusExhausted {
				up.Status = store.PlanStatusActive
				up.DeactivatedAt = 0
			}
		}

		// 2. 到期判定（active|exhausted -> expired；续期/延期后 expired -> active）
		if up.ExpiresAt > 0 && nowUnix >= up.ExpiresAt {
			if up.Status != store.PlanStatusExpired {
				up.Status = store.PlanStatusExpired
				up.DeactivatedAt = nowUnix
				changed = true
				itemEvents = append(itemEvents, store.PlanEventInput{
					Type:       store.EventPlanExpired,
					UserID:     up.UserID,
					UserPlanID: up.ID,
					Payload: map[string]any{
						"plan_id":    up.PlanID,
						"plan_name":  up.PlanName,
						"expires_at": up.ExpiresAt,
					},
				})
				uname := resolveUserName(up.UserID)
				itemAlerts = append(itemAlerts, alerts.Event{
					Type:     alerts.EventUserExpired,
					Severity: alerts.SeverityWarning,
					Subject: alerts.Subject{
						Kind: "user",
						ID:   strconv.FormatInt(up.UserID, 10),
						Name: uname,
					},
					Message: fmt.Sprintf("用户 %s 的套餐 %s 已到期", uname, up.PlanName),
					Fields: map[string]string{
						"plan_id":    strconv.FormatInt(up.PlanID, 10),
						"plan_name":  up.PlanName,
						"expires_at": time.Unix(up.ExpiresAt, 0).UTC().Format(time.RFC3339),
					},
					DedupKey: fmt.Sprintf("%s:user:%d:up:%d:exp:%d", alerts.EventUserExpired, up.UserID, up.ID, up.ExpiresAt),
				})
			}
		} else {
			if up.Status == store.PlanStatusExpired {
				up.Status = store.PlanStatusActive
				up.DeactivatedAt = 0
				changed = true
			}
			// 即将到期提醒（N 天内，每周期只告警一次，续期后清零）
			if warnDays > 0 && up.ExpiresAt > 0 && up.Status == store.PlanStatusActive && !up.WarnedExpiring {
				if up.ExpiresAt-nowUnix <= int64(warnDays)*86400 {
					up.WarnedExpiring = true
					changed = true
					itemEvents = append(itemEvents, store.PlanEventInput{
						Type:       store.EventPlanExpiringSoon,
						UserID:     up.UserID,
						UserPlanID: up.ID,
						Payload: map[string]any{
							"plan_id":    up.PlanID,
							"plan_name":  up.PlanName,
							"expires_at": up.ExpiresAt,
							"warn_days":  warnDays,
						},
					})
					uname := resolveUserName(up.UserID)
					remainDays := (up.ExpiresAt - nowUnix) / 86400
					itemAlerts = append(itemAlerts, alerts.Event{
						Type:     alerts.EventUserExpiring,
						Severity: alerts.SeverityWarning,
						Subject: alerts.Subject{
							Kind: "user",
							ID:   strconv.FormatInt(up.UserID, 10),
							Name: uname,
						},
						Message: fmt.Sprintf("用户 %s 的套餐 %s 将在 %d 天内到期", uname, up.PlanName, remainDays),
						Fields: map[string]string{
							"plan_id":     strconv.FormatInt(up.PlanID, 10),
							"plan_name":   up.PlanName,
							"remain_days": strconv.FormatInt(remainDays, 10),
							"warn_days":   strconv.Itoa(warnDays),
						},
						DedupKey: fmt.Sprintf("%s:user:%d:up:%d:exp:%d", alerts.EventUserExpiring, up.UserID, up.ID, up.ExpiresAt),
					})
				}
			}
		}

		// 3. 流量额度判定（仅对非 expired 且 quota_bytes > 0 生效）
		if up.Status != store.PlanStatusExpired && up.QuotaBytes > 0 {
			effectiveQuota := store.SaturatingAddSignedInt64(up.QuotaBytes, up.ExtraBytes)
			var usedPct float64
			if effectiveQuota > 0 {
				usedPct = float64(up.UsedBytes) * 100 / float64(effectiveQuota)
				// 同次跨过多个阈值只发最高的那个（M4）
				highestPct := 0
				for _, targetPct := range trafficPercents {
					if usedPct >= float64(targetPct) && targetPct > highestPct {
						highestPct = targetPct
					}
				}
				if highestPct > 0 {
					sev := alerts.SeverityWarning
					if highestPct >= 100 {
						sev = alerts.SeverityCritical
					}
					uname := resolveUserName(up.UserID)
					itemAlerts = append(itemAlerts, alerts.Event{
						Type:     alerts.EventUserTraffic,
						Severity: sev,
						Subject: alerts.Subject{
							Kind: "user",
							ID:   strconv.FormatInt(up.UserID, 10),
							Name: uname,
						},
						Message: fmt.Sprintf("用户 %s 的套餐 %s 流量已达 %.1f%%（阈值 %d%%）", uname, up.PlanName, usedPct, highestPct),
						Fields: map[string]string{
							"plan_id":     strconv.FormatInt(up.PlanID, 10),
							"plan_name":   up.PlanName,
							"used_bytes":  strconv.FormatInt(up.UsedBytes, 10),
							"quota_bytes": strconv.FormatInt(effectiveQuota, 10),
							"percent":     fmt.Sprintf("%.1f", usedPct),
							"threshold":   strconv.Itoa(highestPct),
						},
						DedupKey: fmt.Sprintf("%s:user:%d:up:%d:p:%d:t:%d", alerts.EventUserTraffic, up.UserID, up.ID, up.PeriodStart, highestPct),
					})
				}
			}
			if !up.Warned80 && effectiveQuota > 0 && usedPct >= 80 {
				up.Warned80 = true
				changed = true
				itemEvents = append(itemEvents, store.PlanEventInput{
					Type:       store.EventPlanQuota80,
					UserID:     up.UserID,
					UserPlanID: up.ID,
					Payload: map[string]any{
						"plan_id":     up.PlanID,
						"plan_name":   up.PlanName,
						"used_bytes":  up.UsedBytes,
						"quota_bytes": effectiveQuota,
					},
				})
			}
			if up.UsedBytes >= effectiveQuota {
				if !up.Warned100 {
					up.Warned100 = true
					changed = true
					itemEvents = append(itemEvents, store.PlanEventInput{
						Type:       store.EventPlanQuota100,
						UserID:     up.UserID,
						UserPlanID: up.ID,
						Payload: map[string]any{
							"plan_id":     up.PlanID,
							"plan_name":   up.PlanName,
							"used_bytes":  up.UsedBytes,
							"quota_bytes": effectiveQuota,
						},
					})
				}
				if up.Status == store.PlanStatusActive {
					up.Status = store.PlanStatusExhausted
					up.DeactivatedAt = nowUnix
					changed = true
				}
			} else if up.Status == store.PlanStatusExhausted {
				up.Status = store.PlanStatusActive
				up.DeactivatedAt = 0
				changed = true
			}
		} else if up.Status == store.PlanStatusExhausted && up.QuotaBytes == 0 {
			// 模板同步改为不限量时恢复 active
			up.Status = store.PlanStatusActive
			up.DeactivatedAt = 0
			changed = true
		}

		// 若状态变更，先算受影响节点，再与状态更新+事件同事务提交；任意一步失败整条回滚，下轮重试
		var itemLandingNodes []int64
		var itemBumpNodes []int64
		if oldStatus != up.Status {
			itemEvents = append(itemEvents, store.PlanEventInput{
				Type:       store.EventPlanStatusChanged,
				UserID:     up.UserID,
				UserPlanID: up.ID,
				Payload: map[string]any{
					"plan_id":   up.PlanID,
					"plan_name": up.PlanName,
					"from":      oldStatus,
					"to":        up.Status,
				},
			})
			nodeIDs, err := s.store.PlanNodeIDs(ctx, up.PlanID)
			if err != nil {
				s.log.Warn("plans: load affected nodes failed", "plan_id", up.PlanID, "err", err)
				continue
			}
			itemLandingNodes = nodeIDs
			itemBumpNodes = append(itemBumpNodes, nodeIDs...)
			if len(nodeIDs) > 0 {
				relayNodeIDs, err := s.store.ListRangeRelayNodeIDsForLandingNodes(ctx, nodeIDs)
				if err != nil {
					s.log.Warn("plans: load range relay nodes failed", "plan_id", up.PlanID, "err", err)
					continue
				}
				itemBumpNodes = append(itemBumpNodes, relayNodeIDs...)
			}
		}

		if changed {
			if s.beforeWriteHook != nil {
				s.beforeWriteHook(prev)
			}
			applied, bumped, err := s.store.UpdateUserPlanStateFlagsAndBumpNodesTx(ctx, prev, up, itemEvents, itemBumpNodes)
			if err != nil {
				s.log.Warn("plans: commit user_plan state tx failed", "user_plan_id", up.ID, "err", err)
				continue
			}
			if !applied {
				// 期间被管理员修改，跳过本条，下轮重算
				continue
			}
			for _, nid := range bumped {
				if !bumpedSet[nid] {
					bumpedSet[nid] = true
					eff.affectedNodes = append(eff.affectedNodes, nid)
				}
			}
			if oldStatus != up.Status {
				eff.planStatusChanged = true
				if up.Status != store.PlanStatusActive {
					for _, nid := range itemLandingNodes {
						deactivatedPairs[userNodeKey{userID: up.UserID, nodeID: nid}] = true
					}
				}
			}
		}

		eff.pendingAlerts = append(eff.pendingAlerts, itemAlerts...)
	}

	// 当用户在某节点上已没有任何可用入站时，记录待踢出对，释放 s.mu 后执行；查询失败留在 pendingKills 下轮重试
	for pair := range deactivatedPairs {
		hasActive, err := s.store.UserHasActiveInboundOnNode(ctx, pair.userID, pair.nodeID)
		if err != nil {
			s.log.Warn("plans: check user active inbound failed, deferring kill check", "user_id", pair.userID, "node_id", pair.nodeID, "err", err)
			s.pendingKills[pair] = true
			continue
		}
		delete(s.pendingKills, pair)
		if !hasActive {
			eff.killPairs = append(eff.killPairs, pair)
		}
	}
	return eff
}
