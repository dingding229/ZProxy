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

type Service struct {
	store            *store.Store
	log              *slog.Logger
	now              func() time.Time
	onNodeChanged    func(nodeID int64)
	onKillUserOnNode func(nodeID, userID int64)

	mu sync.Mutex
}

func NewService(st *store.Store, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		store: st,
		log:   log,
		now:   time.Now,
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

// Start 启动每分钟一次的后台状态机巡检协程。
func (s *Service) Start(ctx context.Context) {
	go func() {
		// 启动后先执行一次巡检
		s.EvaluateAll(ctx)
		ticker := time.NewTicker(defaultTickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.EvaluateAll(ctx)
			}
		}
	}()
}

// EvaluateAll 扫描所有用户套餐并执行状态机判定。
func (s *Service) EvaluateAll(ctx context.Context) {
	eff, onNodeChanged, onKillUserOnNode, err := s.evaluateUnderLock(ctx, func(ctx context.Context, nowUnix int64, loc *time.Location) ([]store.UserPlan, error) {
		return s.store.ListAllUserPlans(ctx, nowUnix, loc)
	})
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("plans: list all user plans failed", "err", err)
		}
		return
	}
	s.dispatchEvaluateEffects(ctx, eff, onNodeChanged, onKillUserOnNode)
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

	eff, onNodeChanged, onKillUserOnNode, err := s.evaluateUnderLock(evalCtx, func(ctx context.Context, nowUnix int64, loc *time.Location) ([]store.UserPlan, error) {
		return s.store.ListUserPlansByUserIDs(ctx, uniq, nowUnix, loc)
	})
	if err != nil {
		if evalCtx.Err() == nil {
			s.log.Warn("plans: batch list user plans failed", "user_count", len(uniq), "err", err)
		}
		return
	}
	s.dispatchEvaluateEffects(evalCtx, eff, onNodeChanged, onKillUserOnNode)
}

func (s *Service) evaluateUnderLock(
	ctx context.Context,
	load func(ctx context.Context, nowUnix int64, loc *time.Location) ([]store.UserPlan, error),
) (evaluateEffects, func(nodeID int64), func(nodeID, userID int64), error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nowUnix := s.now().Unix()
	loc := s.store.LoadTimezone(ctx)
	list, err := load(ctx, nowUnix, loc)
	if err != nil {
		return evaluateEffects{}, nil, nil, err
	}
	if len(list) == 0 {
		return evaluateEffects{}, nil, nil, nil
	}
	return s.evaluateLocked(ctx, list, nowUnix), s.onNodeChanged, s.onKillUserOnNode, nil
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
	pendingAlerts []alerts.Event
	affectedNodes []int64
	killPairs     []userNodeKey
}

func (s *Service) dispatchEvaluateEffects(ctx context.Context, eff evaluateEffects, onNodeChanged func(nodeID int64), onKillUserOnNode func(nodeID, userID int64)) {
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
	affectedNodes := make(map[int64]bool)
	deactivatedPairs := make(map[userNodeKey]bool)

	for _, up := range plans {
		if up.Status == store.PlanStatusDisabled {
			continue
		}

		oldStatus := up.Status
		changed := false

		// 1. 周期滚动重置
		if up.PeriodStart != up.LastPeriodStart {
			up.LastPeriodStart = up.PeriodStart
			up.Warned80 = false
			up.Warned100 = false
			changed = true
			if up.Status == store.PlanStatusExhausted {
				up.Status = store.PlanStatusActive
			}
		}

		// 2. 到期判定（active|exhausted -> expired；续期/延期后 expired -> active）
		if up.ExpiresAt > 0 && nowUnix >= up.ExpiresAt {
			if up.Status != store.PlanStatusExpired {
				up.Status = store.PlanStatusExpired
				up.DeactivatedAt = nowUnix
				changed = true
				_ = s.store.CreateEvent(ctx, store.EventPlanExpired, up.UserID, up.ID, 0, map[string]any{
					"plan_id":    up.PlanID,
					"plan_name":  up.PlanName,
					"expires_at": up.ExpiresAt,
				})
				uname := resolveUserName(up.UserID)
				eff.pendingAlerts = append(eff.pendingAlerts, alerts.Event{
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
					_ = s.store.CreateEvent(ctx, store.EventPlanExpiringSoon, up.UserID, up.ID, 0, map[string]any{
						"plan_id":    up.PlanID,
						"plan_name":  up.PlanName,
						"expires_at": up.ExpiresAt,
						"warn_days":  warnDays,
					})
					uname := resolveUserName(up.UserID)
					remainDays := (up.ExpiresAt - nowUnix) / 86400
					eff.pendingAlerts = append(eff.pendingAlerts, alerts.Event{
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
			effectiveQuota := up.QuotaBytes + up.ExtraBytes
			if effectiveQuota < 0 {
				effectiveQuota = 0
			}
			var usedPct float64
			if effectiveQuota > 0 {
				usedPct = float64(up.UsedBytes) * 100 / float64(effectiveQuota)
				for _, targetPct := range trafficPercents {
					if usedPct >= float64(targetPct) {
						sev := alerts.SeverityWarning
						if targetPct >= 100 {
							sev = alerts.SeverityCritical
						}
						uname := resolveUserName(up.UserID)
						eff.pendingAlerts = append(eff.pendingAlerts, alerts.Event{
							Type:     alerts.EventUserTraffic,
							Severity: sev,
							Subject: alerts.Subject{
								Kind: "user",
								ID:   strconv.FormatInt(up.UserID, 10),
								Name: uname,
							},
							Message: fmt.Sprintf("用户 %s 的套餐 %s 流量已达 %.1f%%（阈值 %d%%）", uname, up.PlanName, usedPct, targetPct),
							Fields: map[string]string{
								"plan_id":     strconv.FormatInt(up.PlanID, 10),
								"plan_name":   up.PlanName,
								"used_bytes":  strconv.FormatInt(up.UsedBytes, 10),
								"quota_bytes": strconv.FormatInt(effectiveQuota, 10),
								"percent":     fmt.Sprintf("%.1f", usedPct),
								"threshold":   strconv.Itoa(targetPct),
							},
							DedupKey: fmt.Sprintf("%s:user:%d:up:%d:p:%d:t:%d", alerts.EventUserTraffic, up.UserID, up.ID, up.PeriodStart, targetPct),
						})
					}
				}
			}
			if !up.Warned80 && effectiveQuota > 0 && usedPct >= 80 {
				up.Warned80 = true
				changed = true
				_ = s.store.CreateEvent(ctx, store.EventPlanQuota80, up.UserID, up.ID, 0, map[string]any{
					"plan_id":     up.PlanID,
					"plan_name":   up.PlanName,
					"used_bytes":  up.UsedBytes,
					"quota_bytes": effectiveQuota,
				})
			}
			if up.UsedBytes >= effectiveQuota {
				if !up.Warned100 {
					up.Warned100 = true
					changed = true
					_ = s.store.CreateEvent(ctx, store.EventPlanQuota100, up.UserID, up.ID, 0, map[string]any{
						"plan_id":     up.PlanID,
						"plan_name":   up.PlanName,
						"used_bytes":  up.UsedBytes,
						"quota_bytes": effectiveQuota,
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

		if changed {
			if err := s.store.UpdateUserPlanStateFlags(ctx, up); err != nil {
				s.log.Warn("plans: update user_plan state failed", "user_plan_id", up.ID, "err", err)
				continue
			}
		}

		if oldStatus != up.Status {
			_ = s.store.CreateEvent(ctx, store.EventPlanStatusChanged, up.UserID, up.ID, 0, map[string]any{
				"plan_id":   up.PlanID,
				"plan_name": up.PlanName,
				"from":      oldStatus,
				"to":        up.Status,
			})
			nodeIDs, err := s.store.PlanNodeIDs(ctx, up.PlanID)
			if err != nil {
				s.log.Warn("plans: load affected nodes failed", "plan_id", up.PlanID, "err", err)
				continue
			}
			for _, nid := range nodeIDs {
				affectedNodes[nid] = true
				if up.Status != store.PlanStatusActive {
					deactivatedPairs[userNodeKey{userID: up.UserID, nodeID: nid}] = true
				}
			}
		}
	}

	// 端口范围类入站关联的中转节点也需要跟随套餐状态变化重新展开转发规则
	if len(affectedNodes) > 0 {
		landingIDs := make([]int64, 0, len(affectedNodes))
		for nid := range affectedNodes {
			landingIDs = append(landingIDs, nid)
		}
		if relayNodeIDs, err := s.store.ListRangeRelayNodeIDsForLandingNodes(ctx, landingIDs); err == nil {
			for _, rnid := range relayNodeIDs {
				affectedNodes[rnid] = true
			}
		}
	}

	// 对所有受影响节点批量 revision+1，回调留到释放 s.mu 后执行以避免与 Hub 互锁
	if len(affectedNodes) > 0 {
		bumpIDs := make([]int64, 0, len(affectedNodes))
		for nid := range affectedNodes {
			bumpIDs = append(bumpIDs, nid)
		}
		bumped, err := s.store.BumpNodesRevision(ctx, bumpIDs)
		if err != nil {
			s.log.Warn("plans: batch bump nodes revision failed", "node_count", len(bumpIDs), "err", err)
		}
		eff.affectedNodes = append(eff.affectedNodes, bumped...)
	}

	// 当用户在某节点上已没有任何可用入站时，记录待踢出对，释放 s.mu 后执行
	for pair := range deactivatedPairs {
		hasActive, err := s.store.UserHasActiveInboundOnNode(ctx, pair.userID, pair.nodeID)
		if err != nil {
			continue
		}
		if !hasActive {
			eff.killPairs = append(eff.killPairs, pair)
		}
	}
	return eff
}
