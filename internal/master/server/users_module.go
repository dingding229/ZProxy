package server

import (
	"context"
	"net/http"
	"time"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/mod/users"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

const PortalSessionCookieName = users.PortalSessionCookieName

func (s *Server) withPortalAuth(next users.PortalAuthHandler) http.HandlerFunc {
	return s.usersHTTP().WithPortalAuth(next)
}

// 只转换跨域数据，避免在 users 中依赖尚未拆分的仓库和 Hub。
type userDomains struct{ *store.Store }
type userTransport struct{ *hub.Hub }

func projectSlice[A, B any](in []A, project func(A) B) []B {
	if in == nil {
		return nil
	}
	out := make([]B, len(in))
	for i, a := range in {
		out[i] = project(a)
	}
	return out
}

func asUserPlans(in []store.UserPlan) []users.UserPlan {
	return projectSlice(in, func(v store.UserPlan) users.UserPlan { return users.UserPlan(v) })
}

func asStorePlans(in []users.UserPlan) []store.UserPlan {
	return projectSlice(in, func(v users.UserPlan) store.UserPlan { return store.UserPlan(v) })
}

func asSummaries(in []store.UserPlanSummary) []users.UserPlanSummary {
	return projectSlice(in, func(v store.UserPlanSummary) users.UserPlanSummary { return users.UserPlanSummary(v) })
}

func (d userDomains) GetPlan(ctx context.Context, id int64) (users.Plan, error) {
	v, e := d.Store.GetPlan(ctx, id)
	return users.Plan(v), e
}

func (d userDomains) ListUserPlans(ctx context.Context, id, now int64, loc *time.Location) ([]users.UserPlan, error) {
	v, e := d.Store.ListUserPlans(ctx, id, now, loc)
	return asUserPlans(v), e
}

func (d userDomains) GetUserPlanSummaries(ctx context.Context, now int64, loc *time.Location) (map[int64][]users.UserPlanSummary, error) {
	m, e := d.Store.GetUserPlanSummaries(ctx, now, loc)
	out := make(map[int64][]users.UserPlanSummary, len(m))
	for id, v := range m {
		out[id] = asSummaries(v)
	}
	return out, e
}

func (d userDomains) UserTrafficTotals(ctx context.Context, day, month int64) (map[int64]users.TrafficPair, map[int64]users.TrafficPair, error) {
	a, b, e := d.Store.UserTrafficTotals(ctx, day, month)
	convert := func(m map[int64]store.TrafficPair) map[int64]users.TrafficPair {
		out := make(map[int64]users.TrafficPair, len(m))
		for id, v := range m {
			out[id] = users.TrafficPair(v)
		}
		return out
	}
	return convert(a), convert(b), e
}

func (d userDomains) QueryTrafficSeries(ctx context.Context, user, node, inbound, from, to int64, g string) ([]users.TrafficPoint, error) {
	v, e := d.Store.QueryTrafficSeries(ctx, user, node, inbound, from, to, g)
	return projectSlice(v, func(p store.TrafficPoint) users.TrafficPoint { return users.TrafficPoint(p) }), e
}

func (d userDomains) ComputeAllUsersSubRisk(ctx context.Context) (map[int64]string, error) {
	return d.Store.ComputeAllUsersSubRisk(ctx, d.LoadSubLeakConfig(ctx))
}

func (d userDomains) ComputeUserSubRisk(ctx context.Context, id int64) (string, error) {
	v, e := d.Store.ComputeUserSubRisk(ctx, id, d.LoadSubLeakConfig(ctx))
	return v.Risk, e
}

func (d userDomains) InboundProtocol(ctx context.Context, id int64) (string, error) {
	v, e := d.GetInbound(ctx, id)
	return v.Protocol, e
}

func (d userDomains) CheckAddTrafficOverflow(p users.UserPlan, b int64) error {
	return store.CheckAddTrafficOverflow(store.UserPlan(p), b)
}

func (d userDomains) CalcChangedPlanExpiry(in []users.UserPlan, p users.Plan, keep bool, now int64) (int64, error) {
	return store.CalcChangedPlanExpiry(asStorePlans(in), store.Plan(p), keep, now)
}

func (d userDomains) CreateUserPlan(ctx context.Context, req users.CreateUserPlanRequest, loc *time.Location) (users.UserPlan, []int64, error) {
	v, ids, e := d.Store.CreateUserPlan(ctx, store.CreateUserPlanRequest(req), loc)
	return users.UserPlan(v), ids, e
}

func (d userDomains) ChangeUserPlans(ctx context.Context, id int64, in []users.UserPlan, p users.Plan, keep bool, now int64, loc *time.Location) (users.UserPlan, []int64, error) {
	v, ids, e := d.Store.ChangeUserPlans(ctx, id, asStorePlans(in), store.Plan(p), keep, now, loc)
	return users.UserPlan(v), ids, e
}

func (d userDomains) BatchRenewUserPlans(ctx context.Context, in []users.UserPlan, days int, now int64, loc *time.Location) ([]users.UserPlan, []int64, error) {
	v, ids, e := d.Store.BatchRenewUserPlans(ctx, asStorePlans(in), days, now, loc)
	return asUserPlans(v), ids, e
}

func (d userDomains) BatchAddUserPlanTraffic(ctx context.Context, in []users.UserPlan, bytes int64, now int64, loc *time.Location) ([]users.UserPlan, []int64, error) {
	v, ids, e := d.Store.BatchAddUserPlanTraffic(ctx, asStorePlans(in), bytes, now, loc)
	return asUserPlans(v), ids, e
}

func (d userDomains) BatchResetUserPlanUsage(ctx context.Context, in []users.UserPlan, now int64, loc *time.Location) ([]users.UserPlan, []int64, error) {
	v, ids, e := d.Store.BatchResetUserPlanUsage(ctx, asStorePlans(in), now, loc)
	return asUserPlans(v), ids, e
}

func (h userTransport) OnlineUsersSummary() map[int64]users.OnlineSummary {
	m := h.Hub.OnlineUsersSummary()
	out := make(map[int64]users.OnlineSummary, len(m))
	for id, v := range m {
		out[id] = users.OnlineSummary{Online: v.Online, Conns: v.Conns}
	}
	return out
}

func (h userTransport) UserOnlineNodes(id int64) []users.UserOnlineNode {
	return projectSlice(h.Hub.UserOnlineNodes(id), func(n hub.UserOnlineNode) users.UserOnlineNode { return users.UserOnlineNode(n) })
}

func (s *Server) usersHTTP() *users.HTTP {
	d := userDomains{s.store}
	admin := s.adminHTTP()
	h := &users.HTTP{
		HTTPHooks: s.httpHooks(), Reader: d, Plans: d, Store: s.store.UsersRepository(), Auth: s.auth,
		Config: s.cfg, Log: s.log, Geo: s.ipgeo, BaseCtx: s.baseCtx, Batch: func() *users.BatchManager { return s.userBatch }, SetBatch: func(m *users.BatchManager) { s.userBatch = m }, Portal: s.portal,
		AdminPath: s.AdminPath, PortalPath: s.PortalPath, StatusPageEnabled: s.StatusPageEnabled,
		ParseIDParam: parseIDParam, IsClientDisconnect: isClientDisconnect, ServerErrorWithCode: s.serverErrorWithCode,
		AuditLogin429: admin.AuditLogin429, AuditLoginFailure: admin.AuditLoginFailure, AuditUserPlanAction: s.auditUserPlanAction,
		ValidateOnlineIPAction: validateOnlineIPAction, ValidSubEntries: store.ValidSubEntries,
		DayStartUnix: store.DayStartUnix, MonthStartUnix: store.MonthStartUnix, CalcExpiryFromBase: store.CalcExpiryFromBase,
		ErrTrafficOverflow: store.ErrTrafficOverflow, ErrLimitExceeded: store.ErrLimitExceeded,
		ErrUserPlanConflict: store.ErrUserPlanConflict, ErrInvalidUserPlan: store.ErrInvalidUserPlan,
		MaxBatchTrafficBytes: store.MaxBatchTrafficBytes, PlanStatusActive: store.PlanStatusActive, PlanStatusExpired: store.PlanStatusExpired, SubRiskNone: store.SubRiskNone,
		ApplyChange: s.applyChange, NotifyBumpedNodes: s.notifyBumpedNodes, SchedulePlanAccessRulesPush: s.schedulePlanAccessRulesPush,
		LoadUserPlanSummariesForDetail: func(ctx context.Context, id int64) []users.UserPlanSummary {
			return asSummaries(s.loadUserPlanSummariesForDetail(ctx, id))
		},
		Visitors: func(ctx context.Context) (func([]string) []string, error) {
			idx, e := s.sourceIndex(ctx, nil)
			return idx.visitors, e
		},
		OnlineVisitors: func(ctx context.Context, id int64) ([]users.VisitorIP, error) {
			idx, e := s.sourceIndex(ctx, nil)
			if e != nil {
				return nil, e
			}
			entries := idx.onlineVisitors(s.hub.ListUserOnlineIPs(ctx, id))
			return projectSlice(entries, func(v hub.UserOnlineIPEntry) users.VisitorIP { return users.VisitorIP{IP: v.IP, LastSeen: v.LastSeen} }), nil
		},
		BuildUserSubURL: s.buildUserSubURL,
		Targets: func(baseSubURL string) []users.SubTarget {
			allTargets := subscription.AllTargets()
			targetDTOs := make([]users.SubTarget, 0, len(allTargets))
			for _, t := range allTargets {
				targetDTOs = append(targetDTOs, users.SubTarget{
					Name:        t.Name,
					DisplayName: t.DisplayName,
					Implemented: t.Implemented,
					URL:         baseSubURL + "?target=" + t.Name,
				})
			}
			return targetDTOs
		},
		Preview: func(ctx context.Context, user users.User, rawTarget string) (string, any, error) {
			target := subscription.TargetURI
			if rawTarget != "" {
				if parsed, ok := subscription.ParseTarget(rawTarget); ok {
					target = parsed
				}
			}
			nodes, err := s.buildUserNodesWithExternal(ctx, user)
			if err != nil {
				return "", nil, err
			}
			rendered := subscription.Render(target, nodes)
			return string(rendered.EffectiveTarget), rendered.Nodes, nil
		},
	}
	if s.hub != nil {
		h.Hub = userTransport{s.hub}
	}
	if s.plans != nil {
		h.Evaluator = s.plans
	}
	if s.writeBarrier != nil {
		h.Acquire = s.writeBarrier.AcquireCategory
	}
	if s.subLeak != nil {
		h.ClearUserAlertCooldown = s.subLeak.clearUserAlertCooldown
	}
	return h
}
