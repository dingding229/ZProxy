package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	maxHourlySpanSec = 31 * 86400
	maxDailySpanSec  = 366 * 86400
)

type overviewUserTraffic struct {
	UserID    int64  `json:"user_id"`
	Name      string `json:"name"`
	TodayUp   int64  `json:"today_up"`
	TodayDown int64  `json:"today_down"`
	MonthUp   int64  `json:"month_up"`
	MonthDown int64  `json:"month_down"`
}

func (s *Server) handleStatsOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	todayStart := store.DayStartUnix(now, loc)
	monthStart := store.MonthStartUnix(now, loc)

	users, err := s.store.ListUserIDNames(ctx)
	if err != nil {
		s.serverError(w, r, "handleStatsOverview", err)
		return
	}
	todayMap, monthMap, err := s.store.UserTrafficTotals(ctx, todayStart, monthStart)
	if err != nil {
		s.serverError(w, r, "handleStatsOverview", err)
		return
	}
	nodeToday, err := s.store.NodeTodayTraffic(ctx, todayStart)
	if err != nil {
		s.serverError(w, r, "handleStatsOverview", err)
		return
	}

	var totalToday, totalMonth store.TrafficPair
	userStats := make([]overviewUserTraffic, 0, len(users))
	for _, u := range users {
		t := todayMap[u.ID]
		m := monthMap[u.ID]
		userStats = append(userStats, overviewUserTraffic{
			UserID:    u.ID,
			Name:      u.Name,
			TodayUp:   t.Up,
			TodayDown: t.Down,
			MonthUp:   m.Up,
			MonthDown: m.Down,
		})
	}
	for _, t := range todayMap {
		totalToday.Up += t.Up
		totalToday.Down += t.Down
	}
	for _, m := range monthMap {
		totalMonth.Up += m.Up
		totalMonth.Down += m.Down
	}

	comp, err := s.store.OverviewComparisonStats(ctx, now, loc)
	if err != nil {
		s.log.Warn("load overview comparison stats failed", "err", err)
	}

	resp := map[string]any{
		"today":          totalToday,
		"month":          totalMonth,
		"nodes":          nodeToday,
		"users":          userStats,
		"online_users":   s.hub.OnlineUserCount(),
		"today_peak_bps": comp.TodayPeakBps,
	}
	if comp.YesterdaySameTime != nil {
		resp["yesterday_same_time"] = comp.YesterdaySameTime
	}
	if comp.LastMonthSameTime != nil {
		resp["last_month_same_time"] = comp.LastMonthSameTime
	}
	writeJSON(w, http.StatusOK, resp)
}

type subNodeTrafficItemDTO struct {
	ID              int64  `json:"id"`
	Kind            string `json:"kind"` // direct | relay | external
	DisplayName     string `json:"display_name"`
	Protocol        string `json:"protocol"`
	InboundID       int64  `json:"inbound_id"`
	ForwardID       *int64 `json:"forward_id,omitempty"`
	ExtEntryID      *int64 `json:"ext_entry_id,omitempty"`
	LandingNodeID   int64  `json:"landing_node_id"`
	LandingNodeName string `json:"landing_node_name"`
	RelayNodeID     int64  `json:"relay_node_id,omitempty"`
	RelayNodeName   string `json:"relay_node_name,omitempty"`
	Visible         bool   `json:"visible"`
	Disabled        bool   `json:"disabled"`
	Up              int64  `json:"up"`
	Down            int64  `json:"down"`
	Estimated       bool   `json:"estimated"`
	MergedTarget    string `json:"merged_target,omitempty"` // direct | relay（仅外部入口）
}

func (s *Server) handleStatsSubNodes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rng := strings.TrimSpace(r.URL.Query().Get("range"))
	if rng == "" {
		rng = "today"
	}
	loc := s.store.LoadTimezone(ctx)
	now := store.Now()
	nowT := time.Unix(now, 0).In(loc)
	todayStartT := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, loc)

	var fromUnix int64
	switch rng {
	case "today":
		fromUnix = todayStartT.Unix()
	case "7d":
		fromUnix = todayStartT.AddDate(0, 0, -6).Unix()
	case "month":
		fromUnix = store.MonthStartUnix(now, loc)
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "range must be today, 7d, or month")
		return
	}

	stats, err := s.store.QuerySubNodeTraffic(ctx, fromUnix, now)
	if err != nil {
		s.serverError(w, r, "handleStatsSubNodes", err)
		return
	}

	// 按全局命名模板渲染与订阅节点页一致的 display_name
	snList := make([]store.SubNode, len(stats))
	for i := range stats {
		snList[i] = stats[i].SubNode
	}
	s.populateSubNodeNames(ctx, snList)

	items := make([]subNodeTrafficItemDTO, 0, len(stats))
	var totalUp, totalDown int64
	hasEstimated := false
	for i, st := range stats {
		sn := snList[i]
		disabled := !sn.InboundEnabled || !sn.LandingNodeEnabled ||
			(sn.Kind == store.SubNodeKindRelay && (!sn.ForwardEnabled || !sn.RelayNodeEnabled)) ||
			(sn.Kind == store.SubNodeKindExternal && (!sn.ExtEntryEnabled ||
				(sn.ExtEntryTargetForwardID != nil && (!sn.ForwardEnabled || !sn.RelayNodeEnabled)) ||
				(sn.ExtEntryUserID != nil && *sn.ExtEntryUserID > 0 && sn.InboundPortEnd <= sn.InboundPort)))
		// 已隐藏或已停用的订阅节点仅在有用量时列出并标记
		if (!sn.Visible || disabled) && st.Up+st.Down == 0 {
			continue
		}
		if st.Estimated {
			hasEstimated = true
		}
		totalUp += st.Up
		totalDown += st.Down
		items = append(items, subNodeTrafficItemDTO{
			ID:              sn.ID,
			Kind:            sn.Kind,
			DisplayName:     sn.DisplayName,
			Protocol:        sn.InboundProtocol,
			InboundID:       sn.InboundID,
			ForwardID:       sn.ForwardID,
			ExtEntryID:      sn.ExtEntryID,
			LandingNodeID:   sn.LandingNodeID,
			LandingNodeName: sn.LandingNodeName,
			RelayNodeID:     sn.RelayNodeID,
			RelayNodeName:   sn.RelayNodeName,
			Visible:         sn.Visible,
			Disabled:        disabled,
			Up:              st.Up,
			Down:            st.Down,
			Estimated:       st.Estimated,
			MergedTarget:    st.MergedTarget,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"range":         rng,
		"from":          fromUnix,
		"to":            now,
		"total_up":      totalUp,
		"total_down":    totalDown,
		"has_estimated": hasEstimated,
		"items":         items,
	})
}

func (s *Server) handleStatsTraffic(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	granularity := q.Get("granularity")
	if granularity == "" {
		granularity = "hour"
	}
	if granularity != "hour" && granularity != "day" {
		writeError(w, http.StatusBadRequest, "bad_request", "granularity must be hour or day")
		return
	}

	var userID, nodeID, inboundID int64
	if raw := q.Get("user_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid user_id")
			return
		}
		userID = v
	}
	if raw := q.Get("node_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node_id")
			return
		}
		nodeID = v
	}
	if raw := q.Get("inbound_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid inbound_id")
			return
		}
		inboundID = v
	}
	groupBy := q.Get("group_by")
	if groupBy != "" && groupBy != "user" && groupBy != "node" && groupBy != "inbound" {
		writeError(w, http.StatusBadRequest, "bad_request", "group_by must be user, node, or inbound")
		return
	}

	now := store.Now()
	var from, to int64
	if raw := q.Get("to"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid to")
			return
		}
		to = v
	} else {
		to = now
	}
	if raw := q.Get("from"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid from")
			return
		}
		from = v
	} else if granularity == "hour" {
		from = to - 24*3600
	} else {
		from = to - 30*86400
	}

	if from > to {
		writeError(w, http.StatusBadRequest, "bad_request", "from must be <= to")
		return
	}
	maxSpan := int64(maxDailySpanSec)
	if granularity == "hour" {
		maxSpan = maxHourlySpanSec
	}
	if to-from > maxSpan {
		writeError(w, http.StatusBadRequest, "bad_request", "time range exceeds maximum allowed span")
		return
	}

	if groupBy != "" {
		series, err := s.store.QueryTrafficSeriesGrouped(r.Context(), userID, nodeID, inboundID, from, to, granularity, groupBy)
		if err != nil {
			s.serverError(w, r, "handleStatsTraffic", err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"granularity": granularity,
			"from":        from,
			"to":          to,
			"group_by":    groupBy,
			"series":      series,
		})
		return
	}

	points, err := s.store.QueryTrafficSeries(r.Context(), userID, nodeID, inboundID, from, to, granularity)
	if err != nil {
		s.serverError(w, r, "handleStatsTraffic", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"granularity": granularity,
		"from":        from,
		"to":          to,
		"points":      points,
	})
}

const (
	defaultConnListNodeTimeout          = 6 * time.Second
	defaultConnListAggregateNodeTimeout = 2 * time.Second
	defaultConnListTotalTimeout         = 10 * time.Second
)

func (s *Server) connListTimeouts(aggregate bool) (perNode, total time.Duration) {
	perNode = s.connListNodeTimeout
	if perNode <= 0 {
		if aggregate {
			perNode = defaultConnListAggregateNodeTimeout
		} else {
			perNode = defaultConnListNodeTimeout
		}
		if raw := strings.TrimSpace(os.Getenv("ZPROXY_CONN_LIST_TIMEOUT_SEC")); raw != "" {
			if sec, err := strconv.Atoi(raw); err == nil && sec >= 1 && sec <= 60 {
				perNode = time.Duration(sec) * time.Second
			}
		}
	}
	total = s.connListTotalTimeout
	if total <= 0 {
		total = defaultConnListTotalTimeout
		if minTotal := perNode + 4*time.Second; total < minTotal {
			total = minTotal
		}
	}
	return perNode, total
}

type aggregatedConnDTO struct {
	connTargetView
	Via         []connHop `json:"via,omitempty"`
	MergeReason string    `json:"merge_reason,omitempty"`
	NodeID      int64     `json:"node_id"`
	wire.ConnInfo
	connEnrichment
}

// isClientCanceled 判断 RPC 失败是否源于调用方主动取消请求（如浏览器离开页面），
// 与服务端/节点真正超时（context.DeadlineExceeded）区分开，避免误报 WARN 进入问题库。
func isClientCanceled(reqCtx context.Context, err error) bool {
	return reqCtx != nil && errors.Is(reqCtx.Err(), context.Canceled) && errors.Is(err, context.Canceled)
}

func (s *Server) handleListAllConns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var userID, nodeID int64
	if raw := q.Get("user_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid user_id")
			return
		}
		userID = v
	}
	if raw := q.Get("node_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node_id")
			return
		}
		nodeID = v
	}

	routes, routeErr := s.loadConnRoutes(r.Context())
	if routeErr != nil && r.Context().Err() == nil {
		s.log.Warn("conn.list route lookup failed", "err", routeErr)
	}
	var targetNodes []int64
	partialNodes := make([]int64, 0)
	if nodeID > 0 {
		if _, err := s.store.GetNode(r.Context(), nodeID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "node not found")
				return
			}
			s.serverError(w, r, "handleListAllConns", err)
			return
		}
		if s.hub.Online(nodeID) {
			targetNodes = []int64{nodeID}
			for id := range routes.related(nodeID) {
				if id == nodeID {
					continue
				}
				if s.hub.Online(id) {
					targetNodes = append(targetNodes, id)
				} else {
					partialNodes = append(partialNodes, id)
				}
			}
		} else {
			partialNodes = append(partialNodes, nodeID)
		}
	} else {
		targetNodes = s.hub.OnlineNodeIDs()
	}

	aggregate := nodeID == 0 || len(targetNodes) > 1
	perNodeTimeout, totalTimeout := s.connListTimeouts(aggregate)
	totalCtx, totalCancel := context.WithTimeout(r.Context(), totalTimeout)
	defer totalCancel()

	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		sem   = make(chan struct{}, 16)
		conns = make([]aggregatedConnDTO, 0)
	)
	for _, nid := range targetNodes {
		wg.Add(1)
		sem <- struct{}{}
		go func(nid int64) {
			defer wg.Done()
			defer func() { <-sem }()
			reqCtx, cancel := context.WithTimeout(totalCtx, perNodeTimeout)
			defer cancel()
			// 按用户筛选时向 Agent 拉取全量连接以便主控解析端口段转发的 resolved_user_id，
			// 随后在主控侧按 c.UserID == userID || c.ResolvedUserID == userID 过滤。
			env, err := s.requestConns(reqCtx, nid)
			if err != nil {
				if !errors.Is(err, hub.ErrNodeOffline) && !isClientCanceled(r.Context(), err) {
					var name string
					if routes != nil {
						name = routes.nodes[nid].Name
					}
					s.logConnFailure(r.Context(), nid, userID, name, RequestID(r), perNodeTimeout, aggregate, err)
				}
				mu.Lock()
				partialNodes = append(partialNodes, nid)
				mu.Unlock()
				return
			}
			resp, err := wire.DecodeData[wire.ConnListResp](env)
			if err != nil {
				s.log.Warn("conn.list decode failed", "node_id", nid, "user_id", userID, "request_id", RequestID(r), "err", err)
				mu.Lock()
				partialNodes = append(partialNodes, nid)
				mu.Unlock()
				return
			}
			var caps string
			if routes != nil {
				caps = routes.nodes[nid].CapabilitiesJSON
			} else {
				for _, c := range resp.Conns {
					if strings.HasPrefix(c.ID, "snell-") {
						n, err := s.store.GetNode(totalCtx, nid)
						if err != nil {
							s.log.Warn("conn.list capabilities unavailable", "node_id", nid, "err", err)
						} else {
							caps = n.CapabilitiesJSON
						}
						break
					}
				}
			}
			views := targetViews(nid, caps, resp)
			mu.Lock()
			for _, c := range resp.Conns {
				conns = append(conns, aggregatedConnDTO{
					NodeID:         nid,
					ConnInfo:       c,
					connTargetView: views[connTargetKey{nid, c.InboundTag, c.UserID}],
				})
			}
			mu.Unlock()
		}(nid)
	}
	wg.Wait()

	// 批量补齐转发连接只读元信息（forward_id / forward_name / resolved_user_id）
	if len(conns) > 0 {
		if routes != nil {
			for i, c := range conns {
				conns[i].connEnrichment = enrichConn(c.NodeID, c.ConnInfo, routes.forwards, routes.userByOffset)
			}
		} else {
			nids := make([]int64, len(conns))
			rawConns := make([]wire.ConnInfo, len(conns))
			for i := range conns {
				nids[i] = conns[i].NodeID
				rawConns[i] = conns[i].ConnInfo
			}
			enriched := s.enrichConnections(r.Context(), nids, rawConns)
			for i := range conns {
				conns[i].connEnrichment = enriched[i]
			}
		}
		for i := range conns {
			conns[i].Draining = strings.HasPrefix(conns[i].ID, "drain-")
		}
		conns = routes.merge(conns)
		if routes != nil {
			for i := range conns {
				conns[i].sourceInfo = routes.sources.classify(conns[i].Source)
			}
		} else {
			for i := range conns {
				conns[i].SourceKind = "unknown"
			}
		}
		if userID > 0 || nodeID > 0 {
			filtered := conns[:0]
			for _, c := range conns {
				if c.onNode(nodeID) && (userID == 0 || c.UserID == userID || c.ResolvedUserID == userID) {
					filtered = append(filtered, c)
				}
			}
			conns = filtered
		}
	}

	sort.Slice(partialNodes, func(i, j int) bool { return partialNodes[i] < partialNodes[j] })
	sort.Slice(conns, func(i, j int) bool {
		if conns[i].Start != conns[j].Start {
			return conns[i].Start > conns[j].Start
		}
		if conns[i].NodeID != conns[j].NodeID {
			return conns[i].NodeID < conns[j].NodeID
		}
		return conns[i].ID < conns[j].ID
	})

	result := map[string]any{"conns": conns, "partial_nodes": partialNodes}
	var shared []connTargetView
	for _, c := range conns {
		if c.shared != nil {
			shared = append(shared, c.connTargetView)
		}
	}
	addTargetGroups(result, shared)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleNodeConns(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleNodeConns", err)
		return
	}

	var userID int64
	if raw := r.URL.Query().Get("user_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid user_id")
			return
		}
		userID = v
	}

	perNodeTimeout, _ := s.connListTimeouts(false)
	reqCtx, cancel := context.WithTimeout(r.Context(), perNodeTimeout)
	defer cancel()
	env, err := s.requestConns(reqCtx, nodeID)
	if err != nil {
		if !isClientCanceled(r.Context(), err) && !errors.Is(err, hub.ErrNodeOffline) {
			s.logConnFailure(r.Context(), nodeID, userID, node.Name, RequestID(r), perNodeTimeout, false, err)
		}
		if isClientCanceled(r.Context(), err) {
			return
		}
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "node is offline")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "timeout", "agent did not respond in time")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "agent_error", err.Error(), "handleNodeConns", err)
		return
	}

	resp, err := wire.DecodeData[wire.ConnListResp](env)
	if err != nil {
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "agent_error", "invalid response from agent", "handleNodeConns", err)
		return
	}
	nids := make([]int64, len(resp.Conns))
	for i := range nids {
		nids[i] = nodeID
	}
	sources, err := s.sourceIndex(r.Context(), nil)
	if err != nil {
		s.serverError(w, r, "handleNodeConns sources", err)
		return
	}
	enriched := s.enrichConnections(r.Context(), nids, resp.Conns)
	views := targetViews(nodeID, node.CapabilitiesJSON, resp)
	var shared []connTargetView
	outConns := make([]enrichedConnDTO, 0, len(resp.Conns))
	for i, c := range resp.Conns {
		e := enriched[i]
		e.sourceInfo = sources.classify(c.Source)
		e.Draining = strings.HasPrefix(c.ID, "drain-")
		if userID > 0 && c.UserID != userID && e.ResolvedUserID != userID {
			continue
		}
		view := views[connTargetKey{nodeID, c.InboundTag, c.UserID}]
		if view.shared != nil {
			shared = append(shared, view)
		}
		outConns = append(outConns, enrichedConnDTO{
			connTargetView: view,
			ConnInfo:       c,
			connEnrichment: e,
		})
	}
	result := map[string]any{"conns": outConns}
	addTargetGroups(result, shared)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleNodeConnsKill(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleNodeConnsKill", err)
		return
	}

	var req wire.ConnKill
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.IDs) == 0 && req.UserID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "ids or user_id is required")
		return
	}

	if err := s.hub.Send(nodeID, wire.TypeConnKill, req); err != nil {
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "node is offline")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "agent_error", err.Error(), "handleNodeConnsKill", err)
		return
	}

	s.audit(r.Context(), admin.Username, "conn.kill", node.Name, map[string]any{
		"node_id": nodeID,
		"ids":     req.IDs,
		"user_id": req.UserID,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
