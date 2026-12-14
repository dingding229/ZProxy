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

	writeJSON(w, http.StatusOK, map[string]any{
		"today":        totalToday,
		"month":        totalMonth,
		"nodes":        nodeToday,
		"users":        userStats,
		"online_users": s.hub.OnlineUserCount(),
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
	defaultConnListNodeTimeout  = 6 * time.Second
	defaultConnListTotalTimeout = 10 * time.Second
)

func (s *Server) connListTimeouts() (perNode, total time.Duration) {
	perNode = s.connListNodeTimeout
	if perNode <= 0 {
		perNode = defaultConnListNodeTimeout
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
	NodeID int64 `json:"node_id"`
	wire.ConnInfo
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
		} else {
			partialNodes = append(partialNodes, nodeID)
		}
	} else {
		targetNodes = s.hub.OnlineNodeIDs()
	}

	perNodeTimeout, totalTimeout := s.connListTimeouts()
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
			env, err := s.hub.Request(reqCtx, nid, wire.TypeConnList, wire.ConnList{UserID: userID})
			if err != nil {
				if !errors.Is(err, hub.ErrNodeOffline) {
					s.log.Warn("conn.list rpc failed", "node_id", nid, "user_id", userID, "request_id", RequestID(r), "err", err)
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
			mu.Lock()
			for _, c := range resp.Conns {
				conns = append(conns, aggregatedConnDTO{
					NodeID:   nid,
					ConnInfo: c,
				})
			}
			mu.Unlock()
		}(nid)
	}
	wg.Wait()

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

	writeJSON(w, http.StatusOK, map[string]any{
		"conns":         conns,
		"partial_nodes": partialNodes,
	})
}

func (s *Server) handleNodeConns(w http.ResponseWriter, r *http.Request) {
	nodeID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	if _, err := s.store.GetNode(r.Context(), nodeID); err != nil {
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

	perNodeTimeout, _ := s.connListTimeouts()
	reqCtx, cancel := context.WithTimeout(r.Context(), perNodeTimeout)
	defer cancel()
	env, err := s.hub.Request(reqCtx, nodeID, wire.TypeConnList, wire.ConnList{UserID: userID})
	if err != nil {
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
	if resp.Conns == nil {
		resp.Conns = []wire.ConnInfo{}
	}
	writeJSON(w, http.StatusOK, resp)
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
