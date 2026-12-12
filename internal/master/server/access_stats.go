package server

import (
	"context"
	"errors"
	"net/http"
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
	accessStatsTopDomainsLimit = 20
	maxTZOffsetSec             = 14 * 3600
)

func (s *Server) registerAccessStatsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/access-stats", s.handleAccessStats)
}

type accessStatsSummaryDTO struct {
	Count   int64  `json:"count"`
	Up      uint64 `json:"up"`
	Down    uint64 `json:"down"`
	Domains int    `json:"domains"`
}

type accessStatsNodeDistDTO struct {
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	Count    int64  `json:"count"`
	Up       uint64 `json:"up"`
	Down     uint64 `json:"down"`
	Domains  int    `json:"domains"`
}

type accessStatsFailedNodeDTO struct {
	NodeID   int64  `json:"node_id"`
	NodeName string `json:"node_name"`
	Reason   string `json:"reason"`
}

type accessStatsUnsupportedNodeDTO struct {
	NodeID       int64  `json:"node_id"`
	NodeName     string `json:"node_name"`
	AgentVersion string `json:"agent_version"`
}

type accessStatsResponseDTO struct {
	Summary             accessStatsSummaryDTO           `json:"summary"`
	Daily               []wire.AccessLogDayAgg          `json:"daily"`
	TopDomainsByCount   []wire.AccessLogDomainAgg       `json:"top_domains_by_count"`
	TopDomainsByTraffic []wire.AccessLogDomainAgg       `json:"top_domains_by_traffic"`
	Nodes               []accessStatsNodeDistDTO        `json:"nodes"`
	FailedNodes         []accessStatsFailedNodeDTO      `json:"failed_nodes"`
	UnsupportedNodes    []accessStatsUnsupportedNodeDTO `json:"unsupported_nodes"`
	Truncated           bool                            `json:"truncated"`
}

func (s *Server) handleAccessStats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	q := r.URL.Query()

	var userID, nodeID, fromTs, toTs int64
	if raw := strings.TrimSpace(q.Get("user_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid user_id")
			return
		}
		userID = v
	}
	if raw := strings.TrimSpace(q.Get("node_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node_id")
			return
		}
		nodeID = v
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid from timestamp")
			return
		}
		fromTs = v
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid to timestamp")
			return
		}
		toTs = v
	}
	if toTs > 0 && fromTs > toTs {
		writeError(w, http.StatusBadRequest, "bad_request", "from must be <= to")
		return
	}
	effectiveTo := toTs
	if effectiveTo == 0 {
		effectiveTo = store.Now()
	}
	if fromTs > 0 && effectiveTo-fromTs > maxAccessQuerySpanSec {
		writeError(w, http.StatusBadRequest, "bad_request", "time range exceeds maximum allowed span (90 days)")
		return
	}
	if fromTs == 0 && toTs > 0 && toTs > maxAccessQuerySpanSec {
		// 仅传 to 未传 from 时，默认回看 90 天窗口，避免扫描全部历史日志
		fromTs = toTs - maxAccessQuerySpanSec
	}
	// FA-B-M11：默认时区使用面板配置的时区，而非宿主机 OS 本地时区。
	_, tzOffset := time.Unix(store.Now(), 0).In(s.store.LoadTimezone(ctx)).Zone()
	if raw := strings.TrimSpace(q.Get("tz_offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < -maxTZOffsetSec || v > maxTZOffsetSec {
			writeError(w, http.StatusBadRequest, "bad_request", "tz_offset must be between -50400 and 50400 seconds")
			return
		}
		tzOffset = v
	}

	var targetUserName string
	if userID > 0 {
		u, err := s.store.GetUser(ctx, userID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "user not found")
				return
			}
			s.serverError(w, r, "handleAccessStats", err)
			return
		}
		targetUserName = u.Name
	}

	resp, err := s.queryAccessStats(ctx, userID, nodeID, fromTs, toTs, tzOffset)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.serverError(w, r, "handleAccessStats", err)
		return
	}

	target := "all"
	if targetUserName != "" {
		target = targetUserName
	}
	s.audit(ctx, admin.Username, "access.stats_query", target, map[string]any{
		"user_id":           userID,
		"node_id":           nodeID,
		"from":              fromTs,
		"to":                toTs,
		"failed_nodes":      len(resp.FailedNodes),
		"unsupported_nodes": len(resp.UnsupportedNodes),
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) queryAccessStats(ctx context.Context, userID, nodeID, fromTs, toTs int64, tzOffset int) (accessStatsResponseDTO, error) {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return accessStatsResponseDTO{}, err
	}
	nodeByID := make(map[int64]store.Node, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}

	var candidateNodes []store.Node
	if nodeID > 0 {
		n, ok := nodeByID[nodeID]
		if !ok {
			return accessStatsResponseDTO{}, store.ErrNotFound
		}
		candidateNodes = []store.Node{n}
	} else if userID > 0 {
		inbounds, err := s.store.ListAllInbounds(ctx, 0, "")
		if err != nil {
			return accessStatsResponseDTO{}, err
		}
		nodeSet := make(map[int64]bool)
		for _, inb := range inbounds {
			if inb.AllUsers {
				nodeSet[inb.NodeID] = true
				continue
			}
			for _, uid := range inb.UserIDs {
				if uid == userID {
					nodeSet[inb.NodeID] = true
					break
				}
			}
		}
		// FA-B-H03：合并用户通过套餐（user_plans JOIN plan_inbounds）关联的节点。
		planNodeIDs, err := s.store.ListNodeIDsByUserPlans(ctx, userID)
		if err != nil {
			return accessStatsResponseDTO{}, err
		}
		for _, nid := range planNodeIDs {
			nodeSet[nid] = true
		}
		for _, n := range nodes {
			if nodeSet[n.ID] {
				candidateNodes = append(candidateNodes, n)
			}
		}
	} else {
		candidateNodes = nodes
	}

	resp := accessStatsResponseDTO{
		Daily:               []wire.AccessLogDayAgg{},
		TopDomainsByCount:   []wire.AccessLogDomainAgg{},
		TopDomainsByTraffic: []wire.AccessLogDomainAgg{},
		Nodes:               []accessStatsNodeDistDTO{},
		FailedNodes:         []accessStatsFailedNodeDTO{},
		UnsupportedNodes:    []accessStatsUnsupportedNodeDTO{},
	}
	if len(candidateNodes) == 0 {
		return resp, nil
	}

	// 区分支持 CapAccessStats 的节点与旧版 Agent 节点
	var queryNodes []store.Node
	for _, n := range candidateNodes {
		if !store.NodeHasCapability(n.CapabilitiesJSON, wire.CapAccessStats) {
			resp.UnsupportedNodes = append(resp.UnsupportedNodes, accessStatsUnsupportedNodeDTO{
				NodeID:       n.ID,
				NodeName:     n.Name,
				AgentVersion: n.AgentVersion,
			})
			continue
		}
		queryNodes = append(queryNodes, n)
	}
	sort.Slice(resp.UnsupportedNodes, func(i, j int) bool {
		return resp.UnsupportedNodes[i].NodeID < resp.UnsupportedNodes[j].NodeID
	})

	if len(queryNodes) == 0 {
		return resp, nil
	}

	dayReq := wire.AccessLogQuery{
		UserID:   userID,
		From:     fromTs,
		To:       toTs,
		GroupBy:  "day",
		TZOffset: tzOffset,
	}
	domReq := wire.AccessLogQuery{
		UserID:  userID,
		From:    fromTs,
		To:      toTs,
		GroupBy: "domain",
		Limit:   maxAccessQueryLimit,
	}

	type nodeStatsResult struct {
		node    store.Node
		dayResp wire.AccessLogQueryResp
		domResp wire.AccessLogQueryResp
		failMsg string
	}
	results := make([]nodeStatsResult, len(queryNodes))
	const maxStatsFanout = 16
	sem := make(chan struct{}, maxStatsFanout)
	var wg sync.WaitGroup
	for i, n := range queryNodes {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, node store.Node) {
			defer wg.Done()
			defer func() { <-sem }()
			res := nodeStatsResult{node: node}

			if !s.hub.Online(node.ID) {
				res.failMsg = "offline"
				results[idx] = res
				return
			}

			var innerWg sync.WaitGroup
			var dayErr, domErr error
			innerWg.Add(2)
			go func() {
				defer innerWg.Done()
				qctx, cancel := context.WithTimeout(ctx, perNodeAccessRPCTimeout)
				defer cancel()
				env, rerr := s.hub.Request(qctx, node.ID, wire.TypeAccessLogQuery, dayReq)
				if rerr != nil {
					dayErr = rerr
					return
				}
				parsed, derr := wire.DecodeData[wire.AccessLogQueryResp](env)
				if derr != nil {
					dayErr = derr
					return
				}
				if parsed.Error != "" {
					dayErr = errors.New(parsed.Error)
					return
				}
				res.dayResp = parsed
			}()
			go func() {
				defer innerWg.Done()
				qctx, cancel := context.WithTimeout(ctx, perNodeAccessRPCTimeout)
				defer cancel()
				env, rerr := s.hub.Request(qctx, node.ID, wire.TypeAccessLogQuery, domReq)
				if rerr != nil {
					domErr = rerr
					return
				}
				parsed, derr := wire.DecodeData[wire.AccessLogQueryResp](env)
				if derr != nil {
					domErr = derr
					return
				}
				if parsed.Error != "" {
					domErr = errors.New(parsed.Error)
					return
				}
				res.domResp = parsed
			}()
			innerWg.Wait()

			if dayErr != nil || domErr != nil {
				err := dayErr
				if err == nil {
					err = domErr
				}
				if errors.Is(err, hub.ErrNodeOffline) {
					res.failMsg = "offline"
				} else {
					s.log.Warn("access-stats rpc failed", "node_id", node.ID, "user_id", userID, "err", err)
					res.failMsg = err.Error()
				}
			}
			results[idx] = res
		}(i, n)
	}
	wg.Wait()

	dailyMap := make(map[string]*wire.AccessLogDayAgg)
	domainMap := make(map[string]*wire.AccessLogDomainAgg)

	for _, r := range results {
		if r.failMsg != "" {
			resp.FailedNodes = append(resp.FailedNodes, accessStatsFailedNodeDTO{
				NodeID:   r.node.ID,
				NodeName: r.node.Name,
				Reason:   r.failMsg,
			})
			continue
		}
		if r.dayResp.Truncated || r.domResp.Truncated {
			resp.Truncated = true
		}

		var nodeCount int64
		var nodeUp, nodeDown uint64
		for _, d := range r.dayResp.Days {
			nodeCount += d.Count
			nodeUp += d.Up
			nodeDown += d.Down

			cur := dailyMap[d.Day]
			if cur == nil {
				cp := d
				dailyMap[d.Day] = &cp
			} else {
				cur.Count += d.Count
				cur.Up += d.Up
				cur.Down += d.Down
				cur.Domains += d.Domains
			}
		}

		for _, dom := range r.domResp.Domains {
			cur := domainMap[dom.Domain]
			if cur == nil {
				cp := dom
				domainMap[dom.Domain] = &cp
			} else {
				cur.Count += dom.Count
				cur.Up += dom.Up
				cur.Down += dom.Down
				if dom.First > 0 && (cur.First == 0 || dom.First < cur.First) {
					cur.First = dom.First
				}
				if dom.Last > cur.Last {
					cur.Last = dom.Last
				}
			}
		}

		resp.Summary.Count += nodeCount
		resp.Summary.Up += nodeUp
		resp.Summary.Down += nodeDown

		resp.Nodes = append(resp.Nodes, accessStatsNodeDistDTO{
			NodeID:   r.node.ID,
			NodeName: r.node.Name,
			Count:    nodeCount,
			Up:       nodeUp,
			Down:     nodeDown,
			Domains:  len(r.domResp.Domains),
		})
	}

	resp.Summary.Domains = len(domainMap)

	for _, d := range dailyMap {
		resp.Daily = append(resp.Daily, *d)
	}
	sort.Slice(resp.Daily, func(i, j int) bool { return resp.Daily[i].Day < resp.Daily[j].Day })

	allDomains := make([]wire.AccessLogDomainAgg, 0, len(domainMap))
	for _, dom := range domainMap {
		allDomains = append(allDomains, *dom)
	}

	byCount := append([]wire.AccessLogDomainAgg(nil), allDomains...)
	sort.Slice(byCount, func(i, j int) bool {
		if byCount[i].Count != byCount[j].Count {
			return byCount[i].Count > byCount[j].Count
		}
		if byCount[i].Up+byCount[i].Down != byCount[j].Up+byCount[j].Down {
			return byCount[i].Up+byCount[i].Down > byCount[j].Up+byCount[j].Down
		}
		return byCount[i].Domain < byCount[j].Domain
	})
	if len(byCount) > accessStatsTopDomainsLimit {
		byCount = byCount[:accessStatsTopDomainsLimit]
	}
	resp.TopDomainsByCount = byCount

	byTraffic := append([]wire.AccessLogDomainAgg(nil), allDomains...)
	sort.Slice(byTraffic, func(i, j int) bool {
		ti := byTraffic[i].Up + byTraffic[i].Down
		tj := byTraffic[j].Up + byTraffic[j].Down
		if ti != tj {
			return ti > tj
		}
		if byTraffic[i].Count != byTraffic[j].Count {
			return byTraffic[i].Count > byTraffic[j].Count
		}
		return byTraffic[i].Domain < byTraffic[j].Domain
	})
	if len(byTraffic) > accessStatsTopDomainsLimit {
		byTraffic = byTraffic[:accessStatsTopDomainsLimit]
	}
	resp.TopDomainsByTraffic = byTraffic

	sort.Slice(resp.Nodes, func(i, j int) bool {
		if resp.Nodes[i].Count != resp.Nodes[j].Count {
			return resp.Nodes[i].Count > resp.Nodes[j].Count
		}
		return resp.Nodes[i].NodeID < resp.Nodes[j].NodeID
	})
	sort.Slice(resp.FailedNodes, func(i, j int) bool {
		return resp.FailedNodes[i].NodeID < resp.FailedNodes[j].NodeID
	})

	return resp, nil
}

// sumAccessLogUsage 汇总当前所有在线节点通过心跳上报的访问日志磁盘占用（ALS1）。
func (s *Server) sumAccessLogUsage(ctx context.Context) (totalBytes uint64, reportingNodes int) {
	if s.store == nil || s.hub == nil {
		return 0, 0
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return 0, 0
	}
	for _, n := range nodes {
		st, ok := s.hub.Status(n.ID)
		if !ok || st.Heartbeat == nil {
			continue
		}
		if store.NodeHasCapability(n.CapabilitiesJSON, wire.CapAccessStats) || st.Heartbeat.AccessLogBytes > 0 || st.Heartbeat.AccessLogDays > 0 {
			totalBytes += st.Heartbeat.AccessLogBytes
			reportingNodes++
		}
	}
	return totalBytes, reportingNodes
}
