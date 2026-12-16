package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	topologyProbeRequestTimeout = 18 * time.Second
	topologyProbeCount          = 3
	topologyProbeAttemptMs      = 3000
	topologyRecentConnLogWindow = 3600 // 1 小时内的中转 ConnEvent 反查窗口
)

func (s *Server) registerTopologyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/topology", s.handleGetTopology)
	mux.HandleFunc("GET /api/topology/sources", s.handleGetTopologySources)
	mux.HandleFunc("GET /api/topology/destinations", s.handleGetTopologyDestinations)
	mux.HandleFunc("GET /api/topology/links/{id}", s.handleGetTopologyLinkDetail)
	mux.HandleFunc("POST /api/topology/links/{id}/probe", s.handleProbeTopologyLink)
}

func (s *Server) loadTopologyBuildInput(ctx context.Context, includeSources bool) (topologyBuildInput, error) {
	nowUnix := store.Now()

	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("list nodes: %w", err)
	}
	inbounds, err := s.store.ListAllInbounds(ctx, 0, "")
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("list inbounds: %w", err)
	}
	forwards, err := s.store.ListForwardsByFilter(ctx, 0)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("list forwards: %w", err)
	}
	chains, err := s.store.ResolveForwardChainsBatch(ctx)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("resolve forward chains: %w", err)
	}
	outbounds, err := s.store.ListOutbounds(ctx)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("list outbounds: %w", err)
	}
	rsOutbounds, err := s.store.ListAllRouteSetOutbounds(ctx)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("list route set outbounds: %w", err)
	}
	subNodes, err := s.store.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("list sub_nodes: %w", err)
	}
	s.populateSubNodeNames(ctx, subNodes)
	subNodeUsers, err := s.store.ListActiveSubNodeUsers(ctx)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("list active sub_node users: %w", err)
	}
	probeTargets, err := s.store.ListEnabledProbeTargets(ctx)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("list probe targets: %w", err)
	}
	probeSettings, err := s.store.GetProbeSettings(ctx)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("get probe settings: %w", err)
	}
	probeMatrix, err := s.store.QueryProbeMatrix(ctx, nowUnix-probeMatrixWindowSec)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("query probe matrix: %w", err)
	}

	extEntries, err := s.loadExtEntriesForTopology(ctx)
	if err != nil {
		return topologyBuildInput{}, err
	}

	userPorts, err := s.store.ListAllUserPorts(ctx)
	if err != nil {
		return topologyBuildInput{}, fmt.Errorf("list user ports: %w", err)
	}

	var (
		userNames      map[int64]string
		recentConnLogs []store.ForwardConnLog
	)
	if includeSources {
		userRows, err := s.store.ListUserIDNames(ctx)
		if err != nil {
			return topologyBuildInput{}, fmt.Errorf("list user names: %w", err)
		}
		userNames = make(map[int64]string, len(userRows))
		for _, u := range userRows {
			userNames[u.ID] = u.Name
		}
		// 仅对指向每用户独立端口入站的中转链「第一跳」批量拉取近期 ConnEvent（真实访客 IP 只出现在第一跳）
		rangeInbIDs := make(map[int64]bool, len(userPorts))
		for _, up := range userPorts {
			rangeInbIDs[up.InboundID] = true
		}
		if len(rangeInbIDs) > 0 {
			fwdIDSet := make(map[int64]struct{})
			for _, f := range forwards {
				if f.RelayInboundID != nil && rangeInbIDs[*f.RelayInboundID] && f.ConnLog {
					fwdIDSet[f.ID] = struct{}{}
				}
			}
			for _, ch := range chains {
				if rangeInbIDs[ch.LandingInbound.ID] && len(ch.Hops) > 0 {
					firstFwdID := ch.Hops[0].ForwardID
					fwdIDSet[firstFwdID] = struct{}{}
				}
			}
			if len(fwdIDSet) > 0 {
				fwdIDs := make([]int64, 0, len(fwdIDSet))
				for id := range fwdIDSet {
					fwdIDs = append(fwdIDs, id)
				}
				recentConnLogs, err = s.store.ListRecentForwardConnLogsBatch(ctx, fwdIDs, nowUnix-topologyRecentConnLogWindow, 200)
				if err != nil {
					return topologyBuildInput{}, fmt.Errorf("list recent forward conn logs: %w", err)
				}
			}
		}
	}

	nodeNameByID := make(map[int64]string, len(nodes))
	nodeCountry := make(map[int64]string, len(nodes))
	nodeStatuses := make(map[int64]hub.NodeStatus, len(nodes))
	for _, n := range nodes {
		nodeNameByID[n.ID] = n.Name
		nodeCountry[n.ID] = nodeEffectiveCountryCode(s.ipgeo, n)
		if st, ok := s.hub.Status(n.ID); ok {
			nodeStatuses[n.ID] = st
		}
	}
	sessionAddrs := s.hub.SnapshotSessionAddrs()

	mgr := s.ensureTopologyManager()
	snap := mgr.acquireConnSnapshot(ctx, s, nodeNameByID)

	// 对未配置 source_ips 且 host 为域名的外部入口（含已停用入口）读取/刷新 DNS 缓存：
	// 首次未缓存域名统一最多等待 500ms，过期返回旧值后台刷新，无域名型入口零等待。
	extResolvedIPs := mgr.resolveExtHostsForTopology(ctx, s.baseCtx, extEntries)

	// 取出当前有效的手动立即检测结果快照（只读，不写告警）
	manualProbes := make(map[string]topologyManualProbe)
	mgr.mu.Lock()
	for lid, mp := range mgr.manualProbes {
		if nowUnix-mp.CheckedAt <= int64(topologyManualProbeTTL.Seconds()) {
			manualProbes[lid] = mp
		}
	}
	mgr.mu.Unlock()

	var geoLookup func(ip string) (string, string, string)
	if s.ipgeo != nil {
		geoLookup = func(ip string) (string, string, string) {
			res, err := s.ipgeo.LookupBatch([]string{ip})
			if err != nil {
				return "", "", ""
			}
			r, ok := res[ip]
			if !ok {
				return "", "", ""
			}
			region := r.Region
			if region == "" {
				region = r.City
			}
			isp := r.ISP
			if isp == "" {
				isp = r.ASOrg
			}
			return r.CountryCode, region, isp
		}
	}

	return topologyBuildInput{
		NowUnix:           nowUnix,
		Nodes:             nodes,
		NodeCountry:       nodeCountry,
		NodeStatuses:      nodeStatuses,
		SessionAddrs:      sessionAddrs,
		Inbounds:          inbounds,
		Forwards:          forwards,
		Chains:            chains,
		Outbounds:         outbounds,
		RouteSetOutbounds: rsOutbounds,
		SubNodes:          subNodes,
		SubNodeUsers:      subNodeUsers,
		UserNames:         userNames,
		UserPorts:         userPorts,
		RecentConnLogs:    recentConnLogs,
		ProbeTargets:      probeTargets,
		ProbeMatrix:       probeMatrix,
		ProbeSettings:     probeSettings,
		ExtEntries:        extEntries,
		ExtResolvedIPs:    extResolvedIPs,
		ConnSnap:          snap,
		ManualProbes:      manualProbes,
		GeoLookup:         geoLookup,
	}, nil
}

func (s *Server) handleGetTopology(w http.ResponseWriter, r *http.Request) {
	in, err := s.loadTopologyBuildInput(r.Context(), false)
	if err != nil {
		s.serverError(w, r, "handleGetTopology", err)
		return
	}
	g := buildTopologyGraph(in)
	writeJSON(w, http.StatusOK, g.Response)
}

func (s *Server) handleGetTopologySources(w http.ResponseWriter, r *http.Request) {
	in, err := s.loadTopologyBuildInput(r.Context(), true)
	if err != nil {
		s.serverError(w, r, "handleGetTopologySources", err)
		return
	}
	g := buildTopologyGraph(in)
	resp := buildTopologySources(in, g)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetTopologyDestinations(w http.ResponseWriter, r *http.Request) {
	in, err := s.loadTopologyBuildInput(r.Context(), false)
	if err != nil {
		s.serverError(w, r, "handleGetTopologyDestinations", err)
		return
	}
	g := buildTopologyGraph(in)
	resp := buildTopologyDestinations(in, g)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetTopologyLinkDetail(w http.ResponseWriter, r *http.Request) {
	linkID := strings.TrimSpace(r.PathValue("id"))
	if linkID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "链路标识不能为空")
		return
	}

	in, err := s.loadTopologyBuildInput(r.Context(), true)
	if err != nil {
		s.serverError(w, r, "handleGetTopologyLinkDetail", err)
		return
	}
	g := buildTopologyGraph(in)

	link, ok := g.LinkByID[linkID]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "链路不存在")
		return
	}

	// 同向规则（用于前端合并展示）
	siblings := make([]topologyLinkDTO, 0)
	for _, other := range g.Response.Links {
		if other.ID == link.ID {
			continue
		}
		if sameOptInt64(other.From.ServerID, link.From.ServerID) &&
			sameOptInt64(other.From.ExtEntryID, link.From.ExtEntryID) &&
			sameOptInt64(other.To.ServerID, link.To.ServerID) &&
			(link.To.ServerID != nil || (other.To.Host != "" && other.To.Host == link.To.Host)) {
			siblings = append(siblings, other)
		}
	}

	// TCPing 走势（1h / 24h）：仅当存在精确匹配的 probe_target 时查询，无探测返回空数组
	series := topologyLinkProbeSeriesDTO{
		Hour1:  []store.ProbeResultRow{},
		Hour24: []store.ProbeResultRow{},
	}
	if link.From.ServerID != nil {
		if targetID, matched := g.LinkTargetProbeMatch[linkID]; matched && targetID > 0 {
			nowUnix := in.NowUnix
			if rows1h, _, qerr := s.store.QueryNodeProbes(r.Context(), *link.From.ServerID, targetID, nowUnix-3600, nowUnix); qerr == nil && len(rows1h) > 0 {
				series.Hour1 = rows1h
			}
			if rows24h, _, qerr := s.store.QueryNodeProbes(r.Context(), *link.From.ServerID, targetID, nowUnix-86400, nowUnix); qerr == nil && len(rows24h) > 0 {
				series.Hour24 = rows24h
			}
		}
	}

	// 当前连接前 10 条（来自本链路所在服务器的实时快照）
	conns := make([]topologyLinkConnDTO, 0)
	if fwdID, isFwd := g.LinkForwardID[linkID]; isFwd && link.From.ServerID != nil && in.ConnSnap != nil {
		for _, sample := range in.ConnSnap.ConnsByNode[*link.From.ServerID] {
			c := sample.Conn
			cfid, _, _, ok := parseForwardConnTag(c.InboundTag)
			if !ok || cfid != fwdID {
				continue
			}
			var upBps, downBps *int64
			if sample.Rate != nil {
				upBps = int64Ptr(sample.Rate.UpBps)
				downBps = int64Ptr(sample.Rate.DownBps)
			}
			conns = append(conns, topologyLinkConnDTO{
				ID:         c.ID,
				NodeID:     sample.NodeID,
				InboundTag: c.InboundTag,
				UserID:     c.UserID,
				Username:   in.UserNames[c.UserID],
				Network:    c.Network,
				Source:     c.Source,
				Dest:       c.Destination,
				Up:         c.Up,
				Down:       c.Down,
				UpBps:      upBps,
				DownBps:    downBps,
				Start:      c.Start,
			})
		}
		sort.Slice(conns, func(i, j int) bool {
			if conns[i].Start != conns[j].Start {
				return conns[i].Start > conns[j].Start
			}
			return conns[i].ID < conns[j].ID
		})
		if len(conns) > topologyMaxLinkConns {
			conns = conns[:topologyMaxLinkConns]
		}
	}

	subNodes := g.LinkSubNodes[linkID]
	if subNodes == nil {
		subNodes = []topologyLinkSubNodeDTO{}
	}
	users := g.LinkUsers[linkID]
	if users == nil {
		users = []topologyLinkUserDTO{}
	}

	writeJSON(w, http.StatusOK, topologyLinkDetailResponseDTO{
		CollectedAt:  g.Response.CollectedAt,
		PartialNodes: g.Response.PartialNodes,
		Link:         link,
		SiblingLinks: siblings,
		ProbeSeries:  series,
		Connections:  conns,
		SubNodes:     subNodes,
		Users:        users,
	})
}

func (s *Server) handleProbeTopologyLink(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	linkID := strings.TrimSpace(r.PathValue("id"))
	if linkID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "链路标识不能为空")
		return
	}
	if strings.HasPrefix(linkID, "ext:") {
		writeError(w, http.StatusBadRequest, "unsupported_ext_entry", "外部入口不支持主动 TCP 检测")
		return
	}

	in, err := s.loadTopologyBuildInput(r.Context(), false)
	if err != nil {
		s.serverError(w, r, "handleProbeTopologyLink", err)
		return
	}
	g := buildTopologyGraph(in)

	link, ok := g.LinkByID[linkID]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "链路不存在")
		return
	}
	if link.Kind == "ext_entry" {
		writeError(w, http.StatusBadRequest, "unsupported_ext_entry", "外部入口不支持主动 TCP 检测")
		return
	}
	if link.Network == "udp" {
		writeError(w, http.StatusBadRequest, "unsupported_udp", "纯 UDP 转发不支持 TCP 建连检测")
		return
	}
	if link.From.ServerID == nil || *link.From.ServerID <= 0 {
		writeError(w, http.StatusBadRequest, "no_source_server", "该链路未绑定起点服务器，无法发起检测")
		return
	}
	fromNodeID := *link.From.ServerID
	fromNode, exists := g.NodeByID[fromNodeID]
	if !exists {
		writeError(w, http.StatusNotFound, "not_found", "上游服务器不存在")
		return
	}
	if !s.hub.Online(fromNodeID) {
		writeError(w, http.StatusConflict, "node_offline", "上游服务器离线，无法发起检测")
		return
	}
	if !store.NodeHasCapability(fromNode.CapabilitiesJSON, wire.CapTCPDialProbe) {
		writeError(w, http.StatusConflict, "agent_upgrade_required", "上游服务器 Agent 版本不支持立即检测，请升级 Agent 后重试")
		return
	}

	if g.LinkNoAssignedPorts[linkID] {
		writeError(w, http.StatusBadRequest, "no_assigned_ports", "暂无可检测端口")
		return
	}
	targets := g.LinkProbeTargets[linkID]
	if len(targets) == 0 {
		writeError(w, http.StatusBadRequest, "no_targets", "该链路没有可检测的目标地址")
		return
	}
	if len(targets) > 8 {
		targets = targets[:8]
	}

	mgr := s.ensureTopologyManager()
	if allowed, remain := mgr.checkAndRecordProbeCooldown(linkID); !allowed {
		sec := int(math.Ceil(remain.Seconds()))
		if sec < 1 {
			sec = 1
		}
		writeError(w, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("同一链路 5 秒内仅可检测一次，请 %d 秒后重试", sec))
		return
	}

	var sendThrough string
	if link.EgressIP != nil {
		sendThrough = *link.EgressIP
	}
	probeReq := wire.ProbeRun{
		Kind:       wire.ProbeKindTCPDial,
		TimeoutSec: 15,
		TCPDial: &wire.TCPDialReq{
			Targets:     targets,
			Count:       topologyProbeCount,
			TimeoutMs:   topologyProbeAttemptMs,
			SendThrough: sendThrough,
		},
	}

	reqCtx, cancel := context.WithTimeout(r.Context(), topologyProbeRequestTimeout)
	defer cancel()
	env, err := s.hub.Request(reqCtx, fromNodeID, wire.TypeProbeRun, probeReq)
	if err != nil {
		if isClientCanceled(r.Context(), err) {
			return
		}
		if errors.Is(err, hub.ErrNodeOffline) {
			writeError(w, http.StatusConflict, "node_offline", "上游服务器在检测期间离线")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusGatewayTimeout, "timeout", "上游服务器探测超时")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "agent_error", err.Error(), "handleProbeTopologyLink", err)
		return
	}
	if env.Type == wire.TypeError {
		agentErr, _ := wire.DecodeData[wire.Error](env)
		msg := agentErr.Message
		if msg == "" {
			msg = "服务器拒绝执行探测"
		}
		writeError(w, http.StatusBadGateway, "agent_error", msg)
		return
	}

	probeResp, err := wire.DecodeData[wire.ProbeRunResp](env)
	if err != nil || probeResp.TCPDial == nil {
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "agent_error", "服务器返回了无效的探测响应", "handleProbeTopologyLink", err)
		return
	}

	nowUnix := store.Now()
	respDTO, override := summarizeTCPDialProbeResult(linkID, probeResp.TCPDial.Results, targets, sendThrough, nowUnix)
	// 仅更新拓扑展示用的内存状态，绝不写入健康检查/告警判定
	mgr.setManualProbe(override)

	s.audit(r.Context(), admin.Username, "topology.probe", linkID, map[string]any{
		"link_id":      linkID,
		"link_name":    link.Name,
		"node_id":      fromNodeID,
		"targets":      targets,
		"status":       respDTO.Status,
		"latency_ms":   respDTO.LatencyMs,
		"loss_pct":     respDTO.LossPercent,
		"send_through": sendThrough,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, respDTO)
}

func summarizeTCPDialProbeResult(
	linkID string,
	results []wire.TCPDialTargetResult,
	probeTargets []string,
	sendThrough string,
	nowUnix int64,
) (topologyLinkProbeResponseDTO, topologyManualProbe) {
	var (
		totalSuccess int
		totalFailed  int
		okTargets    int
		failTargets  int
		avgSum       float64
		jitterSum    float64
		jitterCnt    int
		firstErr     string
		latestTS     = nowUnix
	)

	respTargets := make([]topologyLinkProbeTargetDTO, 0, len(results))
	linkTargets := make([]topologyLinkTargetDTO, 0, len(results))

	for _, r := range results {
		if r.CheckedAt > latestTS {
			latestTS = r.CheckedAt
		}
		totalSuccess += r.Success
		totalFailed += r.Failed
		ok := r.Success > 0
		if ok {
			okTargets++
		} else {
			failTargets++
		}
		var errPtr *string
		if r.Error != "" {
			e := r.Error
			errPtr = &e
			if firstErr == "" {
				firstErr = e
			}
		}
		if r.AvgMs != nil {
			avgSum += *r.AvgMs
		}
		if r.MinMs != nil && r.MaxMs != nil {
			jitterSum += math.Max(0, *r.MaxMs-*r.MinMs)
			jitterCnt++
		}

		respTargets = append(respTargets, topologyLinkProbeTargetDTO{
			Addr:      r.Addr,
			Success:   r.Success,
			Failed:    r.Failed,
			OK:        ok,
			MinMs:     r.MinMs,
			AvgMs:     r.AvgMs,
			MaxMs:     r.MaxMs,
			Error:     errPtr,
			CheckedAt: r.CheckedAt,
		})
		okCopy := ok
		tsCopy := r.CheckedAt
		linkTargets = append(linkTargets, topologyLinkTargetDTO{
			Addr:      r.Addr,
			OK:        &okCopy,
			Error:     errPtr,
			LatencyMs: r.AvgMs,
			CheckedAt: &tsCopy,
		})
	}

	var latencyPtr, lossPtr, jitterPtr *float64
	if total := totalSuccess + totalFailed; total > 0 {
		loss := round2Float(float64(totalFailed) * 100.0 / float64(total))
		lossPtr = &loss
	}
	if okTargets > 0 {
		avg := round2Float(avgSum / float64(okTargets))
		latencyPtr = &avg
	}
	if jitterCnt > 0 {
		jit := round2Float(jitterSum / float64(jitterCnt))
		jitterPtr = &jit
	}

	var (
		status     string
		reason     *string
		reasonText *string
	)
	switch {
	case len(results) == 0:
		status = "unknown"
		reason = stringPtr("no_probe")
		reasonText = stringPtr(probeErrorChinese("no_probe"))
	case totalSuccess == 0:
		status = "down"
		code := firstErr
		if code == "" {
			code = "connect"
		}
		reason = stringPtr(code)
		reasonText = stringPtr(probeErrorChinese(code))
	case failTargets > 0:
		status = "degraded"
		reason = stringPtr("partial_failure")
		reasonText = stringPtr(probeErrorChinese("partial_failure"))
	case lossPtr != nil && *lossPtr >= topologyDegradedLossPct:
		status = "degraded"
		reason = stringPtr("packet_loss")
		reasonText = stringPtr(probeErrorChinese("packet_loss"))
	case latencyPtr != nil && *latencyPtr >= topologyDegradedLatencyMs:
		status = "degraded"
		reason = stringPtr("high_latency")
		reasonText = stringPtr(probeErrorChinese("high_latency"))
	default:
		status = "ok"
	}

	resp := topologyLinkProbeResponseDTO{
		LinkID:      linkID,
		CheckedAt:   latestTS,
		Status:      status,
		Reason:      reason,
		ReasonText:  reasonText,
		LatencyMs:   latencyPtr,
		LossPercent: lossPtr,
		JitterMs:    jitterPtr,
		Targets:     respTargets,
	}
	override := topologyManualProbe{
		LinkID:      linkID,
		CheckedAt:   latestTS,
		Status:      status,
		Reason:      reason,
		ReasonText:  reasonText,
		LatencyMs:   latencyPtr,
		LossPercent: lossPtr,
		JitterMs:    jitterPtr,
		Targets:     linkTargets,
		TargetAddrs: normalizeProbeTargetAddrs(probeTargets),
		SendThrough: strings.TrimSpace(sendThrough),
	}
	return resp, override
}

func sameOptInt64(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}
