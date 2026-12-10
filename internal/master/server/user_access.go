package server

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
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
	defaultAccessLogKeepDays = 7
	maxAccessQueryLimit      = 1000
	defaultAccessQueryLimit  = 200
	perNodeAccessRPCTimeout  = 8 * time.Second
)

func loadAccessLogKeepDays(ctx context.Context, st *store.Store) int {
	if st == nil {
		return defaultAccessLogKeepDays
	}
	raw, err := st.GetSetting(ctx, "access_log_keep_days")
	if err != nil || strings.TrimSpace(raw) == "" {
		return defaultAccessLogKeepDays
	}
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 1 || v > 90 {
		return defaultAccessLogKeepDays
	}
	return v
}

type userAccessEntryDTO struct {
	Time        int64  `json:"time"`
	NodeID      int64  `json:"node_id"`
	NodeName    string `json:"node_name"`
	Inbound     string `json:"inbound"`
	InboundName string `json:"inbound_name"`
	UserID      int64  `json:"user_id"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	DestIP      string `json:"dest_ip,omitempty"`
	Network     string `json:"network"`
	Up          uint64 `json:"up"`
	Down        uint64 `json:"down"`
	DurationMs  int64  `json:"duration_ms"`
	RuleID      int64  `json:"rule_id,omitempty"`
	Action      string `json:"action,omitempty"`
}

type userAccessResponseDTO struct {
	Domains      []wire.AccessLogDomainAgg `json:"domains"`
	Entries      []userAccessEntryDTO      `json:"entries"`
	PartialNodes []int64                   `json:"partial_nodes"`
	Truncated    bool                      `json:"truncated"`
	NextCursor   string                    `json:"next_cursor,omitempty"`
}

type userAccessQueryParams struct {
	From    int64
	To      int64
	NodeID  int64
	Keyword string
	GroupBy string // "domain" | "none"
	Limit   int
	Cursor  string
}

func parseUserAccessParams(r *http.Request, defaultGroupBy string) (userAccessQueryParams, string) {
	q := r.URL.Query()
	p := userAccessQueryParams{
		Keyword: strings.TrimSpace(q.Get("keyword")),
		GroupBy: strings.ToLower(strings.TrimSpace(q.Get("group_by"))),
		Limit:   defaultAccessQueryLimit,
		Cursor:  strings.TrimSpace(q.Get("cursor")),
	}
	if p.GroupBy == "" {
		p.GroupBy = defaultGroupBy
	}
	if p.GroupBy != "domain" && p.GroupBy != "none" {
		return p, "group_by must be domain or none"
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			return p, "invalid from timestamp"
		}
		p.From = v
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			return p, "invalid to timestamp"
		}
		p.To = v
	}
	if raw := strings.TrimSpace(q.Get("node_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return p, "invalid node_id"
		}
		p.NodeID = v
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			return p, "invalid limit"
		}
		if v > maxAccessQueryLimit {
			v = maxAccessQueryLimit
		}
		p.Limit = v
	}
	return p, ""
}

func (s *Server) queryUserAccess(ctx context.Context, userID int64, p userAccessQueryParams) (userAccessResponseDTO, error) {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return userAccessResponseDTO{}, err
	}
	nodeNameByID := make(map[int64]string, len(nodes))
	nodeByID := make(map[int64]store.Node, len(nodes))
	for _, n := range nodes {
		nodeNameByID[n.ID] = n.Name
		nodeByID[n.ID] = n
	}

	// 构建入站显示名与协议映射（nodeID:tag -> name || tag / protocol）并找出该用户可用入站所在节点
	inbounds, err := s.store.ListAllInbounds(ctx, 0, "")
	if err != nil {
		return userAccessResponseDTO{}, err
	}
	inbNameMap := make(map[string]string, len(inbounds))
	inbProtoMap := make(map[string]string, len(inbounds))
	userNodeSet := make(map[int64]bool)
	for _, inb := range inbounds {
		disp := strings.TrimSpace(inb.Name)
		if disp == "" {
			disp = inb.Tag
		}
		key := fmt.Sprintf("%d:%s", inb.NodeID, inb.Tag)
		inbNameMap[key] = disp
		inbProtoMap[key] = strings.ToLower(strings.TrimSpace(inb.Protocol))
		if inb.AllUsers {
			userNodeSet[inb.NodeID] = true
			continue
		}
		for _, uid := range inb.UserIDs {
			if uid == userID {
				userNodeSet[inb.NodeID] = true
				break
			}
		}
	}

	var targetNodeIDs []int64
	if p.NodeID > 0 {
		if _, ok := nodeNameByID[p.NodeID]; !ok {
			return userAccessResponseDTO{}, store.ErrNotFound
		}
		targetNodeIDs = []int64{p.NodeID}
	} else {
		for nid := range userNodeSet {
			targetNodeIDs = append(targetNodeIDs, nid)
		}
		sort.Slice(targetNodeIDs, func(i, j int) bool { return targetNodeIDs[i] < targetNodeIDs[j] })
	}

	resp := userAccessResponseDTO{
		Domains:      []wire.AccessLogDomainAgg{},
		Entries:      []userAccessEntryDTO{},
		PartialNodes: []int64{},
	}
	if len(targetNodeIDs) == 0 {
		return resp, nil
	}

	// 构造发往各节点的 RPC 请求
	agentReq := wire.AccessLogQuery{
		UserID:  userID,
		From:    p.From,
		To:      p.To,
		Keyword: p.Keyword,
		GroupBy: p.GroupBy,
		Limit:   maxAccessQueryLimit,
	}
	var cursorTs int64
	var cursorSkip int
	if p.GroupBy == "none" && p.Cursor != "" {
		cursorTs, cursorSkip = parseAccessCursor(p.Cursor)
		if cursorTs > 0 && (agentReq.To == 0 || cursorTs < agentReq.To) {
			agentReq.To = cursorTs
		}
	}
	if len(targetNodeIDs) == 1 && p.GroupBy == "none" {
		agentReq.Limit = p.Limit
		agentReq.Cursor = p.Cursor
	}

	type nodeResult struct {
		nodeID int64
		data   wire.AccessLogQueryResp
		failed bool
	}
	results := make([]nodeResult, len(targetNodeIDs))
	const maxAccessFanout = 16
	sem := make(chan struct{}, maxAccessFanout)
	var wg sync.WaitGroup
	for i, nid := range targetNodeIDs {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, nodeID int64) {
			defer wg.Done()
			defer func() { <-sem }()
			qctx, cancel := context.WithTimeout(ctx, perNodeAccessRPCTimeout)
			defer cancel()
			env, rerr := s.hub.Request(qctx, nodeID, wire.TypeAccessLogQuery, agentReq)
			if rerr != nil {
				if !errors.Is(rerr, hub.ErrNodeOffline) {
					s.log.Warn("accesslog.query rpc failed", "node_id", nodeID, "user_id", userID, "err", rerr)
				}
				results[idx] = nodeResult{nodeID: nodeID, failed: true}
				return
			}
			parsed, derr := wire.DecodeData[wire.AccessLogQueryResp](env)
			if derr != nil || parsed.Error != "" {
				results[idx] = nodeResult{nodeID: nodeID, failed: true}
				return
			}
			results[idx] = nodeResult{nodeID: nodeID, data: parsed}
		}(i, nid)
	}
	wg.Wait()

	for _, r := range results {
		if r.failed {
			resp.PartialNodes = append(resp.PartialNodes, r.nodeID)
			continue
		}
		if r.data.Truncated {
			resp.Truncated = true
		}
	}
	sort.Slice(resp.PartialNodes, func(i, j int) bool { return resp.PartialNodes[i] < resp.PartialNodes[j] })

	if p.GroupBy == "domain" {
		merged := make(map[string]*wire.AccessLogDomainAgg)
		for _, r := range results {
			if r.failed {
				continue
			}
			for _, d := range r.data.Domains {
				cur := merged[d.Domain]
				if cur == nil {
					cp := d
					merged[d.Domain] = &cp
				} else {
					cur.Count += d.Count
					cur.Up += d.Up
					cur.Down += d.Down
					if d.First > 0 && (cur.First == 0 || d.First < cur.First) {
						cur.First = d.First
					}
					if d.Last > cur.Last {
						cur.Last = d.Last
					}
				}
			}
		}
		all := make([]wire.AccessLogDomainAgg, 0, len(merged))
		for _, v := range merged {
			all = append(all, *v)
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].Last != all[j].Last {
				return all[i].Last > all[j].Last
			}
			if all[i].Count != all[j].Count {
				return all[i].Count > all[j].Count
			}
			return all[i].Domain < all[j].Domain
		})
		offset := 0
		if p.Cursor != "" {
			if v, err := strconv.Atoi(p.Cursor); err == nil && v > 0 {
				offset = v
			}
		}
		if offset < len(all) {
			end := offset + p.Limit
			if end < len(all) {
				resp.NextCursor = strconv.Itoa(end)
			} else {
				end = len(all)
			}
			resp.Domains = all[offset:end]
		}
		return resp, nil
	}

	// group_by == "none"
	var allEntries []userAccessEntryDTO
	singleNodeNextCursor := ""
	for _, r := range results {
		if r.failed {
			continue
		}
		if len(targetNodeIDs) == 1 {
			singleNodeNextCursor = r.data.NextCursor
		}
		nodeName := nodeNameByID[r.nodeID]
		node := nodeByID[r.nodeID]
		for _, e := range r.data.Entries {
			inbKey := fmt.Sprintf("%d:%s", r.nodeID, e.Inbound)
			inbName := inbNameMap[inbKey]
			if inbName == "" {
				inbName = e.Inbound
			}
			source := sanitizeAccessSource(e.Source, inbProtoMap[inbKey], node)
			allEntries = append(allEntries, userAccessEntryDTO{
				Time:        e.Time,
				NodeID:      r.nodeID,
				NodeName:    nodeName,
				Inbound:     e.Inbound,
				InboundName: inbName,
				UserID:      e.UserID,
				Source:      source,
				Destination: e.Destination,
				DestIP:      e.DestIP,
				Network:     e.Network,
				Up:          e.Up,
				Down:        e.Down,
				DurationMs:  e.DurationMs,
				RuleID:      e.RuleID,
				Action:      e.Action,
			})
		}
	}

	sort.SliceStable(allEntries, func(i, j int) bool {
		if allEntries[i].Time != allEntries[j].Time {
			return allEntries[i].Time > allEntries[j].Time
		}
		if allEntries[i].NodeID != allEntries[j].NodeID {
			return allEntries[i].NodeID < allEntries[j].NodeID
		}
		if allEntries[i].Inbound != allEntries[j].Inbound {
			return allEntries[i].Inbound < allEntries[j].Inbound
		}
		return allEntries[i].Destination < allEntries[j].Destination
	})

	if len(targetNodeIDs) == 1 {
		resp.Entries = allEntries
		if resp.Entries == nil {
			resp.Entries = []userAccessEntryDTO{}
		}
		resp.NextCursor = singleNodeNextCursor
		return resp, nil
	}

	// 应用多节点 cursor 跳过
	filtered := make([]userAccessEntryDTO, 0, min(len(allEntries), p.Limit))
	hasMore := false
	skipLeft := cursorSkip
	for _, e := range allEntries {
		if cursorTs > 0 && e.Time > cursorTs {
			continue
		}
		if cursorTs > 0 && e.Time == cursorTs && skipLeft > 0 {
			skipLeft--
			continue
		}
		if len(filtered) < p.Limit {
			filtered = append(filtered, e)
		} else {
			hasMore = true
			break
		}
	}
	resp.Entries = filtered
	if hasMore && len(filtered) > 0 {
		lastTs := filtered[len(filtered)-1].Time
		sameCount := 0
		for i := len(filtered) - 1; i >= 0 && filtered[i].Time == lastTs; i-- {
			sameCount++
		}
		if cursorTs == lastTs {
			sameCount += cursorSkip
		}
		resp.NextCursor = fmt.Sprintf("%d:%d", lastTs, sameCount)
	}
	return resp, nil
}

func parseAccessCursor(raw string) (ts int64, skip int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, 0
	}
	if parts := strings.SplitN(raw, ":", 2); len(parts) == 2 {
		ts, _ = strconv.ParseInt(parts[0], 10, 64)
		skip, _ = strconv.Atoi(parts[1])
		if skip < 0 {
			skip = 0
		}
		return ts, skip
	}
	ts, _ = strconv.ParseInt(raw, 10, 64)
	return ts, 0
}

func (s *Server) handleUserAccess(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	userID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.log.Error("get user for access query failed", "user_id", userID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	params, msg := parseUserAccessParams(r, "domain")
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}

	res, err := s.queryUserAccess(ctx, userID, params)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("query user access failed", "user_id", userID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.audit(ctx, admin.Username, "user.access_query", user.Name, map[string]any{
		"user_id":       user.ID,
		"from":          params.From,
		"to":            params.To,
		"node_id":       params.NodeID,
		"keyword":       params.Keyword,
		"group_by":      params.GroupBy,
		"partial_nodes": res.PartialNodes,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUserAccessExportCSV(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	admin, _, _ := auth.SessionFromContext(ctx)
	userID, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.log.Error("get user for access export failed", "user_id", userID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	params, msg := parseUserAccessParams(r, "none")
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	params.GroupBy = "none"
	params.Limit = maxAccessQueryLimit
	params.Cursor = ""

	res, err := s.queryUserAccess(ctx, userID, params)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("export user access failed", "user_id", userID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.audit(ctx, admin.Username, "user.access_export", user.Name, map[string]any{
		"user_id":       user.ID,
		"from":          params.From,
		"to":            params.To,
		"node_id":       params.NodeID,
		"keyword":       params.Keyword,
		"row_count":     len(res.Entries),
		"partial_nodes": res.PartialNodes,
	}, clientIPString(r))

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="user-%d-access.csv"`, user.ID))
	w.WriteHeader(http.StatusOK)

	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"time", "node_id", "node_name", "inbound", "inbound_name",
		"user_id", "source", "destination", "dest_ip", "network",
		"up", "down", "duration_ms",
	})
	for _, e := range res.Entries {
		_ = cw.Write([]string{
			time.Unix(e.Time, 0).UTC().Format(time.RFC3339),
			strconv.FormatInt(e.NodeID, 10),
			sanitizeCSVCell(e.NodeName),
			sanitizeCSVCell(e.Inbound),
			sanitizeCSVCell(e.InboundName),
			strconv.FormatInt(e.UserID, 10),
			sanitizeCSVCell(e.Source),
			sanitizeCSVCell(e.Destination),
			sanitizeCSVCell(e.DestIP),
			sanitizeCSVCell(e.Network),
			strconv.FormatUint(e.Up, 10),
			strconv.FormatUint(e.Down, 10),
			strconv.FormatInt(e.DurationMs, 10),
		})
	}
	cw.Flush()
}

// sanitizeCSVCell 防止 CSV 公式注入（Excel/LibreOffice 将 =/+/-/@/\t/\r 开头单元格当作公式执行）。
func sanitizeCSVCell(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

// extractSourceIP 从 "ip:port"、"[ipv6]:port" 或裸 IP 字符串中提取规范化的 netip.Addr。
func extractSourceIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	} else {
		s = strings.TrimPrefix(s, "[")
		s = strings.TrimSuffix(s, "]")
	}
	// 去除可能的 IPv6 zone（如 fe80::1%eth0）
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// sanitizeAccessSource 主控兜底（ALV1）：旧版 Agent 的 Snell 审计把出站连接本地地址记入 Source，
// 若入站为 snell 且 Source 的 IP 等于节点自身地址（address / reported_ipv4 / reported_ipv6）或环回/私网地址，则置空。
func sanitizeAccessSource(source, inboundProto string, node store.Node) string {
	source = strings.TrimSpace(source)
	if source == "" || inboundProto != wire.ProtoSnell {
		return source
	}
	ip, ok := extractSourceIP(source)
	if !ok {
		return source
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return ""
	}
	for _, cand := range []string{node.Address, node.ReportedIPv4, node.ReportedIPv6} {
		if nodeIP, ok := extractSourceIP(cand); ok && nodeIP == ip {
			return ""
		}
	}
	return source
}
