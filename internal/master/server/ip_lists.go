package server

import (
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/iplist"
	"zproxy/internal/master/store"
)

const AgentIPListPathPrefix = "/api/agent/ip-lists/"

func (s *Server) registerIPListRoutes(mux *http.ServeMux) {
	// Agent 下载正文（独立令牌鉴权）
	mux.HandleFunc("GET /api/agent/ip-lists/{sha256}", s.handleAgentDownloadIPList)

	// 管理员 REST API（§3.3 & §8）
	mux.HandleFunc("GET /api/ip-lists", s.handleListIPLists)
	mux.HandleFunc("POST /api/ip-lists", s.handleCreateIPList)
	mux.HandleFunc("POST /api/ip-lists/preview", s.handlePreviewIPList)
	mux.HandleFunc("GET /api/ip-lists/countries", s.handleListIPListCountries)
	mux.HandleFunc("GET /api/ip-lists/asns", s.handleSearchIPListASNs)
	mux.HandleFunc("GET /api/ip-lists/nodes", s.handleListIPListNodes)
	mux.HandleFunc("PATCH /api/ip-lists/{id}", s.handlePatchIPList)
	mux.HandleFunc("DELETE /api/ip-lists/{id}", s.handleDeleteIPList)
	mux.HandleFunc("POST /api/ip-lists/{id}/refresh", s.handleRefreshIPList)

	// 合并管理 REST API（§3.4 & §8）
	mux.HandleFunc("GET /api/kicked-ips", s.handleListKickedIPs)
	mux.HandleFunc("DELETE /api/kicked-ips", s.handleDeleteKickedIP)
	mux.HandleFunc("GET /api/ip-blocks/lookup", s.handleLookupIPBlockStatus)
}

// asnInputList 兼容前端传入 [13335, 4134] 或 [{"asn": 13335}] 两种格式。
type asnInputList []uint32

func (a *asnInputList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*a = nil
		return nil
	}
	var nums []uint32
	if err := json.Unmarshal(data, &nums); err == nil {
		*a = nums
		return nil
	}
	var objs []struct {
		ASN uint32 `json:"asn"`
	}
	if err := json.Unmarshal(data, &objs); err != nil {
		return err
	}
	out := make([]uint32, 0, len(objs))
	for _, o := range objs {
		if o.ASN > 0 {
			out = append(out, o.ASN)
		}
	}
	*a = out
	return nil
}

type ipListCreateReq struct {
	Name         string       `json:"name"`
	Kind         string       `json:"kind"`
	CountryCodes []string     `json:"country_codes"`
	ASNs         asnInputList `json:"asns"`
	URL          string       `json:"url"`
	RefreshHours *int         `json:"refresh_hours"`
	Action       string       `json:"action"`
	Enabled      *bool        `json:"enabled"`
	NodeIDs      []int64      `json:"node_ids"`
}

// ---------- Agent 下载正文 ----------

func (s *Server) authenticateAgentNode(r *http.Request) (store.Node, bool) {
	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(rawAuth) < 8 || !strings.EqualFold(rawAuth[:7], "Bearer ") {
		return store.Node{}, false
	}
	tok := strings.TrimSpace(rawAuth[7:])
	if tok == "" || s.store == nil {
		return store.Node{}, false
	}
	gotHash := auth.HashToken(tok)
	node, err := s.store.GetNodeByTokenHash(r.Context(), gotHash)
	if err != nil {
		return store.Node{}, false
	}
	if subtle.ConstantTimeCompare([]byte(node.TokenHash), []byte(gotHash)) != 1 || !node.Enabled {
		return store.Node{}, false
	}
	return node, true
}

func (s *Server) handleAgentDownloadIPList(w http.ResponseWriter, r *http.Request) {
	node, ok := s.authenticateAgentNode(r)
	if !ok {
		if s.StatusPageEnabled() {
			s.writeFake404(w, r)
			return
		}
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid node token")
		return
	}

	sha := strings.ToLower(strings.TrimSpace(r.PathValue("sha256")))
	if !iplist.IsValidSHA256(sha) || s.ipList == nil || !s.ipList.IsSHAAssignedToNode(r.Context(), node.ID, sha) {
		writeError(w, http.StatusNotFound, "not_found", "list not found")
		return
	}

	body, err := s.ipList.files.ReadVerified(sha)
	if err != nil {
		if errors.Is(err, iplist.ErrCorruptedFile) {
			s.log.Warn("ip_list file corrupted, triggering rebuild", "sha256", sha, "node_id", node.ID)
			s.ipList.files.Remove(sha)
			s.ipList.EnqueueRebuildBySHA(r.Context(), sha)
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "list file corrupted, rebuilding")
			return
		}
		writeError(w, http.StatusNotFound, "not_found", "list file not found")
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Header().Set("Vary", "Accept-Encoding")
	if acceptsGzip(r.Header.Get("Accept-Encoding")) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		gz := gzip.NewWriter(w)
		_, _ = gz.Write(body)
		_ = gz.Close()
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func acceptsGzip(ae string) bool {
	for _, part := range strings.Split(ae, ",") {
		part = strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if strings.EqualFold(part, "gzip") {
			return true
		}
	}
	return false
}

// ---------- 管理员 REST：列表 / 增删改 / 刷新 ----------

func (s *Server) handleListIPLists(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListIPLists(r.Context())
	if err != nil {
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "查询名单失败", "handleListIPLists", err)
		return
	}
	for i := range items {
		s.ipList.enrichASNNames(&items[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) validateIPListInput(kind string, name string, codes []string, asns []uint32, rawURL string, refreshHours int, action string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 80 {
		return "", errors.New("名称不能为空且不超过 80 个字符")
	}
	if action != "" && action != store.IPListActionBlock && action != store.IPListActionObserve {
		return "", errors.New("action 仅支持 block 或 observe")
	}
	if refreshHours < 1 || refreshHours > 168 {
		return "", errors.New("刷新间隔需在 1–168 小时之间")
	}
	switch kind {
	case store.IPListKindCountry:
		if len(codes) == 0 {
			return "", errors.New("请至少选择一个国家/地区")
		}
	case store.IPListKindASN:
		if len(asns) == 0 {
			return "", errors.New("请至少选择一个 ASN")
		}
	case store.IPListKindURL:
		if _, err := iplist.ValidateFetchURL(rawURL); err != nil {
			return "", err
		}
	default:
		return "", errors.New("kind 仅支持 country、asn 或 url")
	}
	return name, nil
}

func (s *Server) handleCreateIPList(w http.ResponseWriter, r *http.Request) {
	var req ipListCreateReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	refreshHours := 24
	if req.RefreshHours != nil {
		refreshHours = *req.RefreshHours
	}
	action := strings.TrimSpace(req.Action)
	if action == "" {
		action = store.IPListActionBlock
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	name, err := s.validateIPListInput(req.Kind, req.Name, req.CountryCodes, req.ASNs, req.URL, refreshHours, action)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	if err := s.validateNodeIDsExist(r.Context(), req.NodeIDs); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	// country / asn 在保存前同步校验上限并生成正文（超限拒绝保存）；
	// url 名单先创建记录，再由后台串行拉取（不阻塞请求，也允许网络暂不可达时先保存）。
	var built *iplist.BuiltList
	var fetchAt int64
	if req.Kind == store.IPListKindCountry || req.Kind == store.IPListKindASN {
		s.ipList.genMu.Lock()
		b, berr := s.ipList.BuildListContent(r.Context(), req.Kind, req.CountryCodes, req.ASNs, "")
		s.ipList.genMu.Unlock()
		if berr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", berr.Error())
			return
		}
		if enabled {
			total := len(b.V4Prefixes) + len(b.V6Prefixes)
			if capErr := s.ipList.checkNodePrefixCaps(r.Context(), 0, len(req.NodeIDs) == 0, req.NodeIDs, total); capErr != nil {
				writeError(w, http.StatusBadRequest, "bad_request", capErr.Error())
				return
			}
		}
		built = b
		fetchAt = s.ipList.now().Unix()
	}

	asns := make([]store.IPListASN, 0, len(req.ASNs))
	for _, a := range req.ASNs {
		if a > 0 {
			asns = append(asns, store.IPListASN{ASN: a})
		}
	}

	item := store.IPList{
		Name:         name,
		Kind:         req.Kind,
		CountryCodes: req.CountryCodes,
		ASNs:         asns,
		URL:          strings.TrimSpace(req.URL),
		RefreshHours: refreshHours,
		Action:       action,
		Enabled:      enabled,
		NodeIDs:      req.NodeIDs,
	}
	if built != nil {
		item.SHA256 = built.SHA256
		item.PrefixCountV4 = len(built.V4Prefixes)
		item.PrefixCountV6 = len(built.V6Prefixes)
		item.LastFetchAt = fetchAt
		item.LastSuccessAt = fetchAt
	}

	// 写文件 + 写库与 GC 互斥，避免并发 GC 误删刚落盘尚未提交到库的文件
	var created store.IPList
	if built != nil {
		s.ipList.gcMu.Lock()
		if _, werr := s.ipList.files.Write(built.SHA256, built.Body); werr != nil {
			s.ipList.gcMu.Unlock()
			s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "保存名单文件失败", "handleCreateIPList", werr)
			return
		}
		created, err = s.store.CreateIPList(r.Context(), item)
		s.ipList.gcMu.Unlock()
		if err != nil {
			s.ipList.gcFiles(r.Context())
		}
	} else {
		created, err = s.store.CreateIPList(r.Context(), item)
	}
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "已存在同名名单")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "创建名单失败", "handleCreateIPList", err)
		return
	}

	admin, _, _ := auth.SessionFromContext(r.Context())
	s.audit(r.Context(), admin.Username, "ip_list.create", strconv.FormatInt(created.ID, 10), map[string]any{
		"name":     created.Name,
		"kind":     created.Kind,
		"action":   created.Action,
		"enabled":  created.Enabled,
		"node_ids": created.NodeIDs,
		"url":      iplist.RedactURL(created.URL),
	}, clientIPString(r))

	if req.Kind == store.IPListKindURL {
		s.ipList.EnqueueRefresh(created.ID)
	} else if created.Enabled {
		s.ipList.SchedulePushForList(created.AllNodes, created.NodeIDs)
	}

	s.ipList.enrichASNNames(&created)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handlePatchIPList(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return
	}
	cur, err := s.store.GetIPList(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "名单不存在")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "查询名单失败", "handlePatchIPList", err)
		return
	}

	var req struct {
		Name         *string       `json:"name"`
		CountryCodes *[]string     `json:"country_codes"`
		ASNs         *asnInputList `json:"asns"`
		URL          *string       `json:"url"`
		RefreshHours *int          `json:"refresh_hours"`
		Action       *string       `json:"action"`
		Enabled      *bool         `json:"enabled"`
		NodeIDs      *[]int64      `json:"node_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	nextName := cur.Name
	if req.Name != nil {
		nextName = strings.TrimSpace(*req.Name)
	}
	nextCodes := cur.CountryCodes
	if req.CountryCodes != nil {
		nextCodes = *req.CountryCodes
	}
	nextASNs := make([]uint32, 0, len(cur.ASNs))
	for _, a := range cur.ASNs {
		nextASNs = append(nextASNs, a.ASN)
	}
	if req.ASNs != nil {
		nextASNs = []uint32(*req.ASNs)
	}
	nextURL := cur.URL
	if req.URL != nil {
		nextURL = strings.TrimSpace(*req.URL)
	}
	nextRefresh := cur.RefreshHours
	if req.RefreshHours != nil {
		nextRefresh = *req.RefreshHours
	}
	nextAction := cur.Action
	if req.Action != nil {
		nextAction = strings.TrimSpace(*req.Action)
	}
	nextEnabled := cur.Enabled
	if req.Enabled != nil {
		nextEnabled = *req.Enabled
	}
	nextNodeIDs := cur.NodeIDs
	nextAllNodes := cur.AllNodes
	if nextEnabled && !cur.AllNodes && len(cur.NodeIDs) == 0 && req.NodeIDs == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "该名单原有生效服务器已全部删除，请重新选择生效服务器范围")
		return
	}
	if req.NodeIDs != nil {
		if err := s.validateNodeIDsExist(r.Context(), *req.NodeIDs); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		nextNodeIDs = *req.NodeIDs
		nextAllNodes = len(nextNodeIDs) == 0
	}

	if _, err := s.validateIPListInput(cur.Kind, nextName, nextCodes, nextASNs, nextURL, nextRefresh, nextAction); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	// 若内容变更且为 country/asn，先构建并校验条数上限，避免保存无效/超限配置
	var rebuilt *iplist.BuiltList
	contentWillChange := (cur.Kind == store.IPListKindCountry && req.CountryCodes != nil) ||
		(cur.Kind == store.IPListKindASN && req.ASNs != nil)

	checkCount := cur.PrefixCountV4 + cur.PrefixCountV6
	if contentWillChange {
		// M7：对 country/asn 重建到写库全程持有 genMu（锁序 genMu -> gcMu 与 RefreshListSync 一致），
		// 防止并发 RefreshListSync 读到旧配置并在本请求写库后回写旧 sha256。
		s.ipList.genMu.Lock()
		defer s.ipList.genMu.Unlock()
		b, berr := s.ipList.BuildListContent(r.Context(), cur.Kind, nextCodes, nextASNs, "")
		if berr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", berr.Error())
			return
		}
		rebuilt = b
		checkCount = len(b.V4Prefixes) + len(b.V6Prefixes)
	}

	if nextEnabled && checkCount > 0 {
		if capErr := s.ipList.checkNodePrefixCaps(r.Context(), cur.ID, nextAllNodes, nextNodeIDs, checkCount); capErr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", capErr.Error())
			return
		}
	}

	var asnPtr *[]uint32
	if req.ASNs != nil {
		v := []uint32(*req.ASNs)
		asnPtr = &v
	}
	var updated store.IPList
	var contentChanged bool
	if rebuilt != nil {
		s.ipList.gcMu.Lock()
		_, werr := s.ipList.writeExistingListLocked(r.Context(), id, rebuilt)
		if werr != nil {
			s.ipList.gcMu.Unlock()
			if errors.Is(werr, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "名单不存在")
				return
			}
			s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "保存名单文件失败", "handlePatchIPList", werr)
			return
		}
		updated, contentChanged, err = s.store.UpdateIPList(r.Context(), id, store.IPListPatch{
			Name:         req.Name,
			CountryCodes: req.CountryCodes,
			ASNs:         asnPtr,
			URL:          req.URL,
			RefreshHours: req.RefreshHours,
			Action:       req.Action,
			Enabled:      req.Enabled,
			NodeIDs:      req.NodeIDs,
		})
		if err == nil && contentChanged {
			nowUnix := s.ipList.now().Unix()
			if ferr := s.store.UpdateIPListFetchSuccess(r.Context(), updated.ID, rebuilt.SHA256, len(rebuilt.V4Prefixes), len(rebuilt.V6Prefixes), nowUnix); ferr != nil {
				if errors.Is(ferr, store.ErrNotFound) {
					err = ferr
				} else {
					s.log.Error("persist rebuilt ip_list sha256 failed, enqueueing background refresh", "id", updated.ID, "err", ferr)
					s.ipList.EnqueueRefresh(updated.ID)
				}
			} else {
				updated.SHA256 = rebuilt.SHA256
				updated.PrefixCountV4 = len(rebuilt.V4Prefixes)
				updated.PrefixCountV6 = len(rebuilt.V6Prefixes)
				updated.LastFetchAt = nowUnix
				updated.LastSuccessAt = nowUnix
				updated.LastError = ""
			}
		}
		s.ipList.gcMu.Unlock()
		// 成功时回收旧正文，失败或配置未变时也要回收没有入库的候选正文。
		s.ipList.gcFiles(r.Context())
	} else {
		updated, contentChanged, err = s.store.UpdateIPList(r.Context(), id, store.IPListPatch{
			Name:         req.Name,
			CountryCodes: req.CountryCodes,
			ASNs:         asnPtr,
			URL:          req.URL,
			RefreshHours: req.RefreshHours,
			Action:       req.Action,
			Enabled:      req.Enabled,
			NodeIDs:      req.NodeIDs,
		})
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "名单不存在")
			return
		}
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "已存在同名名单")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "更新名单失败", "handlePatchIPList", err)
		return
	}

	if contentChanged && cur.Kind == store.IPListKindURL {
		// URL 变更后的首次拉取不做骤降判断，防止新地址条数少于旧地址时永远卡在旧内容
		s.ipList.EnqueueRefreshNoDrop(updated.ID)
	}

	admin, _, _ := auth.SessionFromContext(r.Context())
	s.audit(r.Context(), admin.Username, "ip_list.update", strconv.FormatInt(updated.ID, 10), map[string]any{
		"name":     updated.Name,
		"action":   updated.Action,
		"enabled":  updated.Enabled,
		"node_ids": updated.NodeIDs,
		"url":      iplist.RedactURL(updated.URL),
	}, clientIPString(r))

	// 节点范围或启用状态或动作或内容变化均需推送给新旧并集节点
	if cur.AllNodes || updated.AllNodes {
		s.ipList.SchedulePushAll()
	} else {
		union := append(append([]int64(nil), cur.NodeIDs...), updated.NodeIDs...)
		s.ipList.SchedulePushNodes(union)
	}

	s.ipList.enrichASNNames(&updated)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteIPList(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return
	}
	deleted, err := s.store.DeleteIPList(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "名单不存在")
			return
		}
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "删除名单失败", "handleDeleteIPList", err)
		return
	}
	s.ipList.gcFiles(r.Context())

	admin, _, _ := auth.SessionFromContext(r.Context())
	s.audit(r.Context(), admin.Username, "ip_list.delete", strconv.FormatInt(deleted.ID, 10), map[string]any{
		"name": deleted.Name,
		"kind": deleted.Kind,
	}, clientIPString(r))

	if deleted.Enabled {
		s.ipList.SchedulePushForList(deleted.AllNodes, deleted.NodeIDs)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRefreshIPList(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return
	}
	updated, rerr := s.ipList.RefreshListSync(r.Context(), id, true)
	if errors.Is(rerr, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "名单不存在")
		return
	}
	if updated.ID == 0 {
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "刷新名单失败", "handleRefreshIPList", rerr)
		return
	}
	admin, _, _ := auth.SessionFromContext(r.Context())
	s.audit(r.Context(), admin.Username, "ip_list.refresh", strconv.FormatInt(updated.ID, 10), map[string]any{
		"name":       updated.Name,
		"last_error": updated.LastError,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

// ---------- 预览 / 选项 / 节点状态 ----------

type ipListPreviewUser struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func (s *Server) handlePreviewIPList(w http.ResponseWriter, r *http.Request) {
	var req ipListCreateReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	s.ipList.genMu.Lock()
	built, err := s.ipList.BuildListContent(r.Context(), req.Kind, req.CountryCodes, req.ASNs, req.URL)
	s.ipList.genMu.Unlock()
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	compiled := iplist.CompileFromPrefixes(built.V4Prefixes, built.V6Prefixes)

	// 1. 当前在线且落在名单内的 IP 数
	sources, err := s.sourceIndex(r.Context(), nil)
	if err != nil {
		s.serverError(w, r, "preview sources", err)
		return
	}
	onlineHits := 0
	if s.hub != nil {
		for _, ip := range s.hub.ListAllOnlineSourceIPs(r.Context()) {
			if _, infra := sources[ip.Unmap()]; !infra && compiled.Contains(ip) {
				onlineHits++
			}
		}
	}

	// 2. 近 30 天使用过名单内 IP 的已知用户（最多返回 20 个 + user_total）
	since := s.ipList.now().Unix() - 30*24*3600
	knownRows, err := s.store.ListKnownClientIPsSince(r.Context(), since)
	if err != nil {
		s.log.Warn("preview ip_list load known_client_ips failed", "err", err)
	}
	matchedUsers := make(map[int64]string)
	for _, row := range knownRows {
		addr, aerr := netip.ParseAddr(strings.TrimSpace(row.IP))
		if aerr != nil {
			continue
		}
		if _, infra := sources[addr.Unmap()]; !infra && compiled.Contains(addr) {
			if _, exists := matchedUsers[row.UserID]; !exists {
				name := row.UserName
				if name == "" {
					name = fmt.Sprintf("#%d", row.UserID)
				}
				matchedUsers[row.UserID] = name
			}
		}
	}
	userList := make([]ipListPreviewUser, 0, len(matchedUsers))
	for uid, uname := range matchedUsers {
		userList = append(userList, ipListPreviewUser{ID: uid, Name: uname})
	}
	sort.Slice(userList, func(i, j int) bool { return userList[i].ID < userList[j].ID })
	userTotal := len(userList)
	if len(userList) > 20 {
		userList = userList[:20]
	}

	// 3. 示例 CIDR（最多 10 条）
	samples := make([]string, 0, 10)
	for i := 0; i < len(built.V4Prefixes) && len(samples) < 8; i++ {
		samples = append(samples, built.V4Prefixes[i].String())
	}
	for i := 0; i < len(built.V6Prefixes) && len(samples) < 10; i++ {
		samples = append(samples, built.V6Prefixes[i].String())
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"prefix_count_v4": len(built.V4Prefixes),
		"prefix_count_v6": len(built.V6Prefixes),
		"online_ips":      onlineHits,
		"users":           userList,
		"user_total":      userTotal,
		"samples":         samples,
	})
}

func (s *Server) handleListIPListCountries(w http.ResponseWriter, _ *http.Request) {
	items := s.ipgeo.ListCountries()
	if items == nil {
		items = []ipgeo.CountryItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleSearchIPListASNs(w http.ResponseWriter, r *http.Request) {
	rawBatch := strings.TrimSpace(r.URL.Query().Get("asns"))
	if rawBatch != "" {
		nums := parseASNQueryList(rawBatch)
		items := s.ipgeo.LookupASNsWithCounts(nums)
		if items == nil {
			items = []ipgeo.ASNItem{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return
	}

	q := r.URL.Query().Get("q")
	items := s.ipgeo.SearchASNs(q, 50)
	if items == nil {
		items = []ipgeo.ASNItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func parseASNQueryList(raw string) []uint32 {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ';'
	})
	out := make([]uint32, 0, len(fields))
	seen := make(map[uint32]struct{}, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if len(f) >= 2 && strings.EqualFold(f[:2], "AS") {
			f = strings.TrimSpace(f[2:])
		}
		v, err := strconv.ParseUint(f, 10, 32)
		if err != nil || v == 0 {
			continue
		}
		n := uint32(v)
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
		if len(out) >= 200 {
			break
		}
	}
	return out
}

func (s *Server) handleListIPListNodes(w http.ResponseWriter, r *http.Request) {
	items, err := s.ipList.ListNodeStatuses(r.Context())
	if err != nil {
		s.serverErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "查询服务器状态失败", "handleListIPListNodes", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) validateNodeIDsExist(ctx context.Context, nodeIDs []int64) error {
	if len(nodeIDs) == 0 {
		return nil
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return fmt.Errorf("校验服务器失败: %w", err)
	}
	exists := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		exists[n.ID] = true
	}
	for _, nid := range nodeIDs {
		if !exists[nid] {
			return fmt.Errorf("服务器 #%d 不存在", nid)
		}
	}
	return nil
}

// ---------- V9D 配置变更历史回滚 ----------

func (s *Server) restoreIPListFromHistory(ctx context.Context, objectID string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.IPListSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{
			Status:  http.StatusBadRequest,
			Code:    "invalid_snapshot",
			Message: "invalid ip_list snapshot",
		}
	}
	id, _ := strconv.ParseInt(objectID, 10, 64)
	if id <= 0 {
		id = snap.ID
	}
	snap.ID = id
	restored, err := s.store.RestoreIPListSnapshot(ctx, snap)
	if err != nil {
		return HistoryRestoreResult{}, err
	}
	if s.ipList != nil {
		// M8：URL 回滚使用 EnqueueRefreshNoDrop 跳过 90% 骤降保护，避免合法回滚被卡死。
		if restored.Kind == store.IPListKindURL {
			s.ipList.EnqueueRefreshNoDrop(restored.ID)
		} else {
			s.ipList.EnqueueRefresh(restored.ID)
		}
		s.ipList.SchedulePushAll()
	}
	return HistoryRestoreResult{
		ObjectID: strconv.FormatInt(restored.ID, 10),
	}, nil
}
