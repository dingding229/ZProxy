package ipcontrol

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"zproxy/internal/master/ipgeo"
	"zproxy/internal/platform/db"
)

func (s *HTTP) registerIPListRoutes(mux *http.ServeMux) {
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

func (s *HTTP) handleAgentDownloadIPList(w http.ResponseWriter, r *http.Request) {
	node, ok := s.AuthenticateAgentNode(r)
	if !ok {
		if s.StatusPageEnabled() {
			s.WriteFake404(w, r)
			return
		}
		s.WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid node token")
		return
	}

	sha := strings.ToLower(strings.TrimSpace(r.PathValue("sha256")))
	if !IsValidSHA256(sha) || s.IPList == nil || !s.IPList.IsSHAAssignedToNode(r.Context(), node.ID, sha) {
		s.WriteError(w, http.StatusNotFound, "not_found", "list not found")
		return
	}

	body, err := s.IPList.files.ReadVerified(sha)
	if err != nil {
		if errors.Is(err, ErrCorruptedFile) {
			s.Log.Warn("ip_list file corrupted, triggering rebuild", "sha256", sha, "node_id", node.ID)
			s.IPList.files.Remove(sha)
			s.IPList.EnqueueRebuildBySHA(r.Context(), sha)
			s.WriteError(w, http.StatusServiceUnavailable, "service_unavailable", "list file corrupted, rebuilding")
			return
		}
		s.WriteError(w, http.StatusNotFound, "not_found", "list file not found")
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

func (s *HTTP) handleListIPLists(w http.ResponseWriter, r *http.Request) {
	items, err := s.Store.ListIPLists(r.Context())
	if err != nil {
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "查询名单失败", "handleListIPLists", err)
		return
	}
	for i := range items {
		s.IPList.enrichASNNames(&items[i])
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *HTTP) validateIPListInput(kind string, name string, codes []string, asns []uint32, rawURL string, refreshHours int, action string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 80 {
		return "", errors.New("名称不能为空且不超过 80 个字符")
	}
	if action != "" && action != IPListActionBlock && action != IPListActionObserve {
		return "", errors.New("action 仅支持 block 或 observe")
	}
	if refreshHours < 1 || refreshHours > 168 {
		return "", errors.New("刷新间隔需在 1–168 小时之间")
	}
	switch kind {
	case IPListKindCountry:
		if len(codes) == 0 {
			return "", errors.New("请至少选择一个国家/地区")
		}
	case IPListKindASN:
		if len(asns) == 0 {
			return "", errors.New("请至少选择一个 ASN")
		}
	case IPListKindURL:
		if _, err := ValidateFetchURL(rawURL); err != nil {
			return "", err
		}
	default:
		return "", errors.New("kind 仅支持 country、asn 或 url")
	}
	return name, nil
}

func (s *HTTP) handleCreateIPList(w http.ResponseWriter, r *http.Request) {
	var req ipListCreateReq
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	refreshHours := 24
	if req.RefreshHours != nil {
		refreshHours = *req.RefreshHours
	}
	action := strings.TrimSpace(req.Action)
	if action == "" {
		action = IPListActionBlock
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	name, err := s.validateIPListInput(req.Kind, req.Name, req.CountryCodes, req.ASNs, req.URL, refreshHours, action)
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	if err := s.validateNodeIDsExist(r.Context(), req.NodeIDs); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	// country / asn 在保存前同步校验上限并生成正文（超限拒绝保存）；
	// url 名单先创建记录，再由后台串行拉取（不阻塞请求，也允许网络暂不可达时先保存）。
	var built *BuiltList
	var fetchAt int64
	if req.Kind == IPListKindCountry || req.Kind == IPListKindASN {
		s.IPList.genMu.Lock()
		b, berr := s.IPList.BuildListContent(r.Context(), req.Kind, req.CountryCodes, req.ASNs, "")
		s.IPList.genMu.Unlock()
		if berr != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", berr.Error())
			return
		}
		if enabled {
			total := len(b.V4Prefixes) + len(b.V6Prefixes)
			if capErr := s.IPList.checkNodePrefixCaps(r.Context(), 0, len(req.NodeIDs) == 0, req.NodeIDs, total); capErr != nil {
				s.WriteError(w, http.StatusBadRequest, "bad_request", capErr.Error())
				return
			}
		}
		built = b
		fetchAt = s.IPList.now().Unix()
	}

	asns := make([]IPListASN, 0, len(req.ASNs))
	for _, a := range req.ASNs {
		if a > 0 {
			asns = append(asns, IPListASN{ASN: a})
		}
	}

	item := IPList{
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
	var created IPList
	if built != nil {
		s.IPList.gcMu.Lock()
		if _, werr := s.IPList.files.Write(built.SHA256, built.Body); werr != nil {
			s.IPList.gcMu.Unlock()
			s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "保存名单文件失败", "handleCreateIPList", werr)
			return
		}
		created, err = s.Store.CreateIPList(r.Context(), item)
		s.IPList.gcMu.Unlock()
		if err != nil {
			s.IPList.gcFiles(r.Context())
		}
	} else {
		created, err = s.Store.CreateIPList(r.Context(), item)
	}
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "已存在同名名单")
			return
		}
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "创建名单失败", "handleCreateIPList", err)
		return
	}

	admin, _, _ := s.Session(r.Context())
	s.Audit(r.Context(), admin, "ip_list.create", strconv.FormatInt(created.ID, 10), map[string]any{
		"name":     created.Name,
		"kind":     created.Kind,
		"action":   created.Action,
		"enabled":  created.Enabled,
		"node_ids": created.NodeIDs,
		"url":      RedactURL(created.URL),
	}, s.ClientIP(r))

	if req.Kind == IPListKindURL {
		s.IPList.EnqueueRefresh(created.ID)
	} else if created.Enabled {
		s.IPList.SchedulePushForList(created.AllNodes, created.NodeIDs)
	}

	s.IPList.enrichASNNames(&created)
	s.WriteJSON(w, http.StatusCreated, created)
}

func (s *HTTP) handlePatchIPList(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return
	}
	cur, err := s.Store.GetIPList(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "名单不存在")
			return
		}
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "查询名单失败", "handlePatchIPList", err)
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
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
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
		s.WriteError(w, http.StatusBadRequest, "bad_request", "该名单原有生效服务器已全部删除，请重新选择生效服务器范围")
		return
	}
	if req.NodeIDs != nil {
		if err := s.validateNodeIDsExist(r.Context(), *req.NodeIDs); err != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		nextNodeIDs = *req.NodeIDs
		nextAllNodes = len(nextNodeIDs) == 0
	}

	if _, err := s.validateIPListInput(cur.Kind, nextName, nextCodes, nextASNs, nextURL, nextRefresh, nextAction); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	// 若内容变更且为 country/asn，先构建并校验条数上限，避免保存无效/超限配置
	var rebuilt *BuiltList
	contentWillChange := (cur.Kind == IPListKindCountry && req.CountryCodes != nil) ||
		(cur.Kind == IPListKindASN && req.ASNs != nil)

	checkCount := cur.PrefixCountV4 + cur.PrefixCountV6
	if contentWillChange {
		// M7：对 country/asn 重建到写库全程持有 genMu（锁序 genMu -> gcMu 与 RefreshListSync 一致），
		// 防止并发 RefreshListSync 读到旧配置并在本请求写库后回写旧 sha256。
		s.IPList.genMu.Lock()
		defer s.IPList.genMu.Unlock()
		b, berr := s.IPList.BuildListContent(r.Context(), cur.Kind, nextCodes, nextASNs, "")
		if berr != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", berr.Error())
			return
		}
		rebuilt = b
		checkCount = len(b.V4Prefixes) + len(b.V6Prefixes)
	}

	if nextEnabled && checkCount > 0 {
		if capErr := s.IPList.checkNodePrefixCaps(r.Context(), cur.ID, nextAllNodes, nextNodeIDs, checkCount); capErr != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", capErr.Error())
			return
		}
	}

	var asnPtr *[]uint32
	if req.ASNs != nil {
		v := []uint32(*req.ASNs)
		asnPtr = &v
	}
	var updated IPList
	var contentChanged bool
	if rebuilt != nil {
		s.IPList.gcMu.Lock()
		_, werr := s.IPList.writeExistingListLocked(r.Context(), id, rebuilt)
		if werr != nil {
			s.IPList.gcMu.Unlock()
			if errors.Is(werr, db.ErrNotFound) {
				s.WriteError(w, http.StatusNotFound, "not_found", "名单不存在")
				return
			}
			s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "保存名单文件失败", "handlePatchIPList", werr)
			return
		}
		updated, contentChanged, err = s.Store.UpdateIPList(r.Context(), id, IPListPatch{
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
			nowUnix := s.IPList.now().Unix()
			if ferr := s.Store.UpdateIPListFetchSuccess(r.Context(), updated.ID, rebuilt.SHA256, len(rebuilt.V4Prefixes), len(rebuilt.V6Prefixes), nowUnix); ferr != nil {
				if errors.Is(ferr, db.ErrNotFound) {
					err = ferr
				} else {
					s.Log.Error("persist rebuilt ip_list sha256 failed, enqueueing background refresh", "id", updated.ID, "err", ferr)
					s.IPList.EnqueueRefresh(updated.ID)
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
		s.IPList.gcMu.Unlock()
		// 成功时回收旧正文，失败或配置未变时也要回收没有入库的候选正文。
		s.IPList.gcFiles(r.Context())
	} else {
		updated, contentChanged, err = s.Store.UpdateIPList(r.Context(), id, IPListPatch{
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
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "名单不存在")
			return
		}
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "已存在同名名单")
			return
		}
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "更新名单失败", "handlePatchIPList", err)
		return
	}

	if contentChanged && cur.Kind == IPListKindURL {
		// URL 变更后的首次拉取不做骤降判断，防止新地址条数少于旧地址时永远卡在旧内容
		s.IPList.EnqueueRefreshNoDrop(updated.ID)
	}

	admin, _, _ := s.Session(r.Context())
	s.Audit(r.Context(), admin, "ip_list.update", strconv.FormatInt(updated.ID, 10), map[string]any{
		"name":     updated.Name,
		"action":   updated.Action,
		"enabled":  updated.Enabled,
		"node_ids": updated.NodeIDs,
		"url":      RedactURL(updated.URL),
	}, s.ClientIP(r))

	// 节点范围或启用状态或动作或内容变化均需推送给新旧并集节点
	if cur.AllNodes || updated.AllNodes {
		s.IPList.SchedulePushAll()
	} else {
		union := append(append([]int64(nil), cur.NodeIDs...), updated.NodeIDs...)
		s.IPList.SchedulePushNodes(union)
	}

	s.IPList.enrichASNNames(&updated)
	s.WriteJSON(w, http.StatusOK, updated)
}

func (s *HTTP) handleDeleteIPList(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return
	}
	deleted, err := s.Store.DeleteIPList(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "名单不存在")
			return
		}
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "删除名单失败", "handleDeleteIPList", err)
		return
	}
	s.IPList.gcFiles(r.Context())

	admin, _, _ := s.Session(r.Context())
	s.Audit(r.Context(), admin, "ip_list.delete", strconv.FormatInt(deleted.ID, 10), map[string]any{
		"name": deleted.Name,
		"kind": deleted.Kind,
	}, s.ClientIP(r))

	if deleted.Enabled {
		s.IPList.SchedulePushForList(deleted.AllNodes, deleted.NodeIDs)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *HTTP) handleRefreshIPList(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return
	}
	updated, rerr := s.IPList.RefreshListSync(r.Context(), id, true)
	if errors.Is(rerr, db.ErrNotFound) {
		s.WriteError(w, http.StatusNotFound, "not_found", "名单不存在")
		return
	}
	if updated.ID == 0 {
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "刷新名单失败", "handleRefreshIPList", rerr)
		return
	}
	admin, _, _ := s.Session(r.Context())
	s.Audit(r.Context(), admin, "ip_list.refresh", strconv.FormatInt(updated.ID, 10), map[string]any{
		"name":       updated.Name,
		"last_error": updated.LastError,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, updated)
}

// ---------- 预览 / 选项 / 节点状态 ----------

func (s *HTTP) handlePreviewIPList(w http.ResponseWriter, r *http.Request) {
	var req ipListCreateReq
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	s.IPList.genMu.Lock()
	built, err := s.IPList.BuildListContent(r.Context(), req.Kind, req.CountryCodes, req.ASNs, req.URL)
	s.IPList.genMu.Unlock()
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	compiled := CompileFromPrefixes(built.V4Prefixes, built.V6Prefixes)

	// 1. 当前在线且落在名单内的 IP 数
	sources, err := s.SourceIndex(r.Context(), nil)
	if err != nil {
		s.ServerError(w, r, "preview sources", err)
		return
	}
	onlineHits := 0
	if s.Hub != nil {
		for _, ip := range s.Hub.ListAllOnlineSourceIPs(r.Context()) {
			if _, infra := sources[ip.Unmap()]; !infra && compiled.Contains(ip) {
				onlineHits++
			}
		}
	}

	// 2. 近 30 天使用过名单内 IP 的已知用户（最多返回 20 个 + user_total）
	since := s.IPList.now().Unix() - 30*24*3600
	knownRows, err := s.Store.ListKnownClientIPsSince(r.Context(), since)
	if err != nil {
		s.Log.Warn("preview ip_list load known_client_ips failed", "err", err)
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
	userList := make([]IPListPreviewUser, 0, len(matchedUsers))
	for uid, uname := range matchedUsers {
		userList = append(userList, IPListPreviewUser{ID: uid, Name: uname})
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

	s.WriteJSON(w, http.StatusOK, map[string]any{
		"prefix_count_v4": len(built.V4Prefixes),
		"prefix_count_v6": len(built.V6Prefixes),
		"online_ips":      onlineHits,
		"users":           userList,
		"user_total":      userTotal,
		"samples":         samples,
	})
}

func (s *HTTP) handleListIPListCountries(w http.ResponseWriter, _ *http.Request) {
	items := s.IPGeo.ListCountries()
	if items == nil {
		items = []ipgeo.CountryItem{}
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *HTTP) handleSearchIPListASNs(w http.ResponseWriter, r *http.Request) {
	rawBatch := strings.TrimSpace(r.URL.Query().Get("asns"))
	if rawBatch != "" {
		nums := parseASNQueryList(rawBatch)
		items := s.IPGeo.LookupASNsWithCounts(nums)
		if items == nil {
			items = []ipgeo.ASNItem{}
		}
		s.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
		return
	}

	q := r.URL.Query().Get("q")
	items := s.IPGeo.SearchASNs(q, 50)
	if items == nil {
		items = []ipgeo.ASNItem{}
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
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

func (s *HTTP) handleListIPListNodes(w http.ResponseWriter, r *http.Request) {
	items, err := s.IPList.ListNodeStatuses(r.Context())
	if err != nil {
		s.ServerErrorWithCode(w, r, http.StatusInternalServerError, "internal_error", "查询服务器状态失败", "handleListIPListNodes", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *HTTP) validateNodeIDsExist(ctx context.Context, nodeIDs []int64) error {
	if len(nodeIDs) == 0 {
		return nil
	}
	nodes, err := s.Store.Reader.IPNodes(ctx)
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
