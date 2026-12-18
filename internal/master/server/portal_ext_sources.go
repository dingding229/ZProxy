package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"zproxy/internal/master/extsub"
	"zproxy/internal/master/safehttp"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

func (s *Server) registerExtSourceRoutes(mux *http.ServeMux) {
	// 管理端只读查看用户外部订阅来源（URL 仅暴露主机名，受 withAPIGuard 保护）
	mux.HandleFunc("GET /api/users/{id}/ext-sources", s.handleAdminListUserExtSources)

	// 门户接口（全部挂载 withPortalAuth；写接口沿用门户 JSON 约束）
	mux.HandleFunc("GET /api/portal/ext-settings", s.withPortalAuth(s.handlePortalGetExtSettings))
	mux.HandleFunc("PUT /api/portal/ext-settings", s.withPortalAuth(s.handlePortalPutExtSettings))
	mux.HandleFunc("GET /api/portal/ext-sources", s.withPortalAuth(s.handlePortalListExtSources))
	mux.HandleFunc("POST /api/portal/ext-sources", s.withPortalAuth(s.handlePortalCreateExtSource))
	mux.HandleFunc("POST /api/portal/ext-sources/reorder", s.withPortalAuth(s.handlePortalReorderExtSources))
	mux.HandleFunc("POST /api/portal/ext-sources/preview", s.withPortalAuth(s.handlePortalPreviewExtSource))
	mux.HandleFunc("GET /api/portal/ext-sources/{id}", s.withPortalAuth(s.handlePortalGetExtSource))
	mux.HandleFunc("PUT /api/portal/ext-sources/{id}", s.withPortalAuth(s.handlePortalUpdateExtSource))
	mux.HandleFunc("DELETE /api/portal/ext-sources/{id}", s.withPortalAuth(s.handlePortalDeleteExtSource))
	mux.HandleFunc("POST /api/portal/ext-sources/{id}/refresh", s.withPortalAuth(s.handlePortalRefreshExtSource))
	mux.HandleFunc("GET /api/portal/ext-sources/{id}/nodes", s.withPortalAuth(s.handlePortalListExtSourceNodes))

	for _, action := range []string{"remove", "restore"} {
		mux.HandleFunc("POST /api/portal/ext-sources/{id}/nodes/"+action, s.withPortalAuth(func(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
			s.portalManageNodes(w, r, user, action)
		}))
	}
	// 门户订阅节点统一排序接口（SUBORDER）
	s.registerSubOrderRoutes(mux)
}

type extSourceSummaryDTO struct {
	RemovedCount       int            `json:"removed_count"`
	ID                 int64          `json:"id"`
	Kind               string         `json:"kind"`
	Name               string         `json:"name"`
	URLHost            string         `json:"url_host"`
	UAMode             string         `json:"ua_mode"`
	Enabled            bool           `json:"enabled"`
	Sort               int            `json:"sort"`
	Options            extsub.Options `json:"options"`
	RefreshIntervalMin int            `json:"refresh_interval_min"`
	LastFetchAt        int64          `json:"last_fetch_at"`
	LastStatus         string         `json:"last_status"`
	LastError          string         `json:"last_error"`
	Syncing            bool           `json:"syncing"`
	NodeCount          int            `json:"node_count"`
	SkippedCount       int            `json:"skipped_count"`
	CreatedAt          int64          `json:"created_at"`
	UpdatedAt          int64          `json:"updated_at"`
}

type extSourceDetailDTO struct {
	extSourceSummaryDTO
	URL     string `json:"url,omitempty"`
	Content string `json:"content,omitempty"`
}

func (s *Server) toExtSourceSummaryDTO(src store.UserExtSource) extSourceSummaryDTO {
	urlHost := ""
	if src.Kind == store.ExtSourceKindURL && src.URLEnc != "" && s.extSub != nil {
		if plainURL, err := s.extSub.DecryptString(src.URLEnc); err == nil {
			urlHost = extsub.ExtractURLHost(plainURL)
		}
	}
	syncing := s.extSub != nil && s.extSub.IsSourceSyncing(src.ID)
	return extSourceSummaryDTO{
		RemovedCount:       len(extsub.RemovedKeys(src)),
		ID:                 src.ID,
		Kind:               src.Kind,
		Name:               src.Name,
		URLHost:            urlHost,
		UAMode:             src.UAMode,
		Enabled:            src.Enabled,
		Sort:               src.Sort,
		Options:            extsub.ParseOptionsJSON(src.OptionsJSON),
		RefreshIntervalMin: src.RefreshIntervalMin,
		LastFetchAt:        src.LastFetchAt,
		LastStatus:         src.LastStatus,
		LastError:          src.LastError,
		Syncing:            syncing,
		NodeCount:          src.NodeCount,
		SkippedCount:       src.SkippedCount,
		CreatedAt:          src.CreatedAt,
		UpdatedAt:          src.UpdatedAt,
	}
}

func (s *Server) toExtSourceDetailDTO(src store.UserExtSource) extSourceDetailDTO {
	dto := extSourceDetailDTO{
		extSourceSummaryDTO: s.toExtSourceSummaryDTO(src),
	}
	if s.extSub != nil {
		if src.Kind == store.ExtSourceKindURL && src.URLEnc != "" {
			if plainURL, err := s.extSub.DecryptString(src.URLEnc); err == nil {
				dto.URL = plainURL
			}
		} else if src.Kind == store.ExtSourceKindManual && src.ContentEnc != "" {
			if plainContent, err := s.extSub.DecryptString(src.ContentEnc); err == nil {
				dto.Content = plainContent
			}
		}
	}
	return dto
}

func (s *Server) requireExtSourcesAllowed(w http.ResponseWriter, r *http.Request, user store.User) (extsub.Limits, bool) {
	if s.extSub == nil {
		writeError(w, http.StatusForbidden, "feature_disabled", "外部订阅功能未开启")
		return extsub.Limits{}, false
	}
	_, allowed := s.extSub.IsAllowedForUser(r.Context(), user)
	if !allowed {
		writeError(w, http.StatusForbidden, "feature_disabled", "外部订阅功能未开启或当前账号无权限")
		return extsub.Limits{}, false
	}
	_, lim := s.extSub.LoadSettings(r.Context())
	return lim, true
}

func (s *Server) buildUserNodesWithExternal(ctx context.Context, user store.User) ([]subscription.Node, error) {
	nodes, err := subscription.BuildNodesForUserWithResolver(ctx, s.store, user, s.log, s.nodeCountryResolver())
	if err != nil {
		return nil, err
	}
	if s.extSub != nil {
		extNodes, pos, maxNodes := s.extSub.LoadMergedExternalNodesForUser(ctx, user)
		if len(extNodes) > 0 {
			nodes = extsub.MergeExternalNodes(nodes, extNodes, pos, maxNodes)
		}
	}
	if s.store != nil {
		orderMap, err := s.store.GetUserSubOrder(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		if len(orderMap) > 0 {
			nodes = subscription.ApplyUserSubOrder(nodes, orderMap)
		}
	}
	return nodes, nil
}

// ---------- 管理端只读接口 ----------

func (s *Server) handleAdminListUserExtSources(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	if _, err := s.store.GetUser(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleAdminListUserExtSources", err)
		return
	}
	items, err := s.store.ListUserExtSources(r.Context(), id)
	if err != nil {
		s.serverError(w, r, "handleAdminListUserExtSources", err)
		return
	}
	out := make([]extSourceSummaryDTO, 0, len(items))
	for _, src := range items {
		out = append(out, s.toExtSourceSummaryDTO(src))
	}
	writeJSON(w, http.StatusOK, out)
}

// ---------- 门户设置接口 ----------

func (s *Server) buildPortalExtSettingsDTO(ctx context.Context, user store.User) map[string]any {
	globalEnabled := false
	allowed := false
	lim := extsub.DefaultLimits()
	if s.extSub != nil {
		globalEnabled, lim = s.extSub.LoadSettings(ctx)
		_, allowed = s.extSub.IsAllowedForUser(ctx, user)
	}
	pos := user.ExtMergePosition
	if !store.ValidExtMergePosition(pos) {
		pos = store.ExtMergePositionAfter
	}
	return map[string]any{
		"feature_enabled": globalEnabled,
		"allowed":         allowed,
		"merge_enabled":   user.ExtMergeEnabled,
		"merge_position":  pos,
		"limits": map[string]any{
			"max_sources":         lim.MaxSources,
			"max_nodes":           lim.MaxNodes,
			"max_bytes":           lim.MaxBytes,
			"min_refresh_min":     lim.MinRefreshMin,
			"default_refresh_min": lim.DefaultRefreshMin,
		},
	}
}

func (s *Server) handlePortalGetExtSettings(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	writeJSON(w, http.StatusOK, s.buildPortalExtSettingsDTO(r.Context(), user))
}

func (s *Server) handlePortalPutExtSettings(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if _, ok := s.requireExtSourcesAllowed(w, r, user); !ok {
		return
	}
	var req struct {
		MergeEnabled  *bool   `json:"merge_enabled"`
		MergePosition *string `json:"merge_position"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.MergePosition != nil {
		p := strings.ToLower(strings.TrimSpace(*req.MergePosition))
		if !store.ValidExtMergePosition(p) {
			writeError(w, http.StatusBadRequest, "bad_request", "merge_position 须为 before 或 after")
			return
		}
		req.MergePosition = &p
	}
	updated, err := s.store.UpdateUserExtMergeSettings(r.Context(), user.ID, req.MergeEnabled, req.MergePosition)
	if err != nil {
		s.serverError(w, r, "handlePortalPutExtSettings", err)
		return
	}
	s.audit(r.Context(), "portal:"+user.Name, "portal.ext_settings_update", user.Name, map[string]any{
		"user_id":        user.ID,
		"merge_enabled":  updated.ExtMergeEnabled,
		"merge_position": updated.ExtMergePosition,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, s.buildPortalExtSettingsDTO(r.Context(), updated))
}

// ---------- 门户来源 CRUD / 重排 / 刷新 / 预览 ----------

type extSourceUpsertReq struct {
	Kind               string          `json:"kind"`
	Name               string          `json:"name"`
	URL                *string         `json:"url"`
	Content            *string         `json:"content"`
	Enabled            *bool           `json:"enabled"`
	Options            *extsub.Options `json:"options"`
	RefreshIntervalMin *int            `json:"refresh_interval_min"`
	UAMode             *string         `json:"ua_mode"`
}

func normalizeUAMode(raw string) (string, bool) {
	m := strings.ToLower(strings.TrimSpace(raw))
	if m == "" || m == store.ExtSourceUADefault {
		return store.ExtSourceUADefault, true
	}
	if m == store.ExtSourceUAClash {
		return store.ExtSourceUAClash, true
	}
	return "", false
}

func (s *Server) handlePortalListExtSources(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if _, ok := s.requireExtSourcesAllowed(w, r, user); !ok {
		return
	}
	items, err := s.store.ListUserExtSources(r.Context(), user.ID)
	if err != nil {
		s.serverError(w, r, "handlePortalListExtSources", err)
		return
	}
	out := make([]extSourceSummaryDTO, 0, len(items))
	for _, src := range items {
		out = append(out, s.toExtSourceSummaryDTO(src))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePortalGetExtSource(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if _, ok := s.requireExtSourcesAllowed(w, r, user); !ok {
		return
	}
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid source id")
		return
	}
	src, err := s.store.GetUserExtSource(r.Context(), user.ID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "source not found")
			return
		}
		s.serverError(w, r, "handlePortalGetExtSource", err)
		return
	}
	writeJSON(w, http.StatusOK, s.toExtSourceDetailDTO(src))
}

func (s *Server) handlePortalCreateExtSource(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	lim, ok := s.requireExtSourcesAllowed(w, r, user)
	if !ok {
		return
	}

	var req extSourceUpsertReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != store.ExtSourceKindURL && kind != store.ExtSourceKindManual {
		writeError(w, http.StatusBadRequest, "bad_request", "kind 须为 url 或 manual")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > extsub.MaxSourceName {
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("名称必填且不超过 %d 个字符", extsub.MaxSourceName))
		return
	}
	uaMode := store.ExtSourceUADefault
	if req.UAMode != nil {
		m, valid := normalizeUAMode(*req.UAMode)
		if !valid {
			writeError(w, http.StatusBadRequest, "bad_request", "ua_mode 须为 default 或 clash")
			return
		}
		uaMode = m
	}
	refreshMin := lim.DefaultRefreshMin
	if req.RefreshIntervalMin != nil && *req.RefreshIntervalMin > 0 {
		if *req.RefreshIntervalMin < lim.MinRefreshMin {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("自动刷新间隔不能小于 %d 分钟", lim.MinRefreshMin))
			return
		}
		if *req.RefreshIntervalMin > 10080 {
			writeError(w, http.StatusBadRequest, "bad_request", "自动刷新间隔不能超过 10080 分钟")
			return
		}
		refreshMin = *req.RefreshIntervalMin
	}
	var opts extsub.Options
	if req.Options != nil {
		opts = *req.Options
	}
	if err := extsub.ValidateOptions(opts); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", strings.TrimPrefix(err.Error(), extsub.ErrInvalidInput.Error()+": "))
		return
	}
	optsBytes, _ := json.Marshal(opts)

	var urlEnc, contentEnc, plainContent string
	if kind == store.ExtSourceKindURL {
		rawURL := ""
		if req.URL != nil {
			rawURL = strings.TrimSpace(*req.URL)
		}
		if _, err := extsub.ValidateURLBasic(rawURL); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		enc, err := s.extSub.EncryptString(rawURL)
		if err != nil {
			s.serverError(w, r, "handlePortalCreateExtSource", err)
			return
		}
		urlEnc = enc
	} else {
		if req.Content != nil {
			plainContent = *req.Content
		}
		if strings.TrimSpace(plainContent) == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "手动节点内容不能为空")
			return
		}
		if len(plainContent) > lim.MaxBytes {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("节点内容超过大小上限（%d 字节）", lim.MaxBytes))
			return
		}
		enc, err := s.extSub.EncryptString(plainContent)
		if err != nil {
			s.serverError(w, r, "handlePortalCreateExtSource", err)
			return
		}
		contentEnc = enc
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	created, err := s.store.CreateUserExtSourceWithLimit(r.Context(), store.UserExtSource{
		UserID:             user.ID,
		Kind:               kind,
		Name:               name,
		URLEnc:             urlEnc,
		ContentEnc:         contentEnc,
		UAMode:             uaMode,
		Enabled:            enabled,
		OptionsJSON:        string(optsBytes),
		RefreshIntervalMin: refreshMin,
	}, lim.MaxSources)
	if err != nil {
		if errors.Is(err, store.ErrExtSourcesLimitExceeded) {
			writeError(w, http.StatusBadRequest, "limit_exceeded", fmt.Sprintf("外部来源数量已达上限（最多 %d 个）", lim.MaxSources))
			return
		}
		s.serverError(w, r, "handlePortalCreateExtSource", err)
		return
	}

	if kind == store.ExtSourceKindManual {
		if perr := s.extSub.ParseManualSourceSync(r.Context(), created, plainContent, opts); perr != nil {
			s.log.Warn("extsub: parse manual source on create failed", "source_id", created.ID, "err", perr)
		}
		if reloaded, rerr := s.store.GetUserExtSource(r.Context(), user.ID, created.ID); rerr == nil {
			created = reloaded
		}
	} else if enabled {
		s.extSub.EnqueueRefresh(created)
	}

	s.audit(r.Context(), "portal:"+user.Name, "portal.ext_source_create", created.Name, map[string]any{
		"user_id":   user.ID,
		"source_id": created.ID,
		"kind":      created.Kind,
	}, clientIPString(r))

	writeJSON(w, http.StatusCreated, s.toExtSourceDetailDTO(created))
}

func (s *Server) handlePortalUpdateExtSource(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	lim, ok := s.requireExtSourcesAllowed(w, r, user)
	if !ok {
		return
	}
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid source id")
		return
	}
	existing, err := s.store.GetUserExtSource(r.Context(), user.ID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "source not found")
			return
		}
		s.serverError(w, r, "handlePortalUpdateExtSource", err)
		return
	}

	var req extSourceUpsertReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	kind := existing.Kind
	if strings.TrimSpace(req.Kind) != "" {
		k := strings.ToLower(strings.TrimSpace(req.Kind))
		if k != store.ExtSourceKindURL && k != store.ExtSourceKindManual {
			writeError(w, http.StatusBadRequest, "bad_request", "kind 须为 url 或 manual")
			return
		}
		kind = k
	}
	name := existing.Name
	if strings.TrimSpace(req.Name) != "" {
		name = strings.TrimSpace(req.Name)
	}
	if name == "" || utf8.RuneCountInString(name) > extsub.MaxSourceName {
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("名称必填且不超过 %d 个字符", extsub.MaxSourceName))
		return
	}
	uaMode := existing.UAMode
	if req.UAMode != nil {
		m, valid := normalizeUAMode(*req.UAMode)
		if !valid {
			writeError(w, http.StatusBadRequest, "bad_request", "ua_mode 须为 default 或 clash")
			return
		}
		uaMode = m
	}
	refreshMin := existing.RefreshIntervalMin
	if req.RefreshIntervalMin != nil {
		if *req.RefreshIntervalMin < lim.MinRefreshMin {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("自动刷新间隔不能小于 %d 分钟", lim.MinRefreshMin))
			return
		}
		if *req.RefreshIntervalMin > 10080 {
			writeError(w, http.StatusBadRequest, "bad_request", "自动刷新间隔不能超过 10080 分钟")
			return
		}
		refreshMin = *req.RefreshIntervalMin
	}

	opts := extsub.ParseOptionsJSON(existing.OptionsJSON)
	optsChanged := false
	if req.Options != nil {
		if err := extsub.ValidateOptions(*req.Options); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", strings.TrimPrefix(err.Error(), extsub.ErrInvalidInput.Error()+": "))
			return
		}
		opts = *req.Options
	}
	optsBytes, _ := json.Marshal(opts)
	if req.Options != nil && string(optsBytes) != existing.OptionsJSON {
		optsChanged = true
	}

	urlEnc := existing.URLEnc
	contentEnc := existing.ContentEnc
	identityChanged := kind != existing.Kind
	uaChanged := false
	upstreamChanged := identityChanged
	var newManualPlain string
	resetRemoved := false
	if kind == store.ExtSourceKindURL {
		contentEnc = ""
		if req.URL != nil {
			rawURL := strings.TrimSpace(*req.URL)
			if _, err := extsub.ValidateURLBasic(rawURL); err != nil {
				writeError(w, http.StatusBadRequest, "bad_request", err.Error())
				return
			}
			oldURL := ""
			if existing.URLEnc != "" {
				oldURL, _ = s.extSub.DecryptString(existing.URLEnc)
			}
			if rawURL != oldURL || existing.Kind != store.ExtSourceKindURL {
				enc, err := s.extSub.EncryptString(rawURL)
				if err != nil {
					s.serverError(w, r, "handlePortalUpdateExtSource", err)
					return
				}
				urlEnc = enc
				identityChanged = true
				upstreamChanged = true
			}
		} else if urlEnc == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "订阅链接不能为空")
			return
		}
		if uaMode != existing.UAMode {
			uaChanged = true
			upstreamChanged = true
		}
	} else {
		urlEnc = ""
		if req.Content != nil {
			previous, err := s.extSub.DecryptString(existing.ContentEnc)
			if err != nil {
				s.serverError(w, r, "read manual source", err)
				return
			}
			resetRemoved = previous != *req.Content
			if strings.TrimSpace(*req.Content) == "" && (resetRemoved || len(extsub.RemovedKeys(existing)) == 0) {
				writeError(w, http.StatusBadRequest, "bad_request", "手动节点内容不能为空")
				return
			}
			if len(*req.Content) > lim.MaxBytes {
				writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("节点内容超过大小上限（%d 字节）", lim.MaxBytes))
				return
			}
			enc, err := s.extSub.EncryptString(*req.Content)
			if err != nil {
				s.serverError(w, r, "handlePortalUpdateExtSource", err)
				return
			}
			contentEnc = enc
			newManualPlain = *req.Content
			upstreamChanged = true
		} else if contentEnc == "" {
			writeError(w, http.StatusBadRequest, "bad_request", "手动节点内容不能为空")
			return
		}
	}

	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	reEnabled := !existing.Enabled && enabled
	bumpConfigGen := upstreamChanged || optsChanged
	// D05：URL 或类型变化时立即删除旧身份缓存；仅 UA 变化时清空 ETag/raw_json_enc
	clearIdentityCache := identityChanged
	clearUpstreamRaw := kind == store.ExtSourceKindURL && !identityChanged && uaChanged

	updated, err := s.store.UpdateUserExtSource(r.Context(), store.UserExtSource{
		ID:        existing.ID,
		ConfigGen: existing.ConfigGen, ResetRemoved: resetRemoved,
		UserID:             user.ID,
		Kind:               kind,
		Name:               name,
		URLEnc:             urlEnc,
		ContentEnc:         contentEnc,
		UAMode:             uaMode,
		Enabled:            enabled,
		OptionsJSON:        string(optsBytes),
		RefreshIntervalMin: refreshMin,
	}, bumpConfigGen, clearIdentityCache, clearUpstreamRaw)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "source not found")
			return
		}
		s.serverError(w, r, "handlePortalUpdateExtSource", err)
		return
	}
	if bumpConfigGen {
		s.extSub.ResetSourceFailStreak(updated.ID)
	}

	if kind == store.ExtSourceKindManual {
		needReparse := upstreamChanged || optsChanged
		if !needReparse && reEnabled {
			cache, cerr := s.store.GetUserExtProcessedCache(r.Context(), updated.ID)
			if cerr != nil || cache.ConfigGen != updated.ConfigGen {
				needReparse = true
			}
		}
		if needReparse {
			if newManualPlain == "" {
				newManualPlain, _ = s.extSub.DecryptString(updated.ContentEnc)
			}
			perr := s.extSub.ParseManualSourceSync(r.Context(), updated, newManualPlain, opts)
			if reloaded, rerr := s.store.GetUserExtSource(r.Context(), user.ID, updated.ID); rerr == nil {
				updated = reloaded
			}
			if perr != nil && !errors.Is(perr, extsub.ErrStaleConfigGen) {
				s.log.Warn("extsub: parse manual source on update failed", "source_id", updated.ID, "err", perr)
				if updated.LastStatus != store.ExtSourceStatusError {
					s.serverError(w, r, "handlePortalUpdateExtSource", perr)
					return
				}
			}
		}
	} else if enabled {
		if upstreamChanged {
			s.extSub.EnqueueRefresh(updated)
		} else if optsChanged {
			// C06：仅修改过滤/重命名/去重选项时直接基于原始缓存重跑处理管线；无原始缓存时回退重新拉取
			reprocessed, rerr := s.extSub.ReprocessSourceFromRawCache(r.Context(), updated)
			if rerr != nil || !reprocessed {
				s.extSub.EnqueueRefresh(updated)
			} else if reloaded, gerr := s.store.GetUserExtSource(r.Context(), user.ID, updated.ID); gerr == nil {
				updated = reloaded
			}
		} else if reEnabled {
			// C09：重新启用时检查缓存 config_gen 是否落后于配置代数
			cache, cerr := s.store.GetUserExtProcessedCache(r.Context(), updated.ID)
			if cerr != nil || cache.ConfigGen != updated.ConfigGen {
				reprocessed, rerr := s.extSub.ReprocessSourceFromRawCache(r.Context(), updated)
				if rerr != nil || !reprocessed {
					s.extSub.EnqueueRefresh(updated)
				} else if reloaded, gerr := s.store.GetUserExtSource(r.Context(), user.ID, updated.ID); gerr == nil {
					updated = reloaded
				}
			}
		}
	}

	s.audit(r.Context(), "portal:"+user.Name, "portal.ext_source_update", updated.Name, map[string]any{
		"user_id":   user.ID,
		"source_id": updated.ID,
		"enabled":   updated.Enabled,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, s.toExtSourceDetailDTO(updated))
}

func (s *Server) handlePortalDeleteExtSource(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if _, ok := s.requireExtSourcesAllowed(w, r, user); !ok {
		return
	}
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid source id")
		return
	}
	existing, err := s.store.GetUserExtSource(r.Context(), user.ID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "source not found")
			return
		}
		s.serverError(w, r, "handlePortalDeleteExtSource", err)
		return
	}
	if err := s.store.DeleteUserExtSource(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "source not found")
			return
		}
		s.serverError(w, r, "handlePortalDeleteExtSource", err)
		return
	}
	s.audit(r.Context(), "portal:"+user.Name, "portal.ext_source_delete", existing.Name, map[string]any{
		"user_id":   user.ID,
		"source_id": id,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePortalReorderExtSources(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if _, ok := s.requireExtSourcesAllowed(w, r, user); !ok {
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "ids is required")
		return
	}
	if err := s.store.ReorderUserExtSources(r.Context(), user.ID, req.IDs); err != nil {
		s.serverError(w, r, "handlePortalReorderExtSources", err)
		return
	}
	s.audit(r.Context(), "portal:"+user.Name, "portal.ext_source_reorder", user.Name, map[string]any{
		"user_id": user.ID,
		"count":   len(req.IDs),
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePortalRefreshExtSource(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if _, ok := s.requireExtSourcesAllowed(w, r, user); !ok {
		return
	}
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid source id")
		return
	}
	src, err := s.store.GetUserExtSource(r.Context(), user.ID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "source not found")
			return
		}
		s.serverError(w, r, "handlePortalRefreshExtSource", err)
		return
	}
	if !s.extSub.CheckManualRefreshRate(src.ID) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "手动刷新过于频繁，每个来源每 5 分钟最多刷新 1 次")
		return
	}
	refErr := s.extSub.RefreshSource(r.Context(), src)
	if refErr != nil {
		if strings.Contains(refErr.Error(), "数据库恢复中") {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", refErr.Error())
			return
		}
		if errors.Is(refErr, extsub.ErrStaleConfigGen) {
			writeError(w, http.StatusConflict, "config_changed", refErr.Error())
			return
		}
	}
	updated, err := s.store.GetUserExtSource(r.Context(), user.ID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "source not found")
			return
		}
		s.serverError(w, r, "handlePortalRefreshExtSource", err)
		return
	}
	// D08：若刷新直接报错且未能将错误落库（如等待锁超时/取消），显式返回错误而不回显旧 ok 状态
	if refErr != nil && updated.LastStatus != store.ExtSourceStatusError {
		writeError(w, http.StatusBadGateway, "refresh_failed", "刷新失败，请稍后重试")
		return
	}
	writeJSON(w, http.StatusOK, s.toExtSourceSummaryDTO(updated))
}

func (s *Server) handlePortalListExtSourceNodes(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if r.URL.Query().Get("manage") == "1" {
		s.portalManageNodes(w, r, user, "")
		return
	}
	if _, ok := s.requireExtSourcesAllowed(w, r, user); !ok {
		return
	}
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid source id")
		return
	}
	if _, err := s.store.GetUserExtSource(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "source not found")
			return
		}
		s.serverError(w, r, "handlePortalListExtSourceNodes", err)
		return
	}
	bundle, err := s.extSub.LoadSourceBundle(r.Context(), id)
	if err != nil {
		s.serverError(w, r, "handlePortalListExtSourceNodes", err)
		return
	}
	writeJSON(w, http.StatusOK, extsub.BuildPreviewDTOs(bundle))
}

func (s *Server) handlePortalPreviewExtSource(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if _, ok := s.requireExtSourcesAllowed(w, r, user); !ok {
		return
	}
	if !s.extSub.CheckPreviewRate(user.ID) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "预览请求过于频繁，请 1 分钟后再试")
		return
	}
	var req extSourceUpsertReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != store.ExtSourceKindURL && kind != store.ExtSourceKindManual {
		writeError(w, http.StatusBadRequest, "bad_request", "kind 须为 url 或 manual")
		return
	}
	uaMode := store.ExtSourceUADefault
	if req.UAMode != nil {
		m, valid := normalizeUAMode(*req.UAMode)
		if !valid {
			writeError(w, http.StatusBadRequest, "bad_request", "ua_mode 须为 default 或 clash")
			return
		}
		uaMode = m
	}
	var opts extsub.Options
	if req.Options != nil {
		opts = *req.Options
	}
	rawURL, content := "", ""
	if req.URL != nil {
		rawURL = strings.TrimSpace(*req.URL)
	}
	if req.Content != nil {
		content = *req.Content
	}
	nodes, err := s.extSub.PreviewDraft(r.Context(), kind, rawURL, content, uaMode, opts)
	if err != nil {
		if errors.Is(err, extsub.ErrInvalidInput) ||
			errors.Is(err, safehttp.ErrBlockedAddress) ||
			errors.Is(err, safehttp.ErrInvalidScheme) ||
			errors.Is(err, safehttp.ErrTooManyRedirects) ||
			errors.Is(err, extsub.ErrBlockedHost) ||
			errors.Is(err, extsub.ErrBodyTooLarge) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		writeError(w, http.StatusBadGateway, "fetch_failed", "拉取或解析失败："+err.Error())
		return
	}
	if nodes == nil {
		nodes = []extsub.PreviewNodeDTO{}
	}
	writeJSON(w, http.StatusOK, nodes)
}

// 供测试和诊断确认资源 ID 格式化
func formatExtSourceTarget(id int64) string {
	return strconv.FormatInt(id, 10)
}

func (s *Server) portalManageNodes(w http.ResponseWriter, r *http.Request, user store.User, action string) {
	if _, ok := s.requireExtSourcesAllowed(w, r, user); !ok {
		return
	}
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, 400, "bad_request", "无效来源")
		return
	}
	var req struct {
		Keys []string `json:"keys"`
	}
	if action != "" && (decodeJSON(r, &req) != nil || len(req.Keys) == 0 || len(req.Keys) > extsub.MaxRemovedNodes) {
		writeError(w, 400, "bad_request", "每次请选择 1 至 2000 个节点")
		return
	}
	rows, err := s.extSub.ManageNodes(r.Context(), user.ID, id, req.Keys, action == "restore")
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, 404, "not_found", "来源不存在")
	case errors.Is(err, extsub.ErrStaleConfigGen):
		writeError(w, 409, "source_changed", "来源或节点已变化，请刷新后重试")
	case errors.Is(err, extsub.ErrInvalidInput):
		writeError(w, 400, "bad_request", strings.TrimPrefix(err.Error(), extsub.ErrInvalidInput.Error()+": "))
	case err != nil:
		s.serverError(w, r, "portalManageNodes", err)
	case action == "":
		writeJSON(w, 200, rows)
	default:
		s.audit(r.Context(), "portal:"+user.Name, "portal.ext_nodes_"+action, formatExtSourceTarget(id), map[string]any{"source_id": id, "user_id": user.ID, "count": len(req.Keys)}, clientIPString(r))
		writeJSON(w, 200, map[string]bool{"ok": true})
	}
}
