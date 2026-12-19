package ipcontrol

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/platform/db"
)

const maxIPBlockBatchCreate = 500

func (s *HTTP) registerIPBlockRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/ip-blocks", s.HandleListIPBlocks)
	mux.HandleFunc("POST /api/ip-blocks", s.handleCreateIPBlocks)
	mux.HandleFunc("PATCH /api/ip-blocks/{id}", s.handlePatchIPBlock)
	mux.HandleFunc("DELETE /api/ip-blocks/{id}", s.handleDeleteIPBlock)
	mux.HandleFunc("POST /api/ip-blocks/batch-delete", s.handleBatchDeleteIPBlocks)
	mux.HandleFunc("GET /api/ip-blocks/settings", s.handleGetIPBlockSettings)
	mux.HandleFunc("PUT /api/ip-blocks/settings", s.handlePutIPBlockSettings)
	mux.HandleFunc("GET /api/ip-blocks/candidates", s.handleListIPBlockCandidates)
	mux.HandleFunc("DELETE /api/ip-blocks/candidates/{id}", s.handleDeleteIPBlockCandidate)
	mux.HandleFunc("DELETE /api/ip-blocks/candidates", s.handleClearIPBlockCandidates)
}

type ipBlockErrorItem struct {
	Prefix  string `json:"prefix"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (s *HTTP) NotifyIPBlockAffected(blocks ...IPBlock) {
	if s.IPBlock == nil {
		return
	}
	pushAll := false
	var nodeIDs []int64
	for _, b := range blocks {
		if b.AllNodes {
			pushAll = true
			break
		}
		nodeIDs = append(nodeIDs, b.NodeIDs...)
	}
	if pushAll {
		s.IPBlock.SchedulePushAll()
	} else if len(nodeIDs) > 0 {
		s.IPBlock.SchedulePushNodes(nodeIDs...)
	}
}

func (s *HTTP) HandleListIPBlocks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := 1
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > s.MaxQueryPage {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "page must be between 1 and 500")
			return
		}
		page = v
	}
	pageSize := 20
	if raw := strings.TrimSpace(q.Get("page_size")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			pageSize = v
		}
	}
	if pageSize > 200 {
		pageSize = 200
	}

	source := strings.ToLower(strings.TrimSpace(q.Get("source")))
	if source != "" && source != IPBlockSourceManual && source != IPBlockSourceAuto {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "source must be manual or auto")
		return
	}
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if status != "" && status != "active" && status != "expired" && status != "disabled" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "status must be active, expired, or disabled")
		return
	}

	items, total, err := s.Store.ListIPBlocks(r.Context(), IPBlockFilter{
		Query:    q.Get("q"),
		Source:   source,
		Status:   status,
		Page:     page,
		PageSize: pageSize,
	})
	if err != nil {
		s.ServerError(w, r, "handleListIPBlocks", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *HTTP) handleCreateIPBlocks(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req struct {
		Prefixes    []string `json:"prefixes"`
		Remark      string   `json:"remark"`
		NodeIDs     []int64  `json:"node_ids"`
		DurationMin int64    `json:"duration_min"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.Prefixes) == 0 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "prefixes is required")
		return
	}
	if len(req.Prefixes) > maxIPBlockBatchCreate {
		s.WriteError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("at most %d prefixes per request", maxIPBlockBatchCreate))
		return
	}
	if req.DurationMin < 0 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "duration_min must be >= 0")
		return
	}
	remark := strings.TrimSpace(req.Remark)
	if len([]rune(remark)) > 256 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "remark must not exceed 256 characters")
		return
	}

	ctx := r.Context()
	allNodes, err := s.Store.Reader.IPNodes(ctx)
	if err != nil {
		s.ServerError(w, r, "handleCreateIPBlocks", err)
		return
	}
	validNodeSet := make(map[int64]struct{}, len(allNodes))
	for _, n := range allNodes {
		validNodeSet[n.ID] = struct{}{}
	}
	targetAllNodes := len(req.NodeIDs) == 0
	var cleanNodeIDs []int64
	if !targetAllNodes {
		seen := make(map[int64]struct{}, len(req.NodeIDs))
		for _, nid := range req.NodeIDs {
			if _, ok := validNodeSet[nid]; !ok {
				s.WriteError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("node %d does not exist", nid))
				return
			}
			if _, dup := seen[nid]; !dup {
				seen[nid] = struct{}{}
				cleanNodeIDs = append(cleanNodeIDs, nid)
			}
		}
	}

	settings := s.Store.LoadIPBlockSettings(ctx)
	protected := s.IPBlock.BuildProtectedPrefixes(ctx, settings, allNodes)

	var expiresAt int64
	if req.DurationMin < 0 || req.DurationMin > 525600 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "duration_min must be between 0 and 525600")
		return
	}
	if req.DurationMin > 0 {
		expiresAt = s.Now() + req.DurationMin*60
	}

	items := make([]IPBlock, 0, len(req.Prefixes))
	notifyItems := make([]IPBlock, 0, len(req.Prefixes)*2)
	errItems := make([]ipBlockErrorItem, 0)
	seenNorm := make(map[string]struct{}, len(req.Prefixes))

	for _, raw := range req.Prefixes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		pfx, norm, nerr := NormalizeIPBlockPrefix(trimmed)
		if nerr != nil {
			errItems = append(errItems, ipBlockErrorItem{
				Prefix:  trimmed,
				Code:    "invalid_prefix",
				Message: nerr.Error(),
			})
			continue
		}
		if _, dup := seenNorm[norm]; dup {
			continue
		}
		seenNorm[norm] = struct{}{}

		if label, isProt := FindProtectedConflict(pfx, protected); isProt {
			errItems = append(errItems, ipBlockErrorItem{
				Prefix:  trimmed,
				Code:    "protected_ip",
				Message: fmt.Sprintf("命中保护地址：%s", label),
			})
			continue
		}

		prev, prevErr := s.Store.GetIPBlockByPrefix(ctx, norm)
		saved, _, _, uerr := s.Store.UpsertIPBlock(ctx, IPBlock{
			Prefix:    norm,
			Remark:    remark,
			Source:    IPBlockSourceManual,
			Reason:    "",
			AllNodes:  targetAllNodes,
			NodeIDs:   cleanNodeIDs,
			Enabled:   true,
			ExpiresAt: expiresAt,
			CreatedBy: admin,
		}, false)
		if uerr != nil {
			s.Log.Error("upsert ip block failed", "prefix", norm, "err", uerr)
			errItems = append(errItems, ipBlockErrorItem{
				Prefix:  trimmed,
				Code:    "internal_error",
				Message: "failed to save prefix",
			})
			continue
		}
		if prevErr == nil {
			notifyItems = append(notifyItems, prev)
		}
		notifyItems = append(notifyItems, saved)
		items = append(items, saved)
	}

	if len(items) == 0 {
		if len(errItems) == 0 {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "no valid prefixes provided")
			return
		}
		allProtected := true
		for _, e := range errItems {
			if e.Code != "protected_ip" {
				allProtected = false
				break
			}
		}
		status := http.StatusBadRequest
		errCode := "bad_request"
		if allProtected {
			status = http.StatusConflict
			errCode = "protected_ip"
		}
		s.WriteJSON(w, status, map[string]any{
			"error": map[string]string{
				"code":    errCode,
				"message": errItems[0].Message,
			},
			"items":  items,
			"errors": errItems,
		})
		return
	}

	s.NotifyIPBlockAffected(notifyItems...)

	prefixesLog := make([]string, 0, len(items))
	for _, it := range items {
		prefixesLog = append(prefixesLog, it.Prefix)
	}
	target := prefixesLog[0]
	if len(prefixesLog) > 1 {
		target = fmt.Sprintf("%s 等 %d 项", prefixesLog[0], len(prefixesLog))
	}
	s.Audit(ctx, admin, "ip_block.create", target, map[string]any{
		"count":        len(items),
		"prefixes":     prefixesLog,
		"all_nodes":    targetAllNodes,
		"node_ids":     cleanNodeIDs,
		"duration_min": req.DurationMin,
		"error_count":  len(errItems),
	}, s.ClientIP(r))

	s.WriteJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"errors": errItems,
	})
}

func (s *HTTP) handlePatchIPBlock(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid ip block id")
		return
	}
	var req struct {
		Remark    *string  `json:"remark"`
		NodeIDs   *[]int64 `json:"node_ids"`
		ExpiresAt *int64   `json:"expires_at"`
		Enabled   *bool    `json:"enabled"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Remark != nil {
		trimmed := strings.TrimSpace(*req.Remark)
		if len([]rune(trimmed)) > 256 {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "remark must not exceed 256 characters")
			return
		}
		req.Remark = &trimmed
	}
	if req.ExpiresAt != nil && *req.ExpiresAt < 0 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "expires_at must be >= 0")
		return
	}

	ctx := r.Context()
	existing, err := s.Store.GetIPBlock(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		s.WriteError(w, http.StatusNotFound, "not_found", "ip block not found")
		return
	}
	if err != nil {
		s.ServerError(w, r, "handlePatchIPBlock", err)
		return
	}

	allNodes, nerr := s.Store.Reader.IPNodes(ctx)
	if nerr != nil {
		s.ServerError(w, r, "handlePatchIPBlock", nerr)
		return
	}

	// 编辑或启用条目时检查保护地址（允许禁用已冲突的旧条目）
	effectiveEnabled := existing.Enabled
	if req.Enabled != nil {
		effectiveEnabled = *req.Enabled
	}
	if effectiveEnabled {
		if pfx, _, perr := NormalizeIPBlockPrefix(existing.Prefix); perr == nil {
			settings := s.Store.LoadIPBlockSettings(ctx)
			protected := s.IPBlock.BuildProtectedPrefixes(ctx, settings, allNodes)
			if label, isProt := FindProtectedConflict(pfx, protected); isProt {
				s.WriteError(w, http.StatusConflict, "protected_ip", fmt.Sprintf("命中保护地址：%s", label))
				return
			}
		}
	}

	if effectiveEnabled && !existing.AllNodes && len(existing.NodeIDs) == 0 && req.NodeIDs == nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "该屏蔽条目原有生效服务器已全部删除，请重新选择生效服务器范围")
		return
	}

	if req.NodeIDs != nil && len(*req.NodeIDs) > 0 {
		validNodeSet := make(map[int64]struct{}, len(allNodes))
		for _, n := range allNodes {
			validNodeSet[n.ID] = struct{}{}
		}
		for _, nid := range *req.NodeIDs {
			if _, ok := validNodeSet[nid]; !ok {
				s.WriteError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("node %d does not exist", nid))
				return
			}
		}
	}

	before, after, err := s.Store.UpdateIPBlock(ctx, id, IPBlockPatch{
		Remark:    req.Remark,
		NodeIDs:   req.NodeIDs,
		ExpiresAt: req.ExpiresAt,
		Enabled:   req.Enabled,
	})
	if errors.Is(err, db.ErrNotFound) {
		s.WriteError(w, http.StatusNotFound, "not_found", "ip block not found")
		return
	}
	if err != nil {
		s.ServerError(w, r, "handlePatchIPBlock", err)
		return
	}

	s.NotifyIPBlockAffected(before, after)

	admin, _, _ := s.Session(ctx)
	s.Audit(ctx, admin, "ip_block.update", after.Prefix, map[string]any{
		"id":         after.ID,
		"enabled":    after.Enabled,
		"all_nodes":  after.AllNodes,
		"node_ids":   after.NodeIDs,
		"expires_at": after.ExpiresAt,
	}, s.ClientIP(r))

	s.WriteJSON(w, http.StatusOK, after)
}

func (s *HTTP) handleDeleteIPBlock(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid ip block id")
		return
	}
	ctx := r.Context()
	deleted, err := s.Store.DeleteIPBlock(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		s.WriteError(w, http.StatusNotFound, "not_found", "ip block not found")
		return
	}
	if err != nil {
		s.ServerError(w, r, "handleDeleteIPBlock", err)
		return
	}

	s.NotifyIPBlockAffected(deleted)

	admin, _, _ := s.Session(ctx)
	s.Audit(ctx, admin, "ip_block.delete", deleted.Prefix, map[string]any{
		"id": deleted.ID,
	}, s.ClientIP(r))

	w.WriteHeader(http.StatusNoContent)
}

func (s *HTTP) handleBatchDeleteIPBlocks(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.IDs) == 0 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "ids is required")
		return
	}
	if len(req.IDs) > 1000 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "at most 1000 ids per request")
		return
	}

	ctx := r.Context()
	deleted, err := s.Store.BatchDeleteIPBlocks(ctx, req.IDs)
	if err != nil {
		s.ServerError(w, r, "handleBatchDeleteIPBlocks", err)
		return
	}

	if len(deleted) > 0 {
		s.NotifyIPBlockAffected(deleted...)
		admin, _, _ := s.Session(ctx)
		s.Audit(ctx, admin, "ip_block.delete", fmt.Sprintf("批量删除 %d 项", len(deleted)), map[string]any{
			"count": len(deleted),
			"ids":   req.IDs,
		}, s.ClientIP(r))
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *HTTP) handleGetIPBlockSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg := s.Store.LoadIPBlockSettings(ctx)
	s.WriteJSON(w, http.StatusOK, cfg)
}

func (s *HTTP) handlePutIPBlockSettings(w http.ResponseWriter, r *http.Request) {
	var req IPBlockSettings
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	ctx := r.Context()
	// FA-B-L17：先显式校验参数（400），再落库（存储错误走 500）。
	if _, err := ValidateIPBlockSettings(req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	saved, err := s.Store.SaveIPBlockSettings(ctx, req)
	if err != nil {
		s.ServerError(w, r, "handlePutIPBlockSettings", err)
		return
	}
	if s.IPBlock != nil {
		s.IPBlock.SchedulePushAll()
	}

	admin, _, _ := s.Session(ctx)
	s.Audit(ctx, admin, "ip_block.settings", "global", map[string]any{
		"auto_mode":      saved.AutoMode,
		"fail_threshold": saved.FailThreshold,
		"scan_ports":     saved.ScanPorts,
		"window_min":     saved.WindowMin,
		"ban_min":        saved.BanMin,
		"auto_scope":     saved.AutoScope,
		"known_ip_days":  saved.KnownIPDays,
		"ipv6_prefix":    saved.IPv6Prefix,
		"whitelist_cnt":  len(saved.Whitelist),
	}, s.ClientIP(r))

	s.WriteJSON(w, http.StatusOK, saved)
}

func (s *HTTP) handleListIPBlockCandidates(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := 1
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > s.MaxQueryPage {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "page must be between 1 and 500")
			return
		}
		page = v
	}
	pageSize := 20
	if raw := strings.TrimSpace(q.Get("page_size")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			pageSize = v
		}
	}
	if pageSize > 200 {
		pageSize = 200
	}

	items, total, err := s.Store.ListIPBlockCandidates(r.Context(), page, pageSize)
	if err != nil {
		s.ServerError(w, r, "handleListIPBlockCandidates", err)
		return
	}
	sources, err := s.SourceIndex(r.Context(), nil)
	if err != nil {
		s.ServerError(w, r, "candidate sources", err)
		return
	}
	protected := sources.protected()
	type candidate struct {
		IPBlockCandidate
		Protected bool `json:"protected,omitempty"`
	}
	out := make([]candidate, 0, len(items))
	for _, item := range items {
		pfx, _, e := NormalizeIPBlockPrefix(item.Prefix)
		_, hit := FindProtectedConflict(pfx, protected)
		out = append(out, candidate{item, e == nil && hit})
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"items":     out,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *HTTP) handleDeleteIPBlockCandidate(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid candidate id")
		return
	}
	ctx := r.Context()
	prefix, err := s.Store.DeleteIPBlockCandidate(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		s.WriteError(w, http.StatusNotFound, "not_found", "candidate not found")
		return
	}
	if err != nil {
		s.ServerError(w, r, "handleDeleteIPBlockCandidate", err)
		return
	}

	admin, _, _ := s.Session(ctx)
	s.Audit(ctx, admin, "ip_block.candidate_delete", prefix, map[string]any{
		"id":     id,
		"prefix": prefix,
	}, s.ClientIP(r))

	w.WriteHeader(http.StatusNoContent)
}

func (s *HTTP) handleClearIPBlockCandidates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	n, err := s.Store.ClearIPBlockCandidates(ctx)
	if err != nil {
		s.ServerError(w, r, "handleClearIPBlockCandidates", err)
		return
	}

	admin, _, _ := s.Session(ctx)
	s.Audit(ctx, admin, "ip_block.candidate_clear", "all", map[string]any{
		"deleted": n,
	}, s.ClientIP(r))

	w.WriteHeader(http.StatusNoContent)
}
