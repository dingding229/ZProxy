package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const maxIPBlockBatchCreate = 500

// WithIPBlockNow 注入 IP 屏蔽管理器的时钟（供单元测试使用）。
func WithIPBlockNow(fn func() time.Time) Option {
	return func(s *Server) {
		if fn != nil {
			s.ipBlockNow = fn
		}
	}
}

// WithIPBlockDebounce 注入推送合并延迟（供单元测试缩短等待时间）。
func WithIPBlockDebounce(d time.Duration) Option {
	return func(s *Server) {
		if d > 0 {
			s.ipBlockDebounce = d
		}
	}
}

func (s *Server) registerIPBlockRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/ip-blocks", s.handleListIPBlocks)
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

type unsupportedNodeDTO struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type ipBlockSettingsResp struct {
	store.IPBlockSettings
	UnsupportedNodes []unsupportedNodeDTO `json:"unsupported_nodes"`
}

func (s *Server) listUnsupportedIPBlockNodes(ctx context.Context) []unsupportedNodeDTO {
	out := make([]unsupportedNodeDTO, 0)
	if s.store == nil {
		return out
	}
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return out
	}
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		if !nodeHasCapability(n.CapabilitiesJSON, wire.CapIPBlock) {
			out = append(out, unsupportedNodeDTO{ID: n.ID, Name: n.Name})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) notifyIPBlockAffected(blocks ...store.IPBlock) {
	if s.ipBlock == nil {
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
		s.ipBlock.SchedulePushAll()
	} else if len(nodeIDs) > 0 {
		s.ipBlock.SchedulePushNodes(nodeIDs...)
	}
}

func (s *Server) handleListIPBlocks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := 1
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			page = v
		}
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
	if source != "" && source != store.IPBlockSourceManual && source != store.IPBlockSourceAuto {
		writeError(w, http.StatusBadRequest, "bad_request", "source must be manual or auto")
		return
	}
	status := strings.ToLower(strings.TrimSpace(q.Get("status")))
	if status != "" && status != "active" && status != "expired" && status != "disabled" {
		writeError(w, http.StatusBadRequest, "bad_request", "status must be active, expired, or disabled")
		return
	}

	items, total, err := s.store.ListIPBlocks(r.Context(), store.IPBlockFilter{
		Query:    q.Get("q"),
		Source:   source,
		Status:   status,
		Page:     page,
		PageSize: pageSize,
	})
	if err != nil {
		s.log.Error("list ip blocks failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *Server) handleCreateIPBlocks(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Prefixes    []string `json:"prefixes"`
		Remark      string   `json:"remark"`
		NodeIDs     []int64  `json:"node_ids"`
		DurationMin int64    `json:"duration_min"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.Prefixes) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "prefixes is required")
		return
	}
	if len(req.Prefixes) > maxIPBlockBatchCreate {
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("at most %d prefixes per request", maxIPBlockBatchCreate))
		return
	}
	if req.DurationMin < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "duration_min must be >= 0")
		return
	}
	remark := strings.TrimSpace(req.Remark)
	if len([]rune(remark)) > 256 {
		writeError(w, http.StatusBadRequest, "bad_request", "remark must not exceed 256 characters")
		return
	}

	ctx := r.Context()
	allNodes, err := s.store.ListNodes(ctx)
	if err != nil {
		s.log.Error("list nodes for ip_block create failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
				writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("node %d does not exist", nid))
				return
			}
			if _, dup := seen[nid]; !dup {
				seen[nid] = struct{}{}
				cleanNodeIDs = append(cleanNodeIDs, nid)
			}
		}
	}

	settings := s.store.LoadIPBlockSettings(ctx)
	protected := s.ipBlock.buildProtectedPrefixes(ctx, settings, allNodes)

	var expiresAt int64
	if req.DurationMin > 0 {
		expiresAt = store.Now() + req.DurationMin*60
	}

	items := make([]store.IPBlock, 0, len(req.Prefixes))
	notifyItems := make([]store.IPBlock, 0, len(req.Prefixes)*2)
	errItems := make([]ipBlockErrorItem, 0)
	seenNorm := make(map[string]struct{}, len(req.Prefixes))

	for _, raw := range req.Prefixes {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		pfx, norm, nerr := store.NormalizeIPBlockPrefix(trimmed)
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

		if label, isProt := findProtectedConflict(pfx, protected); isProt {
			errItems = append(errItems, ipBlockErrorItem{
				Prefix:  trimmed,
				Code:    "protected_ip",
				Message: fmt.Sprintf("命中保护地址：%s", label),
			})
			continue
		}

		prev, prevErr := s.store.GetIPBlockByPrefix(ctx, norm)
		saved, _, _, uerr := s.store.UpsertIPBlock(ctx, store.IPBlock{
			Prefix:    norm,
			Remark:    remark,
			Source:    store.IPBlockSourceManual,
			Reason:    "",
			AllNodes:  targetAllNodes,
			NodeIDs:   cleanNodeIDs,
			Enabled:   true,
			ExpiresAt: expiresAt,
			CreatedBy: admin.Username,
		}, false)
		if uerr != nil {
			s.log.Error("upsert ip block failed", "prefix", norm, "err", uerr)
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
			writeError(w, http.StatusBadRequest, "bad_request", "no valid prefixes provided")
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
		writeJSON(w, status, map[string]any{
			"error": map[string]string{
				"code":    errCode,
				"message": errItems[0].Message,
			},
			"items":  items,
			"errors": errItems,
		})
		return
	}

	s.notifyIPBlockAffected(notifyItems...)

	prefixesLog := make([]string, 0, len(items))
	for _, it := range items {
		prefixesLog = append(prefixesLog, it.Prefix)
	}
	target := prefixesLog[0]
	if len(prefixesLog) > 1 {
		target = fmt.Sprintf("%s 等 %d 项", prefixesLog[0], len(prefixesLog))
	}
	s.audit(ctx, admin.Username, "ip_block.create", target, map[string]any{
		"count":        len(items),
		"prefixes":     prefixesLog,
		"all_nodes":    targetAllNodes,
		"node_ids":     cleanNodeIDs,
		"duration_min": req.DurationMin,
		"error_count":  len(errItems),
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"errors": errItems,
	})
}

func (s *Server) handlePatchIPBlock(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid ip block id")
		return
	}
	var req struct {
		Remark    *string  `json:"remark"`
		NodeIDs   *[]int64 `json:"node_ids"`
		ExpiresAt *int64   `json:"expires_at"`
		Enabled   *bool    `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Remark != nil {
		trimmed := strings.TrimSpace(*req.Remark)
		if len([]rune(trimmed)) > 256 {
			writeError(w, http.StatusBadRequest, "bad_request", "remark must not exceed 256 characters")
			return
		}
		req.Remark = &trimmed
	}
	if req.ExpiresAt != nil && *req.ExpiresAt < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "expires_at must be >= 0")
		return
	}

	ctx := r.Context()
	existing, err := s.store.GetIPBlock(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "ip block not found")
		return
	}
	if err != nil {
		s.log.Error("get ip block for patch failed", "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	allNodes, nerr := s.store.ListNodes(ctx)
	if nerr != nil {
		s.log.Error("list nodes for ip_block patch failed", "err", nerr)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	// 编辑或启用条目时检查保护地址（允许禁用已冲突的旧条目）
	effectiveEnabled := existing.Enabled
	if req.Enabled != nil {
		effectiveEnabled = *req.Enabled
	}
	if effectiveEnabled {
		if pfx, _, perr := store.NormalizeIPBlockPrefix(existing.Prefix); perr == nil {
			settings := s.store.LoadIPBlockSettings(ctx)
			protected := s.ipBlock.buildProtectedPrefixes(ctx, settings, allNodes)
			if label, isProt := findProtectedConflict(pfx, protected); isProt {
				writeError(w, http.StatusConflict, "protected_ip", fmt.Sprintf("命中保护地址：%s", label))
				return
			}
		}
	}

	if effectiveEnabled && !existing.AllNodes && len(existing.NodeIDs) == 0 && req.NodeIDs == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "该屏蔽条目原有生效节点已全部删除，请重新选择生效节点范围")
		return
	}

	if req.NodeIDs != nil && len(*req.NodeIDs) > 0 {
		validNodeSet := make(map[int64]struct{}, len(allNodes))
		for _, n := range allNodes {
			validNodeSet[n.ID] = struct{}{}
		}
		for _, nid := range *req.NodeIDs {
			if _, ok := validNodeSet[nid]; !ok {
				writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("node %d does not exist", nid))
				return
			}
		}
	}

	before, after, err := s.store.UpdateIPBlock(ctx, id, store.IPBlockPatch{
		Remark:    req.Remark,
		NodeIDs:   req.NodeIDs,
		ExpiresAt: req.ExpiresAt,
		Enabled:   req.Enabled,
	})
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "ip block not found")
		return
	}
	if err != nil {
		s.log.Error("update ip block failed", "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.notifyIPBlockAffected(before, after)

	admin, _, _ := auth.SessionFromContext(ctx)
	s.audit(ctx, admin.Username, "ip_block.update", after.Prefix, map[string]any{
		"id":         after.ID,
		"enabled":    after.Enabled,
		"all_nodes":  after.AllNodes,
		"node_ids":   after.NodeIDs,
		"expires_at": after.ExpiresAt,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, after)
}

func (s *Server) handleDeleteIPBlock(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid ip block id")
		return
	}
	ctx := r.Context()
	deleted, err := s.store.DeleteIPBlock(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "ip block not found")
		return
	}
	if err != nil {
		s.log.Error("delete ip block failed", "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.notifyIPBlockAffected(deleted)

	admin, _, _ := auth.SessionFromContext(ctx)
	s.audit(ctx, admin.Username, "ip_block.delete", deleted.Prefix, map[string]any{
		"id": deleted.ID,
	}, clientIPString(r))

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleBatchDeleteIPBlocks(w http.ResponseWriter, r *http.Request) {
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
	if len(req.IDs) > 1000 {
		writeError(w, http.StatusBadRequest, "bad_request", "at most 1000 ids per request")
		return
	}

	ctx := r.Context()
	deleted, err := s.store.BatchDeleteIPBlocks(ctx, req.IDs)
	if err != nil {
		s.log.Error("batch delete ip blocks failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	if len(deleted) > 0 {
		s.notifyIPBlockAffected(deleted...)
		admin, _, _ := auth.SessionFromContext(ctx)
		s.audit(ctx, admin.Username, "ip_block.delete", fmt.Sprintf("批量删除 %d 项", len(deleted)), map[string]any{
			"count": len(deleted),
			"ids":   req.IDs,
		}, clientIPString(r))
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetIPBlockSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg := s.store.LoadIPBlockSettings(ctx)
	writeJSON(w, http.StatusOK, ipBlockSettingsResp{
		IPBlockSettings:  cfg,
		UnsupportedNodes: s.listUnsupportedIPBlockNodes(ctx),
	})
}

func (s *Server) handlePutIPBlockSettings(w http.ResponseWriter, r *http.Request) {
	var req store.IPBlockSettings
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	ctx := r.Context()
	saved, err := s.store.SaveIPBlockSettings(ctx, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if s.ipBlock != nil {
		s.ipBlock.SchedulePushAll()
	}

	admin, _, _ := auth.SessionFromContext(ctx)
	s.audit(ctx, admin.Username, "ip_block.settings", "global", map[string]any{
		"auto_mode":      saved.AutoMode,
		"fail_threshold": saved.FailThreshold,
		"scan_ports":     saved.ScanPorts,
		"window_min":     saved.WindowMin,
		"ban_min":        saved.BanMin,
		"auto_scope":     saved.AutoScope,
		"known_ip_days":  saved.KnownIPDays,
		"ipv6_prefix":    saved.IPv6Prefix,
		"whitelist_cnt":  len(saved.Whitelist),
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, ipBlockSettingsResp{
		IPBlockSettings:  saved,
		UnsupportedNodes: s.listUnsupportedIPBlockNodes(ctx),
	})
}

func (s *Server) handleListIPBlockCandidates(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := 1
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			page = v
		}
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

	items, total, err := s.store.ListIPBlockCandidates(r.Context(), page, pageSize)
	if err != nil {
		s.log.Error("list ip block candidates failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
	})
}

func (s *Server) handleDeleteIPBlockCandidate(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid candidate id")
		return
	}
	ctx := r.Context()
	prefix, err := s.store.DeleteIPBlockCandidate(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "candidate not found")
		return
	}
	if err != nil {
		s.log.Error("delete ip block candidate failed", "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	admin, _, _ := auth.SessionFromContext(ctx)
	s.audit(ctx, admin.Username, "ip_block.candidate_delete", prefix, map[string]any{
		"id":     id,
		"prefix": prefix,
	}, clientIPString(r))

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleClearIPBlockCandidates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	n, err := s.store.ClearIPBlockCandidates(ctx)
	if err != nil {
		s.log.Error("clear ip block candidates failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	admin, _, _ := auth.SessionFromContext(ctx)
	s.audit(ctx, admin.Username, "ip_block.candidate_clear", "all", map[string]any{
		"deleted": n,
	}, clientIPString(r))

	w.WriteHeader(http.StatusNoContent)
}

// restoreIPBlockFromHistory 供 V9D 配置变更历史回滚调用。
func (s *Server) restoreIPBlockFromHistory(ctx context.Context, _ string, snapshot json.RawMessage) (HistoryRestoreResult, error) {
	var snap store.IPBlockSnapshot
	if err := json.Unmarshal(snapshot, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_snapshot", Message: "invalid ip_block snapshot"}
	}
	pfx, norm, err := store.NormalizeIPBlockPrefix(snap.Prefix)
	if err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "invalid_prefix", Message: err.Error()}
	}
	allNodes, err := s.store.ListNodes(ctx)
	if err != nil {
		return HistoryRestoreResult{}, err
	}
	settings := s.store.LoadIPBlockSettings(ctx)
	protected := s.ipBlock.buildProtectedPrefixes(ctx, settings, allNodes)
	if label, isProt := findProtectedConflict(pfx, protected); isProt {
		return HistoryRestoreResult{}, &HistoryRestoreError{
			Status:  http.StatusConflict,
			Code:    "protected_ip",
			Message: fmt.Sprintf("命中保护地址：%s", label),
		}
	}

	// 过滤掉已删除的节点，保持显式 all_nodes 语义不变
	validNodeSet := make(map[int64]struct{}, len(allNodes))
	for _, n := range allNodes {
		validNodeSet[n.ID] = struct{}{}
	}
	var validIDs []int64
	if !snap.AllNodes {
		for _, nid := range snap.NodeIDs {
			if _, ok := validNodeSet[nid]; ok {
				validIDs = append(validIDs, nid)
			}
		}
	}
	src := snap.Source
	if src != store.IPBlockSourceAuto {
		src = store.IPBlockSourceManual
	}

	prev, prevErr := s.store.GetIPBlockByPrefix(ctx, norm)
	saved, created, _, err := s.store.UpsertIPBlock(ctx, store.IPBlock{
		Prefix:    norm,
		Remark:    snap.Remark,
		Source:    src,
		Reason:    snap.Reason,
		AllNodes:  snap.AllNodes,
		NodeIDs:   validIDs,
		Enabled:   snap.Enabled,
		ExpiresAt: snap.ExpiresAt,
		CreatedBy: "rollback",
	}, false)
	if err != nil {
		return HistoryRestoreResult{}, err
	}
	if prevErr == nil {
		s.notifyIPBlockAffected(prev, saved)
	} else {
		s.notifyIPBlockAffected(saved)
	}
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(saved.ID, 10),
		Recreated: created,
	}, nil
}
