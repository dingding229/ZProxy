package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

func (s *Server) registerExtEntryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/inbounds/{id}/ext-entries", s.handleListInboundExtEntries)
	mux.HandleFunc("POST /api/inbounds/{id}/ext-entries", s.handleCreateInboundExtEntry)
	mux.HandleFunc("GET /api/forwards/{id}/ext-entries", s.handleListForwardExtEntries)
	mux.HandleFunc("POST /api/forwards/{id}/ext-entries", s.handleCreateForwardExtEntry)
	mux.HandleFunc("PUT /api/ext-entries/{id}", s.handleUpdateExtEntry)
	mux.HandleFunc("DELETE /api/ext-entries/{id}", s.handleDeleteExtEntry)
}

func (s *Server) syncAfterExtEntryChange(ctx context.Context, affectedNodeIDs []int64) {
	if s.hub != nil {
		s.hub.InvalidateRelaySourceIPCache()
		s.hub.ReconcileOnlineIPPolicies(ctx)
		for _, nid := range affectedNodeIDs {
			s.hub.NotifyConfigChanged(nid)
		}
	}
	if s.ipBlock != nil {
		s.ipBlock.SchedulePushAll()
	}
}

// optionalNullableInt64 用于 PUT 请求区分「字段省略」「显式 null / 0」「指定正整数」。
type optionalNullableInt64 struct {
	Set   bool
	Value *int64
}

func (o *optionalNullableInt64) UnmarshalJSON(data []byte) error {
	o.Set = true
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "null" {
		o.Value = nil
		return nil
	}
	var v int64
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	if v <= 0 {
		o.Value = nil
		return nil
	}
	o.Value = &v
	return nil
}

func writeExtEntryError(w http.ResponseWriter, r *http.Request, s *Server, op string, err error) {
	switch {
	case errors.Is(err, store.ErrExtEntryUserNotFound):
		msg := strings.TrimPrefix(err.Error(), store.ErrExtEntryUserNotFound.Error()+": ")
		writeError(w, http.StatusNotFound, "user_not_found", msg)
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "外部入口或目标不存在")
	case errors.Is(err, store.ErrExtEntryDuplicate):
		msg := strings.TrimPrefix(err.Error(), store.ErrExtEntryDuplicate.Error()+": ")
		writeError(w, http.StatusConflict, "duplicate_ext_entry", msg)
	case errors.Is(err, store.ErrExtEntrySameAsTarget):
		msg := strings.TrimPrefix(err.Error(), store.ErrExtEntrySameAsTarget.Error()+": ")
		writeError(w, http.StatusBadRequest, "same_as_target", msg)
	case errors.Is(err, store.ErrExtEntryTargetNotRelay):
		msg := strings.TrimPrefix(err.Error(), store.ErrExtEntryTargetNotRelay.Error()+": ")
		writeError(w, http.StatusBadRequest, "target_not_relay", msg)
	case errors.Is(err, store.ErrExtEntryInvalid):
		msg := strings.TrimPrefix(err.Error(), store.ErrExtEntryInvalid.Error()+": ")
		writeError(w, http.StatusBadRequest, "bad_request", msg)
	default:
		s.serverError(w, r, op, err)
	}
}

func (s *Server) handleListInboundExtEntries(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "无效的入站 ID")
		return
	}
	if _, err := s.store.GetInbound(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "入站不存在")
			return
		}
		s.serverError(w, r, "handleListInboundExtEntries", err)
		return
	}
	items, err := s.store.ListExtEntriesByInbound(r.Context(), id)
	if err != nil {
		s.serverError(w, r, "handleListInboundExtEntries", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ext_entries": items})
}

func (s *Server) handleCreateInboundExtEntry(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "无效的入站 ID")
		return
	}
	var req struct {
		Name      string `json:"name"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
		SourceIPs string `json:"source_ips"`
		Enabled   *bool  `json:"enabled"`
		Remark    string `json:"remark"`
		UserID    *int64 `json:"user_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式错误")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	created, err := s.store.CreateExtEntry(r.Context(), store.ExtEntryInput{
		InboundID: &id,
		UserID:    req.UserID,
		Name:      req.Name,
		Host:      req.Host,
		Port:      req.Port,
		SourceIPs: req.SourceIPs,
		Enabled:   enabled,
		Remark:    req.Remark,
	})
	if err != nil {
		writeExtEntryError(w, r, s, "handleCreateInboundExtEntry", err)
		return
	}
	s.syncAfterExtEntryChange(r.Context(), nil)
	s.audit(r.Context(), admin.Username, "ext_entry.create", strconv.FormatInt(created.ID, 10), map[string]any{
		"inbound_id": id,
		"user_id":    created.UserID,
		"name":       created.Name,
		"host":       created.Host,
		"port":       created.Port,
		"enabled":    created.Enabled,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, map[string]any{"ext_entry": created})
}

func (s *Server) handleListForwardExtEntries(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "无效的转发 ID")
		return
	}
	if _, err := s.store.GetForward(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "转发不存在")
			return
		}
		s.serverError(w, r, "handleListForwardExtEntries", err)
		return
	}
	items, err := s.store.ListExtEntriesByForward(r.Context(), id)
	if err != nil {
		s.serverError(w, r, "handleListForwardExtEntries", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ext_entries": items})
}

func (s *Server) handleCreateForwardExtEntry(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "无效的转发 ID")
		return
	}
	var req struct {
		Name      string `json:"name"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
		SourceIPs string `json:"source_ips"`
		Enabled   *bool  `json:"enabled"`
		Remark    string `json:"remark"`
		UserID    *int64 `json:"user_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式错误")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	created, err := s.store.CreateExtEntry(r.Context(), store.ExtEntryInput{
		ForwardID: &id,
		UserID:    req.UserID,
		Name:      req.Name,
		Host:      req.Host,
		Port:      req.Port,
		SourceIPs: req.SourceIPs,
		Enabled:   enabled,
		Remark:    req.Remark,
	})
	if err != nil {
		writeExtEntryError(w, r, s, "handleCreateForwardExtEntry", err)
		return
	}
	s.syncAfterExtEntryChange(r.Context(), nil)
	s.audit(r.Context(), admin.Username, "ext_entry.create", strconv.FormatInt(created.ID, 10), map[string]any{
		"forward_id": id,
		"user_id":    created.UserID,
		"name":       created.Name,
		"host":       created.Host,
		"port":       created.Port,
		"enabled":    created.Enabled,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, map[string]any{"ext_entry": created})
}

func (s *Server) handleUpdateExtEntry(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "无效的外部入口 ID")
		return
	}
	existing, err := s.store.GetExtEntry(r.Context(), id)
	if err != nil {
		writeExtEntryError(w, r, s, "handleUpdateExtEntry", err)
		return
	}
	var req struct {
		Name      *string               `json:"name"`
		Host      *string               `json:"host"`
		Port      *int                  `json:"port"`
		SourceIPs *string               `json:"source_ips"`
		Enabled   *bool                 `json:"enabled"`
		Remark    *string               `json:"remark"`
		UserID    optionalNullableInt64 `json:"user_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "请求体 JSON 格式错误")
		return
	}
	in := store.ExtEntryInput{
		InboundID: existing.InboundID,
		ForwardID: existing.ForwardID,
		UserID:    existing.UserID,
		Name:      existing.Name,
		Host:      existing.Host,
		Port:      existing.Port,
		SourceIPs: existing.SourceIPs,
		Enabled:   existing.Enabled,
		Remark:    existing.Remark,
	}
	if req.Name != nil {
		in.Name = *req.Name
	}
	if req.Host != nil {
		in.Host = *req.Host
	}
	if req.Port != nil {
		in.Port = *req.Port
	}
	if req.SourceIPs != nil {
		in.SourceIPs = *req.SourceIPs
	}
	if req.Enabled != nil {
		in.Enabled = *req.Enabled
	}
	if req.Remark != nil {
		in.Remark = *req.Remark
	}
	if req.UserID.Set {
		in.UserID = req.UserID.Value
	}
	updated, err := s.store.UpdateExtEntry(r.Context(), id, in)
	if err != nil {
		writeExtEntryError(w, r, s, "handleUpdateExtEntry", err)
		return
	}
	s.syncAfterExtEntryChange(r.Context(), nil)
	s.audit(r.Context(), admin.Username, "ext_entry.update", strconv.FormatInt(id, 10), map[string]any{
		"user_id": updated.UserID,
		"name":    updated.Name,
		"host":    updated.Host,
		"port":    updated.Port,
		"enabled": updated.Enabled,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ext_entry": updated})
}

func (s *Server) handleDeleteExtEntry(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "无效的外部入口 ID")
		return
	}
	deleted, affectedNodes, err := s.store.DeleteExtEntry(r.Context(), id)
	if err != nil {
		writeExtEntryError(w, r, s, "handleDeleteExtEntry", err)
		return
	}
	s.syncAfterExtEntryChange(r.Context(), affectedNodes)
	s.audit(r.Context(), admin.Username, "ext_entry.delete", strconv.FormatInt(id, 10), map[string]any{
		"name": deleted.Name,
		"host": deleted.Host,
		"port": deleted.Port,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) restoreExtEntryFromHistory(ctx context.Context, objectID string, raw json.RawMessage) (HistoryRestoreResult, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(objectID), 10, 64)
	if err != nil || id <= 0 {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "无效的外部入口 ID"}
	}
	var snap store.ExtEntrySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: "快照数据格式无效"}
	}
	restored, recreated, err := s.store.RestoreExtEntryFromSnapshot(ctx, id, snap)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrExtEntryUserNotFound):
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusNotFound, Code: "user_not_found", Message: "关联的用户已不存在，无法恢复"}
		case errors.Is(err, store.ErrNotFound):
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusNotFound, Code: "not_found", Message: "关联的入站或转发已不存在，无法恢复"}
		case errors.Is(err, store.ErrExtEntryDuplicate):
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusConflict, Code: "duplicate_ext_entry", Message: strings.TrimPrefix(err.Error(), store.ErrExtEntryDuplicate.Error()+": ")}
		case errors.Is(err, store.ErrExtEntrySameAsTarget):
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "same_as_target", Message: strings.TrimPrefix(err.Error(), store.ErrExtEntrySameAsTarget.Error()+": ")}
		case errors.Is(err, store.ErrExtEntryTargetNotRelay):
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "target_not_relay", Message: strings.TrimPrefix(err.Error(), store.ErrExtEntryTargetNotRelay.Error()+": ")}
		case errors.Is(err, store.ErrExtEntryInvalid):
			return HistoryRestoreResult{}, &HistoryRestoreError{Status: http.StatusBadRequest, Code: "bad_request", Message: strings.TrimPrefix(err.Error(), store.ErrExtEntryInvalid.Error()+": ")}
		default:
			return HistoryRestoreResult{}, err
		}
	}
	s.syncAfterExtEntryChange(ctx, nil)
	return HistoryRestoreResult{
		ObjectID:  strconv.FormatInt(restored.ID, 10),
		Recreated: recreated,
	}, nil
}

func (s *Server) attachInboundExtEntryCounts(ctx context.Context, dtos []inboundDTO) {
	if len(dtos) == 0 {
		return
	}
	counts, err := s.store.CountExtEntriesByInboundIDs(ctx)
	if err != nil || len(counts) == 0 {
		return
	}
	for i := range dtos {
		dtos[i].ExtEntryCount = counts[dtos[i].ID]
	}
}
