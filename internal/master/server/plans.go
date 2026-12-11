package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

func (s *Server) registerPlanRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/plans", s.handleListPlans)
	mux.HandleFunc("POST /api/plans", s.handleCreatePlan)
	mux.HandleFunc("GET /api/plans/{id}", s.handleGetPlan)
	mux.HandleFunc("PUT /api/plans/{id}", s.handleUpdatePlan)
	mux.HandleFunc("DELETE /api/plans/{id}", s.handleDeletePlan)
	mux.HandleFunc("POST /api/plans/{id}/sync", s.handleSyncPlan)

	mux.HandleFunc("GET /api/users/{id}/plans", s.handleListUserPlans)
	mux.HandleFunc("POST /api/users/{id}/plans", s.handleCreateUserPlan)
	mux.HandleFunc("GET /api/user-plans/{id}", s.handleGetUserPlan)
	mux.HandleFunc("PUT /api/user-plans/{id}", s.handleUpdateUserPlan)
	mux.HandleFunc("DELETE /api/user-plans/{id}", s.handleDeleteUserPlan)
	mux.HandleFunc("POST /api/user-plans/{id}/renew", s.handleRenewUserPlan)
	mux.HandleFunc("POST /api/user-plans/{id}/add-traffic", s.handleAddUserPlanTraffic)
	mux.HandleFunc("POST /api/user-plans/{id}/reset-usage", s.handleResetUserPlanUsage)
	mux.HandleFunc("POST /api/user-plans/{id}/enable", s.handleSetUserPlanDisabled(false))
	mux.HandleFunc("POST /api/user-plans/{id}/disable", s.handleSetUserPlanDisabled(true))
	mux.HandleFunc("GET /api/user-plans/{id}/periods", s.handleListUserPlanPeriods)

	mux.HandleFunc("GET /api/events", s.handleListEvents)
}

func validatePlanFields(name string, quotaBytes int64, periodKind string, periodDays, resetDay int, countMode string, multiplier, rateMbps float64, maxConns, durationDays int) (string, string, string) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return "", "bad_request", "name is required (1-64 chars)"
	}
	if quotaBytes < 0 {
		return "", "bad_request", "quota_bytes must be >= 0"
	}
	if periodKind == "" {
		periodKind = store.PeriodMonthly
	}
	switch periodKind {
	case store.PeriodMonthly:
		if resetDay < 0 || resetDay > 31 {
			return "", "bad_request", "reset_day must be between 0 and 31"
		}
	case store.PeriodDays:
		if periodDays < 1 || periodDays > 3650 {
			return "", "bad_request", "period_days must be between 1 and 3650"
		}
	case store.PeriodNone:
	default:
		return "", "bad_request", fmt.Sprintf("unsupported period_kind %q", periodKind)
	}
	if countMode == "" {
		countMode = store.CountModeBoth
	}
	switch countMode {
	case store.CountModeBoth, store.CountModeDown, store.CountModeUp, store.CountModeMax:
	default:
		return "", "bad_request", fmt.Sprintf("unsupported count_mode %q", countMode)
	}
	if multiplier < 0 || multiplier > 100 {
		return "", "bad_request", "multiplier must be between 0 and 100"
	}
	if rateMbps < 0 || rateMbps > 100000 {
		return "", "bad_request", "rate_mbps must be between 0 and 100000"
	}
	if maxConns < 0 || maxConns > 100000 {
		return "", "bad_request", "max_conns must be between 0 and 100000"
	}
	if durationDays < 0 || durationDays > 36500 {
		return "", "bad_request", "duration_days must be between 0 and 36500"
	}
	return name, "", ""
}

// ---------- 套餐模板 ----------

func (s *Server) handleListPlans(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListPlans(r.Context())
	if err != nil {
		s.log.Error("list plans failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if list == nil {
		list = []store.Plan{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"plans": list})
}

func (s *Server) handleGetPlan(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid plan id")
		return
	}
	p, err := s.store.GetPlan(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "plan not found")
			return
		}
		s.log.Error("get plan failed", "plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleCreatePlan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name           string   `json:"name"`
		QuotaBytes     int64    `json:"quota_bytes"`
		PeriodKind     string   `json:"period_kind"`
		PeriodDays     int      `json:"period_days"`
		ResetDay       int      `json:"reset_day"`
		CountMode      string   `json:"count_mode"`
		Multiplier     *float64 `json:"multiplier"`
		RateMbps       float64  `json:"rate_mbps"`
		MaxConns       int      `json:"max_conns"`
		MaxOnlineIPs   int      `json:"max_online_ips"`
		OnlineIPAction string   `json:"online_ip_action"`
		DurationDays   *int     `json:"duration_days"`
		Sort           int      `json:"sort"`
		Note           string   `json:"note"`
		InboundIDs     []int64  `json:"inbound_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.PeriodKind == "" {
		req.PeriodKind = store.PeriodMonthly
	}
	if req.PeriodKind == store.PeriodDays && req.PeriodDays == 0 {
		req.PeriodDays = 30
	}
	if req.CountMode == "" {
		req.CountMode = store.CountModeBoth
	}
	mult := 1.0
	if req.Multiplier != nil {
		mult = *req.Multiplier
	}
	if mult == 0 {
		mult = 1.0
	}
	durDays := 30
	if req.DurationDays != nil {
		durDays = *req.DurationDays
	}

	name, code, msg := validatePlanFields(req.Name, req.QuotaBytes, req.PeriodKind, req.PeriodDays, req.ResetDay, req.CountMode, mult, req.RateMbps, req.MaxConns, durDays)
	if code != "" {
		writeError(w, http.StatusBadRequest, code, msg)
		return
	}

	if req.MaxOnlineIPs < 0 || req.MaxOnlineIPs > 1000 {
		writeError(w, http.StatusBadRequest, "bad_request", "max_online_ips must be between 0 and 1000")
		return
	}
	planIPAction, ok := validateOnlineIPAction(req.OnlineIPAction, true)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "online_ip_action must be alert or reject")
		return
	}
	if planIPAction == "" {
		planIPAction = "alert"
	}

	created, err := s.store.CreatePlan(r.Context(), store.Plan{
		Name:           name,
		QuotaBytes:     req.QuotaBytes,
		PeriodKind:     req.PeriodKind,
		PeriodDays:     req.PeriodDays,
		ResetDay:       req.ResetDay,
		CountMode:      req.CountMode,
		Multiplier:     mult,
		RateMbps:       req.RateMbps,
		MaxConns:       req.MaxConns,
		MaxOnlineIPs:   req.MaxOnlineIPs,
		OnlineIPAction: planIPAction,
		DurationDays:   durDays,
		Sort:           req.Sort,
		Note:           strings.TrimSpace(req.Note),
		InboundIDs:     req.InboundIDs,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "plan name already exists")
			return
		}
		s.log.Error("create plan failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.audit(r.Context(), admin.Username, "plan.create", created.Name, map[string]any{
		"plan_id":     created.ID,
		"quota_bytes": created.QuotaBytes,
		"period_kind": created.PeriodKind,
		"inbound_ids": created.InboundIDs,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdatePlan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid plan id")
		return
	}
	existing, err := s.store.GetPlan(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "plan not found")
			return
		}
		s.log.Error("get plan for update failed", "plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Name           *string  `json:"name"`
		QuotaBytes     *int64   `json:"quota_bytes"`
		PeriodKind     *string  `json:"period_kind"`
		PeriodDays     *int     `json:"period_days"`
		ResetDay       *int     `json:"reset_day"`
		CountMode      *string  `json:"count_mode"`
		Multiplier     *float64 `json:"multiplier"`
		RateMbps       *float64 `json:"rate_mbps"`
		MaxConns       *int     `json:"max_conns"`
		MaxOnlineIPs   *int     `json:"max_online_ips"`
		OnlineIPAction *string  `json:"online_ip_action"`
		DurationDays   *int     `json:"duration_days"`
		Sort           *int     `json:"sort"`
		Note           *string  `json:"note"`
		InboundIDs     *[]int64 `json:"inbound_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	if req.Name != nil {
		existing.Name = *req.Name
	}
	if req.QuotaBytes != nil {
		existing.QuotaBytes = *req.QuotaBytes
	}
	if req.PeriodKind != nil {
		existing.PeriodKind = *req.PeriodKind
	}
	if req.PeriodDays != nil {
		existing.PeriodDays = *req.PeriodDays
	}
	if req.ResetDay != nil {
		existing.ResetDay = *req.ResetDay
	}
	if req.CountMode != nil {
		existing.CountMode = *req.CountMode
	}
	if req.Multiplier != nil {
		existing.Multiplier = *req.Multiplier
		if existing.Multiplier == 0 {
			existing.Multiplier = 1.0
		}
	}
	if req.RateMbps != nil {
		existing.RateMbps = *req.RateMbps
	}
	if req.MaxConns != nil {
		existing.MaxConns = *req.MaxConns
	}
	if req.MaxOnlineIPs != nil {
		if *req.MaxOnlineIPs < 0 || *req.MaxOnlineIPs > 1000 {
			writeError(w, http.StatusBadRequest, "bad_request", "max_online_ips must be between 0 and 1000")
			return
		}
		existing.MaxOnlineIPs = *req.MaxOnlineIPs
	}
	if req.OnlineIPAction != nil {
		a, ok := validateOnlineIPAction(*req.OnlineIPAction, false)
		if !ok {
			writeError(w, http.StatusBadRequest, "bad_request", "online_ip_action must be alert or reject")
			return
		}
		existing.OnlineIPAction = a
	}
	if req.DurationDays != nil {
		existing.DurationDays = *req.DurationDays
	}
	if req.Sort != nil {
		existing.Sort = *req.Sort
	}
	if req.Note != nil {
		existing.Note = strings.TrimSpace(*req.Note)
	}
	if req.InboundIDs != nil {
		existing.InboundIDs = *req.InboundIDs
	}

	name, code, msg := validatePlanFields(existing.Name, existing.QuotaBytes, existing.PeriodKind, existing.PeriodDays, existing.ResetDay, existing.CountMode, existing.Multiplier, existing.RateMbps, existing.MaxConns, existing.DurationDays)
	if code != "" {
		writeError(w, http.StatusBadRequest, code, msg)
		return
	}
	existing.Name = name

	updated, affectedNodes, err := s.store.UpdatePlan(r.Context(), existing)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "plan name already exists")
			return
		}
		s.log.Error("update plan failed", "plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if len(affectedNodes) > 0 {
		s.applyChange(r.Context(), affectedNodes...)
	}
	s.schedulePlanAccessRulesPush()

	s.audit(r.Context(), admin.Username, "plan.update", updated.Name, map[string]any{
		"plan_id":        updated.ID,
		"inbound_ids":    updated.InboundIDs,
		"affected_nodes": affectedNodes,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeletePlan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid plan id")
		return
	}
	existing, err := s.store.GetPlan(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "plan not found")
			return
		}
		s.log.Error("get plan for delete failed", "plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var migrateTo int64
	if raw := r.URL.Query().Get("migrate_to"); raw != "" {
		v, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid migrate_to plan id")
			return
		}
		migrateTo = v
	}

	affectedNodes, err := s.store.DeletePlan(r.Context(), id, migrateTo)
	if err != nil {
		if errors.Is(err, store.ErrPlanInUse) {
			writeError(w, http.StatusConflict, "plan_in_use", "plan is still assigned to users; detach them or pass ?migrate_to=<plan_id>")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", err.Error())
			return
		}
		s.log.Error("delete plan failed", "plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if len(affectedNodes) > 0 {
		s.applyChange(r.Context(), affectedNodes...)
	}
	s.schedulePlanAccessRulesPush()

	s.audit(r.Context(), admin.Username, "plan.delete", existing.Name, map[string]any{
		"plan_id":    id,
		"migrate_to": migrateTo,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSyncPlan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid plan id")
		return
	}
	p, err := s.store.GetPlan(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "plan not found")
			return
		}
		s.log.Error("get plan for sync failed", "plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	syncedCount, userIDs, affectedNodes, err := s.store.SyncPlanToUserPlans(r.Context(), id)
	if err != nil {
		s.log.Error("sync plan failed", "plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if s.plans != nil && len(userIDs) > 0 {
		s.plans.EvaluateUsers(r.Context(), userIDs)
	}
	if len(affectedNodes) > 0 {
		s.applyChange(r.Context(), affectedNodes...)
	}
	s.schedulePlanAccessRulesPush()

	s.audit(r.Context(), admin.Username, "plan.sync", p.Name, map[string]any{
		"plan_id":        id,
		"synced_count":   syncedCount,
		"affected_nodes": affectedNodes,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"synced_count": syncedCount,
	})
}

// ---------- 用户套餐 ----------
