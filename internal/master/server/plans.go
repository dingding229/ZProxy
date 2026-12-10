package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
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

func (s *Server) handleListUserPlans(w http.ResponseWriter, r *http.Request) {
	uid, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	if _, err := s.store.GetUser(r.Context(), uid); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	list, err := s.store.ListUserPlans(r.Context(), uid, store.Now(), loc)
	if err != nil {
		s.log.Error("list user plans failed", "user_id", uid, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_plans": list})
}

func (s *Server) handleCreateUserPlan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	uid, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	var req struct {
		PlanID       int64  `json:"plan_id"`
		StartsAt     int64  `json:"starts_at"`
		ExpiresAt    *int64 `json:"expires_at"`
		DurationDays *int   `json:"duration_days"`
		Priority     int    `json:"priority"`
		Note         string `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.PlanID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "plan_id is required")
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	created, affectedNodes, err := s.store.CreateUserPlan(r.Context(), store.CreateUserPlanRequest{
		UserID:       uid,
		PlanID:       req.PlanID,
		StartsAt:     req.StartsAt,
		ExpiresAt:    req.ExpiresAt,
		DurationDays: req.DurationDays,
		Priority:     req.Priority,
		Note:         strings.TrimSpace(req.Note),
	}, loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user or plan not found")
			return
		}
		s.log.Error("create user plan failed", "user_id", uid, "plan_id", req.PlanID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if len(affectedNodes) > 0 {
		s.applyChange(r.Context(), affectedNodes...)
	}
	if s.plans != nil {
		s.plans.EvaluateUsers(r.Context(), []int64{uid})
		if refreshed, rerr := s.store.GetUserPlan(r.Context(), created.ID, store.Now(), loc); rerr == nil {
			created = refreshed
		}
	}

	s.audit(r.Context(), admin.Username, "user_plan.create", fmt.Sprintf("user:%d/plan:%s", uid, created.PlanName), map[string]any{
		"user_plan_id": created.ID,
		"user_id":      uid,
		"plan_id":      created.PlanID,
		"expires_at":   created.ExpiresAt,
		"priority":     created.Priority,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleGetUserPlan(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user_plan id")
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	up, err := s.store.GetUserPlan(r.Context(), id, store.Now(), loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user plan not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, up)
}

func (s *Server) handleUpdateUserPlan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user_plan id")
		return
	}
	var req struct {
		QuotaBytes *int64   `json:"quota_bytes"`
		PeriodKind *string  `json:"period_kind"`
		PeriodDays *int     `json:"period_days"`
		ResetDay   *int     `json:"reset_day"`
		CountMode  *string  `json:"count_mode"`
		Multiplier *float64 `json:"multiplier"`
		RateMbps   *float64 `json:"rate_mbps"`
		MaxConns   *int     `json:"max_conns"`
		ExpiresAt  *int64   `json:"expires_at"`
		Priority   *int     `json:"priority"`
		Note       *string  `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.QuotaBytes != nil && *req.QuotaBytes < 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "quota_bytes must be >= 0")
		return
	}
	if req.RateMbps != nil && (*req.RateMbps < 0 || *req.RateMbps > 100000) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid rate_mbps")
		return
	}
	if req.MaxConns != nil && (*req.MaxConns < 0 || *req.MaxConns > 100000) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid max_conns")
		return
	}

	loc := s.store.LoadTimezone(r.Context())
	updated, affectedNodes, err := s.store.UpdateUserPlan(r.Context(), store.UpdateUserPlanRequest{
		ID:         id,
		QuotaBytes: req.QuotaBytes,
		PeriodKind: req.PeriodKind,
		PeriodDays: req.PeriodDays,
		ResetDay:   req.ResetDay,
		CountMode:  req.CountMode,
		Multiplier: req.Multiplier,
		RateMbps:   req.RateMbps,
		MaxConns:   req.MaxConns,
		ExpiresAt:  req.ExpiresAt,
		Priority:   req.Priority,
		Note:       req.Note,
	}, store.Now(), loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user plan not found")
			return
		}
		s.log.Error("update user plan failed", "user_plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if s.plans != nil {
		s.plans.EvaluateUsers(r.Context(), []int64{updated.UserID})
		if refreshed, rerr := s.store.GetUserPlan(r.Context(), id, store.Now(), loc); rerr == nil {
			updated = refreshed
		}
	}
	if len(affectedNodes) > 0 {
		s.applyChange(r.Context(), affectedNodes...)
	}

	s.audit(r.Context(), admin.Username, "user_plan.update", fmt.Sprintf("user:%d/plan:%s", updated.UserID, updated.PlanName), map[string]any{
		"user_plan_id": id,
		"expires_at":   updated.ExpiresAt,
		"priority":     updated.Priority,
		"status":       updated.Status,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteUserPlan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user_plan id")
		return
	}
	deleted, affectedNodes, err := s.store.DeleteUserPlan(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user plan not found")
			return
		}
		s.log.Error("delete user plan failed", "user_plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if len(affectedNodes) > 0 {
		s.applyChange(r.Context(), affectedNodes...)
	}

	s.audit(r.Context(), admin.Username, "user_plan.delete", fmt.Sprintf("user:%d/plan:%s", deleted.UserID, deleted.PlanName), map[string]any{
		"user_plan_id": id,
		"user_id":      deleted.UserID,
		"plan_id":      deleted.PlanID,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRenewUserPlan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user_plan id")
		return
	}
	var req struct {
		Days int `json:"days"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Days < 0 || req.Days > 36500 {
		writeError(w, http.StatusBadRequest, "bad_request", "days must be between 0 and 36500")
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	updated, affectedNodes, err := s.store.RenewUserPlan(r.Context(), id, req.Days, store.Now(), loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user plan not found")
			return
		}
		s.log.Error("renew user plan failed", "user_plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if s.plans != nil {
		s.plans.EvaluateUsers(r.Context(), []int64{updated.UserID})
		if refreshed, rerr := s.store.GetUserPlan(r.Context(), id, store.Now(), loc); rerr == nil {
			updated = refreshed
		}
	}
	if len(affectedNodes) > 0 {
		s.applyChange(r.Context(), affectedNodes...)
	}

	s.audit(r.Context(), admin.Username, "user_plan.renew", fmt.Sprintf("user:%d/plan:%s", updated.UserID, updated.PlanName), map[string]any{
		"user_plan_id": id,
		"days":         req.Days,
		"expires_at":   updated.ExpiresAt,
		"status":       updated.Status,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAddUserPlanTraffic(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user_plan id")
		return
	}
	var req struct {
		Bytes int64 `json:"bytes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Bytes <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "bytes must be > 0")
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	updated, affectedNodes, err := s.store.AddUserPlanTraffic(r.Context(), id, req.Bytes, store.Now(), loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user plan not found")
			return
		}
		s.log.Error("add traffic user plan failed", "user_plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if s.plans != nil {
		s.plans.EvaluateUsers(r.Context(), []int64{updated.UserID})
		if refreshed, rerr := s.store.GetUserPlan(r.Context(), id, store.Now(), loc); rerr == nil {
			updated = refreshed
		}
	}
	if len(affectedNodes) > 0 {
		s.applyChange(r.Context(), affectedNodes...)
	}

	s.audit(r.Context(), admin.Username, "user_plan.add_traffic", fmt.Sprintf("user:%d/plan:%s", updated.UserID, updated.PlanName), map[string]any{
		"user_plan_id": id,
		"added_bytes":  req.Bytes,
		"extra_bytes":  updated.ExtraBytes,
		"status":       updated.Status,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleResetUserPlanUsage(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user_plan id")
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	updated, affectedNodes, err := s.store.ResetUserPlanUsage(r.Context(), id, store.Now(), loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user plan not found")
			return
		}
		s.log.Error("reset usage user plan failed", "user_plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if s.plans != nil {
		s.plans.EvaluateUsers(r.Context(), []int64{updated.UserID})
		if refreshed, rerr := s.store.GetUserPlan(r.Context(), id, store.Now(), loc); rerr == nil {
			updated = refreshed
		}
	}
	if len(affectedNodes) > 0 {
		s.applyChange(r.Context(), affectedNodes...)
	}

	s.audit(r.Context(), admin.Username, "user_plan.reset_usage", fmt.Sprintf("user:%d/plan:%s", updated.UserID, updated.PlanName), map[string]any{
		"user_plan_id": id,
		"status":       updated.Status,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleSetUserPlanDisabled(disabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		admin, _, _ := auth.SessionFromContext(r.Context())
		id, err := parseIDParam(r, "id")
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid user_plan id")
			return
		}
		loc := s.store.LoadTimezone(r.Context())
		updated, oldStatus, affectedNodes, err := s.store.SetUserPlanDisabled(r.Context(), id, disabled, store.Now(), loc)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "user plan not found")
				return
			}
			s.log.Error("set user plan disabled failed", "user_plan_id", id, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if !disabled && s.plans != nil {
			s.plans.EvaluateUsers(r.Context(), []int64{updated.UserID})
			if refreshed, rerr := s.store.GetUserPlan(r.Context(), id, store.Now(), loc); rerr == nil {
				updated = refreshed
			}
		}
		if oldStatus != updated.Status {
			_ = s.store.CreateEvent(r.Context(), store.EventPlanStatusChanged, updated.UserID, updated.ID, 0, map[string]any{
				"plan_id":   updated.PlanID,
				"plan_name": updated.PlanName,
				"from":      oldStatus,
				"to":        updated.Status,
			})
		}
		if len(affectedNodes) > 0 {
			s.applyChange(r.Context(), affectedNodes...)
			if disabled && s.hub != nil {
				for _, nid := range affectedNodes {
					if hasActive, herr := s.store.UserHasActiveInboundOnNode(r.Context(), updated.UserID, nid); herr == nil && !hasActive {
						_ = s.hub.Send(nid, wire.TypeConnKill, wire.ConnKill{UserID: updated.UserID})
					}
				}
			}
		}

		action := "user_plan.enable"
		if disabled {
			action = "user_plan.disable"
		}
		s.audit(r.Context(), admin.Username, action, fmt.Sprintf("user:%d/plan:%s", updated.UserID, updated.PlanName), map[string]any{
			"user_plan_id": id,
			"from":         oldStatus,
			"to":           updated.Status,
		}, clientIPString(r))
		writeJSON(w, http.StatusOK, updated)
	}
}

func (s *Server) handleListUserPlanPeriods(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user_plan id")
		return
	}
	periods, err := s.store.ListUserPlanPeriods(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user plan not found")
			return
		}
		s.log.Error("list user plan periods failed", "user_plan_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"periods": periods})
}

// ---------- 事件 ----------

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f store.EventFilter
	f.Type = strings.TrimSpace(q.Get("type"))
	if raw := q.Get("user_id"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			f.UserID = v
		}
	}
	if raw := q.Get("node_id"); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			f.NodeID = v
		}
	}
	if raw := q.Get("limit"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			f.Limit = v
		}
	}
	if raw := q.Get("offset"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 0 {
			f.Offset = v
		}
	}

	events, total, err := s.store.ListEvents(r.Context(), f)
	if err != nil {
		s.log.Error("list events failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"total":  total,
	})
}

func (s *Server) loadUserPlanSummariesForDetail(ctx context.Context, userID int64) []store.UserPlanSummary {
	loc := s.store.LoadTimezone(ctx)
	ups, err := s.store.ListUserPlans(ctx, userID, store.Now(), loc)
	if err != nil {
		return []store.UserPlanSummary{}
	}
	out := make([]store.UserPlanSummary, 0, len(ups))
	for _, up := range ups {
		out = append(out, store.UserPlanSummary{
			ID:          up.ID,
			PlanID:      up.PlanID,
			PlanName:    up.PlanName,
			UsedBytes:   up.UsedBytes,
			QuotaBytes:  up.QuotaBytes,
			ExtraBytes:  up.ExtraBytes,
			ExpiresAt:   up.ExpiresAt,
			Status:      up.Status,
			Priority:    up.Priority,
			PeriodStart: up.PeriodStart,
			PeriodEnd:   up.PeriodEnd,
		})
	}
	return out
}
