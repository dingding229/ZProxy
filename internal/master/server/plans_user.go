package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func (s *Server) applyPlanMutation(ctx context.Context, userIDs []int64, affectedNodes []int64) {
	if len(userIDs) > 0 && s.plans != nil {
		s.plans.EvaluateUsers(ctx, userIDs)
	}
	if len(affectedNodes) > 0 {
		s.notifyBumpedNodes(ctx, affectedNodes...)
	}
}

func (s *Server) auditUserPlanAction(ctx context.Context, actor, action string, userID int64, planName string, details map[string]any, ip string) {
	s.audit(ctx, actor, action, fmt.Sprintf("user:%d/plan:%s", userID, planName), details, ip)
}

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
		s.serverError(w, r, "handleListUserPlans", err)
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	list, err := s.store.ListUserPlans(r.Context(), uid, store.Now(), loc)
	if err != nil {
		s.serverError(w, r, "handleListUserPlans", err)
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
	if req.ExpiresAt != nil && *req.ExpiresAt != 0 && *req.ExpiresAt <= store.Now() {
		writeError(w, http.StatusBadRequest, "bad_request", "到期时间须晚于当前时间，永久请填 0")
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
		if errors.Is(err, store.ErrPortRangeExhausted) {
			writeError(w, http.StatusConflict, "port_range_exhausted", "port range exhausted: not enough free ports for users")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user or plan not found")
			return
		}
		if errors.Is(err, store.ErrInvalidStartsAt) {
			writeError(w, http.StatusBadRequest, "bad_request", "starts_at cannot be in the future; scheduled activation is not supported")
			return
		}
		if errors.Is(err, store.ErrInvalidUserPlan) || errors.Is(err, store.ErrLimitExceeded) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.serverError(w, r, "handleCreateUserPlan", err)
		return
	}
	if len(affectedNodes) > 0 {
		s.notifyBumpedNodes(r.Context(), affectedNodes...)
	}
	s.schedulePlanAccessRulesPush()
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
		s.serverError(w, r, "handleGetUserPlan", err)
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
		if errors.Is(err, store.ErrInvalidUserPlan) || errors.Is(err, store.ErrLimitExceeded) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.serverError(w, r, "handleUpdateUserPlan", err)
		return
	}
	if s.plans != nil {
		s.plans.EvaluateUsers(r.Context(), []int64{updated.UserID})
		if refreshed, rerr := s.store.GetUserPlan(r.Context(), id, store.Now(), loc); rerr == nil {
			updated = refreshed
		}
	}
	if len(affectedNodes) > 0 {
		s.notifyBumpedNodes(r.Context(), affectedNodes...)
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
		s.serverError(w, r, "handleDeleteUserPlan", err)
		return
	}
	if len(affectedNodes) > 0 {
		s.notifyBumpedNodes(r.Context(), affectedNodes...)
		// FA-B-M08：删除用户套餐后，对失去有效入站的节点断开活跃长连接（与停用套餐保持一致）。
		if s.hub != nil {
			for _, nid := range affectedNodes {
				if hasActive, herr := s.store.UserHasActiveInboundOnNode(r.Context(), deleted.UserID, nid); herr == nil && !hasActive {
					_ = s.hub.Send(nid, wire.TypeConnKill, wire.ConnKill{UserID: deleted.UserID})
				}
			}
		}
	}
	s.schedulePlanAccessRulesPush()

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
		Days      *int   `json:"days"`
		ExpiresAt *int64 `json:"expires_at"`
	}
	if err := decodeOptionalJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Days != nil && req.ExpiresAt != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "days 与 expires_at 不能同时提交")
		return
	}
	days := 0
	if req.Days != nil {
		days = *req.Days
	}
	if days < 0 || days > 36500 {
		writeError(w, http.StatusBadRequest, "bad_request", "days must be between 0 and 36500")
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	updated, affectedNodes, err := s.store.RenewUserPlanWithExpiry(r.Context(), id, days, req.ExpiresAt, store.Now(), loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user plan not found")
			return
		}
		if errors.Is(err, store.ErrInvalidUserPlan) {
			writeError(w, http.StatusBadRequest, "bad_request", "到期时间须晚于当前时间，永久请填 0")
			return
		}
		if errors.Is(err, store.ErrLimitExceeded) {
			writeError(w, http.StatusBadRequest, "bad_request", "renewal exceeds maximum expiry date (2100-12-31)")
			return
		}
		s.serverError(w, r, "handleRenewUserPlan", err)
		return
	}
	s.applyPlanMutation(r.Context(), []int64{updated.UserID}, affectedNodes)
	if s.plans != nil {
		if refreshed, rerr := s.store.GetUserPlan(r.Context(), id, store.Now(), loc); rerr == nil {
			updated = refreshed
		}
	}
	s.schedulePlanAccessRulesPush()

	s.auditUserPlanAction(r.Context(), admin.Username, "user_plan.renew", updated.UserID, updated.PlanName, map[string]any{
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
	if req.Bytes <= 0 || req.Bytes > maxTrafficBytes {
		writeError(w, http.StatusBadRequest, "bad_request", "bytes must be between 1 and 1 EiB")
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	updated, affectedNodes, err := s.store.AddUserPlanTraffic(r.Context(), id, req.Bytes, store.Now(), loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user plan not found")
			return
		}
		if errors.Is(err, store.ErrLimitExceeded) {
			writeError(w, http.StatusBadRequest, "bad_request", "total extra traffic exceeds maximum allowed (1 EiB)")
			return
		}
		s.serverError(w, r, "handleAddUserPlanTraffic", err)
		return
	}
	s.applyPlanMutation(r.Context(), []int64{updated.UserID}, affectedNodes)
	if s.plans != nil {
		if refreshed, rerr := s.store.GetUserPlan(r.Context(), id, store.Now(), loc); rerr == nil {
			updated = refreshed
		}
	}

	s.auditUserPlanAction(r.Context(), admin.Username, "user_plan.add_traffic", updated.UserID, updated.PlanName, map[string]any{
		"user_plan_id": id,
		"added_bytes":  req.Bytes,
		"extra_bytes":  updated.ExtraBytes,
		"status":       updated.Status,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

// handleResetUserPlanUsage 清零指定用户套餐实例本周期的已入账用量（R5-06 语义说明）：
// 仅清零当前已入账余额并阻断早于本 UTC 小时的旧小时迟报重建已清桶；同 UTC 小时内后续到达的迟报仍按原规则扣费。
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
		s.serverError(w, r, "handleResetUserPlanUsage", err)
		return
	}
	s.applyPlanMutation(r.Context(), []int64{updated.UserID}, affectedNodes)
	if s.plans != nil {
		if refreshed, rerr := s.store.GetUserPlan(r.Context(), id, store.Now(), loc); rerr == nil {
			updated = refreshed
		}
	}

	s.auditUserPlanAction(r.Context(), admin.Username, "user_plan.reset_usage", updated.UserID, updated.PlanName, map[string]any{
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
			if errors.Is(err, store.ErrPortRangeExhausted) {
				writeError(w, http.StatusConflict, "port_range_exhausted", "port range exhausted: not enough free ports for users")
				return
			}
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "user plan not found")
				return
			}
			s.serverError(w, r, "handleSetUserPlanDisabled", err)
			return
		}
		postCtx, postCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer postCancel()
		if !disabled && s.plans != nil {
			s.plans.EvaluateUsers(postCtx, []int64{updated.UserID})
			if refreshed, rerr := s.store.GetUserPlan(postCtx, id, store.Now(), loc); rerr == nil {
				updated = refreshed
			}
		}
		if oldStatus != updated.Status {
			s.schedulePlanAccessRulesPush()
			_ = s.store.CreateEvent(postCtx, store.EventPlanStatusChanged, updated.UserID, updated.ID, 0, map[string]any{
				"plan_id":   updated.PlanID,
				"plan_name": updated.PlanName,
				"from":      oldStatus,
				"to":        updated.Status,
			})
		}
		if len(affectedNodes) > 0 {
			s.notifyBumpedNodes(postCtx, affectedNodes...)
			if disabled && s.hub != nil {
				for _, nid := range affectedNodes {
					if hasActive, herr := s.store.UserHasActiveInboundOnNode(postCtx, updated.UserID, nid); herr == nil && !hasActive {
						_ = s.hub.Send(nid, wire.TypeConnKill, wire.ConnKill{UserID: updated.UserID})
					}
				}
			}
		}

		action := "user_plan.enable"
		if disabled {
			action = "user_plan.disable"
		}
		s.audit(postCtx, admin.Username, action, fmt.Sprintf("user:%d/plan:%s", updated.UserID, updated.PlanName), map[string]any{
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
		s.serverError(w, r, "handleListUserPlanPeriods", err)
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
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 || v > maxQueryOffset {
			writeError(w, http.StatusBadRequest, "bad_request", "offset must be between 0 and 50000")
			return
		}
		f.Offset = v
	}

	events, total, err := s.store.ListEvents(r.Context(), f)
	if err != nil {
		s.serverError(w, r, "handleListEvents", err)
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
