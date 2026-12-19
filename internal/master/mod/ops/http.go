package ops

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/platform/db"
)

func (s *HTTP) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/audit-logs", s.handleListAuditLogs)
	mux.HandleFunc("GET /api/auth/login-history", s.handleLoginHistory)
	mux.HandleFunc("GET /api/events", s.HandleListEvents)
	mux.HandleFunc("GET /api/system/error-logs", s.HandleListErrorLogs)
	mux.HandleFunc("GET /api/system/error-logs/summary", s.handleErrorLogsSummary)
	mux.HandleFunc("POST /api/system/error-logs/{id}/resolve", s.handleResolveErrorLog)
	mux.HandleFunc("POST /api/system/error-logs/resolve-all", s.handleResolveAllErrorLogs)
	mux.HandleFunc("POST /api/client-errors", s.handleAdminClientError)

	mux.HandleFunc("GET /api/alerts/channels", s.handleListAlertChannels)
	mux.HandleFunc("POST /api/alerts/channels", s.handleCreateAlertChannel)
	mux.HandleFunc("PUT /api/alerts/channels/{id}", s.handleUpdateAlertChannel)
	mux.HandleFunc("DELETE /api/alerts/channels/{id}", s.handleDeleteAlertChannel)
	mux.HandleFunc("POST /api/alerts/channels/{id}/test", s.handleTestAlertChannel)

	mux.HandleFunc("GET /api/alerts/rules", s.handleListAlertRules)
	mux.HandleFunc("PUT /api/alerts/rules/{eventType}", s.handleUpdateAlertRule)

	mux.HandleFunc("GET /api/alerts/deliveries", s.HandleListAlertDeliveries)
}

func (s *HTTP) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	list, err := s.alerts.ListChannels(r.Context())
	if err != nil {
		s.ServerError(w, r, "handleListAlertChannels", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"channels": list})
}

func (s *HTTP) handleCreateAlertChannel(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req ChannelInput
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	created, err := s.alerts.CreateChannel(r.Context(), req)
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "alert channel name already exists")
			return
		}
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.Audit(r.Context(), admin, "alert_channel.create", created.Name, map[string]any{
		"channel_id": created.ID,
		"type":       created.Type,
		"enabled":    created.Enabled,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusCreated, created)
}

func (s *HTTP) handleUpdateAlertChannel(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid channel id")
		return
	}
	var req ChannelInput
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	updated, err := s.alerts.UpdateChannel(r.Context(), id, req)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrNotFound):
			s.WriteError(w, http.StatusNotFound, "not_found", "alert channel not found")
		case errors.Is(err, db.ErrConflict):
			s.WriteError(w, http.StatusConflict, "conflict", "alert channel name already exists")
		default:
			s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		}
		return
	}
	s.Audit(r.Context(), admin, "alert_channel.update", updated.Name, map[string]any{
		"channel_id": updated.ID,
		"type":       updated.Type,
		"enabled":    updated.Enabled,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, updated)
}

func (s *HTTP) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid channel id")
		return
	}
	if err := s.alerts.DeleteChannel(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "alert channel not found")
			return
		}
		s.ServerError(w, r, "handleDeleteAlertChannel", err)
		return
	}
	s.Audit(r.Context(), admin, "alert_channel.delete", strconv.FormatInt(id, 10), map[string]any{
		"channel_id": id,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *HTTP) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid channel id")
		return
	}
	res, err := s.alerts.TestChannel(r.Context(), id)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrNotFound):
			s.WriteError(w, http.StatusNotFound, "not_found", "alert channel not found")
		case errors.Is(err, ErrChannelNeedsReentry):
			s.WriteError(w, http.StatusConflict, "needs_reentry", "channel secret requires re-entry")
		default:
			s.ServerError(w, r, "handleTestAlertChannel", err)
		}
		return
	}
	s.Audit(r.Context(), admin, "alert_channel.test", strconv.FormatInt(id, 10), map[string]any{
		"channel_id": id,
		"ok":         res.OK,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, res)
}

func (s *HTTP) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	list, err := s.alerts.ListRules(r.Context())
	if err != nil {
		s.ServerError(w, r, "handleListAlertRules", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"rules": list})
}

func (s *HTTP) handleUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	eventType := strings.TrimSpace(r.PathValue("eventType"))
	if eventType == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid event type")
		return
	}
	var req RuleUpdateInput
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	updated, err := s.alerts.UpdateRule(r.Context(), eventType, req)
	if err != nil {
		if errors.Is(err, ErrUnknownEventType) {
			s.WriteError(w, http.StatusNotFound, "not_found", "unknown alert event type")
			return
		}
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.Audit(r.Context(), admin, "alert_rule.update", eventType, map[string]any{
		"enabled":          updated.Enabled,
		"channel_ids":      updated.ChannelIDs,
		"cooldown_minutes": updated.CooldownMinutes,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, updated)
}

func (s *HTTP) HandleListAlertDeliveries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var filter AlertDeliveryFilter
	filter.EventType = strings.TrimSpace(q.Get("event_type"))
	filter.Status = strings.TrimSpace(q.Get("status"))
	if raw := strings.TrimSpace(q.Get("channel_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid channel_id")
			return
		}
		filter.ChannelID = v
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid limit")
			return
		}
		filter.Limit = v
	}
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 || v > s.MaxOffset {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "offset must be between 0 and 50000")
			return
		}
		filter.Offset = v
	}
	list, total, err := s.store.ListAlertDeliveries(r.Context(), filter)
	if err != nil {
		s.ServerError(w, r, "handleListAlertDeliveries", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"deliveries": list,
		"total":      total,
	})
}

type auditLogDTO struct {
	ID        int64           `json:"id"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Detail    json.RawMessage `json:"detail"`
	IP        string          `json:"ip"`
	CreatedAt int64           `json:"created_at"`
}

func (s *HTTP) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit, beforeID, errMsg := s.Cursor(r, 50)
	if errMsg != "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", errMsg)
		return
	}

	logs, err := s.store.ListAuditLogs(r.Context(), limit, beforeID)
	if err != nil {
		s.ServerError(w, r, "handleListAuditLogs", err)
		return
	}
	out := make([]auditLogDTO, 0, len(logs))
	for _, l := range logs {
		detail := json.RawMessage(l.DetailJSON)
		if len(detail) == 0 || !json.Valid(detail) {
			detail = json.RawMessage("{}")
		}
		out = append(out, auditLogDTO{
			ID:        l.ID,
			Actor:     l.Actor,
			Action:    l.Action,
			Target:    l.Target,
			Detail:    detail,
			IP:        l.IP,
			CreatedAt: l.CreatedAt,
		})
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"logs": out})
}

// ---------- 事件 ----------

func (s *HTTP) HandleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f EventFilter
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
		if err != nil || v < 0 || v > s.MaxOffset {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "offset must be between 0 and 50000")
			return
		}
		f.Offset = v
	}

	events, total, err := s.store.ListEvents(r.Context(), f)
	if err != nil {
		s.ServerError(w, r, "handleListEvents", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"events": events,
		"total":  total,
	})
}

type loginHistoryDTO struct {
	ID                int64  `json:"id"`
	Time              int64  `json:"time"`
	Actor             string `json:"actor"`
	Action            string `json:"action"`
	IP                string `json:"ip"`
	UserAgent         string `json:"user_agent"`
	Result            string `json:"result"`
	Reason            string `json:"reason"`
	RecoveryCodesLeft *int   `json:"recovery_codes_left,omitempty"`
}

func (s *HTTP) handleLoginHistory(w http.ResponseWriter, r *http.Request) {
	limit, beforeID, errMsg := s.Cursor(r, 50)
	if errMsg != "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", errMsg)
		return
	}

	logs, err := s.store.ListAdminLoginHistory(r.Context(), limit, beforeID)
	if err != nil {
		s.ServerError(w, r, "handleLoginHistory", err)
		return
	}

	out := make([]loginHistoryDTO, 0, len(logs))
	for _, l := range logs {
		var detail struct {
			UserAgent         string `json:"user_agent"`
			Reason            string `json:"reason"`
			Method            string `json:"method"`
			Via               string `json:"via"`
			RecoveryCodesLeft *int   `json:"recovery_codes_left"`
		}
		if l.DetailJSON != "" {
			_ = json.Unmarshal([]byte(l.DetailJSON), &detail)
		}

		result := "success"
		if l.Action == "auth.login_failed" {
			result = "failed"
		}
		reason := detail.Reason
		if reason == "" {
			if detail.Method != "" {
				reason = detail.Method
			} else if detail.Via != "" {
				reason = detail.Via
			}
		}

		out = append(out, loginHistoryDTO{
			ID:                l.ID,
			Time:              l.CreatedAt,
			Actor:             l.Actor,
			Action:            l.Action,
			IP:                l.IP,
			UserAgent:         detail.UserAgent,
			Result:            result,
			Reason:            reason,
			RecoveryCodesLeft: detail.RecoveryCodesLeft,
		})
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"history": out})
}
