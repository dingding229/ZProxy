package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

func (s *Server) registerAlertRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/alerts/channels", s.handleListAlertChannels)
	mux.HandleFunc("POST /api/alerts/channels", s.handleCreateAlertChannel)
	mux.HandleFunc("PUT /api/alerts/channels/{id}", s.handleUpdateAlertChannel)
	mux.HandleFunc("DELETE /api/alerts/channels/{id}", s.handleDeleteAlertChannel)
	mux.HandleFunc("POST /api/alerts/channels/{id}/test", s.handleTestAlertChannel)

	mux.HandleFunc("GET /api/alerts/rules", s.handleListAlertRules)
	mux.HandleFunc("PUT /api/alerts/rules/{eventType}", s.handleUpdateAlertRule)

	mux.HandleFunc("GET /api/alerts/deliveries", s.handleListAlertDeliveries)
}

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request) {
	list, err := s.alerts.ListChannels(r.Context())
	if err != nil {
		s.log.Error("list alert channels failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": list})
}

func (s *Server) handleCreateAlertChannel(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req alerts.ChannelInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	created, err := s.alerts.CreateChannel(r.Context(), req)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "alert channel name already exists")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.audit(r.Context(), admin.Username, "alert_channel.create", created.Name, map[string]any{
		"channel_id": created.ID,
		"type":       created.Type,
		"enabled":    created.Enabled,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateAlertChannel(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid channel id")
		return
	}
	var req alerts.ChannelInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	updated, err := s.alerts.UpdateChannel(r.Context(), id, req)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "alert channel not found")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "conflict", "alert channel name already exists")
		default:
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		}
		return
	}
	s.audit(r.Context(), admin.Username, "alert_channel.update", updated.Name, map[string]any{
		"channel_id": updated.ID,
		"type":       updated.Type,
		"enabled":    updated.Enabled,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid channel id")
		return
	}
	if err := s.alerts.DeleteChannel(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "alert channel not found")
			return
		}
		s.log.Error("delete alert channel failed", "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "alert_channel.delete", strconv.FormatInt(id, 10), map[string]any{
		"channel_id": id,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid channel id")
		return
	}
	res, err := s.alerts.TestChannel(r.Context(), id)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "alert channel not found")
		case errors.Is(err, alerts.ErrChannelNeedsReentry):
			writeError(w, http.StatusConflict, "needs_reentry", "channel secret requires re-entry")
		default:
			s.log.Error("test alert channel failed", "id", id, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}
	s.audit(r.Context(), admin.Username, "alert_channel.test", strconv.FormatInt(id, 10), map[string]any{
		"channel_id": id,
		"ok":         res.OK,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	list, err := s.alerts.ListRules(r.Context())
	if err != nil {
		s.log.Error("list alert rules failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": list})
}

func (s *Server) handleUpdateAlertRule(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	eventType := strings.TrimSpace(r.PathValue("eventType"))
	if eventType == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid event type")
		return
	}
	var req alerts.RuleUpdateInput
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	updated, err := s.alerts.UpdateRule(r.Context(), eventType, req)
	if err != nil {
		if errors.Is(err, alerts.ErrUnknownEventType) {
			writeError(w, http.StatusNotFound, "not_found", "unknown alert event type")
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.audit(r.Context(), admin.Username, "alert_rule.update", eventType, map[string]any{
		"enabled":          updated.Enabled,
		"channel_ids":      updated.ChannelIDs,
		"cooldown_minutes": updated.CooldownMinutes,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleListAlertDeliveries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var filter store.AlertDeliveryFilter
	filter.EventType = strings.TrimSpace(q.Get("event_type"))
	filter.Status = strings.TrimSpace(q.Get("status"))
	if raw := strings.TrimSpace(q.Get("channel_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid channel_id")
			return
		}
		filter.ChannelID = v
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit")
			return
		}
		filter.Limit = v
	}
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid offset")
			return
		}
		filter.Offset = v
	}
	list, total, err := s.store.ListAlertDeliveries(r.Context(), filter)
	if err != nil {
		s.log.Error("list alert deliveries failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deliveries": list,
		"total":      total,
	})
}
