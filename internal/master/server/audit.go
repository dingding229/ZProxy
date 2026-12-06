package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
)

type auditLogDTO struct {
	ID        int64           `json:"id"`
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Detail    json.RawMessage `json:"detail"`
	IP        string          `json:"ip"`
	CreatedAt int64           `json:"created_at"`
}

func (s *Server) audit(ctx context.Context, actor, action, target string, detail any, ip string) {
	if err := s.store.CreateAuditLog(ctx, actor, action, target, detail, ip); err != nil {
		s.log.Warn("write audit log failed", "action", action, "err", err)
	}
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid limit")
			return
		}
		limit = v
	}
	var beforeID int64
	if raw := r.URL.Query().Get("before_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid before_id")
			return
		}
		beforeID = v
	}

	logs, err := s.store.ListAuditLogs(r.Context(), limit, beforeID)
	if err != nil {
		s.log.Error("list audit logs failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
	writeJSON(w, http.StatusOK, map[string]any{"logs": out})
}
