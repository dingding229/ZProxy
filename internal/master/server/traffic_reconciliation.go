package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

const maxReconciliationNoteRunes = 500

func (s *Server) registerTrafficReconciliationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/traffic/reconciliations", s.handleListTrafficReconciliations)
	mux.HandleFunc("POST /api/traffic/reconciliations/{id}/approve", s.handleApproveTrafficReconciliation)
	mux.HandleFunc("POST /api/traffic/reconciliations/{id}/reject", s.handleRejectTrafficReconciliation)
}

func (s *Server) handleListTrafficReconciliations(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := strings.TrimSpace(q.Get("status"))
	if status == "" {
		status = store.ReconciliationStatusPending
	}
	switch status {
	case "all", store.ReconciliationStatusPending, store.ReconciliationStatusApproved, store.ReconciliationStatusRejected:
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "invalid status filter")
		return
	}

	kind := strings.TrimSpace(q.Get("kind"))
	switch kind {
	case "", store.ReconciliationKindTrafficItem, store.ReconciliationKindRuleHit:
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "invalid kind filter")
		return
	}

	var nodeID, userID int64
	if raw := strings.TrimSpace(q.Get("node_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid node_id")
			return
		}
		nodeID = v
	}
	if raw := strings.TrimSpace(q.Get("user_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid user_id")
			return
		}
		userID = v
	}

	limit := 50
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > 200 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 200")
			return
		}
		limit = v
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid offset")
			return
		}
		offset = v
	}

	items, total, err := s.store.ListTrafficScopeReconciliations(r.Context(), store.TrafficScopeReconciliationFilter{
		Status: status,
		NodeID: nodeID,
		UserID: userID,
		Kind:   kind,
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		s.serverError(w, r, "handleListTrafficReconciliations", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}

type reconciliationActionReq struct {
	Note           string `json:"note"`
	SkipPlanCharge *bool  `json:"skip_plan_charge,omitempty"`
}

func decodeOptionalReconciliationReq(r *http.Request) (reconciliationActionReq, error) {
	var req reconciliationActionReq
	if r.Body == nil || r.ContentLength == 0 {
		return req, nil
	}
	if err := decodeJSON(r, &req); err != nil {
		if errors.Is(err, io.EOF) {
			return req, nil
		}
		return req, err
	}
	req.Note = strings.TrimSpace(req.Note)
	if utf8.RuneCountInString(req.Note) > maxReconciliationNoteRunes {
		return req, fmt.Errorf("备注长度不能超过 %d 个字符", maxReconciliationNoteRunes)
	}
	return req, nil
}

func (s *Server) handleApproveTrafficReconciliation(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid reconciliation id")
		return
	}
	req, err := decodeOptionalReconciliationReq(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	loc := s.store.LoadTimezone(r.Context())
	rec, err := s.store.ApproveTrafficScopeReconciliation(r.Context(), id, admin.Username, req.Note, req.SkipPlanCharge, loc)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "reconciliation record not found")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "conflict", "reconciliation record already resolved")
		case errors.Is(err, store.ErrInvalidInput):
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		default:
			s.serverError(w, r, "handleApproveTrafficReconciliation", err)
		}
		return
	}

	if rec.Kind == store.ReconciliationKindTrafficItem && !rec.SkipPlanCharge && rec.UserID > 0 && s.plans != nil {
		s.plans.EvaluateUsers(r.Context(), []int64{rec.UserID})
	}

	s.audit(r.Context(), admin.Username, "traffic.reconciliation.approve", fmt.Sprintf("reconciliation:%d", rec.ID), map[string]any{
		"id":               rec.ID,
		"node_id":          rec.NodeID,
		"seq":              rec.Seq,
		"kind":             rec.Kind,
		"sample_at":        rec.SampleAt,
		"inbound_tag":      rec.InboundTag,
		"user_id":          rec.UserID,
		"rule_id":          rec.RuleID,
		"up_bytes":         rec.UpBytes,
		"down_bytes":       rec.DownBytes,
		"hits":             rec.Hits,
		"reason":           rec.Reason,
		"skip_plan_charge": rec.SkipPlanCharge,
		"note":             rec.ResolutionNote,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleRejectTrafficReconciliation(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid reconciliation id")
		return
	}
	req, err := decodeOptionalReconciliationReq(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	rec, err := s.store.RejectTrafficScopeReconciliation(r.Context(), id, admin.Username, req.Note)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", "reconciliation record not found")
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "conflict", "reconciliation record already resolved")
		default:
			s.serverError(w, r, "handleRejectTrafficReconciliation", err)
		}
		return
	}

	s.audit(r.Context(), admin.Username, "traffic.reconciliation.reject", fmt.Sprintf("reconciliation:%d", rec.ID), map[string]any{
		"id":          rec.ID,
		"node_id":     rec.NodeID,
		"seq":         rec.Seq,
		"kind":        rec.Kind,
		"sample_at":   rec.SampleAt,
		"inbound_tag": rec.InboundTag,
		"user_id":     rec.UserID,
		"rule_id":     rec.RuleID,
		"up_bytes":    rec.UpBytes,
		"down_bytes":  rec.DownBytes,
		"hits":        rec.Hits,
		"reason":      rec.Reason,
		"note":        rec.ResolutionNote,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, rec)
}
