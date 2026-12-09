package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

type nodeQuotaPatch struct {
	QuotaBytes      *int64  `json:"quota_bytes"`
	QuotaResetDay   *int    `json:"quota_reset_day"`
	QuotaMode       *string `json:"quota_mode"`
	QuotaCalibBytes *int64  `json:"quota_calib_bytes"`
	QuotaAction     *string `json:"quota_action"`
	RenewPrice      *string `json:"renew_price"`
	RenewAt         *int64  `json:"renew_at"`
}

func (p nodeQuotaPatch) hasAny() bool {
	return p.QuotaBytes != nil ||
		p.QuotaResetDay != nil ||
		p.QuotaMode != nil ||
		p.QuotaCalibBytes != nil ||
		p.QuotaAction != nil ||
		p.RenewPrice != nil ||
		p.RenewAt != nil
}

func applyNodeQuotaPatch(base store.NodeQuotaConfig, p nodeQuotaPatch) (store.NodeQuotaConfig, string) {
	out := base
	if out.QuotaResetDay < 1 || out.QuotaResetDay > 31 {
		out.QuotaResetDay = 1
	}
	if out.QuotaMode == "" {
		out.QuotaMode = store.QuotaModeBoth
	}
	if out.QuotaAction == "" {
		out.QuotaAction = store.QuotaActionNone
	}
	if p.QuotaBytes != nil {
		if *p.QuotaBytes < 0 {
			return out, "quota_bytes must be >= 0"
		}
		out.QuotaBytes = *p.QuotaBytes
	}
	if p.QuotaResetDay != nil {
		if *p.QuotaResetDay < 1 || *p.QuotaResetDay > 31 {
			return out, "quota_reset_day must be between 1 and 31"
		}
		out.QuotaResetDay = *p.QuotaResetDay
	}
	if p.QuotaMode != nil {
		m := strings.ToLower(strings.TrimSpace(*p.QuotaMode))
		if !store.ValidQuotaMode(m) {
			return out, "quota_mode must be one of both, max, up, down"
		}
		out.QuotaMode = m
	}
	if p.QuotaCalibBytes != nil {
		out.QuotaCalibBytes = *p.QuotaCalibBytes
	}
	if p.QuotaAction != nil {
		a := strings.ToLower(strings.TrimSpace(*p.QuotaAction))
		if !store.ValidQuotaAction(a) {
			return out, "quota_action must be one of none, disable_inbounds"
		}
		out.QuotaAction = a
	}
	if p.RenewPrice != nil {
		rp := strings.TrimSpace(*p.RenewPrice)
		if len([]rune(rp)) > 64 {
			return out, "renew_price must not exceed 64 characters"
		}
		out.RenewPrice = rp
	}
	if p.RenewAt != nil {
		if *p.RenewAt < 0 {
			return out, "renew_at must be >= 0"
		}
		out.RenewAt = *p.RenewAt
	}
	return out, ""
}

func nodeQuotaConfigFromNode(n store.Node) store.NodeQuotaConfig {
	return store.NodeQuotaConfig{
		QuotaBytes:      n.QuotaBytes,
		QuotaResetDay:   n.QuotaResetDay,
		QuotaMode:       n.QuotaMode,
		QuotaCalibBytes: n.QuotaCalibBytes,
		QuotaAction:     n.QuotaAction,
		RenewPrice:      n.RenewPrice,
		RenewAt:         n.RenewAt,
	}
}

func (s *Server) handleGetNodeQuota(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	loc := s.store.LoadTimezone(r.Context())
	rep, err := s.store.GetNodeQuotaReport(r.Context(), id, time.Now(), loc)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node quota failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleResetNodeQuota(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid node id")
		return
	}
	node, err := s.store.GetNode(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "node not found")
			return
		}
		s.log.Error("get node for quota reset failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	loc := s.store.LoadTimezone(r.Context())
	now := time.Now()
	res, err := s.store.ResetNodeQuotaUsage(r.Context(), id, now, loc)
	if err != nil {
		s.log.Error("reset node quota usage failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if res.ConfigChanged {
		s.hub.NotifyConfigChanged(id)
		if relayNodes, rerr := s.store.ListRangeRelayNodeIDsForLandingNodes(r.Context(), []int64{id}); rerr == nil && len(relayNodes) > 0 {
			s.applyChange(r.Context(), relayNodes...)
		}
	}

	s.audit(r.Context(), admin.Username, "node.quota_reset", node.Name, map[string]any{
		"node_id":        id,
		"config_changed": res.ConfigChanged,
	}, clientIPString(r))

	rep, err := s.store.GetNodeQuotaReport(r.Context(), id, now, loc)
	if err != nil {
		s.log.Error("get node quota after reset failed", "node_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}
