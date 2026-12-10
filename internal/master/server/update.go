package server

import (
	"errors"
	"net/http"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/updatecheck"
)

func (s *Server) registerUpdateRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/system/update", s.handleGetSystemUpdate)
	mux.HandleFunc("POST /api/system/update/check", s.handleCheckSystemUpdate)
	mux.HandleFunc("PUT /api/system/update/ignore", s.handleIgnoreSystemUpdate)
}

func (s *Server) handleGetSystemUpdate(w http.ResponseWriter, r *http.Request) {
	if s.updateCheck == nil {
		writeJSON(w, http.StatusOK, updatecheck.Status{})
		return
	}
	writeJSON(w, http.StatusOK, s.updateCheck.Status(r.Context()))
}

func (s *Server) handleCheckSystemUpdate(w http.ResponseWriter, r *http.Request) {
	if s.updateCheck == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "update check service is not configured")
		return
	}
	status, err := s.updateCheck.CheckNow(r.Context())
	if errors.Is(err, updatecheck.ErrRateLimited) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "update check is rate limited, please try again later")
		return
	}
	if err != nil {
		s.log.Warn("manual system update check failed", "err", err)
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleIgnoreSystemUpdate(w http.ResponseWriter, r *http.Request) {
	if s.updateCheck == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "update check service is not configured")
		return
	}
	var req struct {
		Version string `json:"version"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if err := s.updateCheck.SetIgnoredVersion(r.Context(), req.Version); err != nil {
		s.log.Error("save ignored master version failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	admin, _, _ := auth.SessionFromContext(r.Context())
	s.audit(r.Context(), admin.Username, "system.update_ignore", req.Version, map[string]any{
		"version": req.Version,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, s.updateCheck.Status(r.Context()))
}
