package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/ipgeo"
)

const maxIPGeoLookupBatch = 500

func (s *Server) registerIPGeoRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/ipgeo/lookup", s.handleIPGeoLookup)
	mux.HandleFunc("GET /api/ipgeo/info", s.handleIPGeoInfo)
	mux.HandleFunc("POST /api/ipgeo/update", s.handleIPGeoUpdate)
}

func (s *Server) handleIPGeoLookup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IPs []string `json:"ips"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.IPs) > maxIPGeoLookupBatch {
		writeError(w, http.StatusBadRequest, "bad_request", "at most 500 IPs per lookup")
		return
	}
	if s.ipgeo == nil {
		writeError(w, http.StatusServiceUnavailable, "ipgeo_unavailable", "IP geolocation database is not available")
		return
	}

	results, err := s.ipgeo.LookupBatch(req.IPs)
	if err != nil {
		if errors.Is(err, ipgeo.ErrUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "ipgeo_unavailable", "IP geolocation database is not available")
			return
		}
		s.serverError(w, r, "handleIPGeoLookup", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (s *Server) handleIPGeoInfo(w http.ResponseWriter, r *http.Request) {
	autoUpdate := false
	if v, err := s.store.GetSetting(r.Context(), "ipgeo.auto_update"); err == nil && v == "true" {
		autoUpdate = true
	}
	var info ipgeo.InfoResponse
	if s.ipgeo != nil {
		info = s.ipgeo.Info()
	} else {
		info = (*ipgeo.Service)(nil).Info()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available":      info.Available,
		"version":        info.Version,
		"auto_update":    autoUpdate,
		"sources":        info.Sources,
		"cache_size":     info.CacheSize,
		"cache_capacity": info.CacheCapacity,
	})
}

func (s *Server) handleIPGeoUpdate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	if s.ipgeo == nil {
		writeError(w, http.StatusServiceUnavailable, "ipgeo_unavailable", "IP geolocation service is not initialized")
		return
	}
	updCtx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()

	info, err := s.ipgeo.Update(updCtx)
	if err != nil {
		if errors.Is(err, ipgeo.ErrUpdateBusy) {
			writeError(w, http.StatusConflict, "ipgeo_busy", "IP geolocation database update is already in progress")
			return
		}
		s.log.Warn("ipgeo update failed", "err", err)
		s.serverErrorWithCode(w, r, http.StatusBadGateway, "ipgeo_update_failed", err.Error(), "handleIPGeoUpdate", err)
		return
	}
	s.BackfillAllInboundNames(r.Context())

	s.audit(r.Context(), admin.Username, "ipgeo.update", info.Version, map[string]any{
		"version": info.Version,
	}, clientIPString(r))

	autoUpdate := false
	if v, err := s.store.GetSetting(r.Context(), "ipgeo.auto_update"); err == nil && v == "true" {
		autoUpdate = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available":      info.Available,
		"version":        info.Version,
		"auto_update":    autoUpdate,
		"sources":        info.Sources,
		"cache_size":     info.CacheSize,
		"cache_capacity": info.CacheCapacity,
	})
}
