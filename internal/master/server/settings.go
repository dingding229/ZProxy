package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	_ "time/tzdata"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

type settingsDTO struct {
	PanelURL        string   `json:"panel_url"`
	SubURL          string   `json:"sub_url"`
	TrustedProxies  []string `json:"trusted_proxies"`
	Timezone        string   `json:"timezone"`
	RestartRequired bool     `json:"restart_required,omitempty"`
}

func (s *Server) loadSettingsDTO(r *http.Request) (settingsDTO, error) {
	ctx := r.Context()
	panelURL, err := s.store.GetSetting(ctx, "panel_url")
	if err != nil {
		return settingsDTO{}, err
	}
	subURL, err := s.store.GetSetting(ctx, "sub_url")
	if err != nil {
		return settingsDTO{}, err
	}
	rawProxies, err := s.store.GetSetting(ctx, "trusted_proxies")
	if err != nil {
		return settingsDTO{}, err
	}
	tz, err := s.store.GetSetting(ctx, "timezone")
	if err != nil {
		return settingsDTO{}, err
	}
	if tz == "" {
		tz = store.DefaultTimezone
	}
	proxies := []string{}
	if rawProxies != "" {
		_ = json.Unmarshal([]byte(rawProxies), &proxies)
		if proxies == nil {
			proxies = []string{}
		}
	}
	return settingsDTO{
		PanelURL:       panelURL,
		SubURL:         subURL,
		TrustedProxies: proxies,
		Timezone:       tz,
	}, nil
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	dto, err := s.loadSettingsDTO(r)
	if err != nil {
		s.log.Error("load settings failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, dto)
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid request body")
		return
	}
	var req struct {
		PanelURL       *string   `json:"panel_url"`
		SubURL         *string   `json:"sub_url"`
		TrustedProxies *[]string `json:"trusted_proxies"`
		Timezone       *string   `json:"timezone"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid settings payload: %v", err))
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid settings payload: trailing data")
		return
	}

	cur, err := s.loadSettingsDTO(r)
	if err != nil {
		s.log.Error("load current settings failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	updates := make(map[string]string)
	changed := make(map[string]any)
	restartRequired := false

	if req.PanelURL != nil {
		v, err := validateHTTPURL(*req.PanelURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "panel_url: "+err.Error())
			return
		}
		updates["panel_url"] = v
		changed["panel_url"] = v
	}
	if req.SubURL != nil {
		v, err := validateHTTPURL(*req.SubURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "sub_url: "+err.Error())
			return
		}
		updates["sub_url"] = v
		changed["sub_url"] = v
	}
	if req.TrustedProxies != nil {
		normalized := make([]string, 0, len(*req.TrustedProxies))
		for _, entry := range *req.TrustedProxies {
			entry = strings.TrimSpace(entry)
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				a, aerr := netip.ParseAddr(entry)
				if aerr != nil {
					writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid trusted_proxies CIDR %q", entry))
					return
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			normalized = append(normalized, p.Masked().String())
		}
		raw, _ := json.Marshal(normalized)
		updates["trusted_proxies"] = string(raw)
		changed["trusted_proxies"] = normalized
		if !slices.Equal(cur.TrustedProxies, normalized) {
			restartRequired = true
		}
	}
	if req.Timezone != nil {
		tz := strings.TrimSpace(*req.Timezone)
		if tz == "" || tz == "Local" {
			writeError(w, http.StatusBadRequest, "bad_request", "timezone must be a valid IANA timezone")
			return
		}
		if _, err := time.LoadLocation(tz); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid timezone %q", tz))
			return
		}
		updates["timezone"] = tz
		changed["timezone"] = tz
	}

	for k, v := range updates {
		if err := s.store.SetSetting(r.Context(), k, v); err != nil {
			s.log.Error("save setting failed", "key", k, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}

	s.audit(r.Context(), admin.Username, "settings.update", "settings", changed, clientIPString(r))

	dto, err := s.loadSettingsDTO(r)
	if err != nil {
		s.log.Error("reload settings failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	dto.RestartRequired = restartRequired
	writeJSON(w, http.StatusOK, dto)
}

func validateHTTPURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("invalid URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("must be an http or https URL with host")
	}
	return strings.TrimRight(raw, "/"), nil
}
