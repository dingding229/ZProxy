package certs

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"zproxy/internal/logx"
	"zproxy/internal/platform/db"
)

func (s *HTTP) handleListDNSCredentials(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListDNSCredentials(r.Context())
	if err != nil {
		s.ServerError(w, r, "handleListDNSCredentials", err)
		return
	}
	out := make([]dnsCredentialDTO, 0, len(list))
	for _, c := range list {
		out = append(out, toDNSCredentialDTO(c))
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"credentials": out})
}

func (s *HTTP) handleCreateDNSCredential(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req struct {
		Name     string `json:"name"`
		Provider string `json:"provider"`
		Token    string `json:"token"`
		ZoneHint string `json:"zone_hint"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 64 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "name is required (1-64 chars)")
		return
	}
	provider := strings.TrimSpace(strings.ToLower(req.Provider))
	if provider == "" {
		provider = "cloudflare"
	}
	switch provider {
	case "cloudflare":
	case "challtestsrv":
		if s.Certs == nil || !s.Certs.AllowChallTestSrv() {
			s.WriteError(w, http.StatusBadRequest, "provider_disabled", "challtestsrv provider is only available in dev/test environments")
			return
		}
	default:
		s.WriteError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("unsupported provider %q", provider))
		return
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "token is required")
		return
	}
	encToken, err := s.Certs.EncryptKey([]byte(token))
	if err != nil {
		s.ServerError(w, r, "handleCreateDNSCredential", err)
		return
	}
	created, err := s.Store.CreateDNSCredential(r.Context(), DNSCredential{
		Name:     name,
		Provider: provider,
		TokenEnc: encToken,
		ZoneHint: strings.TrimSpace(req.ZoneHint),
	})
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "dns credential name already exists")
			return
		}
		s.ServerError(w, r, "handleCreateDNSCredential", err)
		return
	}
	s.Audit(r.Context(), admin, "dns_credential.create", created.Name, map[string]any{
		"credential_id": created.ID,
		"provider":      created.Provider,
		"token":         "***",
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusCreated, toDNSCredentialDTO(created))
}

func (s *HTTP) handleUpdateDNSCredential(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid dns credential id")
		return
	}
	existing, err := s.Store.GetDNSCredential(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "dns credential not found")
			return
		}
		s.ServerError(w, r, "handleUpdateDNSCredential", err)
		return
	}
	var req struct {
		Name     *string `json:"name"`
		Token    *string `json:"token"`
		ZoneHint *string `json:"zone_hint"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	name := existing.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
		if name == "" || utf8.RuneCountInString(name) > 64 {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "name must be 1-64 chars")
			return
		}
	}
	zoneHint := existing.ZoneHint
	if req.ZoneHint != nil {
		zoneHint = strings.TrimSpace(*req.ZoneHint)
	}
	var encToken string
	if req.Token != nil {
		tok := strings.TrimSpace(*req.Token)
		if tok == "" {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "token must not be empty")
			return
		}
		encToken, err = s.Certs.EncryptKey([]byte(tok))
		if err != nil {
			s.ServerError(w, r, "handleUpdateDNSCredential", err)
			return
		}
	}
	updated, err := s.Store.UpdateDNSCredential(r.Context(), id, name, encToken, zoneHint, req.Token != nil)
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "dns credential name already exists")
			return
		}
		s.ServerError(w, r, "handleUpdateDNSCredential", err)
		return
	}
	auditDetail := map[string]any{"credential_id": id}
	if req.Token != nil {
		auditDetail["token"] = "***"
	}
	s.Audit(r.Context(), admin, "dns_credential.update", updated.Name, auditDetail, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, toDNSCredentialDTO(updated))
}

func (s *HTTP) handleDeleteDNSCredential(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid dns credential id")
		return
	}
	existing, err := s.Store.GetDNSCredential(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "dns credential not found")
			return
		}
		s.ServerError(w, r, "handleDeleteDNSCredential", err)
		return
	}
	if err := s.Store.DeleteDNSCredential(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "dns credential not found")
			return
		}
		s.ServerError(w, r, "handleDeleteDNSCredential", err)
		return
	}
	s.Audit(r.Context(), admin, "dns_credential.delete", existing.Name, map[string]any{"credential_id": id}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *HTTP) handleVerifyDNSCredential(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid dns credential id")
		return
	}
	zones, err := s.Certs.VerifyDNSCredential(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "dns credential not found")
			return
		}
		if errors.Is(err, ErrDNSCredNeedsReentry) {
			s.WriteError(w, http.StatusBadRequest, "needs_reentry", err.Error())
			return
		}
		s.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":    false,
			"error": logx.RedactString(err.Error()),
		})
		return
	}
	if zones == nil {
		zones = []CloudflareZone{}
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"zones": zones,
	})
}

// ---------- ACME Settings ----------

func (s *HTTP) handleGetACMESettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.Certs.GetACMEConfig(r.Context())
	if err != nil {
		s.ServerError(w, r, "handleGetACMESettings", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, cfg)
}

func (s *HTTP) handlePutACMESettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req ACMEConfig
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	saved, err := s.Certs.SetACMEConfig(r.Context(), req)
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.Audit(r.Context(), admin, "acme.settings_update", "acme", map[string]any{
		"directory_url": saved.DirectoryURL,
		"default_email": saved.DefaultEmail,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, saved)
}
