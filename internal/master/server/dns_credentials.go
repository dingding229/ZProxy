package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/certs"
	"zproxy/internal/master/store"
)

func (s *Server) handleListDNSCredentials(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListDNSCredentials(r.Context())
	if err != nil {
		s.log.Error("list dns credentials failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]dnsCredentialDTO, 0, len(list))
	for _, c := range list {
		out = append(out, toDNSCredentialDTO(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out})
}

func (s *Server) handleCreateDNSCredential(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name     string `json:"name"`
		Provider string `json:"provider"`
		Token    string `json:"token"`
		ZoneHint string `json:"zone_hint"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		writeError(w, http.StatusBadRequest, "bad_request", "name is required (1-64 chars)")
		return
	}
	provider := strings.TrimSpace(strings.ToLower(req.Provider))
	if provider == "" {
		provider = "cloudflare"
	}
	switch provider {
	case "cloudflare":
	case "challtestsrv":
		if s.certs == nil || !s.certs.AllowChallTestSrv() {
			writeError(w, http.StatusBadRequest, "provider_disabled", "challtestsrv provider is only available in dev/test environments")
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("unsupported provider %q", provider))
		return
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "token is required")
		return
	}
	encToken, err := s.certs.EncryptKey([]byte(token))
	if err != nil {
		s.log.Error("encrypt dns token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	created, err := s.store.CreateDNSCredential(r.Context(), store.DNSCredential{
		Name:     name,
		Provider: provider,
		TokenEnc: encToken,
		ZoneHint: strings.TrimSpace(req.ZoneHint),
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "dns credential name already exists")
			return
		}
		s.log.Error("create dns credential failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "dns_credential.create", created.Name, map[string]any{
		"credential_id": created.ID,
		"provider":      created.Provider,
		"token":         "***",
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, toDNSCredentialDTO(created))
}

func (s *Server) handleUpdateDNSCredential(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid dns credential id")
		return
	}
	existing, err := s.store.GetDNSCredential(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "dns credential not found")
			return
		}
		s.log.Error("get dns credential for update failed", "cred_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	var req struct {
		Name     *string `json:"name"`
		Token    *string `json:"token"`
		ZoneHint *string `json:"zone_hint"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	name := existing.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
		if name == "" || len(name) > 64 {
			writeError(w, http.StatusBadRequest, "bad_request", "name must be 1-64 chars")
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
			writeError(w, http.StatusBadRequest, "bad_request", "token must not be empty")
			return
		}
		encToken, err = s.certs.EncryptKey([]byte(tok))
		if err != nil {
			s.log.Error("encrypt updated dns token failed", "cred_id", id, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
	}
	updated, err := s.store.UpdateDNSCredential(r.Context(), id, name, encToken, zoneHint, req.Token != nil)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "dns credential name already exists")
			return
		}
		s.log.Error("update dns credential failed", "cred_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	auditDetail := map[string]any{"credential_id": id}
	if req.Token != nil {
		auditDetail["token"] = "***"
	}
	s.audit(r.Context(), admin.Username, "dns_credential.update", updated.Name, auditDetail, clientIPString(r))
	writeJSON(w, http.StatusOK, toDNSCredentialDTO(updated))
}

func (s *Server) handleDeleteDNSCredential(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid dns credential id")
		return
	}
	existing, err := s.store.GetDNSCredential(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "dns credential not found")
			return
		}
		s.log.Error("get dns credential for delete failed", "cred_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.DeleteDNSCredential(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "dns credential not found")
			return
		}
		s.log.Error("delete dns credential failed", "cred_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "dns_credential.delete", existing.Name, map[string]any{"credential_id": id}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleVerifyDNSCredential(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid dns credential id")
		return
	}
	zones, err := s.certs.VerifyDNSCredential(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "dns credential not found")
			return
		}
		if errors.Is(err, certs.ErrDNSCredNeedsReentry) {
			writeError(w, http.StatusBadRequest, "needs_reentry", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}
	if zones == nil {
		zones = []certs.CloudflareZone{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"zones": zones,
	})
}

// ---------- ACME Settings ----------

func (s *Server) handleGetACMESettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.certs.GetACMEConfig(r.Context())
	if err != nil {
		s.log.Error("get acme settings failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handlePutACMESettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req certs.ACMEConfig
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	saved, err := s.certs.SetACMEConfig(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.audit(r.Context(), admin.Username, "acme.settings_update", "acme", map[string]any{
		"directory_url": saved.DirectoryURL,
		"default_email": saved.DefaultEmail,
	}, clientIPString(r))
	writeJSON(w, http.StatusOK, saved)
}
