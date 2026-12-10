package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/certs"
	"zproxy/internal/master/store"
)

type certificateDTO struct {
	ID                int64                  `json:"id"`
	Name              string                 `json:"name"`
	Domains           []string               `json:"domains"`
	Source            string                 `json:"source"`
	NotBefore         int64                  `json:"not_before"`
	NotAfter          int64                  `json:"not_after"`
	Issuer            string                 `json:"issuer"`
	FingerprintSHA256 string                 `json:"fingerprint_sha256"`
	ACMEAccountID     int64                  `json:"acme_account_id,omitempty"`
	DNSCredentialID   int64                  `json:"dns_credential_id,omitempty"`
	AutoRenew         bool                   `json:"auto_renew"`
	LastRenewAt       int64                  `json:"last_renew_at,omitempty"`
	NextRenewAt       int64                  `json:"next_renew_at,omitempty"`
	LastError         string                 `json:"last_error,omitempty"`
	RenewFailures     int                    `json:"renew_failures"`
	NeedsReentry      bool                   `json:"needs_reentry"`
	InUseCount        int                    `json:"in_use_count"`
	ExpiringSoon      bool                   `json:"expiring_soon"`
	Inbounds          []store.CertInboundRef `json:"inbounds,omitempty"`
	CreatedAt         int64                  `json:"created_at"`
	UpdatedAt         int64                  `json:"updated_at"`
}

type dnsCredentialDTO struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Provider     string `json:"provider"`
	ZoneHint     string `json:"zone_hint,omitempty"`
	NeedsReentry bool   `json:"needs_reentry"`
	CreatedAt    int64  `json:"created_at"`
}

func (s *Server) registerCertRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/certificates", s.handleListCertificates)
	mux.HandleFunc("GET /api/certificates/tasks/{id}", s.handleGetCertTask)
	mux.HandleFunc("POST /api/certificates/upload", s.handleUploadCertificate)
	mux.HandleFunc("POST /api/certificates/selfsigned", s.handleSelfSignedCertificate)
	mux.HandleFunc("POST /api/certificates/acme", s.handleACMEIssueCertificate)
	mux.HandleFunc("GET /api/certificates/{id}", s.handleGetCertificate)
	mux.HandleFunc("PUT /api/certificates/{id}", s.handleUpdateCertificate)
	mux.HandleFunc("DELETE /api/certificates/{id}", s.handleDeleteCertificate)
	mux.HandleFunc("POST /api/certificates/{id}/renew", s.handleRenewCertificate)

	mux.HandleFunc("GET /api/dns-credentials", s.handleListDNSCredentials)
	mux.HandleFunc("POST /api/dns-credentials", s.handleCreateDNSCredential)
	mux.HandleFunc("PUT /api/dns-credentials/{id}", s.handleUpdateDNSCredential)
	mux.HandleFunc("DELETE /api/dns-credentials/{id}", s.handleDeleteDNSCredential)
	mux.HandleFunc("POST /api/dns-credentials/{id}/verify", s.handleVerifyDNSCredential)

	mux.HandleFunc("GET /api/acme-settings", s.handleGetACMESettings)
	mux.HandleFunc("PUT /api/acme-settings", s.handlePutACMESettings)
}

func (s *Server) toCertificateDTO(c store.Certificate, inbounds []store.CertInboundRef) certificateDTO {
	domains := c.Domains
	if domains == nil {
		domains = []string{}
	}
	inUse := c.InUseCount
	if inbounds != nil {
		inUse = len(inbounds)
	}
	return certificateDTO{
		ID:                c.ID,
		Name:              c.Name,
		Domains:           domains,
		Source:            c.Source,
		NotBefore:         c.NotBefore,
		NotAfter:          c.NotAfter,
		Issuer:            c.Issuer,
		FingerprintSHA256: c.FingerprintSHA256,
		ACMEAccountID:     c.ACMEAccountID,
		DNSCredentialID:   c.DNSCredentialID,
		AutoRenew:         c.AutoRenew,
		LastRenewAt:       c.LastRenewAt,
		NextRenewAt:       c.NextRenewAt,
		LastError:         c.LastRenewError,
		RenewFailures:     c.RenewFailures,
		NeedsReentry:      c.NeedsReentry,
		InUseCount:        inUse,
		ExpiringSoon:      s.certs != nil && s.certs.IsExpiringSoon(c),
		Inbounds:          inbounds,
		CreatedAt:         c.CreatedAt,
		UpdatedAt:         c.UpdatedAt,
	}
}

func toDNSCredentialDTO(c store.DNSCredential) dnsCredentialDTO {
	return dnsCredentialDTO{
		ID:           c.ID,
		Name:         c.Name,
		Provider:     c.Provider,
		ZoneHint:     c.ZoneHint,
		NeedsReentry: c.NeedsReentry,
		CreatedAt:    c.CreatedAt,
	}
}

// ---------- Certificates ----------

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListCertificates(r.Context())
	if err != nil {
		s.log.Error("list certificates failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]certificateDTO, 0, len(list))
	for _, c := range list {
		out = append(out, s.toCertificateDTO(c, nil))
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": out})
}

func (s *Server) handleGetCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid certificate id")
		return
	}
	c, err := s.store.GetCertificate(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		s.log.Error("get certificate failed", "cert_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	inbounds, err := s.store.ListInboundsByCertID(r.Context(), id)
	if err != nil {
		s.log.Error("list certificate inbounds failed", "cert_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if inbounds == nil {
		inbounds = []store.CertInboundRef{}
	}
	writeJSON(w, http.StatusOK, s.toCertificateDTO(c, inbounds))
}

func (s *Server) handleUploadCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name    string `json:"name"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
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
	meta, err := certs.ParseAndValidateBundle(req.CertPEM, req.KeyPEM, time.Unix(store.Now(), 0))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	encKey, err := s.certs.EncryptKey([]byte(strings.TrimSpace(req.KeyPEM)))
	if err != nil {
		s.log.Error("encrypt certificate key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	created, err := s.store.CreateCertificate(r.Context(), store.Certificate{
		Name:              name,
		Domains:           meta.Domains,
		Source:            "upload",
		CertPEM:           strings.TrimSpace(req.CertPEM),
		KeyPEMEnc:         encKey,
		NotBefore:         meta.NotBefore,
		NotAfter:          meta.NotAfter,
		Issuer:            meta.Issuer,
		FingerprintSHA256: meta.FingerprintSHA256,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "certificate name already exists")
			return
		}
		s.log.Error("create uploaded certificate failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "cert.upload", created.Name, map[string]any{
		"cert_id":            created.ID,
		"domains":            created.Domains,
		"fingerprint_sha256": created.FingerprintSHA256,
		"key_pem":            "***",
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, s.toCertificateDTO(created, []store.CertInboundRef{}))
}

func (s *Server) handleSelfSignedCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name    string   `json:"name"`
		Domains []string `json:"domains"`
		Days    int      `json:"days"`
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
	if req.Days == 0 {
		req.Days = 3650
	}
	certPEM, keyPEM, meta, err := certs.GenerateSelfSigned(req.Domains, req.Days)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	encKey, err := s.certs.EncryptKey([]byte(keyPEM))
	if err != nil {
		s.log.Error("encrypt selfsigned key failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	created, err := s.store.CreateCertificate(r.Context(), store.Certificate{
		Name:              name,
		Domains:           meta.Domains,
		Source:            "selfsigned",
		CertPEM:           certPEM,
		KeyPEMEnc:         encKey,
		NotBefore:         meta.NotBefore,
		NotAfter:          meta.NotAfter,
		Issuer:            meta.Issuer,
		FingerprintSHA256: meta.FingerprintSHA256,
	})
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "certificate name already exists")
			return
		}
		s.log.Error("create selfsigned certificate failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "cert.selfsigned", created.Name, map[string]any{
		"cert_id":            created.ID,
		"domains":            created.Domains,
		"days":               req.Days,
		"fingerprint_sha256": created.FingerprintSHA256,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, s.toCertificateDTO(created, []store.CertInboundRef{}))
}

func (s *Server) handleACMEIssueCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		Name            string   `json:"name"`
		Domains         []string `json:"domains"`
		DNSCredentialID int64    `json:"dns_credential_id"`
		Email           string   `json:"email"`
		AutoRenew       *bool    `json:"auto_renew"`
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
	if len(req.Domains) == 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "domains must not be empty")
		return
	}
	if req.DNSCredentialID <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "dns_credential_id is required")
		return
	}
	autoRenew := true
	if req.AutoRenew != nil {
		autoRenew = *req.AutoRenew
	}

	task, err := s.certs.StartACMEIssue(r.Context(), name, req.Domains, req.DNSCredentialID, req.Email, autoRenew, admin.Username, clientIPString(r))
	if err != nil {
		if errors.Is(err, certs.ErrCertBusy) {
			writeError(w, http.StatusConflict, "cert_busy", "an ACME operation for this certificate is already in progress")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "bad_request", "dns credential not found")
			return
		}
		if errors.Is(err, certs.ErrDNSCredNeedsReentry) {
			writeError(w, http.StatusBadRequest, "needs_reentry", err.Error())
			return
		}
		if errors.Is(err, certs.ErrProviderDisabled) {
			writeError(w, http.StatusBadRequest, "provider_disabled", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"task_id": task.ID,
		"status":  task.Status,
	})
}

func (s *Server) handleRenewCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid certificate id")
		return
	}
	task, err := s.certs.StartRenew(r.Context(), id, admin.Username, clientIPString(r))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		if errors.Is(err, certs.ErrCertBusy) {
			writeError(w, http.StatusConflict, "cert_busy", "renewal for this certificate is already in progress")
			return
		}
		if errors.Is(err, certs.ErrCertNeedsReentry) {
			writeError(w, http.StatusBadRequest, "needs_reentry", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"task_id": task.ID,
		"status":  task.Status,
	})
}

func (s *Server) handleGetCertTask(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid task id")
		return
	}
	task, ok := s.certs.GetTask(id)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "task not found")
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func (s *Server) handleUpdateCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid certificate id")
		return
	}
	existing, err := s.store.GetCertificate(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		s.log.Error("get certificate for update failed", "cert_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var req struct {
		Name      *string `json:"name"`
		AutoRenew *bool   `json:"auto_renew"`
		CertPEM   *string `json:"cert_pem"`
		KeyPEM    *string `json:"key_pem"`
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
	autoRenew := existing.AutoRenew
	if req.AutoRenew != nil {
		autoRenew = *req.AutoRenew
	}

	// 先完成证书材料校验与加密，再写入元数据，避免部分写入。
	var (
		hasMaterial bool
		meta        certs.CertMeta
		encKey      string
	)
	if req.CertPEM != nil || req.KeyPEM != nil {
		if req.CertPEM == nil || req.KeyPEM == nil {
			writeError(w, http.StatusBadRequest, "bad_request", "cert_pem and key_pem must both be provided when replacing certificate material")
			return
		}
		var verr error
		meta, verr = certs.ParseAndValidateBundle(*req.CertPEM, *req.KeyPEM, time.Unix(store.Now(), 0))
		if verr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", verr.Error())
			return
		}
		var eerr error
		encKey, eerr = s.certs.EncryptKey([]byte(strings.TrimSpace(*req.KeyPEM)))
		if eerr != nil {
			s.log.Error("encrypt updated certificate key failed", "cert_id", id, "err", eerr)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		hasMaterial = true
	}

	updated, err := s.store.UpdateCertificateMeta(r.Context(), id, name, autoRenew)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "conflict", "certificate name already exists")
			return
		}
		s.log.Error("update certificate meta failed", "cert_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var affectedNodes []int64
	if hasMaterial {
		updated, affectedNodes, err = s.store.UpdateCertificateMaterialAndBumpNodes(r.Context(), store.Certificate{
			ID:                id,
			Domains:           meta.Domains,
			CertPEM:           strings.TrimSpace(*req.CertPEM),
			KeyPEMEnc:         encKey,
			NotBefore:         meta.NotBefore,
			NotAfter:          meta.NotAfter,
			Issuer:            meta.Issuer,
			FingerprintSHA256: meta.FingerprintSHA256,
		})
		if err != nil {
			s.log.Error("update certificate material failed", "cert_id", id, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		for _, nid := range affectedNodes {
			s.hub.NotifyConfigChanged(nid)
		}
	}

	inbounds, _ := s.store.ListInboundsByCertID(r.Context(), id)
	if inbounds == nil {
		inbounds = []store.CertInboundRef{}
	}
	auditDetail := map[string]any{
		"cert_id":    id,
		"auto_renew": updated.AutoRenew,
	}
	if req.CertPEM != nil {
		auditDetail["key_pem"] = "***"
		auditDetail["fingerprint_sha256"] = updated.FingerprintSHA256
		auditDetail["affected_nodes"] = affectedNodes
	}
	s.audit(r.Context(), admin.Username, "cert.update", updated.Name, auditDetail, clientIPString(r))
	writeJSON(w, http.StatusOK, s.toCertificateDTO(updated, inbounds))
}

func (s *Server) handleDeleteCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid certificate id")
		return
	}
	existing, err := s.store.GetCertificate(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		s.log.Error("get certificate for delete failed", "cert_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	refs, err := s.store.DeleteCertificate(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrCertInUse) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": map[string]any{
					"code":    "cert_in_use",
					"message": fmt.Sprintf("certificate is referenced by %d inbound(s)", len(refs)),
				},
				"inbounds": refs,
			})
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		s.log.Error("delete certificate failed", "cert_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.audit(r.Context(), admin.Username, "cert.delete", existing.Name, map[string]any{"cert_id": id}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- DNS Credentials ----------
