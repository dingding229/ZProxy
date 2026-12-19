package certs

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"zproxy/internal/platform/db"
)

type certificateDTO struct {
	ID                int64            `json:"id"`
	Name              string           `json:"name"`
	Domains           []string         `json:"domains"`
	Source            string           `json:"source"`
	NotBefore         int64            `json:"not_before"`
	NotAfter          int64            `json:"not_after"`
	Issuer            string           `json:"issuer"`
	FingerprintSHA256 string           `json:"fingerprint_sha256"`
	ACMEAccountID     int64            `json:"acme_account_id,omitempty"`
	DNSCredentialID   int64            `json:"dns_credential_id,omitempty"`
	AutoRenew         bool             `json:"auto_renew"`
	LastRenewAt       int64            `json:"last_renew_at,omitempty"`
	NextRenewAt       int64            `json:"next_renew_at,omitempty"`
	LastError         string           `json:"last_error,omitempty"`
	RenewFailures     int              `json:"renew_failures"`
	NeedsReentry      bool             `json:"needs_reentry"`
	InUseCount        int              `json:"in_use_count"`
	ExpiringSoon      bool             `json:"expiring_soon"`
	Inbounds          []CertInboundRef `json:"inbounds,omitempty"`
	CreatedAt         int64            `json:"created_at"`
	UpdatedAt         int64            `json:"updated_at"`
}

type dnsCredentialDTO struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Provider     string `json:"provider"`
	ZoneHint     string `json:"zone_hint,omitempty"`
	NeedsReentry bool   `json:"needs_reentry"`
	CreatedAt    int64  `json:"created_at"`
}

func (s *HTTP) Register(mux *http.ServeMux) {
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

func (s *HTTP) toCertificateDTO(c Certificate, inbounds []CertInboundRef) certificateDTO {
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
		ExpiringSoon:      s.Certs != nil && s.Certs.IsExpiringSoon(c),
		Inbounds:          inbounds,
		CreatedAt:         c.CreatedAt,
		UpdatedAt:         c.UpdatedAt,
	}
}

func toDNSCredentialDTO(c DNSCredential) dnsCredentialDTO {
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

func (s *HTTP) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListCertificates(r.Context())
	if err != nil {
		s.ServerError(w, r, "handleListCertificates", err)
		return
	}
	out := make([]certificateDTO, 0, len(list))
	for _, c := range list {
		out = append(out, s.toCertificateDTO(c, nil))
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"certificates": out})
}

func (s *HTTP) handleGetCertificate(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid certificate id")
		return
	}
	c, err := s.Store.GetCertificate(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		s.ServerError(w, r, "handleGetCertificate", err)
		return
	}
	inbounds, err := s.Store.ListInboundsByCertID(r.Context(), id)
	if err != nil {
		s.ServerError(w, r, "handleGetCertificate", err)
		return
	}
	if inbounds == nil {
		inbounds = []CertInboundRef{}
	}
	s.WriteJSON(w, http.StatusOK, s.toCertificateDTO(c, inbounds))
}

func (s *HTTP) handleUploadCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req struct {
		Name    string `json:"name"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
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
	meta, err := ParseAndValidateBundle(req.CertPEM, req.KeyPEM, time.Unix(s.Now(), 0))
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	encKey, err := s.Certs.EncryptKey([]byte(strings.TrimSpace(req.KeyPEM)))
	if err != nil {
		s.ServerError(w, r, "handleUploadCertificate", err)
		return
	}
	created, err := s.Store.CreateCertificate(r.Context(), Certificate{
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
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "certificate name already exists")
			return
		}
		s.ServerError(w, r, "handleUploadCertificate", err)
		return
	}
	s.Audit(r.Context(), admin, "cert.upload", created.Name, map[string]any{
		"cert_id":            created.ID,
		"domains":            created.Domains,
		"fingerprint_sha256": created.FingerprintSHA256,
		"key_pem":            "***",
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusCreated, s.toCertificateDTO(created, []CertInboundRef{}))
}

func (s *HTTP) handleSelfSignedCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req struct {
		Name    string   `json:"name"`
		Domains []string `json:"domains"`
		Days    int      `json:"days"`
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
	if req.Days == 0 {
		req.Days = 3650
	}
	certPEM, keyPEM, meta, err := GenerateSelfSigned(req.Domains, req.Days)
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	encKey, err := s.Certs.EncryptKey([]byte(keyPEM))
	if err != nil {
		s.ServerError(w, r, "handleSelfSignedCertificate", err)
		return
	}
	created, err := s.Store.CreateCertificate(r.Context(), Certificate{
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
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "certificate name already exists")
			return
		}
		s.ServerError(w, r, "handleSelfSignedCertificate", err)
		return
	}
	s.Audit(r.Context(), admin, "cert.selfsigned", created.Name, map[string]any{
		"cert_id":            created.ID,
		"domains":            created.Domains,
		"days":               req.Days,
		"fingerprint_sha256": created.FingerprintSHA256,
	}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusCreated, s.toCertificateDTO(created, []CertInboundRef{}))
}

func (s *HTTP) handleACMEIssueCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	var req struct {
		Name            string   `json:"name"`
		Domains         []string `json:"domains"`
		DNSCredentialID int64    `json:"dns_credential_id"`
		Email           string   `json:"email"`
		AutoRenew       *bool    `json:"auto_renew"`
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
	if len(req.Domains) == 0 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "domains must not be empty")
		return
	}
	if req.DNSCredentialID <= 0 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "dns_credential_id is required")
		return
	}
	autoRenew := true
	if req.AutoRenew != nil {
		autoRenew = *req.AutoRenew
	}

	task, err := s.Certs.StartACMEIssue(r.Context(), name, req.Domains, req.DNSCredentialID, req.Email, autoRenew, admin, s.ClientIP(r))
	if err != nil {
		if errors.Is(err, ErrCertBusy) {
			s.WriteError(w, http.StatusConflict, "cert_busy", "an ACME operation for this certificate is already in progress")
			return
		}
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "dns credential not found")
			return
		}
		if errors.Is(err, ErrDNSCredNeedsReentry) {
			s.WriteError(w, http.StatusBadRequest, "needs_reentry", err.Error())
			return
		}
		if errors.Is(err, ErrProviderDisabled) {
			s.WriteError(w, http.StatusBadRequest, "provider_disabled", err.Error())
			return
		}
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.WriteJSON(w, http.StatusAccepted, map[string]any{
		"task_id": task.ID,
		"status":  task.Status,
	})
}

func (s *HTTP) handleRenewCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid certificate id")
		return
	}
	task, err := s.Certs.StartRenew(r.Context(), id, admin, s.ClientIP(r))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		if errors.Is(err, ErrCertBusy) {
			s.WriteError(w, http.StatusConflict, "cert_busy", "renewal for this certificate is already in progress")
			return
		}
		if errors.Is(err, ErrCertNeedsReentry) {
			s.WriteError(w, http.StatusBadRequest, "needs_reentry", err.Error())
			return
		}
		s.WriteError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.WriteJSON(w, http.StatusAccepted, map[string]any{
		"task_id": task.ID,
		"status":  task.Status,
	})
}

func (s *HTTP) handleGetCertTask(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid task id")
		return
	}
	task, ok := s.Certs.GetTask(id)
	if !ok {
		s.WriteError(w, http.StatusNotFound, "not_found", "task not found")
		return
	}
	s.WriteJSON(w, http.StatusOK, task)
}

func (s *HTTP) handleUpdateCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid certificate id")
		return
	}
	existing, err := s.Store.GetCertificate(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		s.ServerError(w, r, "handleUpdateCertificate", err)
		return
	}

	var req struct {
		Name      *string `json:"name"`
		AutoRenew *bool   `json:"auto_renew"`
		CertPEM   *string `json:"cert_pem"`
		KeyPEM    *string `json:"key_pem"`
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
	autoRenew := existing.AutoRenew
	if req.AutoRenew != nil {
		autoRenew = *req.AutoRenew
	}

	// 先完成证书材料校验与加密，再写入元数据，避免部分写入。
	var (
		hasMaterial bool
		meta        CertMeta
		encKey      string
	)
	if req.CertPEM != nil || req.KeyPEM != nil {
		if req.CertPEM == nil || req.KeyPEM == nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", "cert_pem and key_pem must both be provided when replacing certificate material")
			return
		}
		var verr error
		meta, verr = ParseAndValidateBundle(*req.CertPEM, *req.KeyPEM, time.Unix(s.Now(), 0))
		if verr != nil {
			s.WriteError(w, http.StatusBadRequest, "bad_request", verr.Error())
			return
		}
		var eerr error
		encKey, eerr = s.Certs.EncryptKey([]byte(strings.TrimSpace(*req.KeyPEM)))
		if eerr != nil {
			s.ServerError(w, r, "handleUpdateCertificate", eerr)
			return
		}
		hasMaterial = true
	}

	updated, err := s.Store.UpdateCertificateMeta(r.Context(), id, name, autoRenew)
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			s.WriteError(w, http.StatusConflict, "conflict", "certificate name already exists")
			return
		}
		s.ServerError(w, r, "handleUpdateCertificate", err)
		return
	}

	var affectedNodes []int64
	if hasMaterial {
		updated, affectedNodes, err = s.Store.UpdateCertificateMaterialAndBumpNodes(r.Context(), Certificate{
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
			s.ServerError(w, r, "handleUpdateCertificate", err)
			return
		}
		for _, nid := range affectedNodes {
			s.Hub.NotifyConfigChanged(nid)
		}
	}

	inbounds, _ := s.Store.ListInboundsByCertID(r.Context(), id)
	if inbounds == nil {
		inbounds = []CertInboundRef{}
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
	s.Audit(r.Context(), admin, "cert.update", updated.Name, auditDetail, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, s.toCertificateDTO(updated, inbounds))
}

func (s *HTTP) handleDeleteCertificate(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := s.Session(r.Context())
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid certificate id")
		return
	}
	existing, err := s.Store.GetCertificate(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		s.ServerError(w, r, "handleDeleteCertificate", err)
		return
	}

	refs, err := s.Store.DeleteCertificate(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrCertInUse) {
			s.WriteJSON(w, http.StatusConflict, map[string]any{
				"error": map[string]any{
					"code":    "cert_in_use",
					"message": fmt.Sprintf("certificate is referenced by %d inbound(s)", len(refs)),
				},
				"inbounds": refs,
			})
			return
		}
		if errors.Is(err, db.ErrNotFound) {
			s.WriteError(w, http.StatusNotFound, "not_found", "certificate not found")
			return
		}
		s.ServerError(w, r, "handleDeleteCertificate", err)
		return
	}

	s.Audit(r.Context(), admin, "cert.delete", existing.Name, map[string]any{"cert_id": id}, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---------- DNS Credentials ----------
