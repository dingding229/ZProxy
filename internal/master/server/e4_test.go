package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/certs"
	"zproxy/internal/master/config"
	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestE4CertificatesAndInboundCertRef(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	_ = writeFileHelper(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+dataDir+"\n"))
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	certSvc := certs.NewService(st, dataDir, log)
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log, hub.WithCertResolver(certSvc))
	t.Cleanup(func() { h.Close() })
	srv := server.New(&cfg, st, authSvc, h, log, server.WithCerts(certSvc))

	// Login
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie")
	}
	cookie := cookies[0]

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Create a node
	rec := doJSON(http.MethodPost, "/api/nodes", map[string]any{"name": "e4-node", "address": "10.0.0.1"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rec.Code, rec.Body.String())
	}
	var nodeResp struct {
		Node struct {
			ID       int64 `json:"id"`
			Revision int64 `json:"revision"`
		} `json:"node"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &nodeResp)
	nodeID := nodeResp.Node.ID

	// 2. Generate self-signed cert in certificate library
	rec = doJSON(http.MethodPost, "/api/certificates/selfsigned", map[string]any{
		"name":    "lab-cert",
		"domains": []string{"a.zproxy.test"},
		"days":    90,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("selfsigned cert: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("private key leaked in selfsigned response")
	}
	var certResp struct {
		ID                int64  `json:"id"`
		FingerprintSHA256 string `json:"fingerprint_sha256"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &certResp)
	certID := certResp.ID

	// 3. Mutual exclusivity: both cert_id and inline cert_pem/key_pem -> 400
	inlineCert, inlineKey, _, err := certs.GenerateSelfSigned([]string{"inline.test"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":      "tr-both",
		"protocol": wire.ProtoTrojan,
		"port":     18443,
		"settings": map[string]any{
			"transport": map[string]any{"type": "tcp"},
			"security": map[string]any{
				"type":     "tls",
				"cert_id":  certID,
				"cert_pem": inlineCert,
				"key_pem":  inlineKey,
			},
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when both cert_id and inline PEM provided, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Nonexistent cert_id -> 400
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":      "tr-missing",
		"protocol": wire.ProtoTrojan,
		"port":     18443,
		"settings": map[string]any{
			"transport": map[string]any{"type": "tcp"},
			"security":  map[string]any{"type": "tls", "cert_id": 9999},
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing cert_id, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Valid Trojan inbound referencing cert_id -> 201 + cert_ref present
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":      "tr-cert",
		"protocol": wire.ProtoTrojan,
		"port":     18443,
		"settings": map[string]any{
			"transport": map[string]any{"type": "tcp"},
			"security":  map[string]any{"type": "tls", "cert_id": certID},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create trojan with cert_id: %d %s", rec.Code, rec.Body.String())
	}
	var inbResp struct {
		ID      int64 `json:"id"`
		CertRef *struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"cert_ref"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &inbResp)
	if inbResp.CertRef == nil || inbResp.CertRef.ID != certID || inbResp.CertRef.Name != "lab-cert" {
		t.Fatalf("expected cert_ref populated, got %+v", inbResp.CertRef)
	}

	// 6. configbuild expands cert_id into inline cert_pem/key_pem for Agent
	built, err := configbuild.BuildForNodeWithResolver(ctx, st, nodeID, certSvc)
	if err != nil {
		t.Fatalf("BuildForNodeWithResolver: %v", err)
	}
	if len(built.Inbounds) != 1 {
		t.Fatalf("expected 1 inbound, got %d", len(built.Inbounds))
	}
	if strings.Contains(string(built.Inbounds[0].Settings), `"cert_id"`) {
		t.Fatalf("agent config must not contain cert_id: %s", string(built.Inbounds[0].Settings))
	}
	var tsSettings wire.TrojanSettings
	if err := json.Unmarshal(built.Inbounds[0].Settings, &tsSettings); err != nil {
		t.Fatalf("unmarshal expanded trojan settings: %v", err)
	}
	if !strings.Contains(tsSettings.Security.CertPEM, "BEGIN CERTIFICATE") || !strings.Contains(tsSettings.Security.KeyPEM, "PRIVATE KEY") {
		t.Fatalf("expected expanded inline cert_pem and key_pem")
	}

	// 7. Deleting referenced cert -> 409 cert_in_use with inbounds list
	rec = doJSON(http.MethodDelete, fmt.Sprintf("/api/certificates/%d", certID), nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 cert_in_use, got %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "cert_in_use") || !strings.Contains(rec.Body.String(), "tr-cert") {
		t.Fatalf("unexpected 409 body: %s", rec.Body.String())
	}

	// 8. Replacing certificate material via PUT bumps referencing node revision
	beforeNode, _ := st.GetNode(ctx, nodeID)
	newCert, newKey, _, _ := certs.GenerateSelfSigned([]string{"a.zproxy.test"}, 120)
	rec = doJSON(http.MethodPut, fmt.Sprintf("/api/certificates/%d", certID), map[string]any{
		"cert_pem": newCert,
		"key_pem":  newKey,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update cert material: %d %s", rec.Code, rec.Body.String())
	}
	afterNode, _ := st.GetNode(ctx, nodeID)
	if afterNode.Revision <= beforeNode.Revision {
		t.Fatalf("expected node revision to bump: before=%d after=%d", beforeNode.Revision, afterNode.Revision)
	}

	// 9. Delete inbound, then deleting cert succeeds
	rec = doJSON(http.MethodDelete, fmt.Sprintf("/api/inbounds/%d", inbResp.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete inbound: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(http.MethodDelete, fmt.Sprintf("/api/certificates/%d", certID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete unreferenced cert: %d %s", rec.Code, rec.Body.String())
	}

	// 10. DNS credentials CRUD (token never returned) + ACME settings
	rec = doJSON(http.MethodPost, "/api/dns-credentials", map[string]any{
		"name":      "cf-prod",
		"provider":  "cloudflare",
		"token":     "cf-secret-token-xyz",
		"zone_hint": "example.com",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create dns cred: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "cf-secret-token-xyz") {
		t.Fatalf("dns token leaked in response")
	}
	rec = doJSON(http.MethodGet, "/api/dns-credentials", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "cf-secret-token-xyz") {
		t.Fatalf("list dns creds failed or leaked token: %d %s", rec.Code, rec.Body.String())
	}

	rec = doJSON(http.MethodPut, "/api/acme-settings", map[string]any{
		"directory_url": certs.LetsEncryptStaging,
		"default_email": "ops@example.com",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put acme settings: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(http.MethodGet, "/api/acme-settings", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ops@example.com") {
		t.Fatalf("get acme settings: %d %s", rec.Code, rec.Body.String())
	}
}
