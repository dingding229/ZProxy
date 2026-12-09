package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/wire"
)

func TestV9EShadowTLSInboundValidationAndCredentials(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	ctx := context.Background()
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}

	// 1. Create user -> shadowtls_pass auto-generated; reset-credentials rotates it.
	rec := doJSON(http.MethodPost, "/api/users", map[string]any{"name": "stls-user"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", rec.Code, rec.Body.String())
	}
	var userDTO struct {
		ID            int64  `json:"id"`
		ShadowTLSPass string `json:"shadowtls_pass"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &userDTO)
	if userDTO.ShadowTLSPass == "" {
		t.Fatalf("expected auto-generated shadowtls_pass")
	}

	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/users/%d/reset-credentials", userDTO.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset creds: %d %s", rec.Code, rec.Body.String())
	}
	var rotated struct {
		ShadowTLSPass string `json:"shadowtls_pass"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &rotated)
	if rotated.ShadowTLSPass == "" || rotated.ShadowTLSPass == userDTO.ShadowTLSPass {
		t.Fatalf("expected shadowtls_pass to rotate, old=%q new=%q", userDTO.ShadowTLSPass, rotated.ShadowTLSPass)
	}

	// 2. Create node
	rec = doJSON(http.MethodPost, "/api/nodes", map[string]any{
		"name":    "node-stls",
		"address": "10.0.0.1",
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", rec.Code, rec.Body.String())
	}
	var nodeResp struct {
		Node struct {
			ID int64 `json:"id"`
		} `json:"node"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &nodeResp)
	nodeID := nodeResp.Node.ID

	// 3. Valid SS2022 + ShadowTLS v3 (default handshake normalized to www.microsoft.com:443)
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":       "ss2022-stls",
		"protocol":  wire.ProtoSS2022,
		"port":      8443,
		"all_users": true,
		"settings": map[string]any{
			"method": "2022-blake3-aes-128-gcm",
			"udp":    true,
			"shadowtls": map[string]any{
				"enabled":     true,
				"strict_mode": true,
			},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create ss2022+stls: %d %s", rec.Code, rec.Body.String())
	}
	var inbDTO struct {
		Settings json.RawMessage `json:"settings"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &inbDTO)
	var parsedSS2022 wire.SS2022Settings
	if err := json.Unmarshal(inbDTO.Settings, &parsedSS2022); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	if parsedSS2022.ShadowTLS == nil || !parsedSS2022.ShadowTLS.Enabled ||
		parsedSS2022.ShadowTLS.Version != 3 ||
		parsedSS2022.ShadowTLS.Handshake != "www.microsoft.com:443" ||
		!parsedSS2022.ShadowTLS.StrictMode {
		t.Fatalf("unexpected normalized shadowtls: %+v", parsedSS2022.ShadowTLS)
	}

	// 4. Invalid ShadowTLS version rejected
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":       "ss-bad-ver",
		"protocol":  wire.ProtoShadowsocks,
		"port":      8444,
		"all_users": true,
		"settings": map[string]any{
			"method": "aes-256-gcm",
			"udp":    true,
			"shadowtls": map[string]any{
				"enabled": true,
				"version": 2,
			},
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for version=2, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Snell v5 with obfs=http + ShadowTLS rejected
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":       "snell-bad-obfs",
		"protocol":  wire.ProtoSnell,
		"all_users": true,
		"settings": map[string]any{
			"version":          5,
			"obfs":             "http",
			"port_range_start": 30000,
			"port_range_end":   30010,
			"shadowtls": map[string]any{
				"enabled": true,
			},
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for snell obfs=http + shadowtls, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. Valid Snell v5 with obfs=off + ShadowTLS succeeds, and configbuild populates ShadowTLSPass
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", nodeID), map[string]any{
		"tag":       "snell-stls",
		"protocol":  wire.ProtoSnell,
		"all_users": true,
		"settings": map[string]any{
			"version":          5,
			"obfs":             "off",
			"port_range_start": 30000,
			"port_range_end":   30010,
			"shadowtls": map[string]any{
				"enabled":   true,
				"handshake": "www.apple.com",
			},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create snell+stls: %d %s", rec.Code, rec.Body.String())
	}

	cfg, err := configbuild.BuildForNode(ctx, st, nodeID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	if len(cfg.Inbounds) != 2 {
		t.Fatalf("expected 2 inbounds in ConfigApply, got %d", len(cfg.Inbounds))
	}
	for _, inb := range cfg.Inbounds {
		if len(inb.Users) != 1 || inb.Users[0].ShadowTLSPass != rotated.ShadowTLSPass {
			t.Fatalf("inbound %s users = %+v, want ShadowTLSPass=%q", inb.Tag, inb.Users, rotated.ShadowTLSPass)
		}
	}
}
