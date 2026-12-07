package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"zproxy/internal/wire"
)

func TestXHTTPSplitAPIAndRelayGuard(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)
	cookie := loginForTest(t, srv, "admin", "adminpass")

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create two nodes (landing + relay).
	rec := doJSON(http.MethodPost, "/api/nodes", map[string]any{"name": "landing", "address": "203.0.113.10"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create landing node: %d %s", rec.Code, rec.Body.String())
	}
	var landingResp struct {
		Node struct {
			ID int64 `json:"id"`
		} `json:"node"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &landingResp)
	landingNode := landingResp.Node

	rec = doJSON(http.MethodPost, "/api/nodes", map[string]any{"name": "relay", "address": "203.0.113.20"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create relay node: %d %s", rec.Code, rec.Body.String())
	}
	var relayResp struct {
		Node struct {
			ID int64 `json:"id"`
		} `json:"node"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &relayResp)
	relayNode := relayResp.Node

	// Generate REALITY keypair.
	rec = doJSON(http.MethodPost, "/api/inbounds/reality-keypair", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("reality-keypair: %d %s", rec.Code, rec.Body.String())
	}
	var kp struct {
		PrivateKey string `json:"private_key"`
		ShortID    string `json:"short_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &kp)

	// Create REALITY inbound.
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landingNode.ID), map[string]any{
		"tag":      "reality-443",
		"protocol": "vless",
		"listen":   "::",
		"port":     443,
		"settings": map[string]any{
			"decryption": "none",
			"udp":        true,
			"transport":  map[string]any{"type": "tcp"},
			"security": map[string]any{
				"type": "reality",
				"reality": map[string]any{
					"dest":         "www.microsoft.com:443",
					"server_names": []string{"www.microsoft.com"},
					"private_key":  kp.PrivateKey,
					"short_ids":    []string{kp.ShortID},
				},
			},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create reality inbound: %d %s", rec.Code, rec.Body.String())
	}
	var realityInb struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &realityInb)

	// Create loopback plaintext XHTTP inbound bound to REALITY.
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landingNode.ID), map[string]any{
		"tag":      "xhttp-split",
		"protocol": "vless",
		"listen":   "127.0.0.1",
		"port":     18321,
		"settings": map[string]any{
			"decryption": "none",
			"udp":        true,
			"transport":  map[string]any{"type": "xhttp", "path": "/xhttp", "mode": "packet-up"},
			"security":   map[string]any{"type": "none"},
		},
		"xhttp_split": map[string]any{
			"download_inbound_id": realityInb.ID,
			"cdn_host":            "cdn.example.com",
			"cdn_port":            443,
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create xhttp split inbound: %d %s", rec.Code, rec.Body.String())
	}
	var xhttpInb struct {
		ID         int64 `json:"id"`
		XHTTPSplit *struct {
			DownloadInboundID  int64  `json:"download_inbound_id"`
			DownloadInboundTag string `json:"download_inbound_tag"`
		} `json:"xhttp_split"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &xhttpInb)
	if xhttpInb.XHTTPSplit == nil || xhttpInb.XHTTPSplit.DownloadInboundID != realityInb.ID || xhttpInb.XHTTPSplit.DownloadInboundTag != "reality-443" {
		t.Fatalf("unexpected xhttp_split in response: %+v", xhttpInb.XHTTPSplit)
	}

	// Verify REALITY inbound now has auto-added fallback.
	rec = doJSON(http.MethodGet, fmt.Sprintf("/api/inbounds/%d", realityInb.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get reality inbound: %d %s", rec.Code, rec.Body.String())
	}
	var realityDetail struct {
		Settings wire.VLESSSettings `json:"settings"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &realityDetail)
	if len(realityDetail.Settings.Fallbacks) != 1 || realityDetail.Settings.Fallbacks[0].Dest != "127.0.0.1:18321" {
		t.Fatalf("expected auto-added fallback on reality inbound, got %+v", realityDetail.Settings.Fallbacks)
	}

	// Relay pointing to loopback plaintext XHTTP must return 400 relay_unsupported.
	rec = doJSON(http.MethodPost, fmt.Sprintf("/api/inbounds/%d/relays", xhttpInb.ID), map[string]any{
		"items": []map[string]any{{"node_id": relayNode.ID, "port": 28321}},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 relay_unsupported, got %d %s", rec.Code, rec.Body.String())
	}
	var errResp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &errResp)
	if errResp.Error.Code != "relay_unsupported" {
		t.Fatalf("expected code relay_unsupported, got %q (%s)", errResp.Error.Code, rec.Body.String())
	}

	// Disabling or deleting referenced REALITY must return 409 inbound_in_use with referencing_inbounds.
	for _, tc := range []struct {
		name   string
		method string
		body   any
	}{
		{"disable", http.MethodPut, map[string]any{"enabled": false}},
		{"delete", http.MethodDelete, nil},
	} {
		rec = doJSON(tc.method, fmt.Sprintf("/api/inbounds/%d", realityInb.ID), tc.body)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s reality: expected 409, got %d %s", tc.name, rec.Code, rec.Body.String())
		}
		var conflictResp struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
			ReferencingInbounds []struct {
				ID  int64  `json:"id"`
				Tag string `json:"tag"`
			} `json:"referencing_inbounds"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &conflictResp)
		if conflictResp.Error.Code != "inbound_in_use" || len(conflictResp.ReferencingInbounds) != 1 || conflictResp.ReferencingInbounds[0].Tag != "xhttp-split" {
			t.Fatalf("%s reality: unexpected 409 body: %s", tc.name, rec.Body.String())
		}
	}

	// Unbind xhttp_split via explicit null -> removes fallback -> deleting REALITY now succeeds.
	rec = doJSON(http.MethodPut, fmt.Sprintf("/api/inbounds/%d", xhttpInb.ID), map[string]any{"xhttp_split": nil})
	if rec.Code != http.StatusOK {
		t.Fatalf("unbind xhttp_split: %d %s", rec.Code, rec.Body.String())
	}
	rec = doJSON(http.MethodDelete, fmt.Sprintf("/api/inbounds/%d", realityInb.ID), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete unbound reality: %d %s", rec.Code, rec.Body.String())
	}
}
