package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDCY1RealityDecoyValidationAndLoopbackDest(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	ctx := context.Background()

	// 登录
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()

	doReq := func(method, path string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		var body *bytes.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		} else {
			body = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, body)
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 创建节点 + 证书 + 生成 Reality 密钥对
	node, err := st.CreateNode(ctx, "dcy1-node", "127.0.0.1", "dcy1-token-hash")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	certRec := doReq(http.MethodPost, "/api/certificates/selfsigned", map[string]any{
		"name":    "dcy1-cert",
		"domains": []string{"decoy.example.test"},
	})
	if certRec.Code != http.StatusCreated {
		t.Fatalf("create selfsigned cert: %d %s", certRec.Code, certRec.Body.String())
	}
	var certDTO struct {
		ID int64 `json:"id"`
	}
	_ = json.NewDecoder(certRec.Body).Decode(&certDTO)

	kpRec := doReq(http.MethodPost, "/api/inbounds/reality-keypair", map[string]any{})
	var kp struct {
		PrivateKey string `json:"private_key"`
	}
	_ = json.NewDecoder(kpRec.Body).Decode(&kp)

	inbPath := fmt.Sprintf("/api/nodes/%d/inbounds", node.ID)

	// 1. 非偷自己模式允许回环地址 dest (127.0.0.1:8443)
	rec := doReq(http.MethodPost, inbPath, map[string]any{
		"tag":       "vless-loopback-dest",
		"protocol":  "vless",
		"listen":    "::",
		"port":      24441,
		"enabled":   true,
		"all_users": true,
		"settings": map[string]any{
			"flow":       "xtls-rprx-vision",
			"decryption": "none",
			"transport":  map[string]any{"type": "tcp"},
			"security": map[string]any{
				"type": "reality",
				"reality": map[string]any{
					"dest":         "127.0.0.1:8443",
					"server_names": []string{"decoy.example.test"},
					"private_key":  kp.PrivateKey,
					"short_ids":    []string{"0123456789abcdef"},
				},
			},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("loopback dest expected 201, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. 偷自己 static 模式：相对路径与 .. 被拒
	for _, badDir := range []string{"", "relative/dir", "/var/www/../etc"} {
		rec = doReq(http.MethodPost, inbPath, map[string]any{
			"tag":       "vless-bad-static",
			"protocol":  "vless",
			"listen":    "::",
			"port":      24442,
			"enabled":   true,
			"all_users": true,
			"settings": map[string]any{
				"flow":       "xtls-rprx-vision",
				"decryption": "none",
				"transport":  map[string]any{"type": "tcp"},
				"security": map[string]any{
					"type":    "reality",
					"cert_id": certDTO.ID,
					"reality": map[string]any{
						"server_names":     []string{"decoy.example.test"},
						"private_key":      kp.PrivateKey,
						"short_ids":        []string{"0123456789abcdef"},
						"decoy_mode":       "static",
						"decoy_static_dir": badDir,
					},
				},
			},
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad static dir %q: got %d, want 400 (%s)", badDir, rec.Code, rec.Body.String())
		}
	}

	// 3. 偷自己 proxy 模式：非法 URL 被拒
	for _, badURL := range []string{"", "ftp://example.com", "not-a-url"} {
		rec = doReq(http.MethodPost, inbPath, map[string]any{
			"tag":       "vless-bad-proxy",
			"protocol":  "vless",
			"listen":    "::",
			"port":      24442,
			"enabled":   true,
			"all_users": true,
			"settings": map[string]any{
				"flow":       "xtls-rprx-vision",
				"decryption": "none",
				"transport":  map[string]any{"type": "tcp"},
				"security": map[string]any{
					"type":    "reality",
					"cert_id": certDTO.ID,
					"reality": map[string]any{
						"server_names":   []string{"decoy.example.test"},
						"private_key":    kp.PrivateKey,
						"short_ids":      []string{"0123456789abcdef"},
						"decoy_mode":     "proxy",
						"decoy_upstream": badURL,
					},
				},
			},
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad proxy upstream %q: got %d, want 400 (%s)", badURL, rec.Code, rec.Body.String())
		}
	}

	// 4. 合法 static 模式创建成功并正确持久化
	rec = doReq(http.MethodPost, inbPath, map[string]any{
		"tag":       "vless-static-ok",
		"protocol":  "vless",
		"listen":    "::",
		"port":      24443,
		"enabled":   true,
		"all_users": true,
		"settings": map[string]any{
			"flow":       "xtls-rprx-vision",
			"decryption": "none",
			"transport":  map[string]any{"type": "tcp"},
			"security": map[string]any{
				"type":    "reality",
				"cert_id": certDTO.ID,
				"reality": map[string]any{
					"server_names":     []string{"decoy.example.test"},
					"private_key":      kp.PrivateKey,
					"short_ids":        []string{"0123456789abcdef"},
					"decoy_mode":       "static",
					"decoy_static_dir": "/var/www/decoy",
				},
			},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid static mode expected 201, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. 合法 proxy 模式创建成功
	rec = doReq(http.MethodPost, inbPath, map[string]any{
		"tag":       "vless-proxy-ok",
		"protocol":  "vless",
		"listen":    "::",
		"port":      24444,
		"enabled":   true,
		"all_users": true,
		"settings": map[string]any{
			"flow":       "xtls-rprx-vision",
			"decryption": "none",
			"transport":  map[string]any{"type": "tcp"},
			"security": map[string]any{
				"type":    "reality",
				"cert_id": certDTO.ID,
				"reality": map[string]any{
					"server_names":   []string{"decoy.example.test"},
					"private_key":    kp.PrivateKey,
					"short_ids":      []string{"0123456789abcdef"},
					"decoy_mode":     "proxy",
					"decoy_upstream": "http://127.0.0.1:8080",
				},
			},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid proxy mode expected 201, got %d %s", rec.Code, rec.Body.String())
	}
}
