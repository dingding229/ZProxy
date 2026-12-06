package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func newTestServer(t *testing.T, trusted []string) (*server.Server, *store.Store, *hub.Hub) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	if len(trusted) > 0 {
		// 直接用 Load 默认值，下面重新通过 YAML 载入以触发 normalize()
		var buf bytes.Buffer
		buf.WriteString("listen: 127.0.0.1:0\ndata_dir: " + t.TempDir() + "\ntrusted_proxies:\n")
		for _, p := range trusted {
			buf.WriteString("  - " + p + "\n")
		}
		if err := writeFileHelper(cfgPath, buf.Bytes()); err != nil {
			t.Fatalf("write cfg: %v", err)
		}
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })

	srv := server.New(&cfg, st, authSvc, h, log)
	return srv, st, h
}

func writeFileHelper(path string, data []byte) error {
	return osWriteFile(path, data)
}

func TestXFFParsing(t *testing.T) {
	srv, _, _ := newTestServer(t, []string{"127.0.0.1/32", "10.0.0.0/8"})

	cases := []struct {
		name       string
		remoteAddr string
		xff        string
		xRealIP    string
		wantIP     string
	}{
		{
			name:       "untrusted remote ignores XFF",
			remoteAddr: "203.0.113.5:1234",
			xff:        "198.51.100.1",
			wantIP:     "203.0.113.5",
		},
		{
			name:       "trusted remote uses rightmost untrusted in XFF",
			remoteAddr: "127.0.0.1:1234",
			xff:        "198.51.100.1, 203.0.113.9, 10.1.2.3",
			wantIP:     "203.0.113.9",
		},
		{
			name:       "trusted remote falls back to X-Real-IP",
			remoteAddr: "127.0.0.1:1234",
			xRealIP:    "198.51.100.7",
			wantIP:     "198.51.100.7",
		},
		{
			name:       "trusted remote all trusted in XFF",
			remoteAddr: "127.0.0.1:1234",
			xff:        "10.0.0.2, 10.0.0.3",
			wantIP:     "10.0.0.2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 登录一次，验证写入 audit_logs 的 IP 字段
			body := `{"username":"admin","password":"wrong"}`
			req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if tc.xRealIP != "" {
				req.Header.Set("X-Real-IP", tc.xRealIP)
			}
			rr := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d", rr.Code)
			}
		})
	}

	// 验证审计日志中记录的 IP 与预期一致（倒序）
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.0.2.50:9999"
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()

	auditReq := httptest.NewRequest(http.MethodGet, "/api/audit-logs?limit=10", nil)
	for _, c := range cookies {
		auditReq.AddCookie(c)
	}
	auditRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(auditRR, auditReq)
	if auditRR.Code != http.StatusOK {
		t.Fatalf("audit logs failed: %d", auditRR.Code)
	}
	var resp struct {
		Logs []struct {
			Action string `json:"action"`
			IP     string `json:"ip"`
		} `json:"logs"`
	}
	if err := json.Unmarshal(auditRR.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal audit logs: %v", err)
	}
	if len(resp.Logs) < 5 {
		t.Fatalf("expected at least 5 audit logs, got %d", len(resp.Logs))
	}
	// 最新一条是成功的 login，接着倒序对应 cases
	for i := range cases {
		gotIP := resp.Logs[len(cases)-i].IP
		if gotIP != cases[i].wantIP {
			t.Fatalf("case %q: audit IP = %q, want %q", cases[i].name, gotIP, cases[i].wantIP)
		}
	}
}

func TestAuthMiddlewareAndNodeCRUD(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)

	// 1. 未登录访问 /api/nodes -> 401
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/nodes", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}

	// 2. 登录缺少 Content-Type: application/json -> 415
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	req.Header.Set("Content-Type", "text/plain")
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", rr.Code)
	}

	// 3. 正常登录
	req = httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:5000"
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != auth.SessionCookieName {
		t.Fatalf("missing session cookie")
	}

	// 4. 创建节点
	req = httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(`{"name":"us-1","address":"us.example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Host = "panel.example.com"
	req.AddCookie(cookies[0])
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create node failed: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		Node struct {
			ID     int64 `json:"id"`
			Online bool  `json:"online"`
			Status any   `json:"status"`
		} `json:"node"`
		Token          string `json:"token"`
		InstallCommand string `json:"install_command"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.Token == "" || !strings.Contains(created.InstallCommand, created.Token) {
		t.Fatalf("unexpected create response: %+v", created)
	}
	if created.Node.Online || created.Node.Status != nil {
		t.Fatalf("offline node should have online=false and status=null")
	}

	// 5. GET /api/nodes 不包含明文令牌
	req = httptest.NewRequest(http.MethodGet, "/api/nodes", nil)
	req.AddCookie(cookies[0])
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("list nodes: %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), created.Token) {
		t.Fatalf("list nodes response must not contain plaintext token")
	}

	// 6. 重置令牌
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/1/token", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookies[0])
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("reset token: %d %s", rr.Code, rr.Body.String())
	}
}

func TestChangePasswordWeakPassword(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)

	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:5000"
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed: %d", rr.Code)
	}
	cookie := rr.Result().Cookies()[0]

	// 少于 8 位 -> 400 weak_password
	req = httptest.NewRequest(http.MethodPut, "/api/auth/password", strings.NewReader(`{"old_password":"adminpass","new_password":"short77"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d %s", rr.Code, rr.Body.String())
	}
	var errResp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if errResp.Error.Code != "weak_password" {
		t.Fatalf("error code = %q, want weak_password", errResp.Error.Code)
	}

	// 至少 8 位 -> 200
	req = httptest.NewRequest(http.MethodPut, "/api/auth/password", strings.NewReader(`{"old_password":"adminpass","new_password":"strongpass8"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", rr.Code, rr.Body.String())
	}
}

func TestSPAHandlerBasePath(t *testing.T) {
	mockFS := fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte(`<!doctype html><html><head><base href="%ZP_BASE%"></head><body>ok</body></html>`)},
		"assets/app.js": &fstest.MapFile{Data: []byte(`console.log("ok")`)},
	}

	cases := []struct {
		name         string
		basePath     string
		reqIndexPath string
		reqRoutePath string
		reqAssetPath string
		wantBaseHref string
	}{
		{
			name:         "root base_path",
			basePath:     "/",
			reqIndexPath: "/",
			reqRoutePath: "/nodes/1",
			reqAssetPath: "/assets/app.js",
			wantBaseHref: `<base href="/">`,
		},
		{
			name:         "subpath base_path",
			basePath:     "/zproxy",
			reqIndexPath: "/zproxy/",
			reqRoutePath: "/zproxy/nodes/1",
			reqAssetPath: "/zproxy/assets/app.js",
			wantBaseHref: `<base href="/zproxy/">`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
			if err != nil {
				t.Fatalf("open store: %v", err)
			}
			defer st.Close()

			cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
			if err := writeFileHelper(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+t.TempDir()+"\nbase_path: "+tc.basePath+"\n")); err != nil {
				t.Fatalf("write cfg: %v", err)
			}
			cfg, err := config.Load(cfgPath)
			if err != nil {
				t.Fatalf("load cfg: %v", err)
			}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			authSvc := auth.NewService(st, &cfg, log)
			h := hub.New(st, log)
			defer h.Close()

			srv := server.New(&cfg, st, authSvc, h, log, server.WithWebFS(mockFS))

			for _, p := range []string{tc.reqIndexPath, tc.reqRoutePath} {
				rr := httptest.NewRecorder()
				srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
				if rr.Code != http.StatusOK {
					t.Fatalf("GET %s: status = %d", p, rr.Code)
				}
				if !strings.Contains(rr.Body.String(), tc.wantBaseHref) {
					t.Fatalf("GET %s: body %q missing %q", p, rr.Body.String(), tc.wantBaseHref)
				}
			}

			rr := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, tc.reqAssetPath, nil))
			if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `console.log("ok")`) {
				t.Fatalf("GET %s: status=%d body=%q", tc.reqAssetPath, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestSS2022InboundValidation(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)

	// 登录并创建节点
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.RemoteAddr = "127.0.0.1:5000"
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	cookie := loginRR.Result().Cookies()[0]

	nodeReq := httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(`{"name":"n1","address":"1.2.3.4"}`))
	nodeReq.Header.Set("Content-Type", "application/json")
	nodeReq.AddCookie(cookie)
	nodeRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(nodeRR, nodeReq)
	if nodeRR.Code != http.StatusCreated {
		t.Fatalf("create node: %d", nodeRR.Code)
	}

	// 1. chacha20 被拒绝 -> 400 method_not_supported
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/1/inbounds", strings.NewReader(
		`{"tag":"ss-cc","protocol":"ss2022","port":8388,"settings":{"method":"2022-blake3-chacha20-poly1305","udp":true}}`,
	))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "method_not_supported") {
		t.Fatalf("expected 400 method_not_supported, got %d %s", rr.Code, rr.Body.String())
	}

	// 2. 未知字段被拒绝 -> 400
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/1/inbounds", strings.NewReader(
		`{"tag":"ss-unk","protocol":"ss2022","port":8388,"settings":{"method":"2022-blake3-aes-128-gcm","unknown_field":1}}`,
	))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. 创建 aes-128 入站且不传 server_key -> 自动生成 16 字节 base64
	req = httptest.NewRequest(http.MethodPost, "/api/nodes/1/inbounds", strings.NewReader(
		`{"tag":"ss-128","protocol":"ss2022","port":8388,"settings":{"method":"2022-blake3-aes-128-gcm","udp":true}}`,
	))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create ss2022: %d %s", rr.Code, rr.Body.String())
	}
	var created struct {
		ID       int64 `json:"id"`
		Settings struct {
			Method    string `json:"method"`
			ServerKey string `json:"server_key"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	if created.Settings.ServerKey == "" {
		t.Fatalf("expected auto-generated server_key")
	}

	// 4. 修改为 aes-256 但仍传旧的 16 字节 server_key -> 400
	req = httptest.NewRequest(http.MethodPut, "/api/inbounds/1", strings.NewReader(
		`{"settings":{"method":"2022-blake3-aes-256-gcm","server_key":"`+created.Settings.ServerKey+`","udp":true}}`,
	))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong server_key length on method change, got %d %s", rr.Code, rr.Body.String())
	}

	// 5. 修改为 aes-256 且 server_key 置空 -> 自动重新生成 32 字节密钥
	req = httptest.NewRequest(http.MethodPut, "/api/inbounds/1", strings.NewReader(
		`{"settings":{"method":"2022-blake3-aes-256-gcm","server_key":"","udp":true}}`,
	))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on method change with regenerated key, got %d %s", rr.Code, rr.Body.String())
	}
}

func TestVLESSRealityInboundAPI(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.RemoteAddr = "127.0.0.1:5000"
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	cookie := loginRR.Result().Cookies()[0]

	nodeReq := httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(`{"name":"n1","address":"1.2.3.4"}`))
	nodeReq.Header.Set("Content-Type", "application/json")
	nodeReq.AddCookie(cookie)
	nodeRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(nodeRR, nodeReq)
	if nodeRR.Code != http.StatusCreated {
		t.Fatalf("create node: %d", nodeRR.Code)
	}

	// 1. 生成 reality 密钥对
	kpReq := httptest.NewRequest(http.MethodPost, "/api/inbounds/reality-keypair", strings.NewReader(`{}`))
	kpReq.Header.Set("Content-Type", "application/json")
	kpReq.AddCookie(cookie)
	kpRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(kpRR, kpReq)
	if kpRR.Code != http.StatusOK {
		t.Fatalf("reality-keypair: %d %s", kpRR.Code, kpRR.Body.String())
	}
	var kp struct {
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
	}
	if err := json.Unmarshal(kpRR.Body.Bytes(), &kp); err != nil || kp.PrivateKey == "" || kp.PublicKey == "" {
		t.Fatalf("invalid keypair: %+v err=%v", kp, err)
	}

	// 2. xtls-rprx-vision 被拒绝 -> 400 flow_not_supported
	badFlow := httptest.NewRequest(http.MethodPost, "/api/nodes/1/inbounds", strings.NewReader(
		`{"tag":"vr-1","protocol":"vless_reality","port":443,"settings":{"flow":"xtls-rprx-vision","dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"`+kp.PrivateKey+`","short_ids":["a1b2"]}}`,
	))
	badFlow.Header.Set("Content-Type", "application/json")
	badFlow.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, badFlow)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "flow_not_supported") {
		t.Fatalf("expected 400 flow_not_supported, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. 合法创建 vless_reality 入站
	createReq := httptest.NewRequest(http.MethodPost, "/api/nodes/1/inbounds", strings.NewReader(
		`{"tag":"vr-1","protocol":"vless_reality","port":443,"settings":{"flow":"","dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"`+kp.PrivateKey+`","short_ids":["a1b2",""],"udp":true}}`,
	))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, createReq)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create vless_reality: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), kp.PublicKey) || !strings.Contains(rr.Body.String(), kp.PrivateKey) {
		t.Fatalf("create detail response should contain both public_key and private_key: %s", rr.Body.String())
	}

	// 4. 列表响应包含 public_key，但不包含 private_key
	listReq := httptest.NewRequest(http.MethodGet, "/api/nodes/1/inbounds", nil)
	listReq.AddCookie(cookie)
	listRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listRR, listReq)
	if listRR.Code != http.StatusOK {
		t.Fatalf("list inbounds: %d", listRR.Code)
	}
	if !strings.Contains(listRR.Body.String(), kp.PublicKey) {
		t.Fatalf("list response missing public_key: %s", listRR.Body.String())
	}
	if strings.Contains(listRR.Body.String(), kp.PrivateKey) {
		t.Fatalf("list response must NOT contain private_key")
	}

	// 5. 详情响应包含 public_key 和 private_key
	getReq := httptest.NewRequest(http.MethodGet, "/api/inbounds/1", nil)
	getReq.AddCookie(cookie)
	getRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRR, getReq)
	if getRR.Code != http.StatusOK || !strings.Contains(getRR.Body.String(), kp.PrivateKey) || !strings.Contains(getRR.Body.String(), kp.PublicKey) {
		t.Fatalf("get inbound detail mismatch: %d %s", getRR.Code, getRR.Body.String())
	}

	// 6. 审计日志不包含私钥明文
	auditReq := httptest.NewRequest(http.MethodGet, "/api/audit-logs?limit=10", nil)
	auditReq.AddCookie(cookie)
	auditRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(auditRR, auditReq)
	if strings.Contains(auditRR.Body.String(), kp.PrivateKey) {
		t.Fatalf("audit logs must NOT contain private_key")
	}
}
