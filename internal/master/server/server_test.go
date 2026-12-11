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
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func newTestServer(t *testing.T, trusted []string) (*server.Server, *store.Store, *hub.Hub) {
	return newTestServerWithOpts(t, trusted)
}

func newTestServerWithOpts(t *testing.T, trusted []string, opts ...server.Option) (*server.Server, *store.Store, *hub.Hub) {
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
	var buf bytes.Buffer
	buf.WriteString("listen: 127.0.0.1:0\ndata_dir: " + t.TempDir() + "\n")
	if len(trusted) > 0 {
		buf.WriteString("trusted_proxies:\n")
		for _, p := range trusted {
			buf.WriteString("  - " + p + "\n")
		}
	}
	if err := writeFileHelper(cfgPath, buf.Bytes()); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })

	defaultOpts := []server.Option{
		server.WithAlerts(alerts.NewService(st, cfg.DataDir, log, alerts.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))),
	}
	defaultOpts = append(defaultOpts, opts...)
	srv := server.New(&cfg, st, authSvc, h, log, defaultOpts...)
	return srv, st, h
}

func writeFileHelper(path string, data []byte) error {
	return osWriteFile(path, data)
}

func waitForCond(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
	}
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

func TestAPIOnlyRoutesHealthzAnd404(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	// 即便 base_path 配置为 /zp，主控内部路由仍一律以 / 为根
	cfgPath := filepath.Join(t.TempDir(), "cfg.yaml")
	if err := writeFileHelper(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+t.TempDir()+"\nbase_path: /zp\n")); err != nil {
		t.Fatalf("write cfg: %v", err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load cfg: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	defer h.Close()

	srv := server.New(&cfg, st, authSvc, h, log)

	// 1. /healthz 无需登录，返回 {"ok":true}
	hrr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(hrr, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hrr.Code != http.StatusOK {
		t.Fatalf("GET /healthz: status=%d body=%s", hrr.Code, hrr.Body.String())
	}
	var healthResp struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(hrr.Body.Bytes(), &healthResp); err != nil || !healthResp.OK {
		t.Fatalf("GET /healthz: unexpected body %q", hrr.Body.String())
	}

	// 2. 非接口路径统一返回 404 JSON
	for _, p := range []string{"/", "/users/1", "/assets/app.js", "/zp/", "/zp/healthz"} {
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("GET %s: expected 404, got %d %s", p, rr.Code, rr.Body.String())
		}
		if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
			t.Fatalf("GET %s: expected JSON Content-Type, got %q", p, ct)
		}
		var errResp struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil || errResp.Error.Code != "not_found" {
			t.Fatalf("GET %s: unexpected 404 body %q", p, rr.Body.String())
		}
	}
}

func TestXFFLoopbackAlwaysTrustedAndInterleaved(t *testing.T) {
	// 故意不把 127.0.0.1 / ::1 放进 trusted_proxies，验证回环地址始终受信任
	srv, _, _ := newTestServer(t, []string{"10.0.0.0/8", "172.16.0.0/12"})

	cases := []struct {
		name       string
		remoteAddr string
		xffHeaders []string
		wantIP     string
	}{
		{
			name:       "ipv4 loopback always trusted with interleaved hops",
			remoteAddr: "127.0.0.1:43210",
			xffHeaders: []string{"198.51.100.1, 10.0.0.5, 203.0.113.9, 172.18.0.2"},
			wantIP:     "203.0.113.9",
		},
		{
			name:       "ipv6 loopback always trusted with multiple XFF headers",
			remoteAddr: "[::1]:43210",
			xffHeaders: []string{"198.51.100.2, 203.0.113.10", "172.19.0.3, 10.2.3.4"},
			wantIP:     "203.0.113.10",
		},
		{
			name:       "untrusted outer proxy behind loopback stops at outer proxy",
			remoteAddr: "127.0.0.1:43210",
			xffHeaders: []string{"203.0.113.99, 198.51.100.77"},
			wantIP:     "198.51.100.77",
		},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = tc.remoteAddr
		for _, h := range tc.xffHeaders {
			req.Header.Add("X-Forwarded-For", h)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d", tc.name, rr.Code)
		}
	}

	// 登录并核对审计日志里的 IP
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.RemoteAddr = "127.0.0.1:1111"
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRR.Code)
	}
	auditReq := httptest.NewRequest(http.MethodGet, "/api/audit-logs?limit=10", nil)
	for _, c := range loginRR.Result().Cookies() {
		auditReq.AddCookie(c)
	}
	auditRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(auditRR, auditReq)
	if auditRR.Code != http.StatusOK {
		t.Fatalf("audit logs failed: %d", auditRR.Code)
	}
	var auditResp struct {
		Logs []struct {
			Action string `json:"action"`
			IP     string `json:"ip"`
		} `json:"logs"`
	}
	if err := json.Unmarshal(auditRR.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("unmarshal audit logs: %v", err)
	}
	var failedIPs []string
	for _, l := range auditResp.Logs {
		if l.Action == "auth.login_failed" {
			failedIPs = append(failedIPs, l.IP)
		}
	}
	if len(failedIPs) != len(cases) {
		t.Fatalf("expected %d login_failed logs, got %d (%v)", len(cases), len(failedIPs), failedIPs)
	}
	// 日志按 id DESC 倒序
	for i, tc := range cases {
		got := failedIPs[len(cases)-1-i]
		if got != tc.wantIP {
			t.Errorf("%s: got IP %q, want %q", tc.name, got, tc.wantIP)
		}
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

	// 1. 不支持的 method 被拒绝 -> 400 method_not_supported；chacha20 缺少端口范围 -> 400 bad_request
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/1/inbounds", strings.NewReader(
		`{"tag":"ss-cc","protocol":"ss2022","port":8388,"settings":{"method":"2022-blake3-unknown","udp":true}}`,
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

	// 2. 旧协议 vless_reality 返回 400 protocol_deprecated
	deprecatedReq := httptest.NewRequest(http.MethodPost, "/api/nodes/1/inbounds", strings.NewReader(
		`{"tag":"vr-1","protocol":"vless_reality","port":443,"settings":{"flow":"","dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"`+kp.PrivateKey+`","short_ids":["a1b2"]}}`,
	))
	deprecatedReq.Header.Set("Content-Type", "application/json")
	deprecatedReq.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, deprecatedReq)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "protocol_deprecated") {
		t.Fatalf("expected 400 protocol_deprecated, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. 合法创建 vless (tcp + reality + vision) 入站
	createReq := httptest.NewRequest(http.MethodPost, "/api/nodes/1/inbounds", strings.NewReader(
		`{"tag":"vr-1","protocol":"vless","port":443,"settings":{"flow":"xtls-rprx-vision","decryption":"none","udp":true,"transport":{"type":"tcp"},"security":{"type":"reality","reality":{"dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":"`+kp.PrivateKey+`","short_ids":["a1b2",""]}}}}`,
	))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, createReq)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create vless: %d %s", rr.Code, rr.Body.String())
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
