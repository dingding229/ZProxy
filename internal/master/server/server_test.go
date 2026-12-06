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
