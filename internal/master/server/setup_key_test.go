package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func newUnregisteredTestServer(t *testing.T) (*server.Server, *store.Store, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	cfg.DataDir = dir
	log := logx.NewWithWriter(logx.Config{Level: "error"}, &bytes.Buffer{})
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))

	var stdoutBuf bytes.Buffer
	key, active, err := authSvc.InitSetupKey(ctx, &stdoutBuf, logx.FormatJSON, "/")
	if err != nil || !active || key == "" {
		t.Fatalf("InitSetupKey: active=%v key=%q err=%v", active, key, err)
	}
	srv := server.New(&cfg, st, authSvc, nil, log)
	return srv, st, key
}

func TestSetupKeyHTTPFlowValidationConcurrencyAnd404AfterSetup(t *testing.T) {
	srv, st, setupKey := newUnregisteredTestServer(t)

	doJSON := func(method, path, ip string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.RemoteAddr = ip + ":12345"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. 未注册状态：GET /api/auth/setup 返回 200 {"needs_setup":true}
	rec := doJSON(http.MethodGet, "/api/auth/setup", "127.0.0.1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/setup status=%d body=%s", rec.Code, rec.Body.String())
	}
	var stResp struct {
		NeedsSetup bool `json:"needs_setup"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stResp); err != nil || !stResp.NeedsSetup {
		t.Fatalf("unexpected setup status response: %s", rec.Body.String())
	}

	// 2. 错误 KEY 返回 401 invalid_setup_key，连续失败触发 429 rate_limited
	for i := 0; i < 5; i++ {
		rec = doJSON(http.MethodPost, "/api/auth/setup", "192.0.2.50", map[string]string{
			"setup_key": "BADKEY11-BADKEY22-BADKEY33-BADKEY44",
			"username":  "admin",
			"password":  "strongpass123",
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong key attempt %d: got %d, want 401 (%s)", i, rec.Code, rec.Body.String())
		}
	}
	rec = doJSON(http.MethodPost, "/api/auth/setup", "192.0.2.50", map[string]string{
		"setup_key": setupKey,
		"username":  "admin",
		"password":  "strongpass123",
	})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate_limited, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 3. 弱密码被拒（400 weak_password）
	rec = doJSON(http.MethodPost, "/api/auth/setup", "192.0.2.51", map[string]string{
		"setup_key": setupKey,
		"username":  "admin",
		"password":  "short7",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("weak password expected 400, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. 并发注册：8 个请求同时提交正确 KEY，严格 1 个返回 200（并签发有效会话 Cookie），7 个返回 404
	const n = 8
	var wg sync.WaitGroup
	var ok200, rej404 atomic.Int32
	var sessionCookies []*http.Cookie
	var cookieMu sync.Mutex
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			r := doJSON(http.MethodPost, "/api/auth/setup", "192.0.2.60", map[string]string{
				"setup_key": setupKey,
				"username":  "superadmin",
				"password":  "strongpass123",
			})
			switch r.Code {
			case http.StatusOK:
				ok200.Add(1)
				cookieMu.Lock()
				sessionCookies = r.Result().Cookies()
				cookieMu.Unlock()
			case http.StatusNotFound:
				rej404.Add(1)
			default:
				t.Errorf("concurrent setup worker %d unexpected status %d: %s", idx, r.Code, r.Body.String())
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if ok200.Load() != 1 || rej404.Load() != n-1 {
		t.Fatalf("concurrent HTTP setup: 200=%d 404=%d, want 1 and %d", ok200.Load(), rej404.Load(), n-1)
	}

	// 5. 注册后直接登录：Cookie 可立即访问 GET /api/auth/me
	meReq := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	for _, c := range sessionCookies {
		meReq.AddCookie(c)
	}
	meRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/me after setup expected 200, got %d: %s", meRec.Code, meRec.Body.String())
	}

	// 6. 已有管理员时：GET /api/auth/setup 返回 200 {"needs_setup":false}（避免登录页产生浏览器 404 报错）；
	// POST /api/auth/setup 一律返回 404 not_found（与未找到一致，不泄露状态）。
	afterGet := doJSON(http.MethodGet, "/api/auth/setup", "192.0.2.70", nil)
	if afterGet.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/setup after init expected 200, got %d (%s)", afterGet.Code, afterGet.Body.String())
	}
	var afterSt struct {
		NeedsSetup bool `json:"needs_setup"`
	}
	if err := json.Unmarshal(afterGet.Body.Bytes(), &afterSt); err != nil || afterSt.NeedsSetup {
		t.Fatalf("GET /api/auth/setup after init expected needs_setup=false, got: %s", afterGet.Body.String())
	}

	afterPost := doJSON(http.MethodPost, "/api/auth/setup", "192.0.2.70", map[string]string{
		"setup_key": setupKey,
		"username":  "x",
		"password":  "strongpass123",
	})
	if afterPost.Code != http.StatusNotFound {
		t.Fatalf("POST /api/auth/setup after init expected 404, got %d (%s)", afterPost.Code, afterPost.Body.String())
	}
	var errResp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(afterPost.Body.Bytes(), &errResp); err != nil || errResp.Error.Code != "not_found" {
		t.Fatalf("POST /api/auth/setup expected error.code=not_found, got: %s", afterPost.Body.String())
	}

	// 确认审计日志包含 auth.admin_setup
	logs, err := st.ListAuditLogs(context.Background(), 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	foundSetupAudit := false
	for _, l := range logs {
		if l.Action == "auth.admin_setup" && l.Actor == "superadmin" {
			foundSetupAudit = true
			break
		}
	}
	if !foundSetupAudit {
		t.Fatalf("expected auth.admin_setup audit log for superadmin")
	}
}
