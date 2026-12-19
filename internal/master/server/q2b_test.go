package server_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func TestQ2bOutboundTestURLValidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("test-pass-123"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n-q2b", Address: "1.2.3.4", TokenHash: auth.HashToken("tok-q2b")})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	ob, err := st.CreateOutbound(ctx, store.Outbound{
		Name:         "ob-q2b",
		Type:         "socks5",
		SettingsJSON: `{"address":"1.2.3.4","port":1080}`,
		NodeID:       &node.ID,
	})
	if err != nil {
		t.Fatalf("create outbound: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	defer h.Close()
	srv := server.New(&cfg, st, authSvc, h, log)

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"test-pass-123"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login: %d %s", loginRR.Code, loginRR.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range loginRR.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookie = c
		}
	}

	postTest := func(rawURL string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"node_id": node.ID,
			"url":     rawURL,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/outbounds/1/test", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}
	_ = ob

	// 非 http/https、含控制字符/引号、超长 URL 均应返回 400
	badURLs := []string{
		"file:///etc/passwd",
		"ftp://example.com/a",
		"gopher://127.0.0.1:6379/_INFO",
		"http://example.com/bad space",
		"https://example.com/'quote",
		"https://example.com/" + strings.Repeat("a", 2048),
	}
	for _, u := range badURLs {
		rr := postTest(u)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("url=%q: got HTTP %d (%s), want 400", u, rr.Code, rr.Body.String())
		}
	}

	// 合法 http/https URL（含内网/回环地址）应通过 URL 校验，进入后续节点能力/在线检查（返回 409）
	goodURLs := []string{
		"",
		"https://www.cloudflare.com/cdn-cgi/trace",
		"http://127.0.0.1:8080/healthz",
		"http://10.0.0.1:8080/",
	}
	for _, u := range goodURLs {
		rr := postTest(u)
		if rr.Code != http.StatusConflict {
			t.Errorf("url=%q: got HTTP %d (%s), want 409 (passed URL validation)", u, rr.Code, rr.Body.String())
		}
	}
}
