package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func TestRedactPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/sub/secret-token-123", "/sub/***"},
		{"/sub/secret-token-123?target=clash", "/sub/***?target=clash"},
		{"/zp/sub/secret-token-123?target=surge", "/zp/sub/***?target=surge"},
		{"/sub/secret-token-123/extra", "/sub/***/extra"},
		{"/api/nodes?token=mysecret&foo=bar", "/api/nodes?token=***&foo=bar"},
		{"/api/auth/login?password=p1&key=k1&ok=1", "/api/auth/login?password=***&key=***&ok=1"},
		{"/api/users/1", "/api/users/1"},
		{"/healthz", "/healthz"},
	}
	for _, tc := range cases {
		if got := server.RedactPath(tc.in); got != tc.want {
			t.Errorf("RedactPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNoSecretsInLogs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	adminPass := "SuperSecretAdminPass-9988"
	hash, _ := bcrypt.GenerateFromPassword([]byte(adminPass), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	var logBuf bytes.Buffer
	log := logx.NewWithWriter(logx.Config{Level: "debug", Format: "json"}, &logBuf)

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	cfg.PublicURL = "https://panel.example.com"
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	defer h.Close()
	srv := server.New(&cfg, st, authSvc, h, log)

	var secrets []string
	secrets = append(secrets, adminPass)

	// 1. 登录
	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"`+adminPass+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRR, loginReq)
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRR.Code, loginRR.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range loginRR.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookie = c
			secrets = append(secrets, c.Value)
		}
	}

	// 2. 创建用户 + 重置订阅令牌
	uReq := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"u-secret"}`))
	uReq.Header.Set("Content-Type", "application/json")
	uReq.AddCookie(cookie)
	uRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(uRR, uReq)
	if uRR.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", uRR.Code, uRR.Body.String())
	}
	var uResp struct {
		ID         int64  `json:"id"`
		SubToken   string `json:"sub_token"`
		UUID       string `json:"uuid"`
		SSKey      string `json:"ss_key"`
		AnyTLSPass string `json:"anytls_pass"`
		SocksPass  string `json:"socks_pass"`
		SnellPSK   string `json:"snell_psk"`
	}
	_ = json.Unmarshal(uRR.Body.Bytes(), &uResp)
	secrets = append(secrets, uResp.SubToken, uResp.UUID, uResp.SSKey, uResp.AnyTLSPass, uResp.SocksPass, uResp.SnellPSK)

	// 访问 /sub/<sub_token> 验证脱敏
	subReq := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken+"?target=clash", nil)
	subRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(subRR, subReq)

	// 重置订阅令牌
	resetSubReq := httptest.NewRequest(http.MethodPost, "/api/users/1/reset-sub-token", strings.NewReader(`{}`))
	resetSubReq.Header.Set("Content-Type", "application/json")
	resetSubReq.AddCookie(cookie)
	resetSubRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(resetSubRR, resetSubReq)
	if resetSubRR.Code != http.StatusOK {
		t.Fatalf("reset sub token: %d %s", resetSubRR.Code, resetSubRR.Body.String())
	}
	var rsResp struct {
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(resetSubRR.Body.Bytes(), &rsResp)
	secrets = append(secrets, rsResp.SubToken)

	// 3. 创建节点 + 重置节点令牌
	nReq := httptest.NewRequest(http.MethodPost, "/api/nodes", strings.NewReader(`{"name":"n-secret","address":"1.2.3.4"}`))
	nReq.Header.Set("Content-Type", "application/json")
	nReq.AddCookie(cookie)
	nRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(nRR, nReq)
	if nRR.Code != http.StatusCreated {
		t.Fatalf("create node: %d %s", nRR.Code, nRR.Body.String())
	}
	var nResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(nRR.Body.Bytes(), &nResp)
	secrets = append(secrets, nResp.Token)

	rnReq := httptest.NewRequest(http.MethodPost, "/api/nodes/1/token", strings.NewReader(`{}`))
	rnReq.Header.Set("Content-Type", "application/json")
	rnReq.AddCookie(cookie)
	rnRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rnRR, rnReq)
	if rnRR.Code != http.StatusOK {
		t.Fatalf("reset node token: %d %s", rnRR.Code, rnRR.Body.String())
	}
	var rnResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rnRR.Body.Bytes(), &rnResp)
	secrets = append(secrets, rnResp.Token)

	// 断言日志输出中不包含任何明文密码/令牌/密钥，且 /sub/*** 被脱敏记录
	logs := logBuf.String()
	if !strings.Contains(logs, "/sub/***") {
		t.Fatalf("expected redacted /sub/*** in request logs, got:\n%s", logs)
	}
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if strings.Contains(logs, secret) {
			t.Fatalf("secret leaked in master logs: %q", secret)
		}
	}
}
