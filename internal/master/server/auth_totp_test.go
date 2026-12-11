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
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func newTOTPTestServer(t *testing.T, nowFn func() time.Time) (*server.Server, *store.Store) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithNow(nowFn), auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })

	return server.New(&cfg, st, authSvc, h, log), st
}

func doJSONReq(srv *server.Server, method, path, body string, cookies []*http.Cookie, ua string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete {
		req.Header.Set("Content-Type", "application/json")
	}
	req.RemoteAddr = "127.0.0.1:12345"
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	return rr
}

func TestTOTPFullHTTPFlowAndLoginHistory(t *testing.T) {
	var mu sync.Mutex
	cur := time.Unix(1_700_000_010, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	srv, _ := newTOTPTestServer(t, now)

	// 1. 初始登录
	rr := doJSONReq(srv, http.MethodPost, "/api/auth/login", `{"username":"admin","password":"adminpass"}`, nil, "TestUA/1.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("initial login status=%d body=%s", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie")
	}

	// /api/auth/me 显示 totp_enabled=false
	rr = doJSONReq(srv, http.MethodGet, "/api/auth/me", "", cookies, "TestUA/1.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("me status=%d", rr.Code)
	}
	var meResp struct {
		ID                int64  `json:"id"`
		Username          string `json:"username"`
		TOTPEnabled       bool   `json:"totp_enabled"`
		RecoveryCodesLeft int    `json:"recovery_codes_left"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &meResp)
	if meResp.TOTPEnabled || meResp.RecoveryCodesLeft != 0 {
		t.Fatalf("unexpected initial me: %+v", meResp)
	}

	// 2. Setup + Enable TOTP
	rr = doJSONReq(srv, http.MethodPost, "/api/auth/totp/setup", `{"password":"adminpass"}`, cookies, "TestUA/1.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("setup status=%d body=%s", rr.Code, rr.Body.String())
	}
	var setupResp struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &setupResp)
	if setupResp.Secret == "" || !strings.HasPrefix(setupResp.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("unexpected setup resp: %+v", setupResp)
	}
	secret, err := auth.DecodeTOTPSecret(setupResp.Secret)
	if err != nil {
		t.Fatalf("DecodeTOTPSecret: %v", err)
	}

	enableCode := auth.GenerateTOTP(secret, now())
	rr = doJSONReq(srv, http.MethodPost, "/api/auth/totp/enable", `{"code":"`+enableCode+`"}`, cookies, "TestUA/1.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("enable status=%d body=%s", rr.Code, rr.Body.String())
	}
	var enableResp struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &enableResp)
	if len(enableResp.RecoveryCodes) != 10 {
		t.Fatalf("expected 10 recovery codes, got %d", len(enableResp.RecoveryCodes))
	}

	// /api/auth/me 显示 totp_enabled=true, recovery_codes_left=10
	rr = doJSONReq(srv, http.MethodGet, "/api/auth/me", "", cookies, "TestUA/1.0")
	_ = json.Unmarshal(rr.Body.Bytes(), &meResp)
	if !meResp.TOTPEnabled || meResp.RecoveryCodesLeft != 10 {
		t.Fatalf("unexpected me after enable: %+v", meResp)
	}

	// 3. 启用 TOTP 后改密码不带 code 必须失败
	rr = doJSONReq(srv, http.MethodPut, "/api/auth/password", `{"old_password":"adminpass","new_password":"newpassword123"}`, cookies, "TestUA/1.0")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without TOTP code on change password, got %d body=%s", rr.Code, rr.Body.String())
	}
	advance(60 * time.Second)
	rr = doJSONReq(srv, http.MethodPut, "/api/auth/password", `{"old_password":"adminpass","new_password":"newpassword123","code":"`+auth.GenerateTOTP(secret, now())+`"}`, cookies, "TestUA/1.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with TOTP code on change password, got %d body=%s", rr.Code, rr.Body.String())
	}

	// 4. 登出并重新登录（必须走两步）
	rr = doJSONReq(srv, http.MethodPost, "/api/auth/logout", `{}`, cookies, "TestUA/1.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("logout status=%d", rr.Code)
	}

	rr = doJSONReq(srv, http.MethodPost, "/api/auth/login", `{"username":"admin","password":"newpassword123"}`, nil, "LoginUA/2.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("step1 login status=%d body=%s", rr.Code, rr.Body.String())
	}
	if len(rr.Result().Cookies()) != 0 {
		t.Fatalf("step1 must not set session cookie when TOTP is enabled")
	}
	var step1Resp struct {
		TOTPRequired bool   `json:"totp_required"`
		Challenge    string `json:"challenge"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &step1Resp)
	if !step1Resp.TOTPRequired || step1Resp.Challenge == "" {
		t.Fatalf("unexpected step1 resp: %+v", step1Resp)
	}

	// 错误的 code 返回 401
	rr = doJSONReq(srv, http.MethodPost, "/api/auth/login/totp", `{"challenge":"`+step1Resp.Challenge+`","code":"000000"}`, nil, "LoginUA/2.0")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong TOTP, got %d", rr.Code)
	}

	// 使用恢复码登录成功
	rr = doJSONReq(srv, http.MethodPost, "/api/auth/login/totp", `{"challenge":"`+step1Resp.Challenge+`","code":"`+enableResp.RecoveryCodes[0]+`"}`, nil, "LoginUA/2.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("recovery code login status=%d body=%s", rr.Code, rr.Body.String())
	}
	cookies2 := rr.Result().Cookies()
	if len(cookies2) == 0 {
		t.Fatalf("expected session cookie after TOTP login")
	}

	// 剩余恢复码应为 9
	rr = doJSONReq(srv, http.MethodGet, "/api/auth/me", "", cookies2, "LoginUA/2.0")
	_ = json.Unmarshal(rr.Body.Bytes(), &meResp)
	if meResp.RecoveryCodesLeft != 9 {
		t.Fatalf("expected 9 recovery codes left, got %d", meResp.RecoveryCodesLeft)
	}

	// 5. 关闭 TOTP
	advance(60 * time.Second)
	rr = doJSONReq(srv, http.MethodPost, "/api/auth/totp/disable", `{"password":"newpassword123","code":"`+auth.GenerateTOTP(secret, now())+`"}`, cookies2, "LoginUA/2.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("disable status=%d body=%s", rr.Code, rr.Body.String())
	}

	// 6. 检查登录历史
	rr = doJSONReq(srv, http.MethodGet, "/api/auth/login-history?limit=20", "", cookies2, "LoginUA/2.0")
	if rr.Code != http.StatusOK {
		t.Fatalf("login-history status=%d body=%s", rr.Code, rr.Body.String())
	}
	var histResp struct {
		History []struct {
			ID                int64  `json:"id"`
			Time              int64  `json:"time"`
			Action            string `json:"action"`
			IP                string `json:"ip"`
			UserAgent         string `json:"user_agent"`
			Result            string `json:"result"`
			Reason            string `json:"reason"`
			RecoveryCodesLeft *int   `json:"recovery_codes_left"`
		} `json:"history"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &histResp)
	if len(histResp.History) < 5 {
		t.Fatalf("expected at least 5 history items, got %d: %s", len(histResp.History), rr.Body.String())
	}

	var sawFailedTOTP, sawRecoveryLogin, sawEnable, sawDisable bool
	for _, item := range histResp.History {
		if item.Action == "auth.login_failed" && item.Result == "failed" && item.Reason == "invalid_totp" && item.UserAgent == "LoginUA/2.0" {
			sawFailedTOTP = true
		}
		if item.Action == "auth.login" && item.Result == "success" && item.Reason == "recovery_code" && item.RecoveryCodesLeft != nil && *item.RecoveryCodesLeft == 9 {
			sawRecoveryLogin = true
		}
		if item.Action == "auth.totp_enable" {
			sawEnable = true
		}
		if item.Action == "auth.totp_disable" {
			sawDisable = true
		}
	}
	if !sawFailedTOTP || !sawRecoveryLogin || !sawEnable || !sawDisable {
		t.Fatalf("missing expected login-history events: failed=%v recovery=%v enable=%v disable=%v", sawFailedTOTP, sawRecoveryLogin, sawEnable, sawDisable)
	}
}
