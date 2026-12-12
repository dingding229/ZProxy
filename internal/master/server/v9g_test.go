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

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func TestV9GUserPortalFlowAndIsolation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "v9g.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	srv := server.New(&cfg, st, authSvc, h, log)

	doReq := func(method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, r)
		if body != "" || method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete {
			req.Header.Set("Content-Type", "application/json")
		}
		req.RemoteAddr = "127.0.0.1:23456"
		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Admin login & create user
	loginRec := doReq(http.MethodPost, "/api/auth/login", `{"username":"admin","password":"adminpass"}`)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var adminCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			adminCookie = c
		}
	}
	if adminCookie == nil {
		t.Fatal("missing admin session cookie")
	}

	uRec := doReq(http.MethodPost, "/api/users", `{"name":"alice"}`, adminCookie)
	if uRec.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", uRec.Code, uRec.Body.String())
	}
	var uResp struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(uRec.Body.Bytes(), &uResp)

	// 2. Portal login fails before admin enables login_enabled
	rec := doReq(http.MethodPost, "/api/portal/auth/login", `{"username":"alice","password":"userpass123"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("portal login before enable = %d, want 401", rec.Code)
	}

	// 3. Admin enables portal login and sets password
	enRec := doReq(http.MethodPut, "/api/users/1/portal", `{"login_enabled":true,"password":"userpass123"}`, adminCookie)
	if enRec.Code != http.StatusOK {
		t.Fatalf("enable user portal failed: %d %s", enRec.Code, enRec.Body.String())
	}

	// 4. User logs into portal -> gets zproxy_portal_session cookie
	pLogin := doReq(http.MethodPost, "/api/portal/auth/login", `{"username":"alice","password":"userpass123"}`)
	if pLogin.Code != http.StatusOK {
		t.Fatalf("portal login failed: %d %s", pLogin.Code, pLogin.Body.String())
	}
	var portalCookie *http.Cookie
	for _, c := range pLogin.Result().Cookies() {
		if c.Name == server.PortalSessionCookieName {
			portalCookie = c
		}
	}
	if portalCookie == nil {
		t.Fatal("missing portal session cookie")
	}

	// 5. Isolation: portal cookie hitting ANY admin API (including /api/users/1/access) MUST return 404
	adminPaths := []string{
		"/api/nodes",
		"/api/users",
		"/api/settings",
		"/api/users/1/access",
		"/api/users/1/access/export.csv",
		"/api/users/1/online-ips",
		"/api/alerts/channels",
		"/api/config-history",
		"/api/access-rules",
		"/api/portal/access",
	}
	for _, p := range adminPaths {
		r := doReq(http.MethodGet, p, "", portalCookie)
		if r.Code != http.StatusNotFound {
			t.Fatalf("portal user GET %s = %d, want 404 (body=%s)", p, r.Code, r.Body.String())
		}
	}

	// Admin cookie alone cannot access portal API
	if r := doReq(http.MethodGet, "/api/portal/me", "", adminCookie); r.Code != http.StatusUnauthorized {
		t.Fatalf("admin cookie GET /api/portal/me = %d, want 401", r.Code)
	}

	// 6. Portal config reflects admin_path
	cfgRec := doReq(http.MethodGet, "/api/portal/config", "")
	if cfgRec.Code != http.StatusOK || !strings.Contains(cfgRec.Body.String(), `"/portal"`) {
		t.Fatalf("portal config default = %d %s", cfgRec.Code, cfgRec.Body.String())
	}

	// 7. Portal me, overview, subscription, online-devices
	for _, p := range []string{"/api/portal/me", "/api/portal/overview", "/api/portal/subscription", "/api/portal/online-devices", "/api/portal/sessions"} {
		r := doReq(http.MethodGet, p, "", portalCookie)
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200 (body=%s)", p, r.Code, r.Body.String())
		}
		if p == "/api/portal/online-devices" && !strings.Contains(r.Body.String(), `"available":true`) {
			t.Fatalf("expected portal online-devices available=true, got %s", r.Body.String())
		}
	}

	// 8. Reset sub token requires correct password
	badReset := doReq(http.MethodPost, "/api/portal/subscription/reset", `{"password":"wrongpassword"}`, portalCookie)
	if badReset.Code != http.StatusUnauthorized {
		t.Fatalf("reset sub token with wrong password = %d, want 401", badReset.Code)
	}
	okReset := doReq(http.MethodPost, "/api/portal/subscription/reset", `{"password":"userpass123"}`, portalCookie)
	if okReset.Code != http.StatusOK {
		t.Fatalf("reset sub token = %d %s", okReset.Code, okReset.Body.String())
	}
	var resetResp struct {
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(okReset.Body.Bytes(), &resetResp)
	if resetResp.SubToken == "" || resetResp.SubToken == uResp.SubToken {
		t.Fatalf("sub_token did not rotate: old=%q new=%q", uResp.SubToken, resetResp.SubToken)
	}

	// 9. TOTP setup, confirm, login with TOTP, disable
	setupRec := doReq(http.MethodPost, "/api/portal/totp/setup", `{"password":"userpass123"}`, portalCookie)
	if setupRec.Code != http.StatusOK {
		t.Fatalf("totp setup = %d %s", setupRec.Code, setupRec.Body.String())
	}
	var setupResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(setupRec.Body.Bytes(), &setupResp)
	rawSecret, err := auth.DecodeTOTPSecret(setupResp.Secret)
	if err != nil {
		t.Fatalf("DecodeTOTPSecret: %v", err)
	}
	totpNow := time.Now()
	totpCode := auth.GenerateTOTP(rawSecret, totpNow.Add(-30*time.Second))
	confirmBody, _ := json.Marshal(map[string]string{"code": totpCode})
	confirmRec := doReq(http.MethodPost, "/api/portal/totp/confirm", string(confirmBody), portalCookie)
	if confirmRec.Code != http.StatusOK {
		t.Fatalf("totp confirm = %d %s", confirmRec.Code, confirmRec.Body.String())
	}

	// Login again now requires TOTP（绑定已消耗 S-1，登录使用 S，停用使用 S+1）
	step1 := doReq(http.MethodPost, "/api/portal/auth/login", `{"username":"alice","password":"userpass123"}`)
	if step1.Code != http.StatusOK || !strings.Contains(step1.Body.String(), `"totp_required":true`) {
		t.Fatalf("expected totp_required, got %d %s", step1.Code, step1.Body.String())
	}
	var step1Resp struct {
		PendingToken string `json:"pending_token"`
	}
	_ = json.Unmarshal(step1.Body.Bytes(), &step1Resp)
	step2Body, _ := json.Marshal(map[string]string{
		"pending_token": step1Resp.PendingToken,
		"code":          auth.GenerateTOTP(rawSecret, totpNow),
	})
	step2 := doReq(http.MethodPost, "/api/portal/auth/login/totp", string(step2Body))
	if step2.Code != http.StatusOK {
		t.Fatalf("totp login step2 = %d %s", step2.Code, step2.Body.String())
	}

	// Disable TOTP（使用下一时间步验证码，避免触发同一步长防重放拦截）
	disBody, _ := json.Marshal(map[string]string{
		"password": "userpass123",
		"code":     auth.GenerateTOTP(rawSecret, totpNow.Add(30*time.Second)),
	})
	if r := doReq(http.MethodPost, "/api/portal/totp/disable", string(disBody), portalCookie); r.Code != http.StatusOK {
		t.Fatalf("totp disable = %d %s", r.Code, r.Body.String())
	}

	// 10. Password change
	pwdRec := doReq(http.MethodPut, "/api/portal/password", `{"old_password":"userpass123","new_password":"newpass456"}`, portalCookie)
	if pwdRec.Code != http.StatusOK {
		t.Fatalf("change password = %d %s", pwdRec.Code, pwdRec.Body.String())
	}

	// 11. Admin disables login_enabled -> existing session immediately rejected
	if r := doReq(http.MethodPut, "/api/users/1/portal", `{"login_enabled":false}`, adminCookie); r.Code != http.StatusOK {
		t.Fatalf("disable login_enabled = %d", r.Code)
	}
	if r := doReq(http.MethodGet, "/api/portal/me", "", portalCookie); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after login_enabled=false, got %d", r.Code)
	}

	// 12. Brute force lockout on separate user bob
	_ = doReq(http.MethodPost, "/api/users", `{"name":"bob"}`, adminCookie)
	_ = doReq(http.MethodPut, "/api/users/2/portal", `{"login_enabled":true,"password":"bobpass123"}`, adminCookie)
	for i := 0; i < 5; i++ {
		r := doReq(http.MethodPost, "/api/portal/auth/login", `{"username":"bob","password":"wrongpass"}`)
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, r.Code)
		}
	}
	locked := doReq(http.MethodPost, "/api/portal/auth/login", `{"username":"bob","password":"bobpass123"}`)
	if locked.Code != http.StatusTooManyRequests || !bytes.Contains(locked.Body.Bytes(), []byte("account_locked")) {
		t.Fatalf("expected 429 account_locked, got %d %s", locked.Code, locked.Body.String())
	}
}
