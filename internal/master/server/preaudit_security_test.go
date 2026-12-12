package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/certs"
	"zproxy/internal/master/routing"
	"zproxy/internal/master/store"
)

func loginAdminCookies(t *testing.T, srv interface{ Handler() http.Handler }) []*http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"adminpass"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:12345"
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", rr.Code, rr.Body.String())
	}
	return rr.Result().Cookies()
}

func TestSEC01CloudflareOffByDefaultAndHealthzUsesTCPPeer(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	cookies := loginAdminCookies(t, srv)

	// 1. 默认设置中 trusted_proxies_cloudflare 必须为 false
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("get settings: %d %s", rr.Code, rr.Body.String())
	}
	var settingsResp struct {
		TrustedProxiesAuto       bool `json:"trusted_proxies_auto"`
		TrustedProxiesCloudflare bool `json:"trusted_proxies_cloudflare"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &settingsResp)
	if !settingsResp.TrustedProxiesAuto {
		t.Fatalf("expected trusted_proxies_auto=true by default")
	}
	if settingsResp.TrustedProxiesCloudflare {
		t.Fatalf("expected trusted_proxies_cloudflare=false by default")
	}

	// 2. 开启状态页后，非回环 TCP 对端即使伪造 X-Forwarded-For: 127.0.0.1，/healthz 仍返回伪装 404
	if err := st.SetSetting(context.Background(), "status_page_enabled", "true"); err != nil {
		t.Fatalf("enable status page: %v", err)
	}
	srv.OnDatabaseRestored(context.Background())

	spoofReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	spoofReq.RemoteAddr = "203.0.113.55:54321"
	spoofReq.Header.Set("X-Forwarded-For", "127.0.0.1")
	spoofRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(spoofRR, spoofReq)
	if spoofRR.Code != http.StatusNotFound {
		t.Fatalf("expected spoofed /healthz to return 404, got %d body=%s", spoofRR.Code, spoofRR.Body.String())
	}

	// 单镜像内置 Nginx 经 127.0.0.1 转发外部客户端请求（含伪造 XFF 前缀），/healthz 同样必须返回 404
	nginxExtReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	nginxExtReq.RemoteAddr = "127.0.0.1:54322"
	nginxExtReq.Header.Set("X-Forwarded-For", "127.0.0.1, 203.0.113.55")
	nginxExtRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(nginxExtRR, nginxExtReq)
	if nginxExtRR.Code != http.StatusNotFound {
		t.Fatalf("expected nginx-forwarded external /healthz to return 404, got %d body=%s", nginxExtRR.Code, nginxExtRR.Body.String())
	}

	// 真实回环 TCP 对端返回 200 ok\n
	localReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	localReq.RemoteAddr = "127.0.0.1:54321"
	localRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(localRR, localReq)
	if localRR.Code != http.StatusOK || strings.TrimSpace(localRR.Body.String()) != "ok" {
		t.Fatalf("expected real loopback /healthz to return 200 ok, got %d %q", localRR.Code, localRR.Body.String())
	}
	_ = netip.MustParseAddr("104.16.0.1")
}

func TestSEC02RootPortalAPIGatedUnderCustomPortalPath(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	ctx := context.Background()

	if err := st.SetSetting(ctx, "portal_path", "/secret-usr"); err != nil {
		t.Fatalf("set portal_path: %v", err)
	}
	srv.OnDatabaseRestored(ctx)

	// 根路径 /api/portal/config 必须被拦截（404），不能泄露 /secret-usr
	rootReq := httptest.NewRequest(http.MethodGet, "/api/portal/config", nil)
	rootReq.RemoteAddr = "198.51.100.10:1234"
	rootRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rootRR, rootReq)
	if rootRR.Code != http.StatusNotFound {
		t.Fatalf("expected root /api/portal/config to return 404 when portal_path is custom, got %d body=%s", rootRR.Code, rootRR.Body.String())
	}

	// 通过 /secret-usr/api/portal/config 可正常访问
	okReq := httptest.NewRequest(http.MethodGet, "/secret-usr/api/portal/config", nil)
	okReq.RemoteAddr = "198.51.100.10:1234"
	okRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(okRR, okReq)
	if okRR.Code != http.StatusOK {
		t.Fatalf("expected /secret-usr/api/portal/config to return 200, got %d body=%s", okRR.Code, okRR.Body.String())
	}
}

func TestSEC03NonexistentPortalUsernameLockedSymmetrically(t *testing.T) {
	srv, _, _ := newTestServer(t, []string{"127.0.0.1/32"})

	// 不存在的用户名连续失败 5 次后，第 6 次同样返回 429 account_locked（与存在用户完全一致，防枚举）
	for i := 0; i < 5; i++ {
		rr := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", "203.0.113.88", map[string]string{
			"username": "nonexistent-user-xyz",
			"password": "WrongPassword!",
		}, nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d want 401", i+1, rr.Code)
		}
	}
	rr6 := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", "203.0.113.88", map[string]string{
		"username": "nonexistent-user-xyz",
		"password": "WrongPassword!",
	}, nil)
	if rr6.Code != http.StatusTooManyRequests || !strings.Contains(rr6.Body.String(), "account_locked") {
		t.Fatalf("expected nonexistent user to also hit account_locked on 6th attempt, got %d body=%s", rr6.Code, rr6.Body.String())
	}
}

func TestSEC05TelegramAPIBaseURLChangeRequiresSecret(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)
	cookies := loginAdminCookies(t, srv)

	// 创建 Telegram 渠道
	createReq := httptest.NewRequest(http.MethodPost, "/api/alerts/channels", strings.NewReader(`{
		"name":"tg-sec05",
		"type":"telegram",
		"enabled":true,
		"config":{"chat_id":"123456","api_base_url":"https://api.telegram.org"},
		"secret":"123456:real-bot-token"
	}`))
	createReq.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		createReq.AddCookie(c)
	}
	createRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("create telegram channel failed: %d %s", createRR.Code, createRR.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(createRR.Body.Bytes(), &created)

	// 修改 api_base_url 却不重新填写 secret，必须被拒绝（400）
	updReq := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/api/alerts/channels/%d", created.ID), strings.NewReader(`{
		"name":"tg-sec05",
		"type":"telegram",
		"enabled":true,
		"config":{"chat_id":"123456","api_base_url":"https://evil.example.com"}
	}`))
	updReq.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		updReq.AddCookie(c)
	}
	updRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(updRR, updReq)
	if updRR.Code != http.StatusBadRequest {
		t.Fatalf("expected changing telegram api_base_url without secret to return 400, got %d body=%s", updRR.Code, updRR.Body.String())
	}
}

func TestSEC06SEC07SEC08SSRFAndRedaction(t *testing.T) {
	// SEC-08: 生产模式 ACME 拒绝 http:// directory_url
	_, st, _ := newTestServer(t, nil)
	certSvc := certs.NewService(st, t.TempDir(), slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if _, err := certSvc.SetACMEConfig(context.Background(), certs.ACMEConfig{
		DirectoryURL: "http://127.0.0.1:14000/dir",
	}); err == nil {
		t.Fatalf("expected production ACME SetACMEConfig to reject http:// directory_url")
	}

	// SEC-07: GeoData 默认禁止访问回环/内网
	geoTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fake-dat"))
	}))
	defer geoTS.Close()
	_ = st.SetSetting(context.Background(), routing.SettingGeoSiteSource, geoTS.URL)
	geoSvc := routing.NewGeoService(st, t.TempDir(), slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), nil)
	if _, err := geoSvc.Update(context.Background(), routing.GeoKindGeoSite); err == nil {
		t.Fatalf("expected GeoService.Update to block loopback URL when allow_private_ip=false")
	}

	// SEC-13: RemoteSettings.Validate 拒绝内嵌 userinfo，Masked() 剥离 userinfo 与 query
	rs := backup.RemoteSettings{
		Enabled:    true,
		Type:       backup.RemoteTypeWebDAV,
		Endpoint:   "https://user:pass@dav.example.com/path?token=abc",
		Passphrase: "very-strong-passphrase-1234",
		Keep:       7,
	}
	if err := rs.Validate(true); err == nil {
		t.Fatalf("expected RemoteSettings.Validate to reject embedded userinfo")
	}
	if masked := rs.Masked(); strings.Contains(masked.Endpoint, "pass") || strings.Contains(masked.Endpoint, "token=abc") {
		t.Fatalf("expected Masked().Endpoint to strip userinfo and query, got %q", masked.Endpoint)
	}

	// SEC-13: config_history 脱敏 server_key 与 passphrase
	redacted, err := store.MarshalAndRedactSnapshot(map[string]any{
		"server_key": "ss2022-secret-key",
		"passphrase": "backup-passphrase",
		"tag":        "keep-me",
	})
	if err != nil {
		t.Fatalf("MarshalAndRedactSnapshot: %v", err)
	}
	if strings.Contains(redacted, "ss2022-secret-key") || strings.Contains(redacted, "backup-passphrase") {
		t.Fatalf("expected server_key and passphrase to be redacted, got %s", redacted)
	}
}

func TestSEC11AdminTOTPSetupRequiresPassword(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)
	cookies := loginAdminCookies(t, srv)

	// 无密码 → 400
	req1 := httptest.NewRequest(http.MethodPost, "/api/auth/totp/setup", strings.NewReader(`{}`))
	req1.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req1.AddCookie(c)
	}
	rr1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when password omitted on totp setup, got %d %s", rr1.Code, rr1.Body.String())
	}

	// 错密码 → 401 invalid_password
	req2 := httptest.NewRequest(http.MethodPost, "/api/auth/totp/setup", strings.NewReader(`{"password":"wrong"}`))
	req2.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	rr2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusUnauthorized || !strings.Contains(rr2.Body.String(), "invalid_password") {
		t.Fatalf("expected 401 invalid_password on wrong password, got %d %s", rr2.Code, rr2.Body.String())
	}

	// 正确密码 → 200
	req3 := httptest.NewRequest(http.MethodPost, "/api/auth/totp/setup", strings.NewReader(`{"password":"adminpass"}`))
	req3.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req3.AddCookie(c)
	}
	rr3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr3, req3)
	if rr3.Code != http.StatusOK {
		t.Fatalf("expected 200 on correct password, got %d %s", rr3.Code, rr3.Body.String())
	}
}

func TestSEC12DisableLongLinkRejected(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)
	cookies := loginAdminCookies(t, srv)

	req := httptest.NewRequest(http.MethodPut, "/api/settings/sub-security", strings.NewReader(`{"disable_long_link":true}`))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected disable_long_link=true to return 400, got %d %s", rr.Code, rr.Body.String())
	}
}

func TestSEC14PatchCSRFHMACRecoveryAndPersistentPortalTOTPStep(t *testing.T) {
	srv, st, _ := newTestServer(t, []string{"127.0.0.1/32"})
	cookies := loginAdminCookies(t, srv)

	// 1. PATCH 缺少 application/json 返回 415
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/ip-blocks/1", strings.NewReader(`{}`))
	patchReq.Header.Set("Content-Type", "text/plain")
	for _, c := range cookies {
		patchReq.AddCookie(c)
	}
	patchRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(patchRR, patchReq)
	if patchRR.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected PATCH with text/plain to return 415, got %d %s", patchRR.Code, patchRR.Body.String())
	}

	// 2. HMAC 恢复码生成 + 兼容旧版 SHA-256 恢复码
	key := []byte("0123456789abcdef0123456789abcdef")
	plains, hashes, err := auth.GenerateRecoveryCodesWithKey(key, 2)
	if err != nil || len(hashes) != 2 || !strings.HasPrefix(hashes[0], "v2:") {
		t.Fatalf("expected v2 HMAC recovery hashes, got %v err=%v", hashes, err)
	}
	if auth.HashRecoveryCodeHMAC(key, plains[0]) != hashes[0] {
		t.Fatalf("HMAC recovery hash mismatch")
	}

	// 3. 门户 TOTP 防重放步长持久化：OnDatabaseRestored 清空内存后，仍拒绝重放同一步长验证码，且改密需校验 TOTP
	u := createPortalTestUser(t, st, "sec14user", "Sec14Pass123!")
	pCookies := portalLoginCookies(t, srv, "sec14user", "Sec14Pass123!", "198.51.100.77")

	rrSetup := doPortalJSON(t, srv, http.MethodPost, "/api/portal/totp/setup", "127.0.0.1:1234", "198.51.100.77", map[string]string{
		"password": "Sec14Pass123!",
	}, pCookies)
	var setupResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rrSetup.Body.Bytes(), &setupResp)
	rawSecret, _ := auth.DecodeTOTPSecret(setupResp.Secret)
	now := time.Unix(store.Now(), 0)
	confirmCode := auth.GenerateTOTP(rawSecret, now.Add(-30*time.Second))
	code := auth.GenerateTOTP(rawSecret, now)

	rrConfirm := doPortalJSON(t, srv, http.MethodPost, "/api/portal/totp/confirm", "127.0.0.1:1234", "198.51.100.77", map[string]string{
		"code": confirmCode,
	}, pCookies)
	if rrConfirm.Code != http.StatusOK {
		t.Fatalf("confirm totp failed: %d %s", rrConfirm.Code, rrConfirm.Body.String())
	}

	// 用当前 TOTP 登录消耗当前步长
	rrL1 := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", "198.51.100.77", map[string]string{
		"username": "sec14user", "password": "Sec14Pass123!",
	}, nil)
	var l1 struct {
		PendingToken string `json:"pending_token"`
	}
	_ = json.Unmarshal(rrL1.Body.Bytes(), &l1)
	rrL2 := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login/totp", "127.0.0.1:1234", "198.51.100.77", map[string]string{
		"pending_token": l1.PendingToken, "code": code,
	}, nil)
	if rrL2.Code != http.StatusOK {
		t.Fatalf("totp login failed: %d %s", rrL2.Code, rrL2.Body.String())
	}

	// 模拟主控重启（清空内存态 portal.lastStep）
	srv.OnDatabaseRestored(context.Background())

	// 重启后仍拒绝重放同一个 TOTP 码关闭 TOTP
	rrDis := doPortalJSON(t, srv, http.MethodPost, "/api/portal/totp/disable", "127.0.0.1:1234", "198.51.100.77", map[string]string{
		"password": "Sec14Pass123!", "code": code,
	}, pCookies)
	if rrDis.Code != http.StatusUnauthorized {
		t.Fatalf("expected replayed TOTP code to be rejected even after restart, got %d %s", rrDis.Code, rrDis.Body.String())
	}

	// 开启 TOTP 时改密不传 code 被拒绝（401）
	rrPwdNoCode := doPortalJSON(t, srv, http.MethodPut, "/api/portal/password", "127.0.0.1:1234", "198.51.100.77", map[string]string{
		"old_password": "Sec14Pass123!", "new_password": "NewSec14Pass456!",
	}, pCookies)
	if rrPwdNoCode.Code != http.StatusUnauthorized {
		t.Fatalf("expected portal password change without TOTP code to return 401, got %d %s", rrPwdNoCode.Code, rrPwdNoCode.Body.String())
	}

	// 传入下一步长 TOTP 码改密成功
	nextCode := auth.GenerateTOTP(rawSecret, now.Add(30*time.Second))
	rrPwdOK := doPortalJSON(t, srv, http.MethodPut, "/api/portal/password", "127.0.0.1:1234", "198.51.100.77", map[string]string{
		"old_password": "Sec14Pass123!", "new_password": "NewSec14Pass456!", "code": nextCode,
	}, pCookies)
	if rrPwdOK.Code != http.StatusOK {
		t.Fatalf("expected portal password change with valid TOTP to succeed, got %d %s", rrPwdOK.Code, rrPwdOK.Body.String())
	}
	_ = u
}
