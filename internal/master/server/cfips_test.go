package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/cfips"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

func TestSettingsCloudflareIPsAPI(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "cfips_api.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	cfg := &config.Config{TrustedProxiesCloudflare: false, SessionTTL: time.Hour}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hash, _ := bcrypt.GenerateFromPassword([]byte("cfips-test-pass-123"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	authSvc := auth.NewService(st, cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	defer h.Close()

	var failUpstream atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failUpstream.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/ips-v4":
			v4 := make([]string, 0, 16)
			for _, c := range config.CloudflareCIDRs {
				if !strings.Contains(c, ":") {
					v4 = append(v4, c)
				}
			}
			v4 = append(v4, "198.45.0.0/20")
			_, _ = w.Write([]byte(strings.Join(v4, "\n")))
		case "/ips-v6":
			v6 := make([]string, 0, 8)
			for _, c := range config.CloudflareCIDRs {
				if strings.Contains(c, ":") {
					v6 = append(v6, c)
				}
			}
			_, _ = w.Write([]byte(strings.Join(v6, "\n")))
		}
	}))
	defer ts.Close()

	cfSvc := cfips.New(cfg, st, log,
		cfips.WithURLs(ts.URL+"/ips-v4", ts.URL+"/ips-v6", ""),
		cfips.WithHTTPClient(ts.Client()),
		cfips.WithRetry(1, 0),
	)
	srv := New(cfg, st, authSvc, h, log, WithCFIPs(cfSvc))

	loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"cfips-test-pass-123"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			cookie = c
			break
		}
	}
	if cookie == nil {
		t.Fatal("missing session cookie")
	}

	// 1. GET /api/settings 默认包含内置 cloudflare_ips 状态
	rec := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/settings", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/settings: %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		CloudflareIPs *cfips.Status `json:"cloudflare_ips"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.CloudflareIPs == nil {
		t.Fatalf("expected cloudflare_ips in settings, got %s", rec.Body.String())
	}
	if got.CloudflareIPs.Source != cfips.SourceBuiltin || got.CloudflareIPs.Interval != cfips.IntervalDaily {
		t.Fatalf("unexpected initial cloudflare_ips: %+v", got.CloudflareIPs)
	}

	// 2. PUT /api/settings 修改更新周期（合法与非法）
	recBad := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/settings", map[string]any{
		"cloudflare_ips_interval": "hourly",
	})
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid interval, got %d %s", recBad.Code, recBad.Body.String())
	}
	recOK := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/settings", map[string]any{
		"cloudflare_ips_interval": "weekly",
	})
	if recOK.Code != http.StatusOK {
		t.Fatalf("PUT interval weekly: %d %s", recOK.Code, recOK.Body.String())
	}

	// 3. POST /api/settings/cloudflare-ips/update 立即更新（即使开关关闭也先更新列表）
	recUpd := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/settings/cloudflare-ips/update", map[string]any{})
	if recUpd.Code != http.StatusOK {
		t.Fatalf("POST update cloudflare ips: %d %s", recUpd.Code, recUpd.Body.String())
	}
	var updSt cfips.Status
	if err := json.Unmarshal(recUpd.Body.Bytes(), &updSt); err != nil {
		t.Fatalf("decode update response: %v", err)
	}
	if updSt.Source != cfips.SourceOnline || !updSt.Changed || updSt.Interval != cfips.IntervalWeekly {
		t.Fatalf("unexpected update status: %+v", updSt)
	}
	// 开关尚未开启时，新网段还不被信任；开启开关后立即信任最新网段
	if cfg.IsTrustedProxy(netip.MustParseAddr("198.45.0.1")) {
		t.Fatal("expected 198.45.0.1 not trusted while switch is off")
	}
	recEnable := doAdminJSON(t, srv, cookie, http.MethodPut, "/api/settings", map[string]any{
		"trusted_proxies_cloudflare": true,
	})
	if recEnable.Code != http.StatusOK {
		t.Fatalf("enable trusted_proxies_cloudflare: %d %s", recEnable.Code, recEnable.Body.String())
	}
	if !cfg.IsTrustedProxy(netip.MustParseAddr("198.45.0.1")) {
		t.Fatal("expected 198.45.0.1 trusted immediately after enabling switch")
	}

	// 4. 远端失败时返回 502 且保留上一次有效列表，GET /api/settings 暴露 last_error
	failUpstream.Store(true)
	recFail := doAdminJSON(t, srv, cookie, http.MethodPost, "/api/settings/cloudflare-ips/update", map[string]any{})
	if recFail.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on upstream failure, got %d %s", recFail.Code, recFail.Body.String())
	}
	if !cfg.IsTrustedProxy(netip.MustParseAddr("198.45.0.1")) {
		t.Fatal("expected previous valid Cloudflare IP list retained after failure")
	}
	recAfter := doAdminJSON(t, srv, cookie, http.MethodGet, "/api/settings", nil)
	var afterGot struct {
		CloudflareIPs *cfips.Status `json:"cloudflare_ips"`
	}
	_ = json.Unmarshal(recAfter.Body.Bytes(), &afterGot)
	if afterGot.CloudflareIPs == nil || afterGot.CloudflareIPs.LastError == "" {
		t.Fatalf("expected last_error in GET /api/settings, got %+v", afterGot.CloudflareIPs)
	}
}
