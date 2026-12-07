package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	"zproxy/internal/wire"
)

func newSEC1TestServer(t *testing.T, dir string, now func() time.Time, trustedProxies []string) (*server.Server, *store.Store, *bytes.Buffer) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(dir, "sec1.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	_, _ = st.CreateAdmin(ctx, "admin", string(hash))

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	if len(trustedProxies) > 0 {
		if err := cfg.AddTrustedProxies(trustedProxies); err != nil {
			t.Fatalf("AddTrustedProxies: %v", err)
		}
	}

	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })

	srv := server.New(&cfg, st, authSvc, h, log, server.WithSubRateLimitNow(now))
	return srv, st, &logBuf
}

func TestSEC1ShortLinksResetAndDisableLongLink(t *testing.T) {
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	dir := t.TempDir()
	srv, _, logBuf := newSEC1TestServer(t, dir, now, nil)

	loginRR := doJSONReq(srv, http.MethodPost, "/api/auth/login", `{"username":"admin","password":"adminpass"}`, nil, "TestUA")
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login: %d %s", loginRR.Code, loginRR.Body.String())
	}
	cookies := loginRR.Result().Cookies()

	// 创建用户并生成短码
	uRR := doJSONReq(srv, http.MethodPost, "/api/users", `{"name":"sec-user"}`, cookies, "TestUA")
	if uRR.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", uRR.Code, uRR.Body.String())
	}
	var uResp struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(uRR.Body.Bytes(), &uResp)

	scRR := doJSONReq(srv, http.MethodPost, fmt.Sprintf("/api/users/%d/sub-short-code", uResp.ID), `{}`, cookies, "TestUA")
	if scRR.Code != http.StatusOK {
		t.Fatalf("gen short code: %d %s", scRR.Code, scRR.Body.String())
	}
	var scResp struct {
		ShortCode string `json:"short_code"`
		ShortURL  string `json:"short_url"`
	}
	_ = json.Unmarshal(scRR.Body.Bytes(), &scResp)
	if len(scResp.ShortCode) < 6 || len(scResp.ShortCode) > 10 || !strings.HasSuffix(scResp.ShortURL, "/s/"+scResp.ShortCode) {
		t.Fatalf("unexpected short code resp: %+v", scResp)
	}

	// 短链与长链均可正常拉取
	reqShort := httptest.NewRequest(http.MethodGet, "/s/"+scResp.ShortCode+"?target=clash", nil)
	reqShort.RemoteAddr = "198.51.100.10:1234"
	rrShort := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrShort, reqShort)
	if rrShort.Code != http.StatusOK || !strings.Contains(rrShort.Body.String(), "proxies:") {
		t.Fatalf("short link expected 200 clash yaml, got %d %s", rrShort.Code, rrShort.Body.String())
	}

	// 关闭长链接开关后：长链返回 404，短链依然 200
	putRR := doJSONReq(srv, http.MethodPut, "/api/settings/sub-security", `{"disable_long_link":true}`, cookies, "TestUA")
	if putRR.Code != http.StatusOK {
		t.Fatalf("put sub-security: %d %s", putRR.Code, putRR.Body.String())
	}

	reqLong := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
	reqLong.RemoteAddr = "198.51.100.10:1235"
	rrLong := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrLong, reqLong)
	if rrLong.Code != http.StatusNotFound {
		t.Fatalf("long link should return 404 when disable_long_link=true, got %d", rrLong.Code)
	}

	reqShort2 := httptest.NewRequest(http.MethodGet, "/s/"+scResp.ShortCode, nil)
	reqShort2.RemoteAddr = "198.51.100.10:1236"
	rrShort2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrShort2, reqShort2)
	if rrShort2.Code != http.StatusOK {
		t.Fatalf("short link should still return 200 when disable_long_link=true, got %d", rrShort2.Code)
	}

	// 重新开启长链接，执行 reset-sub-token：长令牌和短码同时更换，旧长链与旧短链均 404
	_ = doJSONReq(srv, http.MethodPut, "/api/settings/sub-security", `{"disable_long_link":false}`, cookies, "TestUA")
	resetRR := doJSONReq(srv, http.MethodPost, fmt.Sprintf("/api/users/%d/reset-sub-token", uResp.ID), `{}`, cookies, "TestUA")
	if resetRR.Code != http.StatusOK {
		t.Fatalf("reset sub token: %d %s", resetRR.Code, resetRR.Body.String())
	}
	var resetResp struct {
		SubToken     string `json:"sub_token"`
		SubShortCode string `json:"sub_short_code"`
	}
	_ = json.Unmarshal(resetRR.Body.Bytes(), &resetResp)
	if resetResp.SubToken == uResp.SubToken || resetResp.SubShortCode == "" || resetResp.SubShortCode == scResp.ShortCode {
		t.Fatalf("expected both sub_token and sub_short_code rotated: %+v", resetResp)
	}

	for _, oldPath := range []string{"/sub/" + uResp.SubToken, "/s/" + scResp.ShortCode} {
		reqOld := httptest.NewRequest(http.MethodGet, oldPath, nil)
		reqOld.RemoteAddr = "198.51.100.11:1234"
		rrOld := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rrOld, reqOld)
		if rrOld.Code != http.StatusNotFound {
			t.Fatalf("old link %s expected 404 after reset, got %d", oldPath, rrOld.Code)
		}
	}
	for _, newPath := range []string{"/sub/" + resetResp.SubToken, "/s/" + resetResp.SubShortCode} {
		reqNew := httptest.NewRequest(http.MethodGet, newPath, nil)
		reqNew.RemoteAddr = "198.51.100.11:1235"
		rrNew := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rrNew, reqNew)
		if rrNew.Code != http.StatusOK {
			t.Fatalf("new link %s expected 200 after reset, got %d", newPath, rrNew.Code)
		}
	}

	// 短码不得出现在日志明文中，且应脱敏为 /s/***
	logs := logBuf.String()
	if strings.Contains(logs, scResp.ShortCode) || strings.Contains(logs, resetResp.SubShortCode) {
		t.Fatalf("short code leaked into logs:\n%s", logs)
	}
	if !strings.Contains(logs, "/s/***") {
		t.Fatalf("expected /s/*** redaction in logs:\n%s", logs)
	}
}

func TestSEC1BruteForcePersistenceRateLimitPrivateIPAndOnlyProxyUA(t *testing.T) {
	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}

	dir := t.TempDir()
	srv, st, _ := newSEC1TestServer(t, dir, now, []string{"127.0.0.1/32"})

	loginRR := doJSONReq(srv, http.MethodPost, "/api/auth/login", `{"username":"admin","password":"adminpass"}`, nil, "TestUA")
	cookies := loginRR.Result().Cookies()

	uRR := doJSONReq(srv, http.MethodPost, "/api/users", `{"name":"sec-u2"}`, cookies, "TestUA")
	var uResp struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(uRR.Body.Bytes(), &uResp)

	// 1. 调小暴力阈值（3 次/60s 封 30 分钟）与 IP 限频（5 次/60s），验证即时生效
	putRR := doJSONReq(srv, http.MethodPut, "/api/settings/sub-security", `{
		"brute_force_enabled": true,
		"brute_force_max_attempts": 3,
		"brute_force_window_sec": 60,
		"brute_force_ban_min": 30,
		"rate_limit_enabled": true,
		"rate_limit_max": 5,
		"rate_limit_window_sec": 60,
		"skip_private_ip": true,
		"only_proxy_clients": false
	}`, cookies, "TestUA")
	if putRR.Code != http.StatusOK {
		t.Fatalf("put sub-security: %d %s", putRR.Code, putRR.Body.String())
	}

	// 2. 通过信任代理头 X-Forwarded-For 传递真实公网 IP，3 次无效令牌触发封禁
	var normal404Body string
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/sub/bad-tok-%d", i), nil)
		req.RemoteAddr = "127.0.0.1:4000"
		req.Header.Set("X-Forwarded-For", "203.0.113.50")
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("attempt %d expected 404, got %d", i+1, rr.Code)
		}
		normal404Body = rr.Body.String()
	}

	// 已被封禁：即使携带合法令牌也返回与不存在完全一致的 404
	reqBanned := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
	reqBanned.RemoteAddr = "127.0.0.1:4001"
	reqBanned.Header.Set("X-Forwarded-For", "203.0.113.50")
	rrBanned := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrBanned, reqBanned)
	if rrBanned.Code != http.StatusNotFound || rrBanned.Body.String() != normal404Body {
		t.Fatalf("banned response must match normal 404 exactly: code=%d body=%q vs %q", rrBanned.Code, rrBanned.Body.String(), normal404Body)
	}

	// events 表写入 sub.ip_banned
	evs, _, err := st.ListEvents(context.Background(), store.EventFilter{Type: "sub.ip_banned", Limit: 10})
	if err != nil || len(evs) != 1 || !strings.Contains(string(evs[0].Payload), "203.0.113.50") {
		t.Fatalf("expected 1 sub.ip_banned event for 203.0.113.50, got %+v (err=%v)", evs, err)
	}

	// 封禁持久化：重新构造 Server（模拟主控重启），203.0.113.50 仍被封禁
	srv2, _, _ := newSEC1TestServer(t, dir, now, []string{"127.0.0.1/32"})
	reqAfterRestart := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
	reqAfterRestart.RemoteAddr = "127.0.0.1:4002"
	reqAfterRestart.Header.Set("X-Forwarded-For", "203.0.113.50")
	rrAfterRestart := httptest.NewRecorder()
	srv2.Handler().ServeHTTP(rrAfterRestart, reqAfterRestart)
	if rrAfterRestart.Code != http.StatusNotFound {
		t.Fatalf("ban should persist across server restart, got %d", rrAfterRestart.Code)
	}

	// 列表查询 + 手动解封后恢复 200
	listRR := doJSONReq(srv, http.MethodGet, "/api/sub-security/bans", "", cookies, "TestUA")
	if listRR.Code != http.StatusOK {
		t.Fatalf("list bans: %d %s", listRR.Code, listRR.Body.String())
	}
	var bansResp struct {
		Items []store.SubIPBan `json:"items"`
	}
	_ = json.Unmarshal(listRR.Body.Bytes(), &bansResp)
	if len(bansResp.Items) != 1 || bansResp.Items[0].IP != "203.0.113.50" {
		t.Fatalf("unexpected bans list: %+v", bansResp.Items)
	}
	delRR := doJSONReq(srv, http.MethodDelete, fmt.Sprintf("/api/sub-security/bans/%d", bansResp.Items[0].ID), "", cookies, "TestUA")
	if delRR.Code != http.StatusOK {
		t.Fatalf("unban: %d %s", delRR.Code, delRR.Body.String())
	}
	reqUnbanned := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
	reqUnbanned.RemoteAddr = "127.0.0.1:4003"
	reqUnbanned.Header.Set("X-Forwarded-For", "203.0.113.50")
	rrUnbanned := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrUnbanned, reqUnbanned)
	if rrUnbanned.Code != http.StatusOK {
		t.Fatalf("expected 200 after unban, got %d", rrUnbanned.Code)
	}

	// 3. 频率限制：另一公网 IP 连续 5 次 200，第 6 次 429
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
		req.RemoteAddr = "203.0.113.60:5000"
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("rate limit req %d expected 200, got %d", i+1, rr.Code)
		}
	}
	reqRL := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
	reqRL.RemoteAddr = "203.0.113.60:5001"
	rrRL := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrRL, reqRL)
	if rrRL.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limit req 6 expected 429, got %d", rrRL.Code)
	}

	// 4. 不封禁内网 IP（skip_private_ip=true）：10.0.0.9 连续 10 次无效令牌不被封也不触发 IP 429
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/sub/priv-bad-%d", i), nil)
		req.RemoteAddr = "10.0.0.9:5000"
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("private IP invalid req %d expected 404, got %d", i+1, rr.Code)
		}
	}
	reqPrivOK := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
	reqPrivOK.RemoteAddr = "10.0.0.9:5001"
	rrPrivOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrPrivOK, reqPrivOK)
	if rrPrivOK.Code != http.StatusOK {
		t.Fatalf("private IP should not be banned when skip_private_ip=true, got %d", rrPrivOK.Code)
	}

	// 5. 手动添加封禁 + 仅限代理客户端（UA 识别复用 M7）
	addBanRR := doJSONReq(srv, http.MethodPost, "/api/sub-security/bans", `{"ip":"203.0.113.77","duration_min":60,"reason":"abuse"}`, cookies, "TestUA")
	if addBanRR.Code != http.StatusCreated {
		t.Fatalf("manual ban: %d %s", addBanRR.Code, addBanRR.Body.String())
	}
	reqManual := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
	reqManual.RemoteAddr = "203.0.113.77:5000"
	rrManual := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrManual, reqManual)
	if rrManual.Code != http.StatusNotFound {
		t.Fatalf("manually banned IP expected 404, got %d", rrManual.Code)
	}

	_ = doJSONReq(srv, http.MethodPut, "/api/settings/sub-security", `{"only_proxy_clients":true}`, cookies, "TestUA")
	for _, badUA := range []string{"", "Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/537.36 Chrome/120.0", "TelegramBot (like TwitterBot)", "curl/8.7.1"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
		req.RemoteAddr = "10.0.0.10:5000"
		if badUA != "" {
			req.Header.Set("User-Agent", badUA)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("non-proxy UA %q expected 403, got %d", badUA, rr.Code)
		}
	}
	for _, goodUA := range []string{"clash-verge/v2.2.0", "SurgeMac/6.12.0", "Shadowrocket/2.2.93", "SFI/1.14.0", "v2rayN/7.10.2"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken, nil)
		req.RemoteAddr = "10.0.0.10:5001"
		req.Header.Set("User-Agent", goodUA)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("proxy UA %q expected 200, got %d", goodUA, rr.Code)
		}
	}
}

func TestSEC1Part2SubscriptionPlanInfoAndFiltering(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	srv, st, _ := newSEC1TestServer(t, dir, func() time.Time { return now }, nil)
	loginRR := doJSONReq(srv, http.MethodPost, "/api/auth/login", `{"username":"admin","password":"adminpass"}`, nil, "TestUA")
	if loginRR.Code != http.StatusOK {
		t.Fatalf("login: %d %s", loginRR.Code, loginRR.Body.String())
	}
	cookies := loginRR.Result().Cookies()
	ctx := context.Background()

	// 创建落地节点 + 中转节点 + 2 个入站 + 1 条指向 inb1 的中转转发规则
	landingNode, err := st.CreateNode(ctx, "HK-Landing", "hk.example.com", "hash-hk")
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relayNode, err := st.CreateNode(ctx, "SZ-Relay", "sz.example.com", "hash-sz")
	if err != nil {
		t.Fatalf("CreateNode relay: %v", err)
	}
	inb1, err := st.CreateInbound(ctx, store.Inbound{
		NodeID:       landingNode.ID,
		Tag:          "inb-plan-a",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         10801,
		SettingsJSON: `{"udp":false}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound 1: %v", err)
	}
	inb2, err := st.CreateInbound(ctx, store.Inbound{
		NodeID:       landingNode.ID,
		Tag:          "inb-plan-b",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         10802,
		SettingsJSON: `{"udp":false}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound 2: %v", err)
	}
	if _, _, err := st.CreateRelayForwards(ctx, inb1.ID, []store.RelayCreateItem{
		{NodeID: relayNode.ID, Port: 20801, Name: "relay-to-inb1"},
	}); err != nil {
		t.Fatalf("CreateRelayForwards: %v", err)
	}

	// 创建用户（有套餐）
	createUserRR := doJSONReq(srv, http.MethodPost, "/api/users", `{"name":"plan-sub-user"}`, cookies, "TestUA")
	if createUserRR.Code != http.StatusCreated {
		t.Fatalf("create user: %d %s", createUserRR.Code, createUserRR.Body.String())
	}
	var uResp struct {
		ID       int64  `json:"id"`
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(createUserRR.Body.Bytes(), &uResp)

	// 创建 2 个套餐模板：planA (10 GiB, 30d, inb1), planB (不限量, 永久, inb2)
	planA, err := st.CreatePlan(ctx, store.Plan{
		Name:         "plan-a-10g",
		QuotaBytes:   10 * 1024 * 1024 * 1024,
		PeriodKind:   store.PeriodMonthly,
		CountMode:    store.CountModeBoth,
		Multiplier:   1.0,
		DurationDays: 30,
		InboundIDs:   []int64{inb1.ID},
	})
	if err != nil {
		t.Fatalf("CreatePlan A: %v", err)
	}
	planB, err := st.CreatePlan(ctx, store.Plan{
		Name:         "plan-b-unlimited",
		QuotaBytes:   0,
		PeriodKind:   store.PeriodNone,
		CountMode:    store.CountModeBoth,
		Multiplier:   1.0,
		DurationDays: 0,
		InboundIDs:   []int64{inb2.ID},
	})
	if err != nil {
		t.Fatalf("CreatePlan B: %v", err)
	}

	expA := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC).Unix()
	upA, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID:    uResp.ID,
		PlanID:    planA.ID,
		ExpiresAt: &expA,
	}, nil)
	if err != nil {
		t.Fatalf("CreateUserPlan A: %v", err)
	}

	// 写入当前周期用量（1 GiB）
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		upA.ID, upA.PeriodStart, upA.PeriodEnd, int64(1024*1024*1024), int64(0), store.Now(),
	); err != nil {
		t.Fatalf("seed usage: %v", err)
	}

	fetchSub := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+uResp.SubToken+"?target="+target, nil)
		req.RemoteAddr = "10.0.0.20:5000"
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("fetch sub(%s): %d %s", target, rr.Code, rr.Body.String())
		}
		return rr
	}

	// 1. 默认 sub_show_plan_info=false：仅输出 inb1（直连 + 中转），不含 inb2，不含信息节点，userinfo 精确
	rr1 := fetchSub("clash")
	wantHdr1 := fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", int64(1024*1024*1024), int64(10*1024*1024*1024), expA)
	if got := rr1.Header().Get("subscription-userinfo"); got != wantHdr1 {
		t.Fatalf("userinfo mismatch: got %q, want %q", got, wantHdr1)
	}
	body1 := rr1.Body.String()
	if !strings.Contains(body1, "port: 10801") || !strings.Contains(body1, "port: 20801") {
		t.Fatalf("expected inb1 direct (10801) and relay (20801) in clash sub:\n%s", body1)
	}
	if strings.Contains(body1, "port: 10802") {
		t.Fatalf("inb2 (10802) should not appear when user only has planA:\n%s", body1)
	}
	if strings.Contains(body1, "剩余流量") || strings.Contains(body1, "到期时间") {
		t.Fatalf("info nodes should be off by default:\n%s", body1)
	}

	// 2. 开启 sub_show_plan_info=true：验证 clash/singbox/surge 均包含剩余流量与到期时间信息节点
	setRR := doJSONReq(srv, http.MethodPut, "/api/settings", `{"sub_show_plan_info":true}`, cookies, "TestUA")
	if setRR.Code != http.StatusOK {
		t.Fatalf("enable sub_show_plan_info: %d %s", setRR.Code, setRR.Body.String())
	}
	rrInfo := fetchSub("clash")
	if !strings.Contains(rrInfo.Body.String(), "剩余流量：9.00 GB") || !strings.Contains(rrInfo.Body.String(), "到期时间：2027-01-10") {
		t.Fatalf("expected plan info nodes in clash sub:\n%s", rrInfo.Body.String())
	}

	// 3. 绑定 planB（不限量 + 永久）-> userinfo 省略 total，仍保留最晚 expire（planA 的 expA）；inb2 出现
	zeroExp := int64(0)
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID:    uResp.ID,
		PlanID:    planB.ID,
		ExpiresAt: &zeroExp,
	}, nil); err != nil {
		t.Fatalf("CreateUserPlan B: %v", err)
	}
	rrBoth := fetchSub("clash")
	wantHdrBoth := fmt.Sprintf("upload=0; download=%d; expire=%d", int64(1024*1024*1024), expA)
	if got := rrBoth.Header().Get("subscription-userinfo"); got != wantHdrBoth {
		t.Fatalf("userinfo with unlimited plan mismatch: got %q, want %q", got, wantHdrBoth)
	}
	if !strings.Contains(rrBoth.Body.String(), "port: 10802") || !strings.Contains(rrBoth.Body.String(), "剩余流量：不限量") {
		t.Fatalf("expected inb2 and unlimited info node:\n%s", rrBoth.Body.String())
	}

	// 4. planA 变为 exhausted -> inb1 及其中转(20801) 从订阅消失，仅剩 inb2；此时仅剩永久+不限量的 planB，省略 total 和 expire
	upA.Status = store.PlanStatusExhausted
	if err := st.UpdateUserPlanStateFlags(ctx, upA); err != nil {
		t.Fatalf("mark upA exhausted: %v", err)
	}
	rrExh := fetchSub("clash")
	if got := rrExh.Header().Get("subscription-userinfo"); got != "upload=0; download=0" {
		t.Fatalf("userinfo after planA exhausted mismatch: got %q, want %q", got, "upload=0; download=0")
	}
	bodyExh := rrExh.Body.String()
	if strings.Contains(bodyExh, "port: 10801") || strings.Contains(bodyExh, "port: 20801") {
		t.Fatalf("inb1 and its relay should disappear after planA exhausted:\n%s", bodyExh)
	}
	if !strings.Contains(bodyExh, "port: 10802") || !strings.Contains(bodyExh, "到期时间：永久有效") {
		t.Fatalf("expected inb2 and permanent expiry info node:\n%s", bodyExh)
	}
}
