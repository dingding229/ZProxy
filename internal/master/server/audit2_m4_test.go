package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/server"
	"zproxy/internal/master/store"
)

func createPortalTestUser(t *testing.T, st *store.Store, name, password string) store.User {
	t.Helper()
	ctx := context.Background()
	u, err := st.CreateUser(ctx, store.User{
		Name: name, Enabled: true, UUID: "uuid-" + name, SSKey: "ss-" + name,
		AnyTLSPass: "any-" + name, SocksUser: name, SocksPass: "sp", SnellPSK: "psk", SubToken: "sub-" + name,
	})
	if err != nil {
		t.Fatalf("create user %s: %v", name, err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	loginOn := true
	hashStr := string(hash)
	u, err = st.UpdateUserPortalConfig(ctx, u.ID, &loginOn, &hashStr, false)
	if err != nil {
		t.Fatalf("enable portal: %v", err)
	}
	return u
}

func doPortalJSON(t *testing.T, srv *server.Server, method, path, remoteAddr, xff string, body any, cookies []*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	return rr
}

func portalLoginCookies(t *testing.T, srv *server.Server, username, password, ip string) []*http.Cookie {
	t.Helper()
	rr := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", ip, map[string]string{
		"username": username,
		"password": password,
	}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("portal login failed: code=%d body=%s", rr.Code, rr.Body.String())
	}
	return rr.Result().Cookies()
}

func TestM4PortalOverviewActivePlansOnlyAnd30DayBackfill(t *testing.T) {
	srv, st, _ := newTestServer(t, []string{"127.0.0.1/32"})
	ctx := context.Background()
	u := createPortalTestUser(t, st, "alice", "Password123!")

	now := store.Now()
	const GiB = int64(1 << 30)

	// 创建 2 个套餐模板：1 个 100 GiB，1 个不限量（0）
	pActive, err := st.CreatePlan(ctx, store.Plan{
		Name: "标准月付", QuotaBytes: 100 * GiB, PeriodKind: store.PeriodMonthly, ResetDay: 1,
		CountMode: store.CountModeBoth, Multiplier: 1,
	})
	if err != nil {
		t.Fatalf("create active plan: %v", err)
	}
	pExpired, err := st.CreatePlan(ctx, store.Plan{
		Name: "已过期不限量", QuotaBytes: 0, PeriodKind: store.PeriodNone,
		CountMode: store.CountModeBoth, Multiplier: 1,
	})
	if err != nil {
		t.Fatalf("create expired plan: %v", err)
	}

	loc := st.LoadTimezone(ctx)
	// 分配生效中套餐
	expFuture := now + 20*86400
	up1, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u.ID, PlanID: pActive.ID, StartsAt: now - 10*86400, ExpiresAt: &expFuture, Priority: 10,
	}, loc)
	if err != nil {
		t.Fatalf("assign active plan: %v", err)
	}
	// 分配已过期不限量套餐
	expPast := now - 5*86400
	up2, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u.ID, PlanID: pExpired.ID, StartsAt: now - 60*86400, ExpiresAt: &expPast, Priority: 1,
	}, loc)
	if err != nil {
		t.Fatalf("assign expired plan: %v", err)
	}
	// 强制写入用量与状态，使 expired 套餐有已用字节且状态为 expired
	_, err = st.DB.ExecContext(ctx, `UPDATE user_plans SET status = 'expired' WHERE id = ?`, up2.ID)
	if err != nil {
		t.Fatalf("mark expired: %v", err)
	}
	_, err = st.DB.ExecContext(ctx, `
		INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
		VALUES (?, ?, ?, ?, 0, ?), (?, ?, ?, ?, 0, ?)
		ON CONFLICT(user_plan_id, period_start) DO UPDATE SET used_bytes = excluded.used_bytes`,
		up1.ID, up1.PeriodStart, up1.PeriodEnd, 20*GiB, now,
		up2.ID, up2.PeriodStart, up2.PeriodEnd, 300*GiB, now,
	)
	if err != nil {
		t.Fatalf("insert plan usage: %v", err)
	}

	// 只在 15 天前写入 1 天流量，其余 29 天无记录
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "1.2.3.4", TokenHash: "tok"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s1", Protocol: "socks5", Listen: "::", Port: 1080, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	day15Ago := store.DayStartUnix(now-15*86400, loc)
	_, err = st.DB.ExecContext(ctx,
		`INSERT INTO traffic_daily (day, user_id, inbound_id, up, down) VALUES (?, ?, ?, ?, ?)`,
		day15Ago, u.ID, inb.ID, 1*GiB, 4*GiB,
	)
	if err != nil {
		t.Fatalf("insert traffic_daily: %v", err)
	}

	cookies := portalLoginCookies(t, srv, "alice", "Password123!", "198.51.100.1")
	rr := doPortalJSON(t, srv, http.MethodGet, "/api/portal/overview", "127.0.0.1:1234", "198.51.100.1", nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("overview code=%d body=%s", rr.Code, rr.Body.String())
	}

	var resp struct {
		TotalQuota int64 `json:"total_quota"`
		TotalUsed  int64 `json:"total_used"`
		Unlimited  bool  `json:"unlimited"`
		Plans      []struct {
			ID          int64  `json:"id"`
			Status      string `json:"status"`
			PeriodStart int64  `json:"period_start"`
		} `json:"plans"`
		Daily30d []struct {
			Ts   int64 `json:"ts"`
			Up   int64 `json:"up"`
			Down int64 `json:"down"`
		} `json:"daily_30d"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}

	if resp.Unlimited {
		t.Fatalf("expected unlimited=false (expired unlimited plan must not make overview unlimited)")
	}
	if resp.TotalQuota != 100*GiB {
		t.Fatalf("total_quota = %d, want %d (only active plans)", resp.TotalQuota, 100*GiB)
	}
	if resp.TotalUsed != 20*GiB {
		t.Fatalf("total_used = %d, want %d (must exclude expired plan's 300 GiB)", resp.TotalUsed, 20*GiB)
	}
	if len(resp.Daily30d) != 30 {
		t.Fatalf("len(daily_30d) = %d, want 30 consecutive calendar days", len(resp.Daily30d))
	}
	// 检查 30 天严格递增，且最近 7 天全为 0
	for i := 1; i < len(resp.Daily30d); i++ {
		if resp.Daily30d[i].Ts <= resp.Daily30d[i-1].Ts {
			t.Fatalf("daily_30d not strictly ascending at %d: %+v", i, resp.Daily30d)
		}
	}
	for i := 23; i < 30; i++ {
		if resp.Daily30d[i].Up != 0 || resp.Daily30d[i].Down != 0 {
			t.Fatalf("expected zero traffic in last 7 days, got %+v at idx %d", resp.Daily30d[i], i)
		}
	}
	// 检查 period_start 已暴露
	var foundPeriodStart bool
	for _, p := range resp.Plans {
		if p.ID == up1.ID && p.PeriodStart > 0 {
			foundPeriodStart = true
		}
	}
	if !foundPeriodStart {
		t.Fatalf("expected active plan DTO to expose period_start > 0, got %+v", resp.Plans)
	}
}

func TestM4PortalLoginLockoutByUsernameAndIP(t *testing.T) {
	srv, st, _ := newTestServer(t, []string{"127.0.0.1/32"})
	_ = createPortalTestUser(t, st, "bob", "CorrectPass123!")

	// 1. 已有会话先登录
	existingCookies := portalLoginCookies(t, srv, "bob", "CorrectPass123!", "198.51.100.1")

	// 2. 攻击者从 IP A 连续 5 次输错密码 → IP A 被锁定
	for i := 0; i < 5; i++ {
		rr := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", "203.0.113.10", map[string]string{
			"username": "bob",
			"password": "WrongPassword!",
		}, nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attacker attempt %d: code=%d want 401", i+1, rr.Code)
		}
	}
	rrLocked := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", "203.0.113.10", map[string]string{
		"username": "bob",
		"password": "CorrectPass123!",
	}, nil)
	if rrLocked.Code != http.StatusTooManyRequests {
		t.Fatalf("expected attacker IP to be locked (429), got %d body=%s", rrLocked.Code, rrLocked.Body.String())
	}

	// 3. 正常用户从 IP B 仍可正常登录（不被攻击者 IP DoS 锁死）
	rrLegit := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", "198.51.100.20", map[string]string{
		"username": "bob",
		"password": "CorrectPass123!",
	}, nil)
	if rrLegit.Code != http.StatusOK {
		t.Fatalf("legitimate user from another IP should NOT be locked out, got %d body=%s", rrLegit.Code, rrLegit.Body.String())
	}

	// 4. 分布式暴力破解：来自不同 IP 累计 50 次失败后触发全局账号保护
	for i := 0; i < 50; i++ {
		ip := fmt.Sprintf("198.18.%d.%d", i/200, (i%200)+1)
		_ = doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", ip, map[string]string{
			"username": "bob",
			"password": "WrongPassword!",
		}, nil)
	}
	rrGlobal := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", "198.18.99.99", map[string]string{
		"username": "bob",
		"password": "CorrectPass123!",
	}, nil)
	if rrGlobal.Code != http.StatusTooManyRequests {
		t.Fatalf("expected global username lockout after distributed brute force (429), got %d body=%s", rrGlobal.Code, rrGlobal.Body.String())
	}

	// 5. 已有登录会话不受锁定影响
	rrMe := doPortalJSON(t, srv, http.MethodGet, "/api/portal/me", "127.0.0.1:1234", "198.51.100.1", nil, existingCookies)
	if rrMe.Code != http.StatusOK {
		t.Fatalf("existing session must stay valid during lockout, got %d body=%s", rrMe.Code, rrMe.Body.String())
	}
}

func TestM4PortalTOTPDisablePreventsReplay(t *testing.T) {
	srv, st, _ := newTestServer(t, []string{"127.0.0.1/32"})
	_ = createPortalTestUser(t, st, "carol", "CarolPass123!")

	cookies := portalLoginCookies(t, srv, "carol", "CarolPass123!", "198.51.100.5")

	// 开启 TOTP
	rrSetup := doPortalJSON(t, srv, http.MethodPost, "/api/portal/totp/setup", "127.0.0.1:1234", "198.51.100.5", map[string]string{
		"password": "CarolPass123!",
	}, cookies)
	if rrSetup.Code != http.StatusOK {
		t.Fatalf("totp setup failed: %d %s", rrSetup.Code, rrSetup.Body.String())
	}
	var setupResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rrSetup.Body.Bytes(), &setupResp)
	rawSecret, err := auth.DecodeTOTPSecret(setupResp.Secret)
	if err != nil {
		t.Fatalf("decode totp secret: %v", err)
	}
	now := time.Unix(store.Now(), 0)
	confirmCode := auth.GenerateTOTP(rawSecret, now.Add(-30*time.Second))
	code := auth.GenerateTOTP(rawSecret, now)

	rrConfirm := doPortalJSON(t, srv, http.MethodPost, "/api/portal/totp/confirm", "127.0.0.1:1234", "198.51.100.5", map[string]string{
		"code": confirmCode,
	}, cookies)
	if rrConfirm.Code != http.StatusOK {
		t.Fatalf("totp confirm failed: %d %s", rrConfirm.Code, rrConfirm.Body.String())
	}

	// 用当前 TOTP 码走一次登录（消费当前 step）
	rrLogin1 := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login", "127.0.0.1:1234", "198.51.100.5", map[string]string{
		"username": "carol",
		"password": "CarolPass123!",
	}, nil)
	var login1 struct {
		PendingToken string `json:"pending_token"`
	}
	_ = json.Unmarshal(rrLogin1.Body.Bytes(), &login1)

	rrTOTP := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/login/totp", "127.0.0.1:1234", "198.51.100.5", map[string]string{
		"pending_token": login1.PendingToken,
		"code":          code,
	}, nil)
	if rrTOTP.Code != http.StatusOK {
		t.Fatalf("totp login failed: %d %s", rrTOTP.Code, rrTOTP.Body.String())
	}

	// 重放同一个 TOTP 码关闭 TOTP，必须被拒绝（401）
	rrDisable := doPortalJSON(t, srv, http.MethodPost, "/api/portal/totp/disable", "127.0.0.1:1234", "198.51.100.5", map[string]string{
		"password": "CarolPass123!",
		"code":     code,
	}, cookies)
	if rrDisable.Code != http.StatusUnauthorized {
		t.Fatalf("expected replayed TOTP code to be rejected on disable (401), got %d body=%s", rrDisable.Code, rrDisable.Body.String())
	}
}

func TestM4PortalLogoutReturns500OnStoreError(t *testing.T) {
	srv, st, _ := newTestServer(t, []string{"127.0.0.1/32"})
	_ = createPortalTestUser(t, st, "dave", "DavePass123!")
	cookies := portalLoginCookies(t, srv, "dave", "DavePass123!", "198.51.100.9")

	// 通过触发器模拟删除会话失败
	_, err := st.DB.ExecContext(context.Background(), `
		CREATE TRIGGER fail_delete_user_session
		BEFORE DELETE ON user_sessions
		BEGIN
			SELECT RAISE(ABORT, 'simulated delete failure');
		END;
	`)
	if err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	rr := doPortalJSON(t, srv, http.MethodPost, "/api/portal/auth/logout", "127.0.0.1:1234", "198.51.100.9", map[string]any{}, cookies)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("expected logout to return 500 when session deletion fails, got %d body=%s", rr.Code, rr.Body.String())
	}
}
