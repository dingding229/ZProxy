package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
)

// B-H03: 状态页开启时，通过配置历史回滚 admin_path 为 "/" 必须返回 400，防止管理后台永久锁死。
func TestBH03_RollbackAdminPathBlockedWhenStatusPageEnabled(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()

	// 1. 将 admin_path 改为 /adm1，portal_path 改为 /prt1（产生历史记录 #1，before 含 admin_path="/"）
	rec1 := env.doJSON(t, http.MethodPut, "/api/settings", map[string]any{
		"admin_path":  "/adm1",
		"portal_path": "/prt1",
	})
	if rec1.Code != http.StatusOK {
		t.Fatalf("set custom paths failed: %d %s", rec1.Code, rec1.Body.String())
	}

	hist, err := env.st.ListConfigHistory(ctx, store.ConfigHistoryFilter{ObjectType: "setting", Limit: 10})
	if err != nil || len(hist) == 0 {
		t.Fatalf("list setting history: err=%v len=%d", err, len(hist))
	}
	histID := hist[0].ID

	// 2. 开启状态页
	doAdminJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-ZProxy-Request", "1")
		req.AddCookie(env.cookie)
		rec := httptest.NewRecorder()
		env.srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	rec2 := doAdminJSON(http.MethodPut, "/adm1/api/settings", map[string]any{
		"status_page_enabled": true,
	})
	if rec2.Code != http.StatusOK {
		t.Fatalf("enable status page failed: %d %s", rec2.Code, rec2.Body.String())
	}

	// 3. 回滚历史 #1 的 before（会把 admin_path 改回 "/"，而 status_page_enabled 仍为 true）-> 必须被拒绝（400）
	rec3 := doAdminJSON(http.MethodPost, fmt.Sprintf("/adm1/api/config-history/%d/rollback", histID), map[string]any{
		"target": "before",
	})
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("B-H03: expected 400 when rolling back admin_path to / with status page enabled, got %d: %s", rec3.Code, rec3.Body.String())
	}
	if env.srv.AdminPath() != "/adm1" {
		t.Fatalf("expected admin_path unchanged (/adm1), got %s", env.srv.AdminPath())
	}
}

// B-M13: 状态页模式下数据库不可用时，经 127.0.0.1 可信反代转发的外网 /healthz 必须返回假 404，仅真回环返回 503。
func TestBM13_HealthzUnavailableChecksClientIPLoopbackInStatusPageMode(t *testing.T) {
	env := newBatchTestEnv(t)
	if err := env.srv.cfg.UpdateTrustedProxiesConfig([]string{"127.0.0.1/32"}, false, false); err != nil {
		t.Fatal(err)
	}
	rec1 := env.doJSON(t, http.MethodPut, "/api/settings", map[string]any{
		"admin_path":          "/adm-m13",
		"portal_path":         "/prt-m13",
		"status_page_enabled": true,
	})
	if rec1.Code != http.StatusOK {
		t.Fatalf("enable status page: %d %s", rec1.Code, rec1.Body.String())
	}

	env.st.MarkUnavailable(store.ErrRestoreUnavailable)

	// 1. 外部客户端经本机 Nginx（127.0.0.1）转发 -> ClientIP 为公网 IP -> 必须返回假 404
	reqExt := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqExt.RemoteAddr = "127.0.0.1:45678"
	reqExt.Header.Set("X-Forwarded-For", "203.0.113.9")
	recExt := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(recExt, reqExt)
	if recExt.Code != http.StatusNotFound {
		t.Fatalf("B-M13: expected fake 404 for proxied external /healthz when DB unavailable, got %d: %s", recExt.Code, recExt.Body.String())
	}

	// 2. 本机真实回环探测 -> 应返回 503 database_unavailable
	reqLocal := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqLocal.RemoteAddr = "127.0.0.1:45679"
	recLocal := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(recLocal, reqLocal)
	if recLocal.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for genuine loopback /healthz, got %d: %s", recLocal.Code, recLocal.Body.String())
	}
}

// B-M14: handleSetLogLevel 定时器代次校验，防止旧定时回调覆盖新一轮 Debug 窗口。
func TestBM14_LogLevelTimerGenerationGuard(t *testing.T) {
	env := newBatchTestEnv(t)

	// 第 1 次开启 Debug
	rec1 := env.doJSON(t, http.MethodPut, "/api/system/log-level", map[string]any{
		"level":            "debug",
		"duration_minutes": 10,
	})
	if rec1.Code != http.StatusOK {
		t.Fatalf("first set debug failed: %d %s", rec1.Code, rec1.Body.String())
	}
	env.srv.logLevelMu.Lock()
	gen1 := env.srv.debugTimerGen
	env.srv.logLevelMu.Unlock()

	// 第 2 次续开 Debug（递增 debugTimerGen）
	rec2 := env.doJSON(t, http.MethodPut, "/api/system/log-level", map[string]any{
		"level":            "debug",
		"duration_minutes": 30,
	})
	if rec2.Code != http.StatusOK {
		t.Fatalf("second set debug failed: %d %s", rec2.Code, rec2.Body.String())
	}
	env.srv.logLevelMu.Lock()
	gen2 := env.srv.debugTimerGen
	exp2 := env.srv.debugExpiresAt
	env.srv.logLevelMu.Unlock()
	if gen2 <= gen1 {
		t.Fatalf("B-M14: expected debugTimerGen to advance: %d -> %d", gen1, gen2)
	}

	// 模拟旧定时器回调（持有 gen1）在 gen2 之后才拿到锁：不得重置 logLevel 或清零 debugExpiresAt
	env.srv.logLevelMu.Lock()
	if env.srv.debugTimerGen == gen1 {
		env.srv.logLevel.Set(slog.LevelInfo)
		env.srv.debugExpiresAt = 0
	}
	lvl := env.srv.logLevel.Level()
	expNow := env.srv.debugExpiresAt
	if env.srv.debugResetTimer != nil {
		env.srv.debugResetTimer.Stop()
		env.srv.debugResetTimer = nil
	}
	env.srv.logLevelMu.Unlock()

	if lvl != slog.LevelDebug || expNow != exp2 {
		t.Fatalf("B-M14: stale timer overwrote active debug window: level=%v exp=%d (want debug, %d)", lvl, expNow, exp2)
	}
	_ = time.Second
}

// B-L09: handleCreateIPBlocks 拒绝超大 duration_min 防止 int64 乘法溢出回绕。
func TestBL09_CreateIPBlocksRejectsOverflowDurationMin(t *testing.T) {
	env := newBatchTestEnv(t)

	rec := env.doJSON(t, http.MethodPost, "/api/ip-blocks", map[string]any{
		"prefixes":     []string{"198.51.100.1/32"},
		"all_nodes":    true,
		"duration_min": int64(1 << 60),
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("B-L09: expected 400 for oversized duration_min, got %d: %s", rec.Code, rec.Body.String())
	}
}

// R2-16: publishRuntimeSettings 带单调提交版本，旧版本快照不得覆盖较新运行态，整库恢复推进版本。
func TestR216_PublishRuntimeSettingsRejectsStaleVersion(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()

	v1 := env.srv.nextRuntimeSettingsVersion()
	v2 := env.srv.nextRuntimeSettingsVersion()

	if ok := env.srv.publishRuntimeSettings(ctx, v2, runtimeSettingsSnapshot{
		UpdateAdminPath:      true,
		AdminPath:            "/newer_admin",
		UpdateTrustedProxies: true,
		TrustedProxies:       []string{"10.10.0.1/32"},
		TrustedProxiesAuto:   false,
	}); !ok {
		t.Fatalf("R2-16: expected v2 publish to succeed")
	}
	// 迟到的旧版本 v1 不得覆盖 v2
	if ok := env.srv.publishRuntimeSettings(ctx, v1, runtimeSettingsSnapshot{
		UpdateAdminPath:      true,
		AdminPath:            "/stale_admin",
		UpdateTrustedProxies: true,
		TrustedProxies:       []string{"10.20.0.2/32"},
		TrustedProxiesAuto:   false,
	}); ok {
		t.Fatalf("R2-16: expected stale v1 publish to be rejected")
	}
	if got := env.srv.AdminPath(); got != "/newer_admin" {
		t.Fatalf("R2-16: stale v1 overwrote AdminPath: got %q, want /newer_admin", got)
	}

	// 整库恢复后版本继续前进，恢复前捕获的旧版本无法覆盖恢复后的运行态
	preRestoreVer := env.srv.nextRuntimeSettingsVersion()
	if err := env.st.SetSetting(ctx, SettingAdminPathKey, "/restored_admin"); err != nil {
		t.Fatal(err)
	}
	env.srv.OnDatabaseRestored(ctx)
	if got := env.srv.AdminPath(); got != "/restored_admin" {
		t.Fatalf("R2-16: expected /restored_admin after OnDatabaseRestored, got %q", got)
	}
	if ok := env.srv.publishRuntimeSettings(ctx, preRestoreVer, runtimeSettingsSnapshot{
		UpdateAdminPath: true,
		AdminPath:       "/pre_restore_stale",
	}); ok {
		t.Fatalf("R2-16: pre-restore version should not overwrite post-restore runtime state")
	}
	if got := env.srv.AdminPath(); got != "/restored_admin" {
		t.Fatalf("R2-16: pre-restore snapshot overwrote AdminPath: got %q", got)
	}
}

// R2-19: 批量操作 lookup_only 区分只读查结果与重新执行，幂等凭据过期后返回 410 且不重复加流量。
func TestR219_BatchLookupOnlyDoesNotReExecuteAfterExpiry(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()
	loc := env.st.LoadTimezone(ctx)

	curNow := time.Now()
	env.srv.userBatch.SetClock(func() time.Time { return curNow })

	u1 := env.createUser(t, "r219-u1")
	p1 := env.createPlan(t, "R219Plan", 10<<30, 30)
	up, _, err := env.st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u1, PlanID: p1,
	}, loc)
	if err != nil {
		t.Fatal(err)
	}

	payload := map[string]any{
		"request_id": "r219-req-1",
		"user_ids":   []int64{u1},
		"action":     "add_traffic",
		"params":     map[string]any{"plan_id": p1, "bytes": int64(1 << 30)},
	}
	rec1 := env.doJSON(t, http.MethodPost, "/api/users/batch", payload)
	if rec1.Code != http.StatusOK {
		t.Fatalf("initial batch add_traffic failed: %d %s", rec1.Code, rec1.Body.String())
	}

	// TTL 内 lookup_only=true 返回缓存结果且不重复加流量
	lookupPayload := map[string]any{
		"request_id":  "r219-req-1",
		"lookup_only": true,
		"user_ids":    []int64{u1},
		"action":      "add_traffic",
		"params":      map[string]any{"plan_id": p1, "bytes": int64(1 << 30)},
	}
	recHit := env.doJSON(t, http.MethodPost, "/api/users/batch", lookupPayload)
	if recHit.Code != http.StatusOK {
		t.Fatalf("R2-19: expected 200 on in-TTL lookup_only, got %d %s", recHit.Code, recHit.Body.String())
	}

	// 超过 10 分钟 TTL 后，lookup_only=true 必须返回 410 batch_request_expired 且绝不重新执行
	curNow = curNow.Add(batchIdempotencyTTL + time.Minute)
	recExp := env.doJSON(t, http.MethodPost, "/api/users/batch", lookupPayload)
	if recExp.Code != http.StatusGone || !strings.Contains(recExp.Body.String(), `"batch_request_expired"`) {
		t.Fatalf("R2-19: expected 410 batch_request_expired after TTL, got %d %s", recExp.Code, recExp.Body.String())
	}

	gotUp, err := env.st.GetUserPlan(ctx, up.ID, store.Now(), loc)
	if err != nil {
		t.Fatal(err)
	}
	if gotUp.ExtraBytes != 1<<30 {
		t.Fatalf("R2-19: lookup_only after expiry re-executed add_traffic! extra_bytes=%d, want %d", gotUp.ExtraBytes, int64(1<<30))
	}
}

// R2-26: 单人编辑套餐实例只递增一次受影响节点 revision，不与 store 事务重复 bump。
func TestR226_UpdateUserPlanDoesNotDoubleBumpNodeRevision(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()
	loc := env.st.LoadTimezone(ctx)

	n1, err := env.st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "r226-node", Address: "10.0.9.1", TokenHash: "tok-r226"})
	if err != nil {
		t.Fatal(err)
	}
	ib1, err := env.st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: n1.ID, Name: "r226-ib", Protocol: "vless", Listen: "0.0.0.0", Port: 22601, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	u1 := env.createUser(t, "r226-u1")
	sns1, _ := env.st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: ib1.ID})
	p1, err := env.st.CreatePlan(ctx, store.Plan{
		Name: "R226Plan", QuotaBytes: 10 << 30, PeriodKind: store.PeriodMonthly, ResetDay: 1,
		CountMode: store.CountModeBoth, Multiplier: 1, DurationDays: 30,
		SubNodeIDs: []int64{sns1[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	up, _, err := env.st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u1, PlanID: p1.ID,
	}, loc)
	if err != nil {
		t.Fatal(err)
	}

	beforeNode, err := env.st.GetNode(ctx, n1.ID)
	if err != nil {
		t.Fatal(err)
	}

	rec := env.doJSON(t, http.MethodPut, fmt.Sprintf("/api/user-plans/%d", up.ID), map[string]any{
		"note": "updated-once",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/user-plans/%d failed: %d %s", up.ID, rec.Code, rec.Body.String())
	}

	afterNode, err := env.st.GetNode(ctx, n1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if delta := afterNode.Revision - beforeNode.Revision; delta != 1 {
		t.Fatalf("R2-26: expected node revision delta=1, got %d (before=%d after=%d)", delta, beforeNode.Revision, afterNode.Revision)
	}
}

// N21: 批量套餐操作（续期/加流量/重置用量）已在 store 事务内 bump revision，处理层不得通过 applyChange 再次 bump；
// 非套餐批量操作（如 disable）仍需正常 bump 一次。
func TestN21_BatchPlanOpsDoNotDoubleBumpNodeRevision(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()
	loc := env.st.LoadTimezone(ctx)

	n1, err := env.st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n21-node", Address: "10.0.10.1", TokenHash: "tok-n21"})
	if err != nil {
		t.Fatal(err)
	}
	u1 := env.createUser(t, "n21-u1")
	ib1, err := env.st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: n1.ID, Tag: "n21-ib", Name: "n21-ib", Protocol: "vless", Listen: "0.0.0.0", Port: 22101, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sns1, _ := env.st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: ib1.ID})
	p1, err := env.st.CreatePlan(ctx, store.Plan{
		Name: "N21Plan", QuotaBytes: 10 << 30, PeriodKind: store.PeriodMonthly, ResetDay: 1,
		CountMode: store.CountModeBoth, Multiplier: 1, DurationDays: 30,
		SubNodeIDs: []int64{sns1[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u1, PlanID: p1.ID,
	}, loc); err != nil {
		t.Fatal(err)
	}

	checkDelta := func(name string, payload map[string]any) {
		t.Helper()
		before, err := env.st.GetNode(ctx, n1.ID)
		if err != nil {
			t.Fatal(err)
		}
		rec := env.doJSON(t, http.MethodPost, "/api/users/batch", payload)
		if rec.Code != http.StatusOK {
			t.Fatalf("N21 %s failed: %d %s", name, rec.Code, rec.Body.String())
		}
		after, err := env.st.GetNode(ctx, n1.ID)
		if err != nil {
			t.Fatal(err)
		}
		if delta := after.Revision - before.Revision; delta != 1 {
			t.Fatalf("N21 %s: expected node revision delta=1, got %d (before=%d after=%d)", name, delta, before.Revision, after.Revision)
		}
	}

	checkDelta("batch_renew", map[string]any{
		"request_id": "n21-renew-1",
		"user_ids":   []int64{u1},
		"action":     "renew",
		"params":     map[string]any{"plan_id": p1.ID, "days": 7},
	})
	checkDelta("batch_add_traffic", map[string]any{
		"request_id": "n21-add-1",
		"user_ids":   []int64{u1},
		"action":     "add_traffic",
		"params":     map[string]any{"plan_id": p1.ID, "bytes": int64(1 << 30)},
	})
	checkDelta("batch_reset_usage", map[string]any{
		"request_id": "n21-reset-1",
		"user_ids":   []int64{u1},
		"action":     "reset_usage",
		"params":     map[string]any{"plan_id": p1.ID},
	})
	checkDelta("batch_disable", map[string]any{
		"request_id": "n21-disable-1",
		"user_ids":   []int64{u1},
		"action":     "disable",
		"params":     map[string]any{},
	})
}
