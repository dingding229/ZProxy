package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/store"
)

func TestLogin429AuditThrottleUnit(t *testing.T) {
	tr := newLoginAuditThrottler(5*time.Minute, 3)
	base := time.Unix(1_700_000_000, 0)

	// 首次放行，suppressed=0
	if emit, sup := tr.Allow("portal.login_failed|1.2.3.4|rate_limited", base); !emit || sup != 0 {
		t.Fatalf("first hit: emit=%v sup=%d, want true, 0", emit, sup)
	}
	// 5 分钟内连续 4 次全部合并
	for i := 1; i <= 4; i++ {
		if emit, sup := tr.Allow("portal.login_failed|1.2.3.4|rate_limited", base.Add(time.Duration(i)*time.Minute)); emit || sup != 0 {
			t.Fatalf("within window hit %d: emit=%v sup=%d, want false, 0", i, emit, sup)
		}
	}
	// 满 5 分钟后再次触发，携带 suppressed=4
	if emit, sup := tr.Allow("portal.login_failed|1.2.3.4|rate_limited", base.Add(5*time.Minute)); !emit || sup != 4 {
		t.Fatalf("after window: emit=%v sup=%d, want true, 4", emit, sup)
	}
	// 不同原因独立计数
	if emit, sup := tr.Allow("portal.login_failed|1.2.3.4|account_locked", base.Add(5*time.Minute+time.Second)); !emit || sup != 0 {
		t.Fatalf("different reason: emit=%v sup=%d, want true, 0", emit, sup)
	}
	// 容量上限校验（maxKeys=3）
	tr.Allow("portal.login_failed|5.6.7.8|rate_limited", base.Add(5*time.Minute+2*time.Second))
	tr.Allow("portal.login_failed|9.10.11.12|rate_limited", base.Add(5*time.Minute+3*time.Second))
	tr.mu.Lock()
	gotLen := len(tr.entries)
	tr.mu.Unlock()
	if gotLen > 3 {
		t.Fatalf("entries len=%d exceeds maxKeys=3", gotLen)
	}
}

func TestLogin429AuditThrottlePortalAndAdminHTTP(t *testing.T) {
	origNow := store.Now
	curNow := int64(1_700_000_000)
	store.Now = func() int64 { return curNow }
	t.Cleanup(func() { store.Now = origNow })

	srv, st, _, _ := newIPListTestEnv(t, "")
	ctx := context.Background()

	// 创建允许门户登录的用户
	u, err := st.CreateUser(ctx, store.User{
		Name: "bob", UUID: "u-bob", SSKey: "ss-bob", SubToken: "tok-bob", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	pHashBytes, _ := bcrypt.GenerateFromPassword([]byte("portalpass123"), bcrypt.MinCost)
	pHash := string(pHashBytes)
	loginOn := true
	if _, err := st.UpdateUserPortalConfig(ctx, u.ID, &loginOn, &pHash, false); err != nil {
		t.Fatalf("enable portal: %v", err)
	}

	postPortalLogin := func(username, password string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"username": username, "password": password})
		req := httptest.NewRequest(http.MethodPost, "/api/portal/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", strings.Repeat("A", 400))
		req.RemoteAddr = "198.51.100.10:12345"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. 先触发门户账号锁定（portalMaxFails=5）
	for i := 0; i < 5; i++ {
		rec := postPortalLogin("bob", "wrongpass")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i+1, rec.Code)
		}
	}
	// 连续 4 次命中 429 account_locked：5 分钟内只写 1 条审计
	for i := 0; i < 4; i++ {
		rec := postPortalLogin("bob", "wrongpass")
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("locked hit %d: got %d, want 429", i+1, rec.Code)
		}
	}

	countLockedAudits := func(action string) (int, int) {
		logs, err := st.ListAuditLogs(ctx, 200, 0)
		if err != nil {
			t.Fatalf("list audit logs: %v", err)
		}
		cnt := 0
		maxSup := 0
		for _, l := range logs {
			if l.Action != action {
				continue
			}
			var d map[string]any
			_ = json.Unmarshal([]byte(l.DetailJSON), &d)
			if d["reason"] == "account_locked" {
				cnt++
				if s, ok := d["suppressed"].(float64); ok && int(s) > maxSup {
					maxSup = int(s)
				}
				if ua, ok := d["user_agent"].(string); ok && len([]rune(ua)) > loginAuditMaxUARunes {
					t.Fatalf("user_agent not truncated: len=%d", len([]rune(ua)))
				}
			}
		}
		return cnt, maxSup
	}

	if cnt, sup := countLockedAudits("portal.login_failed"); cnt != 1 || sup != 0 {
		t.Fatalf("within 5m portal locked audits: cnt=%d sup=%d, want 1, 0", cnt, sup)
	}

	// 推进 5 分钟（仍在 15 分钟锁定期内），再次触发 429：应写入第 2 条并带 suppressed=3
	curNow += 301
	rec := postPortalLogin("bob", "wrongpass")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("after 5m locked hit: got %d, want 429", rec.Code)
	}
	if cnt, sup := countLockedAudits("portal.login_failed"); cnt != 2 || sup != 3 {
		t.Fatalf("after 5m portal locked audits: cnt=%d sup=%d, want 2, 3", cnt, sup)
	}

	// 2. 管理员登录 429 同样受限频去重保护
	postAdminLogin := func(username, password string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"username": username, "password": password})
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100.20:12345"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	got429 := 0
	for i := 0; i < 20 && got429 < 5; i++ {
		r := postAdminLogin("admin", "wrong-admin-pass")
		if r.Code == http.StatusTooManyRequests {
			got429++
		}
	}
	if got429 < 5 {
		t.Fatalf("expected at least 5 admin 429 responses, got %d", got429)
	}
	logs, err := st.ListAuditLogs(ctx, 200, 0)
	if err != nil {
		t.Fatalf("list admin audit logs: %v", err)
	}
	admin429Count := 0
	for _, l := range logs {
		if l.Action != "auth.login_failed" {
			continue
		}
		var d map[string]any
		_ = json.Unmarshal([]byte(l.DetailJSON), &d)
		if d["reason"] == "account_locked" || d["reason"] == "rate_limited" {
			admin429Count++
		}
	}
	if admin429Count > 2 {
		t.Fatalf("expected admin 429 audits throttled (<=2 across reasons), got %d", admin429Count)
	}
}

func TestIPListOnDatabaseRestoredAtomicPushFlag(t *testing.T) {
	srv, st, _, _ := newIPListTestEnv(t, "")
	ctx := context.Background()

	// 创建一条已启用但本地正文缺失的 URL 名单（不可达地址，RefreshListSync 不会成功写文件）
	if _, err := st.CreateIPList(ctx, store.IPList{
		Name:         "missing-url",
		Kind:         store.IPListKindURL,
		URL:          "http://127.0.0.1:1/unreachable.txt",
		RefreshHours: 24,
		Action:       store.IPListActionBlock,
		Enabled:      true,
		AllNodes:     true,
		SHA256:       strings.Repeat("a", 64),
	}); err != nil {
		t.Fatalf("create ip list: %v", err)
	}

	mgr := srv.ipList
	mgr.debounce = time.Hour // 避免定时器真触发推送，直接观测 pushAll 状态

	// 反复并发执行 OnDatabaseRestored 与 worker 侧的 popQueuedOrConsumeRestore：
	// 在旧顺序（先入队再 Store(true)）下，worker 会在 Store(true) 之前排空队列并 Swap(false)，导致 pushAll 漏设、pushAfterRestore 残留 true。
	for iter := 0; iter < 30; iter++ {
		mgr.pushMu.Lock()
		mgr.pushAll = false
		if mgr.pushTimer != nil {
			mgr.pushTimer.Stop()
			mgr.pushTimer = nil
		}
		mgr.pushMu.Unlock()
		mgr.pushAfterRestore.Store(false)

		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				_, ok, pushAll := mgr.popQueuedOrConsumeRestore()
				if !ok {
					if pushAll {
						mgr.SchedulePushAll()
						return
					}
					select {
					case <-done:
						for {
							_, ok2, pa2 := mgr.popQueuedOrConsumeRestore()
							if !ok2 {
								if pa2 {
									mgr.SchedulePushAll()
								}
								return
							}
						}
					default:
						time.Sleep(50 * time.Microsecond)
					}
				}
			}
		}()

		mgr.OnDatabaseRestored(ctx)
		close(done)
		wg.Wait()

		mgr.pushMu.Lock()
		gotPushAll := mgr.pushAll
		mgr.pushMu.Unlock()
		if !gotPushAll {
			t.Fatalf("iter %d: expected SchedulePushAll triggered after restore queue drain, got pushAll=false (pushAfterRestore=%v)", iter, mgr.pushAfterRestore.Load())
		}
		if mgr.pushAfterRestore.Load() {
			t.Fatalf("iter %d: pushAfterRestore flag leaked as true after drain", iter)
		}
	}
}

func TestOnDatabaseRestoredClearsUserBatchCache(t *testing.T) {
	srv, st, _, cookie := newIPListTestEnv(t, "")
	ctx := context.Background()

	u, err := st.CreateUser(ctx, store.User{
		Name: "batch-u1", UUID: "u-b1", SSKey: "ss-b1", SubToken: "tok-b1", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	reqBody, _ := json.Marshal(map[string]any{
		"request_id": "req-restore-cache-1",
		"dry_run":    false,
		"user_ids":   []int64{u.ID},
		"action":     "disable",
		"params":     map[string]any{},
	})

	doBatch := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/users/batch", bytes.NewReader(reqBody))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. 首次执行停用 -> ok=1
	r1 := doBatch()
	if r1.Code != http.StatusOK {
		t.Fatalf("first batch: %d %s", r1.Code, r1.Body.String())
	}
	var resp1 batchUsersResponse
	_ = json.Unmarshal(r1.Body.Bytes(), &resp1)
	if resp1.Summary.OK != 1 {
		t.Fatalf("first batch want ok=1, got %+v", resp1.Summary)
	}

	// 2. 模拟数据库恢复（清理缓存）；再把用户手动恢复为启用态，用同一 request_id 重试应真正重新执行而不是命中旧缓存
	srv.OnDatabaseRestored(ctx)
	if _, err := st.UpdateUserWithSubEntries(ctx, u.ID, u.Name, u.Note, true, ""); err != nil {
		t.Fatalf("re-enable user: %v", err)
	}

	r2 := doBatch()
	if r2.Code != http.StatusOK {
		t.Fatalf("second batch after restore: %d %s", r2.Code, r2.Body.String())
	}
	var resp2 batchUsersResponse
	_ = json.Unmarshal(r2.Body.Bytes(), &resp2)
	if resp2.BatchID == resp1.BatchID {
		t.Fatalf("expected fresh execution after OnDatabaseRestored, got stale cached batch_id %s", resp2.BatchID)
	}
	reloaded, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if reloaded.Enabled {
		t.Fatalf("expected user disabled after re-executing batch post-restore")
	}
}
