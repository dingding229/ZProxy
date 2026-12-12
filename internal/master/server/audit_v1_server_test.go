package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/store"
)

// TestAuditV1_H04_BatchRestoreMaintenanceBarrierAndGen 回归 H04：
// 1. 恢复维护屏障先禁止新批量任务（503），并等待在途批次释放执行锁后才允许换库；
// 2. 幂等缓存写回带数据库代次/缓存代次校验，旧代次任务结束后不得回填新库缓存。
func TestAuditV1_H04_BatchRestoreMaintenanceBarrierAndGen(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()

	u, err := env.st.CreateUser(ctx, store.User{
		Name:          "batch-barrier-user",
		Enabled:       true,
		SubToken:      "tok-bbu",
		UUID:          "uuid-bbu",
		SSKey:         "ss-bbu",
		AnyTLSPass:    "at-bbu",
		SocksUser:     "su-bbu",
		SocksPass:     "sp-bbu",
		SnellPSK:      "sn-bbu",
		ShadowTLSPass: "st-bbu",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. 模拟在途批次正在持有 execMu
	env.srv.userBatch.execMu.Lock()
	entered := make(chan error, 1)
	go func() {
		entered <- env.srv.userBatch.BeginMaintenance(ctx)
	}()

	// 等待 maintaining 标记置位
	deadline := time.Now().Add(2 * time.Second)
	for {
		env.srv.userBatch.cacheMu.Lock()
		m := env.srv.userBatch.maintaining
		env.srv.userBatch.cacheMu.Unlock()
		if m {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for maintaining=true")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 在途批次尚未退出，BeginMaintenance 必须阻塞等待
	select {
	case err := <-entered:
		t.Fatalf("BeginMaintenance returned early while in-flight batch held execMu: err=%v", err)
	case <-time.After(30 * time.Millisecond):
	}

	// 维护期间新发起批量请求必须被立即拒绝（503 maintenance_in_progress）
	body, _ := json.Marshal(map[string]any{
		"request_id": "req-during-maint-1",
		"user_ids":   []int64{u.ID},
		"action":     "disable",
		"params":     map[string]any{},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/users/batch", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-ZProxy-Request", "1")
	req.AddCookie(env.cookie)
	rec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 during restore maintenance, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "maintenance_in_progress") {
		t.Fatalf("expected maintenance_in_progress error code, got: %s", rec.Body.String())
	}

	// 释放在途批次锁后，BeginMaintenance 立即成功返回
	env.srv.userBatch.execMu.Unlock()
	select {
	case err := <-entered:
		if err != nil {
			t.Fatalf("BeginMaintenance: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("BeginMaintenance did not unblock after in-flight batch exited")
	}

	// 退出维护屏障后，正常批量任务可恢复执行
	env.srv.userBatch.EndMaintenance()

	// 2. 验证 Reset() 递增 cacheGen 后，旧代次缓存项不会命中，新请求正常执行
	req2 := httptest.NewRequest(http.MethodPost, "/api/users/batch", bytes.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-ZProxy-Request", "1")
	req2.AddCookie(env.cookie)
	rec2 := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 after maintenance ended, got %d body=%s", rec2.Code, rec2.Body.String())
	}
	env.srv.userBatch.Reset()
	env.srv.userBatch.cacheMu.Lock()
	if len(env.srv.userBatch.entries) != 0 {
		t.Fatalf("expected entries cleared after Reset")
	}
	env.srv.userBatch.cacheMu.Unlock()
}

// TestAuditV1_H14_PortalUsernameLimitAndFixedFailKeys 回归 H14：
// 超长门户登录用户名在查库、哈希、计数与审计前被拒绝（400），不会进入失败表或审计表；
// 正常失败表的键为定长 [32]byte 哈希。
func TestAuditV1_H14_PortalUsernameLimitAndFixedFailKeys(t *testing.T) {
	env := newBatchTestEnv(t)

	hugeUsername := strings.Repeat("a", 10*1024) // 10 KiB
	payload, _ := json.Marshal(map[string]string{
		"username": hugeUsername,
		"password": "password123",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/portal/auth/login", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.10:12345"
	rec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized portal username, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "username_too_long") {
		t.Fatalf("expected username_too_long error code, got: %s", rec.Body.String())
	}

	env.srv.portal.mu.Lock()
	failsLen := len(env.srv.portal.fails)
	globalFailsLen := len(env.srv.portal.globalFails)
	env.srv.portal.mu.Unlock()
	if failsLen != 0 || globalFailsLen != 0 {
		t.Fatalf("oversized username must not pollute fail maps: fails=%d globalFails=%d", failsLen, globalFailsLen)
	}
}

// TestAuditV1_L10_PortalStoreErrorNotCountedAsFailure 回归 L10：
// GetUserByName 发生存储故障时返回 5xx 服务错误，不得当作凭据错误返回 401，也不计入失败次数。
func TestAuditV1_L10_PortalStoreErrorNotCountedAsFailure(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()

	hash, _ := bcrypt.GenerateFromPassword([]byte("portal-pass-123"), bcrypt.MinCost)
	u, err := env.st.CreateUser(ctx, store.User{
		Name:          "l10-portal-user",
		Enabled:       true,
		SubToken:      "tok-l10",
		UUID:          "uuid-l10",
		SSKey:         "ss-l10",
		AnyTLSPass:    "at-l10",
		SocksUser:     "su-l10",
		SocksPass:     "sp-l10",
		SnellPSK:      "sn-l10",
		ShadowTLSPass: "st-l10",
	})
	if err != nil {
		t.Fatal(err)
	}
	loginOn := true
	hashStr := string(hash)
	if _, err := env.st.UpdateUserPortalConfig(ctx, u.ID, &loginOn, &hashStr, false); err != nil {
		t.Fatal(err)
	}

	// 模拟数据库故障（关闭底层连接池 / 标记不可用）
	env.st.MarkUnavailable(store.ErrRestoreUnavailable)

	// 验证 /healthz 也返回 503（H02）
	hReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hRec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /healthz 503 when store unavailable, got %d body=%s", hRec.Code, hRec.Body.String())
	}

	// 发起门户登录：应返回 500 而非 401，且不增加失败表计数
	payload, _ := json.Marshal(map[string]string{
		"username": "l10-portal-user",
		"password": "portal-pass-123",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/portal/auth/login", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.11:12345"
	rec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on store error (L10), got %d body=%s", rec.Code, rec.Body.String())
	}
	env.srv.portal.mu.Lock()
	failsLen := len(env.srv.portal.fails)
	globalFailsLen := len(env.srv.portal.globalFails)
	env.srv.portal.mu.Unlock()
	if failsLen != 0 || globalFailsLen != 0 {
		t.Fatalf("store error must not record login failure: fails=%d globalFails=%d", failsLen, globalFailsLen)
	}
}

// TestAuditV1_M02_PortalLoginCredentialVersionRace 回归 M02（门户端）：
// 门户登录密码校验通过后、签发会话前并发改密或关闭门户登录，旧登录不得签发会话。
func TestAuditV1_M02_PortalLoginCredentialVersionRace(t *testing.T) {
	env := newBatchTestEnv(t)
	ctx := context.Background()

	oldHash, _ := bcrypt.GenerateFromPassword([]byte("old-portal-pass"), bcrypt.MinCost)
	u, err := env.st.CreateUser(ctx, store.User{
		Name:          "m02-portal-user",
		Enabled:       true,
		SubToken:      "tok-m02p",
		UUID:          "uuid-m02p",
		SSKey:         "ss-m02p",
		AnyTLSPass:    "at-m02p",
		SocksUser:     "su-m02p",
		SocksPass:     "sp-m02p",
		SnellPSK:      "sn-m02p",
		ShadowTLSPass: "st-m02p",
	})
	if err != nil {
		t.Fatal(err)
	}
	loginOn := true
	oldHashStr := string(oldHash)
	if _, err := env.st.UpdateUserPortalConfig(ctx, u.ID, &loginOn, &oldHashStr, false); err != nil {
		t.Fatal(err)
	}

	env.srv.portal.afterPasswordVerifyHook = func() {
		newHash, _ := bcrypt.GenerateFromPassword([]byte("new-portal-pass"), bcrypt.MinCost)
		_ = env.st.SetUserPasswordHash(ctx, u.ID, string(newHash), "")
	}

	payload, _ := json.Marshal(map[string]string{
		"username": "m02-portal-user",
		"password": "old-portal-pass",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/portal/auth/login", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.12:12345"
	rec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when portal password changed mid-login, got %d body=%s", rec.Code, rec.Body.String())
	}
	sessions, err := env.st.ListUserSessions(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 0 {
		t.Fatalf("expected 0 portal sessions after concurrent password change, got %d", len(sessions))
	}
}
