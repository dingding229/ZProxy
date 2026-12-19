package server

import (
	"context"
	"encoding/json"
	"errors"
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
	"zproxy/internal/master/backup"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

func newR2BarrierTestServer(t *testing.T) (*Server, *store.Store, *backup.Service) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "zproxy.db"))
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
	authSvc := auth.NewService(st, &cfg, log, auth.WithBcryptCost(bcrypt.MinCost))
	h := hub.New(st, log)
	t.Cleanup(func() { h.Close() })
	bkSvc := backup.NewService(st, dir, log, backup.WithOnRestored(h.KickAll))

	srv := New(&cfg, st, authSvc, h, log, WithBackup(bkSvc))
	return srv, st, bkSvc
}

func r2LoginCookie(t *testing.T, srv *Server, password string) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"`+password+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			return c
		}
	}
	t.Fatalf("missing session cookie")
	return nil
}

// TestAuditR2_06_AuthGenerationReauthAfterWriteBarrier 验证 R2-06：
// 写请求在 withAPIGuard 鉴权之后、拿到写屏障之前发生整库恢复（DB 代次递增且会话清空），
// 拿到写屏障后必须重新鉴权并返回 401，绝不得把旧库身份写入新库。
func TestAuditR2_06_AuthGenerationReauthAfterWriteBarrier(t *testing.T) {
	ctx := context.Background()
	srv, st, bk := newR2BarrierTestServer(t)

	// 在 DB1 创建备份（之后恢复目标）
	fi, err := bk.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	cookie := r2LoginCookie(t, srv, "adminpass")

	// 在鉴权后、获取写屏障前注入整库恢复
	var once sync.Once
	srv.afterAuthHook = func() {
		once.Do(func() {
			if _, rerr := bk.RestoreFromFile(ctx, fi.Name); rerr != nil {
				t.Errorf("RestoreFromFile in afterAuthHook: %v", rerr)
			}
		})
	}
	defer func() { srv.afterAuthHook = nil }()

	req := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"stale-auth-user"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after DB restore between auth and write barrier, got %d %s", rr.Code, rr.Body.String())
	}
	if _, err := st.GetUserByName(ctx, "stale-auth-user"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stale authenticated request must not write into restored DB, err=%v", err)
	}
}

// TestAuditR2_06_RestoreDrainsAndBlocksWritesAndLogins 验证 R2-06：
// 1. 恢复前停止接收并排空写请求、管理员登录与门户登录（恢复期间新写/登录返回 503）；
// 2. 恢复接口本身不与写屏障死锁。
func TestAuditR2_06_RestoreDrainsAndBlocksWritesAndLogins(t *testing.T) {
	ctx := context.Background()
	srv, _, bk := newR2BarrierTestServer(t)

	fi, err := bk.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	cookie := r2LoginCookie(t, srv, "adminpass")

	// 模拟一个在途写请求占用写屏障
	releaseInFlight, ok := srv.writeBarrier.AcquireCategory("write")
	if !ok {
		t.Fatalf("expected writeBarrier.Acquire to succeed")
	}

	// 启动恢复（将在 BeginMaintenance 处阻塞等待在途写请求排空）
	restoreDone := make(chan error, 1)
	go func() {
		_, rerr := bk.RestoreFromFile(ctx, fi.Name)
		restoreDone <- rerr
	}()

	// 等待 writeBarrier 进入 maintaining 状态（重负载 -race 下候选库全量迁移校验与 pre-restore 备份可能需要 1-2 分钟）
	deadline := time.Now().Add(3 * time.Minute)
	for {
		select {
		case rerr := <-restoreDone:
			releaseInFlight()
			t.Fatalf("RestoreFromFile exited before entering writeBarrier maintenance: %v", rerr)
		default:
		}
		srv.writeBarrier.mu.Lock()
		maint := srv.writeBarrier.maintaining
		srv.writeBarrier.mu.Unlock()
		if maint {
			break
		}
		if time.Now().After(deadline) {
			releaseInFlight()
			t.Fatalf("timed out waiting for restore to enter writeBarrier maintenance")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 恢复排空期间：新写请求、管理员登录、门户登录均必须被立即拒绝（503）
	checks := []struct {
		name   string
		method string
		path   string
		body   string
		cookie *http.Cookie
	}{
		{"admin_write", http.MethodPost, "/api/users", `{"name":"during-restore"}`, cookie},
		{"admin_login", http.MethodPost, "/api/auth/login", `{"username":"admin","password":"adminpass"}`, nil},
		{"portal_login", http.MethodPost, "/api/portal/login", `{"username":"u1","password":"p1"}`, nil},
	}
	for _, tc := range checks {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		if tc.cookie != nil {
			req.AddCookie(tc.cookie)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusServiceUnavailable {
			releaseInFlight()
			t.Fatalf("%s expected 503 during restore barrier, got %d %s", tc.name, rr.Code, rr.Body.String())
		}
	}

	// 释放唯一在途写请求 -> 恢复必须顺利排空并完成
	releaseInFlight()
	select {
	case rerr := <-restoreDone:
		if rerr != nil {
			t.Fatalf("RestoreFromFile failed: %v", rerr)
		}
	case <-time.After(3 * time.Minute):
		t.Fatalf("timed out waiting for RestoreFromFile to complete")
	}

	// 验证 HTTP 恢复接口本身可正常执行而不与 writeBarrier 死锁
	cookie2 := r2LoginCookie(t, srv, "adminpass")
	body, _ := json.Marshal(map[string]string{"name": fi.Name, "password": "adminpass"})
	req := httptest.NewRequest(http.MethodPost, "/api/backups/restore", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie2)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("HTTP POST /api/backups/restore expected 200, got %d %s", rr.Code, rr.Body.String())
	}
}

// TestAuditR2_06_BatchRejectsStaleGenAndResolvesPlanInsideLock 验证 R2-06：
// 批量操作在获取执行锁前若数据库已发生恢复切换，拿锁后不得覆盖旧代次或把旧身份/旧模板用于新库，必须重新鉴权并拒绝。
func TestAuditR2_06_BatchRejectsStaleGenAndResolvesPlanInsideLock(t *testing.T) {
	ctx := context.Background()
	srv, st, bk := newR2BarrierTestServer(t)

	u, err := st.CreateUser(ctx, store.User{
		Name:          "batch-u1",
		Enabled:       true,
		SubToken:      "tok-batch-u1",
		UUID:          "uuid-batch-u1",
		SSKey:         "ss-batch-u1",
		AnyTLSPass:    "at-batch-u1",
		SocksUser:     "su-batch-u1",
		SocksPass:     "sp-batch-u1",
		SnellPSK:      "sn-batch-u1",
		ShadowTLSPass: "st-batch-u1",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	fi, err := bk.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	cookie := r2LoginCookie(t, srv, "adminpass")
	// 绕过 withAPIGuard 的 writeBarrier（模拟单测或并发交错中进入 handleBatchUsers 后、拿 execMu 前 DB 代次变化）
	var once sync.Once
	srv.userBatch.BeforeExecLockHook = func() {
		once.Do(func() {
			// 直接调底层 ReplaceDB 模拟 DB 代次变化与会话清空（避免与外层 writeBarrier 互斥死锁）
			if _, rerr := bk.RestoreFromFile(ctx, fi.Name); rerr != nil {
				t.Errorf("RestoreFromFile: %v", rerr)
			}
		})
	}
	defer func() { srv.userBatch.BeforeExecLockHook = nil }()

	// 直接调用 handleBatchUsers（带旧代次上下文与旧会话 cookie）
	payload, _ := json.Marshal(map[string]any{
		"request_id": "req-stale-gen-1",
		"user_ids":   []int64{u.ID},
		"action":     "disable",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/users/batch", strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	admin, tokHash, err := srv.auth.Authenticate(ctx, cookie.Value)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	reqCtx := auth.WithSession(req.Context(), admin, tokHash)
	reqCtx = withAuthDBGen(reqCtx, st.RestoreGeneration())
	rr := httptest.NewRecorder()
	srv.usersHTTP().HandleBatchUsers(rr, req.WithContext(reqCtx))

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when DB restored before batch execMu, got %d %s", rr.Code, rr.Body.String())
	}
	// 新库中的用户必须仍保持 enabled=true，未被旧请求禁用
	got, err := st.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if !got.Enabled {
		t.Fatalf("expected user to remain enabled in restored DB")
	}
}

// TestAuditR2_06_PortalLoginSessionDistinguishesTwoDBsByInstanceID 验证 R2-06：
// 两个数据库拥有完全相同的用户 ID、credential_version=1、totp_enabled=0 时，
// 在密码校验后发生整库恢复（db_instance_id 变化），门户登录签发必须被拒绝，不能把旧库密码校验结果签发到新库。
func TestAuditR2_06_PortalLoginSessionDistinguishesTwoDBsByInstanceID(t *testing.T) {
	ctx := context.Background()
	srv, st, bk := newR2BarrierTestServer(t)

	passHash, _ := bcrypt.GenerateFromPassword([]byte("portalpass123"), bcrypt.MinCost)
	u, err := st.CreateUser(ctx, store.User{
		Name:          "alice",
		Enabled:       true,
		SubToken:      "tok-alice",
		UUID:          "uuid-alice",
		SSKey:         "ss-alice",
		AnyTLSPass:    "at-alice",
		SocksUser:     "su-alice",
		SocksPass:     "sp-alice",
		SnellPSK:      "sn-alice",
		ShadowTLSPass: "st-alice",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	loginOn := true
	ph := string(passHash)
	if _, err := st.UpdateUserPortalConfig(ctx, u.ID, &loginOn, &ph, false); err != nil {
		t.Fatalf("UpdateUserPortalConfig: %v", err)
	}

	// 备份：备份库与当前库拥有完全相同的 user.ID、credential_version、totp_enabled！
	fi, err := bk.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	origInstID := st.CurrentDBInstanceID()

	// 直接调用 handlePortalLogin（绕过 writeBarrier 以便在 afterPasswordVerifyHook 中同步触发整库恢复），
	// 验证即便底层直接进入 finishPortalLogin -> CreateUserSessionIfCredentialMatches，
	// 也能靠 db_instance_id 拒绝跨库签发会话！
	var once sync.Once
	srv.portal.AfterPasswordVerifyHook = func() {
		once.Do(func() {
			if _, rerr := bk.RestoreFromFile(ctx, fi.Name); rerr != nil {
				t.Errorf("RestoreFromFile in portal hook: %v", rerr)
			}
		})
	}
	defer func() { srv.portal.AfterPasswordVerifyHook = nil }()

	req := httptest.NewRequest(http.MethodPost, "/api/portal/login", strings.NewReader(`{"username":"alice","password":"portalpass123"}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	srv.usersHTTP().HandlePortalLogin(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when DB restored after portal password verify, got %d %s", rr.Code, rr.Body.String())
	}
	if newInstID := st.CurrentDBInstanceID(); newInstID == "" || newInstID == origInstID {
		t.Fatalf("expected rotated db_instance_id after restore, orig=%q new=%q", origInstID, newInstID)
	}
	sessions, err := st.ListUserSessions(ctx, u.ID)
	if err != nil {
		t.Fatalf("ListUserSessions: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("expected 0 portal sessions in restored DB, got %d", len(sessions))
	}
}
