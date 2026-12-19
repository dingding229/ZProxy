package auth_test

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
)

// TestSessionCacheLogoutAuthenticateRace1000 验证 1000 次交错并发 Authenticate 与 Logout：
// Logout 返回后，任何后续 Authenticate 绝不得因并发回填而复活已登出会话。
func TestSessionCacheLogoutAuthenticateRace1000(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "race1000.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	admin, err := st.CreateAdmin(ctx, "admin", string(hash))
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}

	cfg := &config.Config{DataDir: dir}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := auth.NewService(st, cfg, log, auth.WithBcryptCost(bcrypt.MinCost))

	now := time.Now().Unix()
	for i := 0; i < 1000; i++ {
		tok, err := auth.RandomToken()
		if err != nil {
			t.Fatalf("iter %d random token: %v", i, err)
		}
		tokHash := auth.HashToken(tok)
		if err := storetest.SeedAdminSession(ctx, st, store.Session{TokenHash: tokHash, AdminID: admin.ID, ExpiresAt: now + 3600, IP: "127.0.0.1", UserAgent: "test"}); err != nil {
			t.Fatalf("iter %d create session: %v", i, err)
		}

		var loggedOut atomic.Bool
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _, _ = svc.Authenticate(ctx, tok)
		}()
		go func() {
			defer wg.Done()
			if err := svc.Logout(ctx, tokHash); err != nil {
				t.Errorf("iter %d logout: %v", i, err)
			}
			loggedOut.Store(true)
		}()
		wg.Wait()

		if !loggedOut.Load() {
			t.Fatalf("iter %d logout did not complete", i)
		}
		if _, _, err := svc.Authenticate(ctx, tok); err == nil {
			t.Fatalf("iter %d: revoked session resurrected in cache after Logout!", i)
		}
	}
}

// TestCrossProcessCLIAuthEpochInvalidation 用两个独立的 Store 实例打开同一 SQLite 文件模拟
// 「运行中主控 + 外部 CLI 进程（reset-admin / reset-totp）」，验证主控在 <=2s 内自动失效会话与设置缓存。
func TestCrossProcessCLIAuthEpochInvalidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "cross.db")

	stDaemon, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open daemon store: %v", err)
	}
	defer stDaemon.Close()

	stCLI, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open cli store: %v", err)
	}
	defer stCLI.Close()

	hash, _ := bcrypt.GenerateFromPassword([]byte("adminpass"), bcrypt.MinCost)
	admin, err := stDaemon.CreateAdmin(ctx, "admin", string(hash))
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}

	var curMu sync.Mutex
	cur := time.Date(2026, 12, 12, 6, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		curMu.Lock()
		defer curMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		curMu.Lock()
		cur = cur.Add(d)
		curMu.Unlock()
	}

	cfg := &config.Config{DataDir: dir}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := auth.NewService(stDaemon, cfg, log, auth.WithBcryptCost(bcrypt.MinCost), auth.WithNow(nowFn))

	// 1. 主控登录并命中 30s 会话缓存
	tok, err := auth.RandomToken()
	if err != nil {
		t.Fatalf("random token: %v", err)
	}
	tokHash := auth.HashToken(tok)
	if err := storetest.SeedAdminSession(ctx, stDaemon, store.Session{TokenHash: tokHash, AdminID: admin.ID, ExpiresAt: nowFn().Unix() + 3600, IP: "127.0.0.1", UserAgent: "test"}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if _, _, err := svc.Authenticate(ctx, tok); err != nil {
		t.Fatalf("initial authenticate: %v", err)
	}

	// 2. 外部 CLI 进程执行 ResetAdminPassword（删会话 + 递增 auth_epoch）
	if _, err := auth.ResetAdminPassword(ctx, stCLI); err != nil {
		t.Fatalf("CLI ResetAdminPassword: %v", err)
	}

	// 推进 2 秒后主控必须感知 auth_epoch 变化并立即拒绝旧会话（远小于 30s TTL）
	advance(2 * time.Second)
	if _, _, err := svc.Authenticate(ctx, tok); err == nil {
		t.Fatalf("expected daemon to reject CLI-revoked session within <=2s")
	}

	// 3. 验证 CLI ResetAdminTOTP 同样在 <=2s 内使运行中主控感知 TOTPEnabled=false
	tok2, _ := auth.RandomToken()
	tokHash2 := auth.HashToken(tok2)
	if err := storetest.SeedAdminSession(ctx, stDaemon, store.Session{TokenHash: tokHash2, AdminID: admin.ID, ExpiresAt: nowFn().Unix() + 3600, IP: "127.0.0.1", UserAgent: "test"}); err != nil {
		t.Fatalf("create session 2: %v", err)
	}
	if err := stDaemon.EnableAdminTOTP(ctx, admin.ID, "enc", 1, []string{"h1"}); err != nil {
		t.Fatalf("enable totp: %v", err)
	}
	a1, _, err := svc.Authenticate(ctx, tok2)
	if err != nil || !a1.TOTPEnabled {
		t.Fatalf("expected TOTPEnabled=true before CLI reset, got %+v err=%v", a1, err)
	}
	if err := auth.ResetAdminTOTP(ctx, stCLI, "admin"); err != nil {
		t.Fatalf("CLI ResetAdminTOTP: %v", err)
	}
	advance(2 * time.Second)
	a2, _, err := svc.Authenticate(ctx, tok2)
	if err != nil {
		t.Fatalf("authenticate after CLI reset-totp: %v", err)
	}
	if a2.TOTPEnabled {
		t.Fatalf("expected daemon to observe TOTPEnabled=false within <=2s after CLI reset-totp")
	}
}
