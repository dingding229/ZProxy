package auth_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

func newSessionCacheTestService(t *testing.T) (*auth.Service, *store.Store, *time.Time, *sync.Mutex) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var mu sync.Mutex
	now := time.Unix(1_700_000_000, 0)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	origStoreNow := store.Now
	store.Now = func() int64 { return nowFn().Unix() }
	t.Cleanup(func() { store.Now = origStoreNow })

	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.SessionTTL = time.Hour
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := auth.NewService(st, &cfg, log, auth.WithNow(nowFn), auth.WithBcryptCost(bcrypt.MinCost))

	hash, err := bcrypt.GenerateFromPassword([]byte("OldPass123456!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	return svc, st, &now, &mu
}

func TestSessionCacheImmediateInvalidation(t *testing.T) {
	ctx := context.Background()
	svc, st, nowPtr, nowMu := newSessionCacheTestService(t)

	// 1. Logout 立即失效（不等待 30s TTL）
	_, tok1, err := svc.Login(ctx, "admin", "OldPass123456!", "127.0.0.1", "ua1")
	if err != nil {
		t.Fatalf("login 1: %v", err)
	}
	_, h1, err := svc.Authenticate(ctx, tok1)
	if err != nil {
		t.Fatalf("auth 1: %v", err)
	}
	// 再次认证命中内存缓存
	if _, _, err := svc.Authenticate(ctx, tok1); err != nil {
		t.Fatalf("auth 1 cached: %v", err)
	}
	if err := svc.Logout(ctx, h1); err != nil {
		t.Fatalf("logout 1: %v", err)
	}
	if _, _, err := svc.Authenticate(ctx, tok1); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized immediately after Logout, got %v", err)
	}

	// 2. 前缀撤销（InvalidateSessionPrefix）立即失效
	admin, tok2, err := svc.Login(ctx, "admin", "OldPass123456!", "127.0.0.1", "ua2")
	if err != nil {
		t.Fatalf("login 2: %v", err)
	}
	_, h2, err := svc.Authenticate(ctx, tok2)
	if err != nil {
		t.Fatalf("auth 2: %v", err)
	}
	deleted, err := st.DeleteSessionByPrefix(ctx, admin.ID, h2[:8])
	if err != nil || !deleted {
		t.Fatalf("DeleteSessionByPrefix: deleted=%v err=%v", deleted, err)
	}
	svc.InvalidateSessionPrefix(admin.ID, h2[:8])
	if _, _, err := svc.Authenticate(ctx, tok2); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized immediately after prefix revoke, got %v", err)
	}

	// 3. 修改密码（ChangePassword）立即使其他会话失效，且当前会话仍有效
	_, tokCur, err := svc.Login(ctx, "admin", "OldPass123456!", "127.0.0.1", "ua-cur")
	if err != nil {
		t.Fatalf("login cur: %v", err)
	}
	_, tokOther, err := svc.Login(ctx, "admin", "OldPass123456!", "127.0.0.1", "ua-other")
	if err != nil {
		t.Fatalf("login other: %v", err)
	}
	_, hCur, err := svc.Authenticate(ctx, tokCur)
	if err != nil {
		t.Fatalf("auth cur: %v", err)
	}
	if _, _, err := svc.Authenticate(ctx, tokOther); err != nil {
		t.Fatalf("auth other: %v", err)
	}
	if err := svc.ChangePassword(ctx, admin.ID, hCur, "OldPass123456!", "NewPass123456!"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if _, _, err := svc.Authenticate(ctx, tokOther); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected other session invalidated immediately after ChangePassword, got %v", err)
	}
	if _, _, err := svc.Authenticate(ctx, tokCur); err != nil {
		t.Fatalf("expected current session still valid after ChangePassword, got %v", err)
	}

	// 4. 数据库恢复（OnDatabaseRestored）立即清空全部缓存
	if err := st.DeleteSession(ctx, hCur); err != nil {
		t.Fatalf("delete session in db: %v", err)
	}
	svc.OnDatabaseRestored(ctx)
	if _, _, err := svc.Authenticate(ctx, tokCur); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized immediately after OnDatabaseRestored, got %v", err)
	}

	// 5. 会话本身到期（即使仍在 30s 缓存 TTL 内）也立即拒绝
	_, tokExp, err := svc.Login(ctx, "admin", "NewPass123456!", "127.0.0.1", "ua-exp")
	if err != nil {
		t.Fatalf("login exp: %v", err)
	}
	if _, _, err := svc.Authenticate(ctx, tokExp); err != nil {
		t.Fatalf("auth exp: %v", err)
	}
	nowMu.Lock()
	*nowPtr = nowPtr.Add(2 * time.Hour)
	nowMu.Unlock()
	if _, _, err := svc.Authenticate(ctx, tokExp); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("expected expired session rejected even if cached, got %v", err)
	}
}
