package auth_test

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load(filepath.Join(t.TempDir(), "nonexistent.yaml"))
	if err != nil {
		t.Fatalf("load default config: %v", err)
	}
	cfg.SessionTTL = 1 * time.Hour
	return &cfg
}

func TestLoginRateLimitAndSessionExpiry(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	cfg := testConfig(t)

	var mu sync.Mutex
	cur := time.Unix(1_700_000_000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	hash, err := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	svc := auth.NewService(st, cfg, testLogger(), auth.WithNow(now), auth.WithBcryptCost(bcrypt.MinCost))

	// 登录成功
	admin, tok, err := svc.Login(ctx, "admin", "secret123", "1.2.3.4", "ua")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}
	if admin.Username != "admin" || tok == "" {
		t.Fatalf("unexpected login result: %+v %q", admin, tok)
	}

	// 会话有效
	gotAdmin, _, err := svc.Authenticate(ctx, tok)
	if err != nil || gotAdmin.ID != admin.ID {
		t.Fatalf("authenticate failed: %v", err)
	}

	// 连续失败 5 次触发限流
	for i := 0; i < 5; i++ {
		if _, _, err := svc.Login(ctx, "admin", "wrong", "5.6.7.8", "ua"); err != auth.ErrInvalidCredentials {
			t.Fatalf("attempt %d: expected ErrInvalidCredentials, got %v", i, err)
		}
	}
	// 第 6 次即使用正确密码也返回 429 对应错误
	if _, _, err := svc.Login(ctx, "admin", "secret123", "5.6.7.8", "ua"); err != auth.ErrRateLimited {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
	// 其他 IP 不受影响
	if _, _, err := svc.Login(ctx, "admin", "secret123", "9.9.9.9", "ua"); err != nil {
		t.Fatalf("other IP should not be rate limited: %v", err)
	}

	// 窗口过期（5 分钟后）恢复
	advance(5*time.Minute + time.Second)
	if _, _, err := svc.Login(ctx, "admin", "secret123", "5.6.7.8", "ua"); err != nil {
		t.Fatalf("expected login allowed after window: %v", err)
	}

	// 会话在 TTL 后过期
	advance(1*time.Hour + time.Second)
	if _, _, err := svc.Authenticate(ctx, tok); err != auth.ErrUnauthorized {
		t.Fatalf("expected expired session ErrUnauthorized, got %v", err)
	}
}

func TestChangePasswordDeletesOtherSessions(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	cfg := testConfig(t)

	hash, _ := bcrypt.GenerateFromPassword([]byte("oldpass"), bcrypt.MinCost)
	if _, err := st.CreateAdmin(ctx, "admin", string(hash)); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	svc := auth.NewService(st, cfg, testLogger(), auth.WithBcryptCost(bcrypt.MinCost))
	admin, tok1, err := svc.Login(ctx, "admin", "oldpass", "1.1.1.1", "ua1")
	if err != nil {
		t.Fatalf("login 1: %v", err)
	}
	_, tok2, err := svc.Login(ctx, "admin", "oldpass", "2.2.2.2", "ua2")
	if err != nil {
		t.Fatalf("login 2: %v", err)
	}

	_, hash1, err := svc.Authenticate(ctx, tok1)
	if err != nil {
		t.Fatalf("auth 1: %v", err)
	}
	if err := svc.ChangePassword(ctx, admin.ID, hash1, "oldpass", "newpass"); err != nil {
		t.Fatalf("change password: %v", err)
	}

	// 当前会话保留，其他会话被清理
	if _, _, err := svc.Authenticate(ctx, tok1); err != nil {
		t.Fatalf("current session should remain valid: %v", err)
	}
	if _, _, err := svc.Authenticate(ctx, tok2); err != auth.ErrUnauthorized {
		t.Fatalf("other session should be invalidated, got %v", err)
	}
}

func TestIsSecureRequest(t *testing.T) {
	st := openTestStore(t)
	cfg := testConfig(t)
	svc := auth.NewService(st, cfg, testLogger())

	cases := []struct {
		name       string
		tls        bool
		remoteAddr string
		xfp        string
		want       bool
	}{
		{"direct TLS", true, "203.0.113.10:1234", "", true},
		{"direct plain HTTP", false, "203.0.113.10:1234", "", false},
		{"trusted proxy https", false, "127.0.0.1:4321", "https", true},
		{"trusted proxy https list", false, "127.0.0.1:4321", "https, http", true},
		{"trusted proxy http", false, "127.0.0.1:4321", "http", false},
		{"untrusted proxy spoofed https", false, "203.0.113.10:4321", "https", false},
		{"trusted ipv6 loopback https", false, "[::1]:4321", "HTTPS", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			}
			if tc.xfp != "" {
				req.Header.Set("X-Forwarded-Proto", tc.xfp)
			}
			if got := svc.IsSecureRequest(req); got != tc.want {
				t.Fatalf("IsSecureRequest() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEnsureInitAdminAndReset(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	t.Setenv(auth.InitPasswordEnv, "init-dev-pass")
	if err := auth.EnsureInitAdmin(ctx, st, testLogger()); err != nil {
		t.Fatalf("EnsureInitAdmin: %v", err)
	}
	admin, err := st.GetAdminByUsername(ctx, "admin")
	if err != nil {
		t.Fatalf("get admin: %v", err)
	}
	if !auth.VerifyPassword(admin.PasswordHash, "init-dev-pass") {
		t.Fatalf("expected password from env to verify")
	}

	// 再次调用幂等
	if err := auth.EnsureInitAdmin(ctx, st, testLogger()); err != nil {
		t.Fatalf("second EnsureInitAdmin: %v", err)
	}

	// 重置密码并清空会话
	if err := st.CreateSession(ctx, store.Session{
		TokenHash: auth.HashToken("tok"),
		AdminID:   admin.ID,
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	newPass, err := auth.ResetAdminPassword(ctx, st)
	if err != nil {
		t.Fatalf("ResetAdminPassword: %v", err)
	}
	if len(newPass) != 16 {
		t.Fatalf("expected 16-char password, got len %d", len(newPass))
	}
	admin2, _ := st.GetAdminByUsername(ctx, "admin")
	if !auth.VerifyPassword(admin2.PasswordHash, newPass) {
		t.Fatalf("reset password does not verify")
	}
	if _, _, err := st.GetSessionWithAdmin(ctx, auth.HashToken("tok"), time.Now().Unix()); err != store.ErrNotFound {
		t.Fatalf("expected sessions to be cleared, got %v", err)
	}
}
