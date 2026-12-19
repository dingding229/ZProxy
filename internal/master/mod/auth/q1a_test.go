package auth_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
)

func TestUserLockoutAndCLIUnlock(t *testing.T) {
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

	// 从 10 个不同 IP 连续失败 10 次，绕过单 IP 限流但应触发按用户名锁定。
	for i := 0; i < 10; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		if _, _, err := svc.Login(ctx, "admin", "wrongpass", ip, "ua"); err != auth.ErrInvalidCredentials {
			t.Fatalf("attempt %d: want ErrInvalidCredentials, got %v", i+1, err)
		}
	}

	// 第 11 次即使换新 IP 且密码正确，也必须返回 ErrAccountLocked。
	if _, _, err := svc.Login(ctx, "admin", "secret123", "10.0.1.1", "ua"); err != auth.ErrAccountLocked {
		t.Fatalf("expected ErrAccountLocked after 10 failures, got %v", err)
	}

	// 14 分钟后仍处于锁定状态。
	advance(14 * time.Minute)
	if _, _, err := svc.Login(ctx, "admin", "secret123", "10.0.1.2", "ua"); err != auth.ErrAccountLocked {
		t.Fatalf("expected still locked at 14m, got %v", err)
	}

	// CLI 解锁后立即恢复登录。
	if err := auth.UnlockAdmin(ctx, st, "admin"); err != nil {
		t.Fatalf("UnlockAdmin: %v", err)
	}
	if _, tok, err := svc.Login(ctx, "admin", "secret123", "10.0.1.3", "ua"); err != nil || tok == "" {
		t.Fatalf("expected login to succeed after CLI unlock, got err=%v", err)
	}

	// 再次连续失败 10 次并等待 15 分钟自动解锁。
	for i := 0; i < 10; i++ {
		ip := fmt.Sprintf("10.1.0.%d", i+1)
		if _, _, err := svc.Login(ctx, "admin", "wrongpass", ip, "ua"); err != auth.ErrInvalidCredentials {
			t.Fatalf("round2 attempt %d: want ErrInvalidCredentials, got %v", i+1, err)
		}
	}
	if _, _, err := svc.Login(ctx, "admin", "secret123", "10.1.1.1", "ua"); err != auth.ErrAccountLocked {
		t.Fatalf("expected ErrAccountLocked in round2, got %v", err)
	}
	advance(15*time.Minute + time.Second)
	if _, tok, err := svc.Login(ctx, "admin", "secret123", "10.1.1.2", "ua"); err != nil || tok == "" {
		t.Fatalf("expected login allowed after 15m lockout expiry, got err=%v", err)
	}
}

func TestTOTPChallengePerAdminCap(t *testing.T) {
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

	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	admin, err := st.CreateAdmin(ctx, "admin", string(hash))
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 1)
	}
	svc := auth.NewService(st, cfg, testLogger(),
		auth.WithNow(now),
		auth.WithBcryptCost(bcrypt.MinCost),
		auth.WithSecretKey(masterKey),
	)

	setup, err := svc.SetupTOTP(ctx, admin.ID)
	if err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	sec, err := auth.DecodeTOTPSecret(setup.Secret)
	if err != nil {
		t.Fatalf("DecodeTOTPSecret: %v", err)
	}
	code := auth.GenerateTOTP(sec, now())
	if _, err := svc.EnableTOTP(ctx, admin.ID, code); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}

	// 连续签发 7 个 challenge（单管理员上限为 5），最早的 2 个应被淘汰。
	challenges := make([]string, 0, 7)
	for i := 0; i < 7; i++ {
		advance(time.Second)
		res, err := svc.LoginStep1(ctx, "admin", "secret123", fmt.Sprintf("10.2.0.%d", i+1), "ua")
		if err != nil || !res.TOTPRequired || res.Challenge == "" {
			t.Fatalf("LoginStep1 %d failed: res=%+v err=%v", i, res, err)
		}
		challenges = append(challenges, res.Challenge)
	}

	// 前 2 个应已淘汰返回 ErrInvalidChallenge。
	advance(31 * time.Second)
	validCode := auth.GenerateTOTP(sec, now())
	for i := 0; i < 2; i++ {
		if _, err := svc.VerifyLoginTOTP(ctx, challenges[i], validCode, "10.2.1.1", "ua"); err != auth.ErrInvalidChallenge {
			t.Fatalf("expected evicted challenge[%d] to return ErrInvalidChallenge, got %v", i, err)
		}
	}

	// 最新的 challenge 仍有效。
	if res, err := svc.VerifyLoginTOTP(ctx, challenges[6], validCode, "10.2.1.2", "ua"); err != nil || res.Token == "" {
		t.Fatalf("expected newest challenge to succeed, got err=%v", err)
	}
}
