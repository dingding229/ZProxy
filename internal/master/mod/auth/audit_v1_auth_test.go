package auth_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
	. "zproxy/internal/master/mod/auth"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

func openAuthTestStore(t *testing.T) (*store.Store, config.Config, *Service) {
	t.Helper()
	ctx := context.Background()
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "zproxy.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := config.Default()
	cfg.DataDir = dataDir
	svc := NewService(st.AuthRepository(), &cfg, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), WithBcryptCost(bcrypt.MinCost))
	return st, cfg, svc
}

// TestAuditV1_M02_AdminLoginCredentialVersionRace 回归 M02：
// 模拟管理员密码校验成功与改密、启用 TOTP、撤销会话并发交错，
// 验证旧凭据版本绝不能在凭据变更后签发挑战或会话。
func TestAuditV1_M02_AdminLoginCredentialVersionRace(t *testing.T) {
	ctx := context.Background()

	t.Run("password_change_during_login_blocks_session_issue", func(t *testing.T) {
		st, _, svc := openAuthTestStore(t)
		hash, _ := bcrypt.GenerateFromPassword([]byte("old-password-123"), bcrypt.MinCost)
		admin, err := st.CreateAdmin(ctx, "admin", string(hash))
		if err != nil {
			t.Fatal(err)
		}

		*svc.PasswordTestHook() = func() {
			newHash, _ := bcrypt.GenerateFromPassword([]byte("new-password-456"), bcrypt.MinCost)
			_ = st.UpdateAdminPassword(ctx, admin.ID, string(newHash))
		}

		_, err = svc.LoginStep1(ctx, "admin", "old-password-123", "127.0.0.1", "test")
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials when password changed mid-login, got: %v", err)
		}
		sessions, err := st.ListSessionsByAdmin(ctx, admin.ID, store.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(sessions) != 0 {
			t.Fatalf("expected 0 sessions created after concurrent password change, got %d", len(sessions))
		}
	})

	t.Run("enable_totp_during_login_blocks_non_totp_session", func(t *testing.T) {
		st, _, svc := openAuthTestStore(t)
		hash, _ := bcrypt.GenerateFromPassword([]byte("pass-12345678"), bcrypt.MinCost)
		admin, err := st.CreateAdmin(ctx, "admin", string(hash))
		if err != nil {
			t.Fatal(err)
		}

		*svc.PasswordTestHook() = func() {
			_ = st.EnableAdminTOTP(ctx, admin.ID, "enc-secret", 1, []string{"h1"})
		}

		_, err = svc.LoginStep1(ctx, "admin", "pass-12345678", "127.0.0.1", "test")
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials when TOTP enabled mid-login, got: %v", err)
		}
		sessions, err := st.ListSessionsByAdmin(ctx, admin.ID, store.Now())
		if err != nil {
			t.Fatal(err)
		}
		if len(sessions) != 0 {
			t.Fatalf("expected 0 sessions when TOTP enabled mid-login, got %d", len(sessions))
		}
	})

	t.Run("revoke_sessions_during_login_blocks_stale_session", func(t *testing.T) {
		st, _, svc := openAuthTestStore(t)
		hash, _ := bcrypt.GenerateFromPassword([]byte("pass-12345678"), bcrypt.MinCost)
		admin, err := st.CreateAdmin(ctx, "admin", string(hash))
		if err != nil {
			t.Fatal(err)
		}

		*svc.PasswordTestHook() = func() {
			_ = st.DeleteOtherSessions(ctx, admin.ID, "keep-other")
		}

		_, err = svc.LoginStep1(ctx, "admin", "pass-12345678", "127.0.0.1", "test")
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("expected ErrInvalidCredentials when sessions revoked mid-login, got: %v", err)
		}
	})

	t.Run("password_change_between_step1_and_totp_step2_invalidates_challenge", func(t *testing.T) {
		st, _, svc := openAuthTestStore(t)
		hash, _ := bcrypt.GenerateFromPassword([]byte("pass-12345678"), bcrypt.MinCost)
		admin, err := st.CreateAdmin(ctx, "admin", string(hash))
		if err != nil {
			t.Fatal(err)
		}
		setup, err := svc.SetupTOTP(ctx, admin.ID)
		if err != nil {
			t.Fatal(err)
		}
		sec, _ := DecodeTOTPSecret(setup.Secret)
		if _, err := svc.EnableTOTP(ctx, admin.ID, GenerateTOTP(sec, time.Now().Add(-30*time.Second))); err != nil {
			t.Fatal(err)
		}

		res1, err := svc.LoginStep1(ctx, "admin", "pass-12345678", "127.0.0.1", "test")
		if err != nil || !res1.TOTPRequired {
			t.Fatalf("LoginStep1: res=%+v err=%v", res1, err)
		}
		// 并发改密
		newHash, _ := bcrypt.GenerateFromPassword([]byte("new-pass-87654321"), bcrypt.MinCost)
		if err := st.UpdateAdminPassword(ctx, admin.ID, string(newHash)); err != nil {
			t.Fatal(err)
		}

		_, err = svc.VerifyLoginTOTP(ctx, res1.Challenge, GenerateTOTP(sec, time.Now()), "127.0.0.1", "test")
		if !errors.Is(err, ErrInvalidChallenge) {
			t.Fatalf("expected ErrInvalidChallenge after password change between step1 and step2, got: %v", err)
		}
	})
}

// TestAuditV1_M03_KeyMismatchPreservesTOTPAndHookAtomicity 回归 M03：
// 1. 跨密钥恢复默认保留管理员 TOTP 要求，不自动关闭；
// 2. 任一密钥不匹配钩子失败时绝不提交新指纹，直到全部钩子成功才提交。
func TestAuditV1_M03_KeyMismatchPreservesTOTPAndHookAtomicity(t *testing.T) {
	ctx := context.Background()
	st, cfg, svc := openAuthTestStore(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("pass-12345678"), bcrypt.MinCost)
	admin, err := st.CreateAdmin(ctx, "admin", string(hash))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := svc.CheckSecretKey(ctx); err != nil {
		t.Fatalf("initial CheckSecretKey: %v", err)
	}
	fp1, _ := st.GetSetting(ctx, SettingSecretKeyFingerprint)

	// 场景 A：无 TOTP 管理员，但第二个钩子失败 -> 不得提交新指纹；修复后重试才提交
	failSecondHook := true
	svc.RegisterKeyMismatchHook(func(context.Context) error { return nil })
	svc.RegisterKeyMismatchHook(func(context.Context) error {
		if failSecondHook {
			return errors.New("hook 2 temporary failure")
		}
		return nil
	})

	if err := os.Remove(filepath.Join(cfg.DataDir, "secret.key")); err != nil {
		t.Fatal(err)
	}
	mismatch, err := svc.CheckSecretKey(ctx)
	if !mismatch || err == nil {
		t.Fatalf("expected mismatch=true and non-nil error when hook fails, got mismatch=%v err=%v", mismatch, err)
	}
	gotFP, _ := st.GetSetting(ctx, SettingSecretKeyFingerprint)
	if gotFP != fp1 {
		t.Fatalf("fingerprint must NOT be updated when a hook failed: got %q want %q", gotFP, fp1)
	}

	// 修复钩子后再次检查 -> 全部钩子成功，此时提交新指纹
	failSecondHook = false
	mismatch, err = svc.CheckSecretKey(ctx)
	if !mismatch || err != nil {
		t.Fatalf("expected mismatch=true and nil error after hook succeeds, got mismatch=%v err=%v", mismatch, err)
	}
	fp2, _ := st.GetSetting(ctx, SettingSecretKeyFingerprint)
	if fp2 == fp1 || fp2 == "" {
		t.Fatalf("expected new fingerprint committed after all hooks succeeded, got %q (old %q)", fp2, fp1)
	}

	// 场景 B：启用管理员 TOTP 后再次跨密钥 -> 保留 TOTP，不提交新指纹
	setup, err := svc.SetupTOTP(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	sec, _ := DecodeTOTPSecret(setup.Secret)
	if _, err := svc.EnableTOTP(ctx, admin.ID, GenerateTOTP(sec, time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(cfg.DataDir, "secret.key")); err != nil {
		t.Fatal(err)
	}
	mismatch, err = svc.CheckSecretKey(ctx)
	if !mismatch || err != nil {
		t.Fatalf("expected mismatch=true err=nil preserving TOTP, got mismatch=%v err=%v", mismatch, err)
	}
	gotAdmin, _ := st.GetAdminByID(ctx, admin.ID)
	if !gotAdmin.TOTPEnabled {
		t.Fatalf("expected TOTP to remain enabled on key mismatch")
	}
	if !svc.KeyMismatchPending() {
		t.Fatalf("expected KeyMismatchPending=true")
	}
	fp3, _ := st.GetSetting(ctx, SettingSecretKeyFingerprint)
	if fp3 != fp2 {
		t.Fatalf("expected fingerprint unchanged while TOTP is preserved: got %q want %q", fp3, fp2)
	}
}
