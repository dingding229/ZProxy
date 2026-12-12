package auth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/logx"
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
	svc := NewService(st, &cfg, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), WithBcryptCost(bcrypt.MinCost))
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

		svc.afterPasswordVerifyHook = func() {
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

		svc.afterPasswordVerifyHook = func() {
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

		svc.afterPasswordVerifyHook = func() {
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

// TestAuditV1_M32_InitPasswordFile 回归 M32：
// 首装未设环境变量时，随机密码写入 0600 一次性文件且日志不泄露明文密码；
// 首次登录成功或修改密码成功后自动删除该文件。
func TestAuditV1_M32_InitPasswordFile(t *testing.T) {
	ctx := context.Background()
	t.Setenv(InitPasswordEnv, "")

	t.Run("deleted_after_first_login", func(t *testing.T) {
		dataDir := t.TempDir()
		dbPath := filepath.Join(dataDir, "zproxy.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{ReplaceAttr: logx.ReplaceAttr}))
		if err := EnsureInitAdmin(ctx, st, logger); err != nil {
			t.Fatalf("EnsureInitAdmin: %v", err)
		}

		passFile := InitPasswordFilePath(dataDir)
		info, err := os.Stat(passFile)
		if err != nil {
			t.Fatalf("expected init password file %s to exist: %v", passFile, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
		}
		raw, err := os.ReadFile(passFile)
		if err != nil {
			t.Fatal(err)
		}
		initPass := strings.TrimSpace(string(raw))
		if len(initPass) < 12 {
			t.Fatalf("unexpected short init password: %q", initPass)
		}
		// 日志应提示文件路径，且不包含明文密码
		logOut := logBuf.String()
		if !strings.Contains(logOut, passFile) {
			t.Fatalf("expected log to mention password_file %q, got: %s", passFile, logOut)
		}
		if strings.Contains(logOut, initPass) {
			t.Fatalf("log must not contain plaintext init password")
		}

		cfg := config.Default()
		cfg.DataDir = dataDir
		svc := NewService(st, &cfg, logger, WithBcryptCost(bcrypt.MinCost))
		if _, _, err := svc.Login(ctx, DefaultAdminUser, initPass, "127.0.0.1", "test"); err != nil {
			t.Fatalf("login with one-time init password failed: %v", err)
		}
		if _, err := os.Stat(passFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected init password file deleted after first login, err=%v", err)
		}
	})

	t.Run("deleted_after_password_change", func(t *testing.T) {
		dataDir := t.TempDir()
		dbPath := filepath.Join(dataDir, "zproxy.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		logger := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
		if err := EnsureInitAdmin(ctx, st, logger); err != nil {
			t.Fatal(err)
		}
		passFile := InitPasswordFilePath(dataDir)
		raw, err := os.ReadFile(passFile)
		if err != nil {
			t.Fatal(err)
		}
		initPass := strings.TrimSpace(string(raw))
		admin, err := st.GetAdminByUsername(ctx, DefaultAdminUser)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.DataDir = dataDir
		svc := NewService(st, &cfg, logger, WithBcryptCost(bcrypt.MinCost))
		if err := svc.ChangePassword(ctx, admin.ID, "", initPass, "new-strong-pass-123"); err != nil {
			t.Fatalf("ChangePassword: %v", err)
		}
		if _, err := os.Stat(passFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected init password file deleted after password change, err=%v", err)
		}
	})
}
