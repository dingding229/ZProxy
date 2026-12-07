package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

func TestAdminResetTOTPSubcommand(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgContent := "listen: 127.0.0.1:0\ndata_dir: " + dir + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx := context.Background()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	admin, err := st.CreateAdmin(ctx, "admin", string(hash))
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	svc := auth.NewService(st, &cfg, nil, auth.WithBcryptCost(bcrypt.MinCost))
	setup, err := svc.SetupTOTP(ctx, admin.ID)
	if err != nil {
		t.Fatalf("SetupTOTP: %v", err)
	}
	secret, _ := auth.DecodeTOTPSecret(setup.Secret)
	if _, err := svc.EnableTOTP(ctx, admin.ID, auth.GenerateTOTP(secret, time.Now())); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}
	_ = st.Close()

	// 缺少 --username 应报错
	if err := runAdminSubcommand([]string{"reset-totp", "-c", cfgPath}); err == nil {
		t.Fatalf("expected error when --username is missing")
	}

	// 正常执行 reset-totp
	if err := runAdminSubcommand([]string{"reset-totp", "-c", cfgPath, "--username", "admin"}); err != nil {
		t.Fatalf("runAdminSubcommand reset-totp: %v", err)
	}

	// 验证数据库状态
	st2, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()

	got, err := st2.GetAdminByUsername(ctx, "admin")
	if err != nil {
		t.Fatalf("GetAdminByUsername: %v", err)
	}
	if got.TOTPEnabled || got.TOTPSecretEnc != "" {
		t.Fatalf("expected TOTP disabled, got %+v", got)
	}
	left, err := st2.CountUnusedRecoveryCodes(ctx, got.ID)
	if err != nil || left != 0 {
		t.Fatalf("expected 0 recovery codes, got %d (err=%v)", left, err)
	}
}
