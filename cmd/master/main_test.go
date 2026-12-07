package main

import (
	"context"
	"io"
	"log/slog"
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

func TestRunDailyCleanup(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	now := store.Now()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 写入一条 100 天前的事件、一条 20 天前的事件、一条 1 天前的事件
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO events(type, user_id, user_plan_id, node_id, payload_json, created_at) VALUES
		 ('test.old100', 0, 0, 0, '{}', ?),
		 ('test.old20',  0, 0, 0, '{}', ?),
		 ('test.recent', 0, 0, 0, '{}', ?)`,
		now-100*86400, now-20*86400, now-86400,
	); err != nil {
		t.Fatalf("insert events: %v", err)
	}

	// 写入已过期临时封禁、未过期临时封禁、永久封禁
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO sub_ip_bans(ip, reason, source, attempts, banned_at, expires_at, created_by) VALUES
		 ('198.51.100.1', 'expired', 'auto', 10, ?, ?, ''),
		 ('198.51.100.2', 'active',  'auto', 10, ?, ?, ''),
		 ('198.51.100.3', 'perm',    'manual', 0, ?, 0, 'admin')`,
		now-7200, now-60,
		now-60, now+3600,
		now-7200,
	); err != nil {
		t.Fatalf("insert sub_ip_bans: %v", err)
	}

	// 默认 events_retention_days=90：清理 100 天前事件 + 过期临时封禁
	runDailyCleanup(ctx, st, log)

	var evCount int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&evCount); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if evCount != 2 {
		t.Fatalf("after default 90d cleanup: events count = %d, want 2", evCount)
	}

	var banCount int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sub_ip_bans`).Scan(&banCount); err != nil {
		t.Fatalf("count sub_ip_bans: %v", err)
	}
	if banCount != 2 {
		t.Fatalf("after cleanup: sub_ip_bans count = %d, want 2 (active + perm)", banCount)
	}

	// 修改 events_retention_days=10：清理 20 天前事件，仅保留 1 天前事件
	if err := st.SetSetting(ctx, "events_retention_days", "10"); err != nil {
		t.Fatalf("set events_retention_days: %v", err)
	}
	runDailyCleanup(ctx, st, log)

	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM events`).Scan(&evCount); err != nil {
		t.Fatalf("count events after 10d: %v", err)
	}
	if evCount != 1 {
		t.Fatalf("after 10d cleanup: events count = %d, want 1", evCount)
	}
}
