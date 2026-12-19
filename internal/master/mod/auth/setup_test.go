package auth_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	. "zproxy/internal/master/mod/auth"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/logx"
	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

func TestSetupKeyGenerationStdoutOnlyAndNotPersisted(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "zproxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 使用真实 NewMaster 落盘 master.log，验证注册 KEY 仅打印到 stdout 且绝不落盘 master.log 或数据库明文
	masterLog, _, _, closer := logx.NewMaster(logx.Config{Level: "info", Format: logx.FormatJSON}, dataDir)
	defer closer.Close()

	cfg := config.Default()
	cfg.DataDir = dataDir
	svc := NewService(st.AuthRepository(), &cfg, masterLog, WithBcryptCost(bcrypt.MinCost))

	var stdoutBuf bytes.Buffer
	key1, active, err := svc.InitSetupKey(ctx, &stdoutBuf, logx.FormatJSON, "/admin-sec")
	if err != nil {
		t.Fatalf("InitSetupKey: %v", err)
	}
	if !active || key1 == "" {
		t.Fatalf("expected active setup key, got active=%v key=%q", active, key1)
	}
	// 32 位 base32 分 4 段（含 3 个连字符共 35 字符，160 位熵）
	parts := strings.Split(key1, "-")
	if len(parts) != 4 || len(NormalizeSetupKey(key1)) != 32 {
		t.Fatalf("unexpected setup key format: %q", key1)
	}
	// stdout 包含醒目 WARN 日志、KEY 与面板路径
	stdoutText := stdoutBuf.String()
	if !strings.Contains(stdoutText, `"level":"WARN"`) ||
		!strings.Contains(stdoutText, key1) ||
		!strings.Contains(stdoutText, "/admin-sec") {
		t.Fatalf("stdout missing expected WARN setup log: %s", stdoutText)
	}
	// master.log 绝不包含注册 KEY，且不会创建 initial-admin-password 文件
	masterLogBytes, err := os.ReadFile(filepath.Join(dataDir, "logs", "master.log"))
	if err != nil {
		t.Fatalf("read master.log: %v", err)
	}
	if strings.Contains(string(masterLogBytes), key1) || strings.Contains(string(masterLogBytes), NormalizeSetupKey(key1)) {
		t.Fatalf("master.log must NOT contain setup key")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "initial-admin-password")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("initial-admin-password file must not be created")
	}
	// 数据库 settings 与 admins 表不得存明文 KEY
	var dbMatches int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE value LIKE ? OR value LIKE ?`,
		"%"+key1+"%", "%"+NormalizeSetupKey(key1)+"%").Scan(&dbMatches); err != nil {
		t.Fatal(err)
	}
	if dbMatches != 0 {
		t.Fatalf("setup key must not be persisted in settings table")
	}

	// 未注册状态下重启：重新生成不同的 KEY 并打印
	stdoutBuf.Reset()
	key2, active2, err := svc.InitSetupKey(ctx, &stdoutBuf, logx.FormatJSON, "/")
	if err != nil || !active2 || key2 == "" || key2 == key1 {
		t.Fatalf("expected fresh setup key on restart: active=%v key1=%q key2=%q err=%v", active2, key1, key2, err)
	}
	// 旧 KEY 立即失效
	if _, _, err := svc.SetupAdmin(ctx, key1, "alice", "strongpass123", "10.0.0.1", "ua"); !errors.Is(err, ErrInvalidSetupKey) {
		t.Fatalf("expected old key rejected with ErrInvalidSetupKey, got %v", err)
	}
}

func TestSetupKeyWrongKeyRateLimitConcurrentAndCLIClear(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dataDir, "zproxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Default()
	cfg.DataDir = dataDir
	svc := NewService(st.AuthRepository(), &cfg, nil, WithBcryptCost(bcrypt.MinCost))

	var stdoutBuf bytes.Buffer
	key, active, err := svc.InitSetupKey(ctx, &stdoutBuf, logx.FormatJSON, "/")
	if err != nil || !active {
		t.Fatalf("InitSetupKey: active=%v err=%v", active, err)
	}

	// 1. 错误 KEY 按 IP 触发防爆破限流
	const badIP = "198.51.100.10"
	for i := 0; i < TestDefaultMaxFailures; i++ {
		if _, _, err := svc.SetupAdmin(ctx, "WRONGKEY-WRONGKEY-WRONGKEY-WRONGKEY", "admin", "strongpass123", badIP, "ua"); !errors.Is(err, ErrInvalidSetupKey) {
			t.Fatalf("attempt %d: expected ErrInvalidSetupKey, got %v", i, err)
		}
	}
	if _, _, err := svc.SetupAdmin(ctx, key, "admin", "strongpass123", badIP, "ua"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited after %d wrong keys, got %v", TestDefaultMaxFailures, err)
	}

	// 2. 并发注册：12 个并发请求使用正确 KEY（支持忽略大小写与连字符），严格只有一个成功
	const workers = 12
	var wg sync.WaitGroup
	var okCount, rejectCount atomic.Int32
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			inputKey := key
			if idx%2 == 0 {
				inputKey = strings.ToLower(strings.ReplaceAll(key, "-", ""))
			}
			ip := "198.51.100.20"
			if idx > 0 {
				ip = "198.51.100.21"
			}
			_, tok, serr := svc.SetupAdmin(ctx, inputKey, "rootadmin", "strongpass123", ip, "ua")
			if serr == nil && tok != "" {
				okCount.Add(1)
			} else if errors.Is(serr, ErrSetupNotAvailable) {
				rejectCount.Add(1)
			} else {
				t.Errorf("worker %d unexpected err: %v", idx, serr)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if okCount.Load() != 1 || rejectCount.Load() != workers-1 {
		t.Fatalf("concurrent setup: ok=%d reject=%d, want 1 and %d", okCount.Load(), rejectCount.Load(), workers-1)
	}
	cnt, err := st.CountAdmins(ctx)
	if err != nil || cnt != 1 {
		t.Fatalf("expected exactly 1 admin in DB, got count=%d err=%v", cnt, err)
	}

	// 3. 已有管理员时：NeedsSetup=false，再次 InitSetupKey 不打印 KEY，SetupAdmin 返回 ErrSetupNotAvailable
	needs, err := svc.NeedsSetup(ctx)
	if err != nil || needs {
		t.Fatalf("expected NeedsSetup=false after registration, got %v err=%v", needs, err)
	}
	stdoutBuf.Reset()
	if k3, a3, err := svc.InitSetupKey(ctx, &stdoutBuf, logx.FormatJSON, "/"); err != nil || a3 || k3 != "" || stdoutBuf.Len() != 0 {
		t.Fatalf("expected no setup key printed when admin exists: key=%q active=%v buf=%q err=%v", k3, a3, stdoutBuf.String(), err)
	}
	if _, _, err := svc.SetupAdmin(ctx, key, "second", "strongpass123", "198.51.100.30", "ua"); !errors.Is(err, ErrSetupNotAvailable) {
		t.Fatalf("expected ErrSetupNotAvailable when admin exists, got %v", err)
	}

	// 4. ResetAdminPassword 兼容自定义用户名（rootadmin）
	newPass, err := ResetAdminPassword(ctx, st.AuthRepository())
	if err != nil {
		t.Fatalf("ResetAdminPassword for custom username: %v", err)
	}
	if _, _, err := svc.Login(ctx, "rootadmin", newPass, "127.0.0.1", "ua"); err != nil {
		t.Fatalf("login with reset password failed: %v", err)
	}

	// 5. CLI 清空管理员（DeleteAllAdmins）后，下次启动重新进入注册状态并生成新 KEY
	if _, err := st.DeleteAllAdmins(ctx); err != nil {
		t.Fatalf("DeleteAllAdmins: %v", err)
	}
	stdoutBuf.Reset()
	keyAfterClear, activeAfterClear, err := svc.InitSetupKey(ctx, &stdoutBuf, logx.FormatJSON, "/")
	if err != nil || !activeAfterClear || keyAfterClear == "" || keyAfterClear == key {
		t.Fatalf("expected new setup key after CLI clear: active=%v key=%q err=%v", activeAfterClear, keyAfterClear, err)
	}
	if !strings.Contains(stdoutBuf.String(), keyAfterClear) {
		t.Fatalf("expected new setup key logged to stdout after CLI clear")
	}
}
