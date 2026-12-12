package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"zproxy/internal/master/backup"
)

func TestResolveDefaultConfigPathFallback(t *testing.T) {
	dir := t.TempDir()
	primary := filepath.Join(dir, "etc", "config.yaml")
	fallback := filepath.Join(dir, "run", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(fallback), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fallback, []byte("listen: 127.0.0.1:8081\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. 主路径不存在但 /run 回退路径存在 -> 使用回退路径
	if got := resolveDefaultConfigPathWith("", primary, fallback); got != fallback {
		t.Fatalf("expected fallback %q, got %q", fallback, got)
	}

	// 2. ZPROXY_CONFIG 环境变量优先
	if got := resolveDefaultConfigPathWith("/custom/config.yaml", primary, fallback); got != "/custom/config.yaml" {
		t.Fatalf("expected env override, got %q", got)
	}

	// 3. 主路径存在 -> 优先主路径
	if err := os.MkdirAll(filepath.Dir(primary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(primary, []byte("listen: 127.0.0.1:8081\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := resolveDefaultConfigPathWith("", primary, fallback); got != primary {
		t.Fatalf("expected primary %q, got %q", primary, got)
	}
}

func TestAdminSubcommandHelpAndExtraArgs(t *testing.T) {
	// C-01: --help 必须返回 nil（退出码 0）而非 flag.ErrHelp
	for _, args := range [][]string{
		{"--help"},
		{"reset-totp", "--help"},
		{"unlock", "--help"},
	} {
		if err := runAdminSubcommand(args); err != nil {
			t.Fatalf("runAdminSubcommand(%v) expected nil on help, got: %v", args, err)
		}
	}
	if err := runResetAdminSubcommand([]string{"--help"}); err != nil {
		t.Fatalf("runResetAdminSubcommand(--help) expected nil, got: %v", err)
	}
	if err := runResetAdminPathSubcommand([]string{"--help"}); err != nil {
		t.Fatalf("runResetAdminPathSubcommand(--help) expected nil, got: %v", err)
	}

	// C-01: 多余位置参数应报错而不是静默忽略
	if err := runResetAdminSubcommand([]string{"unexpected-arg"}); err == nil {
		t.Fatal("expected error for extra positional arg in reset-admin")
	}
	if err := runResetAdminPathSubcommand([]string{"unexpected-arg"}); err == nil {
		t.Fatal("expected error for extra positional arg in reset-admin-path")
	}
	if err := runAdminSubcommand([]string{"unlock", "--username", "admin", "extra"}); err == nil {
		t.Fatal("expected error for extra positional arg in admin unlock")
	}
}

func TestCheckDataDirOwnerRejectsRootOnNonRootDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "zproxy.db")
	if err := os.WriteFile(dbPath, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("non-unix stat")
	}

	// 若当前文件属主非 0，模拟以 euid=0 打开应被拒绝并提示 -u <uid>:<gid>
	if st.Uid != 0 {
		err := checkDataDirOwnerForUID(0, dir, dbPath)
		if err == nil {
			t.Fatalf("expected root access to non-root (uid=%d) db to be rejected", st.Uid)
		}
		if !strings.Contains(err.Error(), "docker exec -u") {
			t.Fatalf("expected actionable docker exec -u hint, got: %v", err)
		}
		// 非 root 用户运行不受影响
		if err := checkDataDirOwnerForUID(int(st.Uid), dir, dbPath); err != nil {
			t.Fatalf("expected non-root uid=%d to be allowed, got: %v", st.Uid, err)
		}
	} else {
		// 容器内以 root 运行测试时，将临时文件 chown 为 10001:10001 验证拒绝逻辑
		if err := os.Chown(dbPath, 10001, 10001); err != nil {
			t.Skipf("chown 10001 failed: %v", err)
		}
		err := checkDataDirOwnerForUID(0, dir, dbPath)
		if err == nil {
			t.Fatal("expected root access to uid=10001 db to be rejected")
		}
		if !strings.Contains(err.Error(), "docker exec -u 10001:10001") {
			t.Fatalf("expected docker exec -u 10001:10001 hint, got: %v", err)
		}
		if err := checkDataDirOwnerForUID(10001, dir, dbPath); err != nil {
			t.Fatalf("expected uid=10001 to be allowed, got: %v", err)
		}
	}
}

func TestEntrypointRejectsInvalidEnvVars(t *testing.T) {
	script := filepath.Join("..", "..", "deploy", "docker", "entrypoint.sh")
	if _, err := os.Stat(script); err != nil {
		t.Skipf("entrypoint.sh not found: %v", err)
	}
	badEnvs := []struct {
		name string
		env  []string
	}{
		{name: "port_non_numeric", env: []string{"ZPROXY_HTTP_PORT=8080;id"}},
		{name: "port_out_of_range", env: []string{"ZPROXY_HTTP_PORT=70000"}},
		{name: "base_path_quote_xss", env: []string{`ZPROXY_BASE_PATH=/zp"><script>`}},
		{name: "base_path_traversal", env: []string{"ZPROXY_BASE_PATH=/zp/../etc"}},
		{name: "base_path_semicolon", env: []string{"ZPROXY_BASE_PATH=/zp;return 200"}},
		{name: "max_upload_invalid", env: []string{"ZPROXY_MAX_UPLOAD=600m; worker_processes 1"}},
		{name: "upstream_invalid", env: []string{"ZPROXY_MASTER_UPSTREAM=127.0.0.1:8081; evil"}},
	}
	for _, tc := range badEnvs {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("sh", script)
			cmd.Env = append(os.Environ(), tc.env...)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected entrypoint.sh to reject %v, but it exited 0: %s", tc.env, string(out))
			}
		})
	}
}

// TestAuditR2_05_CLIRefusesOpenDuringActiveRestore 验证 R2-05：
// 当主控正在执行数据库恢复（持有跨进程 flock 恢复锁）时，应急 CLI（openStore / reset-admin）必须拒绝打开数据库。
func TestAuditR2_05_CLIRefusesOpenDuringActiveRestore(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("listen: 127.0.0.1:0\ndata_dir: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	lock, err := backup.TryAcquireRestoreLock(dir)
	if err != nil {
		t.Fatalf("TryAcquireRestoreLock: %v", err)
	}
	defer lock.Release()

	if _, _, err := openStore(context.Background(), cfgPath); !errors.Is(err, backup.ErrRestoreInProgress) {
		t.Fatalf("expected openStore to fail with ErrRestoreInProgress during active restore, got: %v", err)
	}
	if err := runResetAdmin(cfgPath); !errors.Is(err, backup.ErrRestoreInProgress) {
		t.Fatalf("expected runResetAdmin to fail with ErrRestoreInProgress during active restore, got: %v", err)
	}

	lock.Release()
	st, opLock, err := openStore(context.Background(), cfgPath)
	if err != nil {
		t.Fatalf("expected openStore to succeed after restore lock released, got: %v", err)
	}
	// N08：CLI 打开数据库期间持续持有共享操作锁，在线恢复申请排他锁必须被拒绝。
	if _, err := backup.TryAcquireRestoreLock(dir); !errors.Is(err, backup.ErrRestoreInProgress) {
		_ = st.Close()
		opLock.Release()
		t.Fatalf("expected TryAcquireRestoreLock to fail while CLI holds shared opLock, got: %v", err)
	}
	_ = st.Close()
	opLock.Release()

	// CLI 关闭库并释放共享操作锁后，在线恢复可正常获取排他锁。
	lock2, err := backup.TryAcquireRestoreLock(dir)
	if err != nil {
		t.Fatalf("expected TryAcquireRestoreLock to succeed after CLI closed and released opLock, got: %v", err)
	}
	lock2.Release()
}
