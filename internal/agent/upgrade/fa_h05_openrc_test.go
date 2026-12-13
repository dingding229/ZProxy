package upgrade

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestFAH05_OpenRCFlushTrafficFailureReturnsPostSwitchoverError 验证 FA-H-05 / FA-J-01（OpenRC 路径）：
// runInstallTransaction 与 StopAccepting 已不可逆提交后，FlushTraffic 失败必须返回 *PostSwitchoverError（Mode="openrc"），
// 且不得调用 RecoverSwitchover，交由上层记 Error 日志后继续退出让 supervise-daemon 拉起新版。
func TestFAH05_OpenRCFlushTrafficFailureReturnsPostSwitchoverError(t *testing.T) {
	t.Setenv("ZPROXY_OPENRC", "1")

	dir := t.TempDir()
	binPath := filepath.Join(dir, "zproxy-agent")
	newBinPath := filepath.Join(dir, "zproxy-agent.new")
	if err := os.WriteFile(binPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatalf("write old bin: %v", err)
	}
	if err := os.WriteFile(newBinPath, []byte("new-binary"), 0o755); err != nil {
		t.Fatalf("write new bin: %v", err)
	}

	var prepared, stopped, recovered bool
	u := NewUpgrader(Config{
		DataDir:        dir,
		BinPath:        binPath,
		CurrentVersion: "0.0.19",
		DrainTimeout:   2 * time.Second,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Hooks: Hooks{
			PrepareSwitchover: func() { prepared = true },
			StopAccepting:     func() { stopped = true },
			ActiveConns:       func() int { return 0 },
			FlushTraffic:      func() error { return errors.New("disk full during drain handoff") },
			RecoverSwitchover: func(context.Context) { recovered = true },
		},
	})

	err := u.SwitchoverWithMeta(context.Background(), newBinPath, "0.0.20", SwitchoverMeta{UpgradeID: 42}, func() {})
	var postErr *PostSwitchoverError
	if !errors.As(err, &postErr) {
		t.Fatalf("FA-H-05/FA-J-01(openrc): expected *PostSwitchoverError, got %T (%v)", err, err)
	}
	if postErr.Mode != "openrc" {
		t.Fatalf("expected Mode=openrc, got %q", postErr.Mode)
	}
	if !prepared || !stopped {
		t.Fatalf("expected PrepareSwitchover and StopAccepting called in OpenRC path, prepared=%v stopped=%v", prepared, stopped)
	}
	if recovered {
		t.Fatalf("FA-H-05/FA-J-01(openrc): must NOT call RecoverSwitchover after irreversible install+StopAccepting")
	}
}

// TestFAH05_SystemdFlushTrafficFailureReturnsPostSwitchoverError 验证 FA-H-05 / FA-J-01（systemd 路径）：
// 新子进程已 READY、runInstallTransaction 与 StopAccepting 已执行后，FlushTraffic 失败必须返回 *PostSwitchoverError（Mode="systemd"），
// 且不得调用 RecoverSwitchover。
func TestFAH05_SystemdFlushTrafficFailureReturnsPostSwitchoverError(t *testing.T) {
	t.Setenv("ZPROXY_OPENRC", "0")

	dir := t.TempDir()
	binPath := filepath.Join(dir, "zproxy-agent")
	newBinPath := filepath.Join(dir, "zproxy-agent.new")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write old bin: %v", err)
	}
	// 模拟新子进程向 ZPROXY_UPGRADE_PIPE_FD（fd=3）写入 READY 后短暂存活
	newScript := "#!/bin/sh\nprintf 'READY\\n' >&3\nsleep 1\nexit 0\n"
	if err := os.WriteFile(newBinPath, []byte(newScript), 0o755); err != nil {
		t.Fatalf("write new bin: %v", err)
	}

	var prepared, stopped, recovered, switched bool
	u := NewUpgrader(Config{
		DataDir:        dir,
		BinPath:        binPath,
		CurrentVersion: "0.0.19",
		DrainTimeout:   2 * time.Second,
		ReadyTimeout:   5 * time.Second,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Hooks: Hooks{
			PrepareSwitchover: func() { prepared = true },
			StopAccepting:     func() { stopped = true },
			ActiveConns:       func() int { return 0 },
			FlushTraffic:      func() error { return errors.New("disk full after systemd switchover") },
			RecoverSwitchover: func(context.Context) { recovered = true },
		},
	})

	err := u.SwitchoverWithMeta(context.Background(), newBinPath, "0.0.20", SwitchoverMeta{UpgradeID: 99}, func() { switched = true })
	var postErr *PostSwitchoverError
	if !errors.As(err, &postErr) {
		t.Fatalf("FA-H-05/FA-J-01(systemd): expected *PostSwitchoverError, got %T (%v)", err, err)
	}
	if postErr.Mode != "systemd" {
		t.Fatalf("expected Mode=systemd, got %q", postErr.Mode)
	}
	if !prepared || !switched || !stopped {
		t.Fatalf("expected prepared/switched/stopped all true, got %v/%v/%v", prepared, switched, stopped)
	}
	if recovered {
		t.Fatalf("FA-H-05/FA-J-01(systemd): must NOT call RecoverSwitchover after child READY + install")
	}
}
