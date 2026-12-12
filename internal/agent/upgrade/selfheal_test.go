package upgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestResolveBinPathUsesEnvAndSkipsUpgradeTempDir(t *testing.T) {
	dataDir := t.TempDir()
	canonical := filepath.Join(t.TempDir(), "zproxy-agent")
	if err := os.WriteFile(canonical, []byte("canonical-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	tempExe := filepath.Join(dataDir, "upgrade", "zproxy-agent.new")

	origRead := readSelfExeFn
	t.Cleanup(func() { readSelfExeFn = origRead })
	readSelfExeFn = func() (string, error) { return tempExe, nil }

	t.Setenv(EnvUpgradeBinPath, canonical)
	got := ResolveBinPath("", dataDir)
	if got != canonical {
		t.Fatalf("ResolveBinPath with env = %q, want %q", got, canonical)
	}

	// 若环境变量误传了临时路径，应拒绝并回退
	t.Setenv(EnvUpgradeBinPath, tempExe)
	got2 := ResolveBinPath(canonical, dataDir)
	if got2 != canonical {
		t.Fatalf("ResolveBinPath explicit = %q, want %q", got2, canonical)
	}
}

func TestSelfHealBinaryReplacesStaleDiskBinaryAfterConfirm(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	upDir := filepath.Join(dataDir, "upgrade")
	if err := os.MkdirAll(upDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 模拟运行中的新版二进制位于 <data_dir>/upgrade/zproxy-agent.new
	runningNew := filepath.Join(upDir, "zproxy-agent.new")
	if err := os.WriteFile(runningNew, []byte("new-binary-0.0.16"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 模拟磁盘正式路径仍为旧版 0.0.15
	canonical := filepath.Join(tmp, "usr-local-bin-zproxy-agent")
	if err := os.WriteFile(canonical, []byte("old-binary-0.0.15"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 模拟 systemd unit 指向 canonical
	unitPath := filepath.Join(tmp, "zproxy-agent.service")
	unitContent := "[Service]\nExecStart=" + canonical + " -c /etc/zproxy-agent/config.yaml\n"
	if err := os.WriteFile(unitPath, []byte(unitContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 先写入 unconfirmed 状态（模拟旧版父进程写的错误 BinPath）
	if err := MarkUnconfirmed(dataDir, State{
		TargetVersion: "0.0.16",
		PrevVersion:   "0.0.15",
		BinPath:       runningNew,
		PrevBinPath:   runningNew + ".prev",
	}); err != nil {
		t.Fatal(err)
	}

	origRead := readSelfExeFn
	origContent := selfExeContentPathFn
	origSM := hasServiceManagerFn
	t.Cleanup(func() {
		readSelfExeFn = origRead
		selfExeContentPathFn = origContent
		hasServiceManagerFn = origSM
	})
	readSelfExeFn = func() (string, error) { return runningNew + " (deleted)", nil }
	selfExeContentPathFn = func() string { return runningNew }
	hasServiceManagerFn = func() bool { return true }

	opts := SelfHealOptions{
		DataDir:          dataDir,
		CurrentVersion:   "0.0.16",
		SystemdUnitPaths: []string{unitPath},
		DefaultBinPath:   filepath.Join(tmp, "fallback"),
		ProbeVersion:     func(context.Context, string) (string, error) { return "0.0.15", nil },
	}

	// 1. 未确认窗口内绝不能自愈
	healed, err := SelfHealBinary(context.Background(), opts)
	if err != nil || healed {
		t.Fatalf("expected no self-heal while unconfirmed, got healed=%v err=%v", healed, err)
	}

	// 2. 确认稳定后执行自愈
	if _, ok, err := ConfirmWithIdentity(dataDir, ConfirmIdentity{
		IsUpgradeChild: true,
		Version:        "0.0.16",
		ProcessStartAt: time.Now(),
		Now:            time.Now().Add(10 * time.Minute),
		Window:         5 * time.Minute,
	}); err != nil || !ok {
		t.Fatalf("ConfirmWithIdentity: ok=%v err=%v", ok, err)
	}
	healed, err = SelfHealBinary(context.Background(), opts)
	if err != nil || !healed {
		t.Fatalf("expected self-heal after confirm, got healed=%v err=%v", healed, err)
	}

	gotDisk, _ := os.ReadFile(canonical)
	if string(gotDisk) != "new-binary-0.0.16" {
		t.Fatalf("canonical binary content = %q, want new-binary-0.0.16", string(gotDisk))
	}
	gotPrev, _ := os.ReadFile(canonical + ".prev")
	if string(gotPrev) != "old-binary-0.0.15" {
		t.Fatalf("prev backup content = %q, want old-binary-0.0.15", string(gotPrev))
	}
	st, ok, err := LoadState(dataDir)
	if err != nil || !ok {
		t.Fatalf("load state: ok=%v err=%v", ok, err)
	}
	if st.BinPath != canonical || st.PrevBinPath != canonical+".prev" {
		t.Fatalf("state paths not synced: %+v", st)
	}

	// 3. 再次调用应为幂等（哈希一致不再替换）
	healed, err = SelfHealBinary(context.Background(), opts)
	if err != nil || healed {
		t.Fatalf("expected idempotent no-op, got healed=%v err=%v", healed, err)
	}
}

func TestSelfHealBinaryGuards(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	upDir := filepath.Join(dataDir, "upgrade")
	if err := os.MkdirAll(upDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runningNew := filepath.Join(upDir, "zproxy-agent.new")
	canonical := filepath.Join(tmp, "zproxy-agent")
	_ = os.WriteFile(runningNew, []byte("bin-0.0.16"), 0o755)
	_ = os.WriteFile(canonical, []byte("bin-0.0.17"), 0o755)

	origRead := readSelfExeFn
	origContent := selfExeContentPathFn
	origSM := hasServiceManagerFn
	t.Cleanup(func() {
		readSelfExeFn = origRead
		selfExeContentPathFn = origContent
		hasServiceManagerFn = origSM
	})
	readSelfExeFn = func() (string, error) { return runningNew, nil }
	selfExeContentPathFn = func() string { return runningNew }

	// 容器部署（无 systemd/OpenRC）不做自愈
	hasServiceManagerFn = func() bool { return false }
	healed, err := SelfHealBinary(context.Background(), SelfHealOptions{
		DataDir:        dataDir,
		CurrentVersion: "0.0.16",
		DefaultBinPath: canonical,
		ProbeVersion:   func(context.Context, string) (string, error) { return "0.0.15", nil },
	})
	if err != nil || healed {
		t.Fatalf("container without service manager should not self-heal: healed=%v err=%v", healed, err)
	}

	// 磁盘版本更新时不覆盖
	hasServiceManagerFn = func() bool { return true }
	healed, err = SelfHealBinary(context.Background(), SelfHealOptions{
		DataDir:        dataDir,
		CurrentVersion: "0.0.16",
		DefaultBinPath: canonical,
		ProbeVersion:   func(context.Context, string) (string, error) { return "0.0.17", nil },
	})
	if err != nil || healed {
		t.Fatalf("must not overwrite newer version on disk: healed=%v err=%v", healed, err)
	}
	got, _ := os.ReadFile(canonical)
	if string(got) != "bin-0.0.17" {
		t.Fatalf("newer disk binary was overwritten: %q", string(got))
	}

	// R-09：版本探测失败/超时时不覆盖
	healed, err = SelfHealBinary(context.Background(), SelfHealOptions{
		DataDir:        dataDir,
		CurrentVersion: "0.0.16",
		DefaultBinPath: canonical,
		ProbeVersion:   func(context.Context, string) (string, error) { return "", errors.New("probe timeout") },
	})
	if err != nil || healed {
		t.Fatalf("must not overwrite when probe fails: healed=%v err=%v", healed, err)
	}
	got, _ = os.ReadFile(canonical)
	if string(got) != "bin-0.0.17" {
		t.Fatalf("disk binary overwritten despite probe failure: %q", string(got))
	}

	// R-07：Upgrader 正在升级（持锁）时跳过自愈
	up := NewUpgrader(Config{DataDir: dataDir, BinPath: canonical})
	up.opMu.Lock()
	healed, err = SelfHealBinary(context.Background(), SelfHealOptions{
		DataDir:        dataDir,
		CurrentVersion: "0.0.16",
		Upgrader:       up,
		DefaultBinPath: canonical,
		ProbeVersion:   func(context.Context, string) (string, error) { return "0.0.15", nil },
	})
	up.opMu.Unlock()
	if err != nil || healed {
		t.Fatalf("must skip self-heal while upgrade lock is held: healed=%v err=%v", healed, err)
	}
}

// TestSelfHealBinarySymlinkAndContainerCheck 覆盖 R-08（符号链接解析后替换真实目标）与 R-10（PID1 非 systemd 判定）。
func TestSelfHealBinarySymlinkAndContainerCheck(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	upDir := filepath.Join(dataDir, "upgrade")
	if err := os.MkdirAll(upDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runningNew := filepath.Join(upDir, "zproxy-agent.new")
	realTarget := filepath.Join(tmp, "zproxy-agent-real")
	linkPath := filepath.Join(tmp, "zproxy-agent")
	_ = os.WriteFile(runningNew, []byte("new-0.0.16"), 0o755)
	_ = os.WriteFile(realTarget, []byte("old-0.0.15"), 0o755)
	if err := os.Symlink(realTarget, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	origRead := readSelfExeFn
	origContent := selfExeContentPathFn
	origSM := hasServiceManagerFn
	t.Cleanup(func() {
		readSelfExeFn = origRead
		selfExeContentPathFn = origContent
		hasServiceManagerFn = origSM
	})
	readSelfExeFn = func() (string, error) { return runningNew, nil }
	selfExeContentPathFn = func() string { return runningNew }
	hasServiceManagerFn = func() bool { return true }

	healed, err := SelfHealBinary(context.Background(), SelfHealOptions{
		DataDir:        dataDir,
		CurrentVersion: "0.0.16",
		DefaultBinPath: linkPath,
		ProbeVersion:   func(context.Context, string) (string, error) { return "0.0.15", nil },
	})
	if err != nil || !healed {
		t.Fatalf("expected symlink self-heal to succeed, got healed=%v err=%v", healed, err)
	}

	// 符号链接本身必须保留，被替换的是真实目标文件
	fi, err := os.Lstat(linkPath)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected %s to remain a symlink (R-08), lstat err=%v mode=%v", linkPath, err, fi.Mode())
	}
	gotReal, _ := os.ReadFile(realTarget)
	if string(gotReal) != "new-0.0.16" {
		t.Fatalf("real target content = %q, want new-0.0.16", string(gotReal))
	}

	// R-10：存在 /run/systemd/system 目录但 /proc/1/comm 不是 systemd 时，应判定为无服务管理器
	origSysDir := systemdRunDir
	origComm := proc1CommPath
	t.Cleanup(func() {
		systemdRunDir = origSysDir
		proc1CommPath = origComm
	})
	t.Setenv("NOTIFY_SOCKET", "")
	t.Setenv("ZPROXY_OPENRC", "")
	fakeRunDir := filepath.Join(tmp, "systemd-dir")
	_ = os.MkdirAll(fakeRunDir, 0o755)
	fakeComm := filepath.Join(tmp, "comm")
	_ = os.WriteFile(fakeComm, []byte("docker-init\n"), 0o644)
	systemdRunDir = fakeRunDir
	proc1CommPath = fakeComm
	if defaultHasServiceManager() {
		t.Fatalf("expected false when PID 1 comm is not systemd (R-10)")
	}
	_ = os.WriteFile(fakeComm, []byte("systemd\n"), 0o644)
	if !defaultHasServiceManager() {
		t.Fatalf("expected true when /run/systemd/system exists and PID 1 comm is systemd")
	}
}
