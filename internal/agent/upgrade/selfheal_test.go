package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"testing"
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
		ProbeVersion:     func(context.Context, string) string { return "0.0.15" },
	}

	// 1. 未确认窗口内绝不能自愈
	healed, err := SelfHealBinary(context.Background(), opts)
	if err != nil || healed {
		t.Fatalf("expected no self-heal while unconfirmed, got healed=%v err=%v", healed, err)
	}

	// 2. 确认稳定后执行自愈
	if err := Confirm(dataDir); err != nil {
		t.Fatal(err)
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
		ProbeVersion:   func(context.Context, string) string { return "0.0.15" },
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
		ProbeVersion:   func(context.Context, string) string { return "0.0.17" },
	})
	if err != nil || healed {
		t.Fatalf("must not overwrite newer version on disk: healed=%v err=%v", healed, err)
	}
	got, _ := os.ReadFile(canonical)
	if string(got) != "bin-0.0.17" {
		t.Fatalf("newer disk binary was overwritten: %q", string(got))
	}
}
