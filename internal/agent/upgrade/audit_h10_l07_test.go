package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestL07SelfTestExactVersionMatch(t *testing.T) {
	dir := t.TempDir()
	u := NewUpgrader(Config{DataDir: dir})

	writeStub := func(name, output string) string {
		p := filepath.Join(dir, name)
		script := "#!/bin/sh\nprintf '%s\\n' '" + output + "'\n"
		if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
			t.Fatalf("write stub %s: %v", name, err)
		}
		return p
	}

	// 旧代码用 strings.Contains，以下两例会误判通过，L07 修复后必须拒绝。
	prefixOverlap := writeStub("prefix.sh", "v1.2.30 (abc123, 2026-01-01T00:00:00Z)")
	if err := u.SelfTest(context.Background(), prefixOverlap, "v1.2.3"); err == nil {
		t.Fatalf("expected prefix-overlap version v1.2.30 to fail SelfTest for v1.2.3")
	}

	embeddedMsg := writeStub("embedded.sh", "fatal error: expected v1.2.3")
	if err := u.SelfTest(context.Background(), embeddedMsg, "v1.2.3"); err == nil {
		t.Fatalf("expected non-version output containing v1.2.3 to fail SelfTest")
	}

	// 合法固定格式精确匹配应通过。
	exact := writeStub("exact.sh", "v1.2.3 (abc123, 2026-01-01T00:00:00Z)")
	if err := u.SelfTest(context.Background(), exact, "v1.2.3"); err != nil {
		t.Fatalf("expected exact version to pass SelfTest, got: %v", err)
	}

	prefixed := writeStub("prefixed.sh", "zproxy-agent v1.2.3 (abc123)")
	if err := u.SelfTest(context.Background(), prefixed, "v1.2.3"); err != nil {
		t.Fatalf("expected zproxy-agent prefixed version to pass SelfTest, got: %v", err)
	}

	// B-03：v 前缀规范化后 1.2.3 与 v1.2.3 互相匹配，但 1.2.3-rc1 仍被拒绝。
	if err := u.SelfTest(context.Background(), exact, "1.2.3"); err != nil {
		t.Fatalf("expected v1.2.3 output to match 1.2.3 after v-prefix normalization, got: %v", err)
	}
	noV := writeStub("nov.sh", "1.2.3 (abc123)")
	if err := u.SelfTest(context.Background(), noV, "v1.2.3"); err != nil {
		t.Fatalf("expected 1.2.3 output to match v1.2.3 after v-prefix normalization, got: %v", err)
	}
	rc := writeStub("rc.sh", "v1.2.3-rc1 (abc123)")
	if err := u.SelfTest(context.Background(), rc, "1.2.3"); err == nil {
		t.Fatalf("expected v1.2.3-rc1 to fail SelfTest for 1.2.3")
	}
}

// writeReadyChildStub 创建一个在启动后立即向 ZPROXY_UPGRADE_PIPE_FD 写入 READY 并保持存活的测试脚本。
func writeReadyChildStub(t *testing.T, path string) {
	t.Helper()
	script := `#!/bin/sh
if [ -n "$ZPROXY_UPGRADE_PIPE_FD" ]; then
  eval "printf 'READY\n' >&$ZPROXY_UPGRADE_PIPE_FD"
fi
sleep 30
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write ready child stub: %v", err)
	}
}

func TestH10SwitchoverAbortsOnPrevBackupFailure(t *testing.T) {
	t.Setenv("ZPROXY_OPENRC", "")
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "zproxy-agent")
	if err := os.WriteFile(binPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 将 .prev 造成非空目录，使 rename(.prev.tmp -> .prev) 失败
	prevDir := binPath + ".prev"
	if err := os.MkdirAll(filepath.Join(prevDir, "blocker"), 0o755); err != nil {
		t.Fatal(err)
	}

	newBin := filepath.Join(dir, "zproxy-agent.new")
	writeReadyChildStub(t, newBin)

	var recovered atomic.Bool
	var switched atomic.Bool
	u := NewUpgrader(Config{
		DataDir:        dir,
		BinPath:        binPath,
		Args:           []string{},
		CurrentVersion: "v1.0.0",
		ReadyTimeout:   5 * time.Second,
		Hooks: Hooks{
			RecoverSwitchover: func(context.Context) { recovered.Store(true) },
		},
	})

	err := u.SwitchoverWithMeta(context.Background(), newBin, "v1.1.0", SwitchoverMeta{UpgradeID: 42}, func() { switched.Store(true) })
	if err == nil {
		t.Fatalf("expected SwitchoverWithID to fail when .prev backup fails")
	}
	if !strings.Contains(err.Error(), "backup") {
		t.Fatalf("expected backup error, got: %v", err)
	}
	if switched.Load() {
		t.Fatalf("onSwitched must not be called when .prev backup fails")
	}
	if !recovered.Load() {
		t.Fatalf("RecoverSwitchover must be called when .prev backup fails")
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != "old-binary" {
		t.Fatalf("formal binary must remain untouched, got %q", string(got))
	}
}

func TestH10SwitchoverAbortsOnBinaryReplaceFailure(t *testing.T) {
	t.Setenv("ZPROXY_OPENRC", "")
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "zproxy-agent")
	if err := os.WriteFile(binPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 启动子进程需要 newBin 可执行；为了在子进程 READY 后让替换 binPath 失败，
	// 让子进程写入 READY 后删除自身（使 atomicReplaceFile(newBin, binPath, true) 找不到源或失败）。
	newBin := filepath.Join(dir, "zproxy-agent.new")
	script := `#!/bin/sh
rm -f "$0"
if [ -n "$ZPROXY_UPGRADE_PIPE_FD" ]; then
  eval "printf 'READY\n' >&$ZPROXY_UPGRADE_PIPE_FD"
fi
sleep 30
`
	if err := os.WriteFile(newBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	var recovered atomic.Bool
	var switched atomic.Bool
	u := NewUpgrader(Config{
		DataDir:        dir,
		BinPath:        binPath,
		Args:           []string{},
		CurrentVersion: "v1.0.0",
		ReadyTimeout:   5 * time.Second,
		Hooks: Hooks{
			RecoverSwitchover: func(context.Context) { recovered.Store(true) },
		},
	})

	err := u.SwitchoverWithMeta(context.Background(), newBin, "v1.1.0", SwitchoverMeta{UpgradeID: 43}, func() { switched.Store(true) })
	if err == nil {
		t.Fatalf("expected SwitchoverWithID to fail when formal binary replace fails")
	}
	if !strings.Contains(err.Error(), "install binary") {
		t.Fatalf("expected install binary error, got: %v", err)
	}
	if switched.Load() {
		t.Fatalf("onSwitched must not be called when binary replace fails")
	}
	if !recovered.Load() {
		t.Fatalf("RecoverSwitchover must be called when binary replace fails")
	}
	// B-03：正式文件替换失败时，若升级前不存在 .prev，则必须清理本次新产生的 .prev
	if _, statErr := os.Stat(binPath + ".prev"); !os.IsNotExist(statErr) {
		t.Fatalf("expected newly created .prev to be cleaned up on binary replace failure, statErr=%v", statErr)
	}
}

func TestB03SwitchoverRestoresPriorPrevOnBinaryReplaceFailure(t *testing.T) {
	t.Setenv("ZPROXY_OPENRC", "")
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "zproxy-agent")
	prevPath := binPath + ".prev"
	if err := os.WriteFile(binPath, []byte("current-v1.0.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevPath, []byte("prior-v0.9.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	newBin := filepath.Join(dir, "zproxy-agent.new")
	script := `#!/bin/sh
rm -f "$0"
if [ -n "$ZPROXY_UPGRADE_PIPE_FD" ]; then
  eval "printf 'READY\n' >&$ZPROXY_UPGRADE_PIPE_FD"
fi
sleep 30
`
	if err := os.WriteFile(newBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	u := NewUpgrader(Config{
		DataDir:        dir,
		BinPath:        binPath,
		Args:           []string{},
		CurrentVersion: "v1.0.0",
		ReadyTimeout:   5 * time.Second,
	})
	if err := u.SwitchoverWithMeta(context.Background(), newBin, "v1.1.0", SwitchoverMeta{UpgradeID: 45}, nil); err == nil {
		t.Fatalf("expected SwitchoverWithID to fail when binary replace fails")
	}
	gotPrev, err := os.ReadFile(prevPath)
	if err != nil {
		t.Fatalf("expected prior .prev preserved, read err: %v", err)
	}
	if string(gotPrev) != "prior-v0.9.0" {
		t.Fatalf("expected prior .prev restored to prior-v0.9.0, got %q", string(gotPrev))
	}
}

func TestH10SwitchoverAbortsOnMarkUnconfirmedFailure(t *testing.T) {
	t.Setenv("ZPROXY_OPENRC", "")
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "zproxy-agent")
	if err := os.WriteFile(binPath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 将 state.json 占位为非空目录，使 WriteFileAtomicSync 写 state.json 失败
	stateDir := filepath.Join(dir, "upgrade", "state.json")
	if err := os.MkdirAll(filepath.Join(stateDir, "blocker"), 0o755); err != nil {
		t.Fatal(err)
	}

	newBin := filepath.Join(dir, "zproxy-agent.new")
	writeReadyChildStub(t, newBin)

	var recovered atomic.Bool
	var switched atomic.Bool
	u := NewUpgrader(Config{
		DataDir:        dir,
		BinPath:        binPath,
		Args:           []string{},
		CurrentVersion: "v1.0.0",
		ReadyTimeout:   5 * time.Second,
		Hooks: Hooks{
			RecoverSwitchover: func(context.Context) { recovered.Store(true) },
		},
	})

	err := u.SwitchoverWithMeta(context.Background(), newBin, "v1.1.0", SwitchoverMeta{UpgradeID: 44}, func() { switched.Store(true) })
	if err == nil {
		t.Fatalf("expected SwitchoverWithID to fail when MarkUnconfirmed fails")
	}
	if !strings.Contains(err.Error(), "unconfirmed") {
		t.Fatalf("expected unconfirmed state error, got: %v", err)
	}
	if switched.Load() {
		t.Fatalf("onSwitched must not be called when MarkUnconfirmed fails")
	}
	if !recovered.Load() {
		t.Fatalf("RecoverSwitchover must be called when MarkUnconfirmed fails")
	}
	// 正式文件必须已从 .prev 恢复回旧版本
	got, _ := os.ReadFile(binPath)
	if string(got) != "old-binary" {
		t.Fatalf("expected formal binary restored to old-binary after MarkUnconfirmed failure, got %q", string(got))
	}
}

func TestH10OpenRCSwitchoverAbortsOnPrevAndStateFailures(t *testing.T) {
	t.Setenv("ZPROXY_OPENRC", "1")
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "zproxy-agent")
	if err := os.WriteFile(binPath, []byte("old-openrc"), 0o755); err != nil {
		t.Fatal(err)
	}
	newBin := filepath.Join(dir, "zproxy-agent.new")
	if err := os.WriteFile(newBin, []byte("new-openrc"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. .prev 备份失败必须中止
	prevDir := binPath + ".prev"
	if err := os.MkdirAll(filepath.Join(prevDir, "blocker"), 0o755); err != nil {
		t.Fatal(err)
	}
	u := NewUpgrader(Config{DataDir: dir, BinPath: binPath, CurrentVersion: "v1.0.0"})
	if err := u.SwitchoverWithMeta(context.Background(), newBin, "v1.1.0", SwitchoverMeta{UpgradeID: 50}, nil); err == nil {
		t.Fatalf("openrc: expected failure when .prev backup fails")
	}
	_ = os.RemoveAll(prevDir)

	// 2. MarkUnconfirmed 失败必须中止并恢复旧二进制
	stateDir := filepath.Join(dir, "upgrade", "state.json")
	if err := os.MkdirAll(filepath.Join(stateDir, "blocker"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := u.SwitchoverWithMeta(context.Background(), newBin, "v1.1.0", SwitchoverMeta{UpgradeID: 51}, nil); err == nil {
		t.Fatalf("openrc: expected failure when MarkUnconfirmed fails")
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != "old-openrc" {
		t.Fatalf("openrc: expected formal binary restored to old-openrc, got %q", string(got))
	}
}
