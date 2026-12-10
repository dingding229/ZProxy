package snell

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func allowCurrentUIDAsRootOwner(t *testing.T) {
	t.Helper()
	orig := checkRootOwnerFn
	wantUID := uint32(os.Geteuid())
	checkRootOwnerFn = func(fi os.FileInfo) error {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("cannot determine directory owner")
		}
		if st.Uid != wantUID {
			return fmt.Errorf("owner uid %d is not expected uid %d", st.Uid, wantUID)
		}
		return nil
	}
	t.Cleanup(func() { checkRootOwnerFn = orig })
}

func makeTraversableRoot(t *testing.T) string {
	t.Helper()
	// 在 os.TempDir() 下创建 0755 根，避免 t.TempDir() 默认 0700 干扰权限测试
	root, err := os.MkdirTemp("", "zproxy-sna1-test-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatalf("chmod root: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}

func TestPrepareAuditBinaryCopiesWhenNotExecutable(t *testing.T) {
	allowCurrentUIDAsRootOwner(t)
	root := makeTraversableRoot(t)
	restrictedDir := filepath.Join(root, "restricted")
	if err := os.MkdirAll(restrictedDir, 0o700); err != nil {
		t.Fatalf("mkdir restricted: %v", err)
	}
	srcV6 := filepath.Join(restrictedDir, "snell-v6")
	if err := os.WriteFile(srcV6, []byte("#!/bin/sh\necho v6-v1\n"), 0o700); err != nil {
		t.Fatalf("write srcV6: %v", err)
	}
	auditRoot := filepath.Join(root, "snell-audit")

	dst1, copied, err := prepareAuditBinary(srcV6, 6, auditRoot)
	if err != nil {
		t.Fatalf("prepareAuditBinary failed: %v", err)
	}
	if !copied {
		t.Fatalf("expected copied=true for 0700 binary in 0700 dir")
	}
	if !strings.HasPrefix(dst1, auditRoot+string(os.PathSeparator)) {
		t.Fatalf("expected dst under %s, got %s", auditRoot, dst1)
	}
	if filepath.Base(dst1) != "snell-v6" {
		t.Fatalf("expected basename snell-v6, got %s", dst1)
	}
	if !canAuditUIDExec(dst1) {
		t.Fatalf("copied binary %s should be executable by audit UID", dst1)
	}

	// 严禁修改用户原始目录和原始文件的权限
	dirFi, _ := os.Stat(restrictedDir)
	if dirFi.Mode().Perm() != 0o700 {
		t.Fatalf("restrictedDir mode was modified: got %o, want 0700", dirFi.Mode().Perm())
	}
	srcFi, _ := os.Stat(srcV6)
	if srcFi.Mode().Perm() != 0o700 {
		t.Fatalf("srcV6 mode was modified: got %o, want 0700", srcFi.Mode().Perm())
	}

	// 同时复制一个 snell-v5，确认更新 snell-v6 时不会误删 snell-v5，但会清理旧 sha 的 snell-v6
	srcV5 := filepath.Join(restrictedDir, "snell-v5")
	if err := os.WriteFile(srcV5, []byte("#!/bin/sh\necho v5-v1\n"), 0o700); err != nil {
		t.Fatalf("write srcV5: %v", err)
	}
	dstV5, _, err := prepareAuditBinary(srcV5, 5, auditRoot)
	if err != nil {
		t.Fatalf("prepareAuditBinary v5 failed: %v", err)
	}

	// 更新 srcV6 内容 -> 生成新 sha 副本并清理旧 sha 的 snell-v6 目录
	if err := os.WriteFile(srcV6, []byte("#!/bin/sh\necho v6-v2\n"), 0o700); err != nil {
		t.Fatalf("rewrite srcV6: %v", err)
	}
	dst2, copied2, err := prepareAuditBinary(srcV6, 6, auditRoot)
	if err != nil || !copied2 || dst2 == dst1 {
		t.Fatalf("expected new sha copy: dst2=%s dst1=%s copied=%v err=%v", dst2, dst1, copied2, err)
	}
	if _, err := os.Stat(dst1); !os.IsNotExist(err) {
		t.Fatalf("expected old v6 copy %s to be cleaned up", dst1)
	}
	if _, err := os.Stat(dstV5); err != nil {
		t.Fatalf("expected v5 copy %s to remain intact: %v", dstV5, err)
	}
}

func TestPrepareAuditBinaryUsesOriginalWhenExecutable(t *testing.T) {
	allowCurrentUIDAsRootOwner(t)
	root := makeTraversableRoot(t)
	pubDir := filepath.Join(root, "public")
	if err := os.MkdirAll(pubDir, 0o755); err != nil {
		t.Fatalf("mkdir public: %v", err)
	}
	src := filepath.Join(pubDir, "snell-v6")
	if err := os.WriteFile(src, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatalf("write src: %v", err)
	}
	auditRoot := filepath.Join(root, "snell-audit")

	dst, copied, err := prepareAuditBinary(src, 6, auditRoot)
	if err != nil {
		t.Fatalf("prepareAuditBinary failed: %v", err)
	}
	if copied || dst != src {
		t.Fatalf("expected original path without copy, got dst=%s copied=%v", dst, copied)
	}
	if _, err := os.Stat(auditRoot); !os.IsNotExist(err) {
		t.Fatalf("expected auditRoot not to be created when original is executable")
	}
}

func TestDeriveAuditWorkDirWithRestrictedDataDir(t *testing.T) {
	root := makeTraversableRoot(t)
	dataDir := filepath.Join(root, "zproxy-agent")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir dataDir: %v", err)
	}
	workDir := DeriveAuditWorkDir(dataDir)
	want := filepath.Join(root, "zproxy-agent-audit")
	if workDir != want {
		t.Fatalf("DeriveAuditWorkDir(%q) = %q, want %q", dataDir, workDir, want)
	}
	if !ancestorsTraversable(workDir) {
		t.Fatalf("expected ancestors of %q to be traversable", workDir)
	}
}

func TestSuperviseAuditFallbackOnPermErrAndRapidExit(t *testing.T) {
	allowCurrentUIDAsRootOwner(t)
	t.Run("EACCES immediate fallback", func(t *testing.T) {
		root := makeTraversableRoot(t)
		dataDir := filepath.Join(root, "data")
		_ = os.MkdirAll(dataDir, 0o700)

		m := NewManager(dataDir, BinPaths{}, nil, nil, nil)
		m.baseBackoff = 15 * time.Millisecond
		m.maxBackoff = 30 * time.Millisecond
		m.healthyClearTime = 30 * time.Millisecond

		var warnEvents atomic.Int32
		m.SetOnRuntimeWarnChange(func() { warnEvents.Add(1) })

		var auditAttempts, nonAuditAttempts atomic.Int32
		m.startCmdFn = func(cmd *exec.Cmd) error {
			if cmd.SysProcAttr != nil && cmd.SysProcAttr.Credential != nil {
				auditAttempts.Add(1)
				return syscall.EACCES
			}
			nonAuditAttempts.Add(1)
			return nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		plainPath := filepath.Join(dataDir, "snell", "sn-1", "user-1.conf")
		auditPath := filepath.Join(root, "data-audit", "sn-1", "u-1", "user-1.conf")
		up := &userProc{
			spec: desiredProc{
				key:             procKey{tag: "sn-1", userID: 1},
				port:            35001,
				binPath:         "/bin/true",
				configText:      "[snell-server]\nlisten = 0.0.0.0:35001\ndns = 127.18.0.1\n",
				configPath:      auditPath,
				auditEnabled:    true,
				auditUID:        3000000001,
				auditGID:        3000000001,
				plainConfigText: "[snell-server]\nlisten = 0.0.0.0:35001\n",
				plainConfigPath: plainPath,
			},
			cancel: cancel,
			done:   make(chan struct{}),
		}
		go m.supervise(ctx, up)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if nonAuditAttempts.Load() >= 1 && len(m.RuntimeWarnings()) > 0 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
		<-up.done

		if auditAttempts.Load() != 1 || nonAuditAttempts.Load() < 1 {
			t.Fatalf("expected 1 audit attempt + >=1 non-audit attempt, got audit=%d nonAudit=%d", auditAttempts.Load(), nonAuditAttempts.Load())
		}
		warns := m.RuntimeWarnings()
		if len(warns) != 1 || !strings.HasPrefix(warns[0].Error, "warning:") || !strings.Contains(warns[0].Error, "non-audit") {
			t.Fatalf("unexpected fallback warnings: %+v", warns)
		}
		if warnEvents.Load() < 1 {
			t.Fatalf("expected onRuntimeWarnChange to be called")
		}
		// 降级配置文件应已写入且不含审计 dns 行
		b, err := os.ReadFile(plainPath)
		if err != nil {
			t.Fatalf("expected plain config written at %s: %v", plainPath, err)
		}
		if strings.Contains(string(b), "dns =") {
			t.Fatalf("plain fallback config should not contain dns line: %s", string(b))
		}
	})

	t.Run("rapid exit fallback after 2 exits", func(t *testing.T) {
		root := makeTraversableRoot(t)
		dataDir := filepath.Join(root, "data")
		_ = os.MkdirAll(dataDir, 0o700)

		// 脚本：若配置文件包含 dns = 则立刻 exit 1（模拟审计模式配置不可读/快速退出），否则 sleep（非审计模式正常运行）
		script := filepath.Join(root, "mock-snell.sh")
		scriptBody := "#!/bin/sh\nif grep -q 'dns =' \"$2\" 2>/dev/null; then exit 1; fi\nsleep 10\n"
		if err := os.WriteFile(script, []byte(scriptBody), 0o755); err != nil {
			t.Fatalf("write script: %v", err)
		}

		m := NewManager(dataDir, BinPaths{}, nil, nil, nil)
		m.baseBackoff = 20 * time.Millisecond
		m.maxBackoff = 40 * time.Millisecond
		m.auditFastExitWin = 2 * time.Second
		m.healthyClearTime = 40 * time.Millisecond

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		plainPath := filepath.Join(dataDir, "snell", "sn-fast", "user-2.conf")
		auditPath := filepath.Join(root, "data-audit", "sn-fast", "u-2", "user-2.conf")
		_ = os.MkdirAll(filepath.Dir(auditPath), 0o755)
		_ = os.WriteFile(auditPath, []byte("[snell-server]\ndns = 127.18.0.2\n"), 0o644)

		// 非 root 单测下用 startCmdFn 去掉 Credential 但保留真实脚本执行，专门验证“快速退出 >=2 次降级”路径
		m.startCmdFn = func(cmd *exec.Cmd) error {
			if cmd.SysProcAttr != nil {
				cmd.SysProcAttr.Credential = nil
				cmd.SysProcAttr.AmbientCaps = nil
			}
			return cmd.Start()
		}

		up := &userProc{
			spec: desiredProc{
				key:             procKey{tag: "sn-fast", userID: 2},
				port:            35002,
				binPath:         script,
				configText:      "[snell-server]\ndns = 127.18.0.2\n",
				configPath:      auditPath,
				auditEnabled:    true,
				auditUID:        3000000002,
				auditGID:        3000000002,
				plainConfigText: "[snell-server]\nlisten = 0.0.0.0:35002\n",
				plainConfigPath: plainPath,
			},
			cancel: cancel,
			done:   make(chan struct{}),
		}
		go m.supervise(ctx, up)

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			warns := m.RuntimeWarnings()
			if len(warns) > 0 && up.PID() > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		warns := m.RuntimeWarnings()
		pid := up.PID()
		cancel()
		<-up.done

		if pid == 0 {
			t.Fatalf("expected fallback non-audit process to stay running")
		}
		if len(warns) != 1 || !strings.Contains(warns[0].Error, "exited quickly") {
			t.Fatalf("expected rapid-exit fallback warning, got %+v", warns)
		}
	})
}

func TestSuperviseRuntimeWarnSetAndCleared(t *testing.T) {
	root := makeTraversableRoot(t)
	dataDir := filepath.Join(root, "data")
	_ = os.MkdirAll(dataDir, 0o700)

	m := NewManager(dataDir, BinPaths{}, nil, nil, nil)
	m.baseBackoff = 15 * time.Millisecond
	m.maxBackoff = 20 * time.Millisecond
	m.healthyClearTime = 40 * time.Millisecond

	var attempts atomic.Int32
	m.startCmdFn = func(cmd *exec.Cmd) error {
		n := attempts.Add(1)
		if n <= 3 {
			return syscall.ENOENT
		}
		return nil // 第 4 次启动成功并存活
	}

	var sawWarn atomic.Bool
	m.SetOnRuntimeWarnChange(func() {
		if len(m.RuntimeWarnings()) > 0 {
			sawWarn.Store(true)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfgPath := filepath.Join(dataDir, "snell", "sn-err", "user-3.conf")
	_ = os.MkdirAll(filepath.Dir(cfgPath), 0o700)
	up := &userProc{
		spec: desiredProc{
			key:        procKey{tag: "sn-err", userID: 3},
			port:       35003,
			binPath:    "/nonexistent",
			configPath: cfgPath,
		},
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go m.supervise(ctx, up)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sawWarn.Load() && attempts.Load() >= 4 && len(m.RuntimeWarnings()) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-up.done

	if !sawWarn.Load() {
		t.Fatalf("expected runtime warning after 3 consecutive failures")
	}
	if warns := m.RuntimeWarnings(); len(warns) != 0 {
		t.Fatalf("expected runtime warning to clear after healthy recovery, got %+v", warns)
	}
}

func TestCleanupAlternateUserProcsStopsLegacyRootSnell(t *testing.T) {
	root := makeTraversableRoot(t)
	dataDir := filepath.Join(root, "zproxy-agent")
	auditWorkDir := filepath.Join(root, "zproxy-agent-audit")
	_ = os.MkdirAll(filepath.Join(dataDir, "snell", "sn-tag"), 0o700)

	// 启动一个模拟旧 root snell 进程，使用非审计路径 user-1.conf，并写入 .pid 记录
	// 注意加 trap + 循环，避免 dash 对末尾单条 sleep 30 做 tail-exec 覆盖 /proc/<pid>/cmdline。
	bin := filepath.Join(root, "mock-snell-legacy.sh")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"), 0o755); err != nil {
		t.Fatalf("write mock bin: %v", err)
	}
	oldCfg := filepath.Join(dataDir, "snell", "sn-tag", "user-1.conf")
	if err := os.WriteFile(oldCfg, []byte("[snell-server]\nlisten = 0.0.0.0:35009\n"), 0o600); err != nil {
		t.Fatalf("write oldCfg: %v", err)
	}
	cmd := exec.Command(bin, "-c", oldCfg)
	setProcGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start legacy proc: %v", err)
	}
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = signalProcGroup(cmd.Process.Pid, syscall.SIGKILL)
		}
	})

	if err := writePIDRecord(oldCfg, pidRecord{
		PID:        cmd.Process.Pid,
		BinPath:    bin,
		ConfigPath: oldCfg,
		Hash:       "old-hash",
		Port:       35009,
	}); err != nil {
		t.Fatalf("writePIDRecord: %v", err)
	}

	// 现在切换到新的审计配置路径（auditWorkDir/sn-tag/u-1/user-1.conf），调用 cleanupAlternateUserProcs
	m := NewManager(dataDir, BinPaths{V6: bin}, nil, nil, nil)
	m.SetAuditWorkDir(auditWorkDir)
	dp := desiredProc{
		key:        procKey{tag: "sn-tag", userID: 1},
		port:       35009,
		binPath:    bin,
		configPath: filepath.Join(auditWorkDir, "sn-tag", "u-1", "user-1.conf"),
	}
	m.cleanupAlternateUserProcs(dp, auditWorkDir)

	// 旧进程应被优雅终止，旧 .pid 与旧 .conf 应被清理
	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("expected legacy snell process (pid=%d) to be stopped", cmd.Process.Pid)
	}
	if _, ok := readPIDRecord(oldCfg); ok {
		t.Fatalf("expected old pid record to be removed")
	}
	if _, err := os.Stat(oldCfg); !os.IsNotExist(err) {
		t.Fatalf("expected old config %s to be removed", oldCfg)
	}
}

func TestEnsureSafeRootDirRejectsUnsafeAndApplyFallsBack(t *testing.T) {
	allowCurrentUIDAsRootOwner(t)
	root := makeTraversableRoot(t)

	// 1. 符号链接根目录 -> 拒绝
	realTarget := filepath.Join(root, "real-target")
	_ = os.MkdirAll(realTarget, 0o755)
	symlinkRoot := filepath.Join(root, "symlink-audit")
	if err := os.Symlink(realTarget, symlinkRoot); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := ensureSafeRootDir(symlinkRoot, 0o755); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got %v", err)
	}

	// 2. group/other 可写目录 -> 拒绝
	gwDir := filepath.Join(root, "group-writable")
	_ = os.MkdirAll(gwDir, 0o755)
	_ = os.Chmod(gwDir, 0o775)
	if err := ensureSafeRootDir(gwDir, 0o755); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("expected group-writable error, got %v", err)
	}

	// 3. 属主非 root（通过注入 checkRootOwnerFn 模拟）-> 拒绝
	nonRootDir := filepath.Join(root, "non-root")
	_ = os.MkdirAll(nonRootDir, 0o755)
	origCheck := checkRootOwnerFn
	checkRootOwnerFn = func(_ os.FileInfo) error {
		return errors.New("owner uid 1000 is not root (0)")
	}
	errNonRoot := ensureSafeRootDir(nonRootDir, 0o755)
	checkRootOwnerFn = origCheck
	if errNonRoot == nil || !strings.Contains(errNonRoot.Error(), "not root") {
		t.Fatalf("expected non-root error, got %v", errNonRoot)
	}

	// 4. Apply() 遇到不安全的 auditWorkDir（符号链接）时，自动降级为非审计模式并产生 warning，不中断入站
	dataDir := filepath.Join(root, "data")
	_ = os.MkdirAll(dataDir, 0o700)
	bin := filepath.Join(root, "mock-snell.sh")
	_ = os.WriteFile(bin, []byte("#!/bin/sh\nsleep 10\n"), 0o755)

	m := NewManager(dataDir, BinPaths{V6: bin}, nil, nil, nil)
	m.SetAuditWorkDir(symlinkRoot)
	m.SetAuditBinDir(filepath.Join(root, "snell-audit"))
	m.startCmdFn = func(cmd *exec.Cmd) error { return nil }
	t.Cleanup(func() { m.Close() })

	rawSettings, _ := json.Marshal(wire.SnellSettings{Version: 6})
	fatals, warns := m.Apply(context.Background(), []wire.InboundSpec{
		{
			Tag:       "sn-unsafe",
			Protocol:  "snell",
			Listen:    "127.0.0.1",
			AccessLog: true,
			Settings:  rawSettings,
			Users: []wire.UserCred{
				{ID: 1, Name: "u1", Port: 35011, PSK: "psk12345678901234"},
			},
		},
	})
	if len(fatals) != 0 {
		t.Fatalf("expected 0 fatal errors on fallback, got %+v", fatals)
	}
	if len(warns) == 0 || !strings.HasPrefix(warns[0].Error, "warning:") || !strings.Contains(warns[0].Error, "non-audit") {
		t.Fatalf("expected fallback warning, got %+v", warns)
	}
	m.mu.Lock()
	up := m.procs[procKey{tag: "sn-unsafe", userID: 1}]
	m.mu.Unlock()
	if up == nil {
		t.Fatalf("expected proc to still start in fallback non-audit mode")
	}
	if up.spec.auditEnabled {
		t.Fatalf("expected proc to fall back to auditEnabled=false")
	}
}
