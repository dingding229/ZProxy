package upgrade

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenRCStartupRollbackCrashLoopVsManualRestart(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "zproxy-agent")
	prevPath := binPath + ".prev"
	if err := os.WriteFile(binPath, []byte("new-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prevPath, []byte("old-bin"), 0o755); err != nil {
		t.Fatal(err)
	}

	t0 := time.Unix(1700000000, 0)
	// 模拟旧版格式 state.json（不含 boot_attempts / last_boot_at 字段）
	if err := MarkUnconfirmed(dir, State{
		TargetVersion: "0.0.19",
		PrevVersion:   "0.0.18",
		SwitchedAt:    t0.Unix(),
		BinPath:       binPath,
		PrevBinPath:   prevPath,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. 切换后首次启动：只记录 boot_attempts=1，不回滚
	rolled, st, err := CheckOpenRCStartupRollback(dir, binPath, t0.Add(2*time.Second), 5*time.Minute, 60*time.Second)
	if err != nil || rolled {
		t.Fatalf("first boot must not rollback: rolled=%v err=%v", rolled, err)
	}
	if st.BootAttempts != 1 || st.LastBootAt != t0.Add(2*time.Second).Unix() {
		t.Fatalf("expected BootAttempts=1 LastBootAt=%d, got %+v", t0.Add(2*time.Second).Unix(), st)
	}

	// 2. 存活 90s（>= 60s）后发生一次正常 reboot/手动重启：不误回滚，递增 BootAttempts=2
	rolled, st, err = CheckOpenRCStartupRollback(dir, binPath, t0.Add(92*time.Second), 5*time.Minute, 60*time.Second)
	if err != nil || rolled {
		t.Fatalf("manual restart after 90s must not rollback: rolled=%v err=%v", rolled, err)
	}
	if st.BootAttempts != 2 {
		t.Fatalf("expected BootAttempts=2, got %d", st.BootAttempts)
	}
	if got, _ := os.ReadFile(binPath); string(got) != "new-bin" {
		t.Fatalf("binary must remain new-bin, got %q", string(got))
	}

	// 3. 随后 5s 内快速崩溃重启（< 60s）：触发回滚恢复 old-bin 并标记 PhaseRolledBack
	rolled, st, err = CheckOpenRCStartupRollback(dir, binPath, t0.Add(97*time.Second), 5*time.Minute, 60*time.Second)
	if err != nil || !rolled {
		t.Fatalf("crash within 5s must trigger rollback: rolled=%v err=%v", rolled, err)
	}
	if st.Phase != PhaseRolledBack {
		t.Fatalf("expected PhaseRolledBack, got %q", st.Phase)
	}
	if got, _ := os.ReadFile(binPath); string(got) != "old-bin" {
		t.Fatalf("expected restored old-bin, got %q", string(got))
	}
}

func TestOpenRCStartupRollbackImmediateCrashOnSecondBoot(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "zproxy-agent")
	prevPath := binPath + ".prev"
	_ = os.WriteFile(binPath, []byte("broken-new"), 0o755)
	_ = os.WriteFile(prevPath, []byte("good-old"), 0o755)

	t0 := time.Unix(1700000000, 0)
	_ = MarkUnconfirmed(dir, State{
		TargetVersion: "0.0.19",
		PrevVersion:   "0.0.18",
		SwitchedAt:    t0.Unix(),
		BinPath:       binPath,
		PrevBinPath:   prevPath,
	})

	// Boot 1
	rolled, _, err := CheckOpenRCStartupRollback(dir, binPath, t0.Add(1*time.Second), 5*time.Minute, 60*time.Second)
	if err != nil || rolled {
		t.Fatalf("boot 1 must not rollback: rolled=%v err=%v", rolled, err)
	}
	// Boot 2（3 秒后由 supervise-daemon 拉起）立即回滚
	rolled, st, err := CheckOpenRCStartupRollback(dir, binPath, t0.Add(4*time.Second), 5*time.Minute, 60*time.Second)
	if err != nil || !rolled || st.Phase != PhaseRolledBack {
		t.Fatalf("boot 2 quick crash must rollback: rolled=%v phase=%q err=%v", rolled, st.Phase, err)
	}
	if got, _ := os.ReadFile(binPath); string(got) != "good-old" {
		t.Fatalf("expected good-old restored, got %q", string(got))
	}
}
