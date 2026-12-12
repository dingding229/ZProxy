package manager

import (
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestPERF2IdleLoopsNotStartedWhenDisabled(t *testing.T) {
	m := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer m.Close()

	if m.pgLoop.Running() {
		t.Fatalf("expected portguard 1s loop NOT running when portguard is off")
	}

	if m.ipBlockLoop.Running() {
		t.Fatalf("expected ipblock maintenance loop NOT running when no ip blocks/lists exist")
	}
}

// TestR02_PortGuardLoopConcurrentStartStop 验证 PortGuard 按需循环在高频并发启停 1000 次后仍保持运行态。
func TestR02_PortGuardLoopConcurrentStartStop(t *testing.T) {
	m := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer m.Close()
	m.pgTickDur = 200 * time.Microsecond

	setState := func(st string) {
		m.pgMu.Lock()
		m.pgDisk.State = st
		m.pgMu.Unlock()
	}

	for i := 0; i < 1000; i++ {
		setState("off")
		if i%3 == 0 {
			m.stopPortGuardLoop()
		}
		setState("active")
		m.startPortGuardLoop()
	}

	if !m.pgLoop.Running() {
		t.Fatalf("expected portguard loop to be running after 1000 start/stop cycles (R-02)")
	}

	// 清除需求后应自动退出
	setState("off")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !m.pgLoop.Running() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected portguard loop to exit when no longer needed")
}

// TestR03_IPBlockLoopConcurrentStartStop 验证 IPBlock/IPList 按需循环在高频并发启停 1000 次后仍保持运行态。
func TestR03_IPBlockLoopConcurrentStartStop(t *testing.T) {
	m := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer m.Close()
	m.ipBlockTickDur = 200 * time.Microsecond

	setRetry := func(v bool) {
		m.ipBlockRetryMu.Lock()
		m.ipBlockNeedRetry = v
		m.ipBlockRetryAt = time.Now().Add(time.Hour)
		m.ipBlockRetryMu.Unlock()
	}

	for i := 0; i < 1000; i++ {
		setRetry(false)
		if i%3 == 0 {
			m.stopIPBlockMaintenanceLoop()
		}
		setRetry(true)
		m.startIPBlockMaintenanceLoop()
	}

	if !m.ipBlockLoop.Running() {
		t.Fatalf("expected ipblock loop to be running after 1000 start/stop cycles (R-03)")
	}

	setRetry(false)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !m.ipBlockLoop.Running() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected ipblock loop to exit when no longer needed")
}
