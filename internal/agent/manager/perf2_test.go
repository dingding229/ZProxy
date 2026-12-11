package manager

import (
	"io"
	"log/slog"
	"testing"
)

func TestPERF2IdleLoopsNotStartedWhenDisabled(t *testing.T) {
	m := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer m.Close()

	m.pgLoopMu.Lock()
	pgRunning := m.pgLoopStop != nil
	m.pgLoopMu.Unlock()
	if pgRunning {
		t.Fatalf("expected portguard 1s loop NOT running when portguard is off")
	}

	m.ipBlockLoopMu.Lock()
	ibRunning := m.ipBlockLoopStop != nil
	m.ipBlockLoopMu.Unlock()
	if ibRunning {
		t.Fatalf("expected ipblock maintenance loop NOT running when no ip blocks/lists exist")
	}
}
