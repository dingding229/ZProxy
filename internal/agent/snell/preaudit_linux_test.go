//go:build linux

package snell

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestAuditControllerDetachDoesNotDeadlockWithCompletedFlow(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctrl := NewAuditController(t.TempDir(), nil, log)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	entered := make(chan struct{})
	ctrl.mu.Lock()
	ctrl.ctMon = &conntrackMonitor{
		cancel: cancel,
		done:   done,
	}
	ctrl.mu.Unlock()

	go func() {
		defer close(done)
		close(entered)
		<-ctx.Done()
		ctrl.handleCompletedFlow(CompletedFlow{Slot: 1, DestIP: "1.1.1.1", DestPort: 443})
	}()

	<-entered
	detachDone := make(chan struct{})
	go func() {
		ctrl.Detach()
		close(detachDone)
	}()

	select {
	case <-detachDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("AuditController.Detach deadlocked with handleCompletedFlow")
	}
}
