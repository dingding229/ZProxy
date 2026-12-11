package snell

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

// TestAuditControllerSyncAndSetAccessRulesNoDeadlock 验证并发调用 Sync 与 SetAccessRules
// 统一锁顺序（nftMu -> mu）后不会触发 ABBA 死锁。
func TestAuditControllerSyncAndSetAccessRulesNoDeadlock(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctrl := NewAuditController(t.TempDir(), nil, log)
	defer ctrl.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			_ = ctrl.Sync(ctx, nil)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			ctrl.SetAccessRules(ctx, wire.AccessRulesApply{
				Revision: int64(i + 1),
				Rules: []wire.AccessRuleSpec{
					{ID: 1, MatchType: wire.AccessRuleMatchDomain, Pattern: "example.com", Action: wire.AccessRuleActionBlock, AllUsers: true},
				},
			})
		}
	}()

	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("deadlock between AuditController.Sync and SetAccessRules")
	}
}

// TestAuditControllerCloseSerializesWithSync 验证 Close 与 Sync / SetAccessRules 共用 nftMu 串行，
// 不会死锁且 Close 之后 Sync 直接返回不再操作状态。
func TestAuditControllerCloseSerializesWithSync(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctrl := NewAuditController(t.TempDir(), nil, log)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			_ = ctrl.Sync(ctx, nil)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			ctrl.SetAccessRules(ctx, wire.AccessRulesApply{Revision: int64(i + 1)})
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(5 * time.Millisecond)
		ctrl.Close()
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deadlock detected between AuditController.Close and Sync/SetAccessRules")
	}

	if warns := ctrl.Sync(ctx, nil); warns != nil {
		t.Fatalf("expected Sync after Close to return nil, got %v", warns)
	}
}
