package manager_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"zproxy/internal/agent/manager"
	"zproxy/internal/wire"
)

// TestAgent1ManagerApplyWithRuntimeWarnCallbackDoesNotDeadlock 验证：
// 在 SetOnRuntimeWarn 回调里调用 CurrentConfigResult()（模拟 client.session 回调路径），
// 当 Manager.Apply 持有 m.mu 触发 Snell 移除/清告警时不会发生自锁。
func TestAgent1ManagerApplyWithRuntimeWarnCallbackDoesNotDeadlock(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := manager.New(dir, log)
	defer mgr.Close()

	mgr.SetOnRuntimeWarnChange(func() {
		// 模拟旧代码里同步回调再调用 CurrentConfigResult() 请求 m.mu 的路径
		_, _ = mgr.CurrentConfigResult()
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		// 1. 下发空配置
		_ = mgr.Apply(ctx, wire.ConfigApply{Revision: 1})
		// 2. 下发包含 Snell 的配置（无 snell 二进制时触发 runtime warning，随后再次下发空配置清除告警）
		_ = mgr.Apply(ctx, wire.ConfigApply{
			Revision: 2,
			Inbounds: []wire.InboundSpec{
				{
					Tag:      "snell-test",
					Protocol: wire.ProtoSnell,
					Listen:   "127.0.0.1",
					Port:     freePort(t),
					Users:    []wire.UserCred{{ID: 1, Name: "u1", PSK: "secret-password-123456", Port: freePort(t)}},
				},
			},
		})
		_ = mgr.Apply(ctx, wire.ConfigApply{Revision: 3})
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Manager.Apply deadlocked with SetOnRuntimeWarn callback calling CurrentConfigResult")
	}
}
