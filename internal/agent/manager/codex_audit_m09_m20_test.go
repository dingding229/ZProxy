package manager_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"zproxy/internal/agent/manager"
	_ "zproxy/internal/core/proto/all"
	"zproxy/internal/wire"
)

// TestCodexAudit_M09_AgentIgnoresStaleOnlineIPPolicy 验证 M09（Agent 侧）：
// 1. 收到高版本策略后，再收到乱序旧版本策略会被忽略；
// 2. CollectOnlineIPReport 回报最后成功应用的 PolicyRevision；
// 3. ClearOnlineIPPolicy 重置版本号为 0。
func TestCodexAudit_M09_AgentIgnoresStaleOnlineIPPolicy(t *testing.T) {
	ctx := context.Background()
	mgr := manager.New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	// 先应用 rev=5（放行状态，无拒绝）
	mgr.ApplyOnlineIPPolicy(ctx, wire.OnlineIPPolicy{
		Revision: 5,
		Users:    nil,
	})
	rep := mgr.CollectOnlineIPReport()
	if rep.PolicyRevision != 5 {
		t.Fatalf("expected PolicyRevision=5, got %d", rep.PolicyRevision)
	}

	// 乱序到达旧版 rev=3（带封禁规则），必须被忽略
	mgr.ApplyOnlineIPPolicy(ctx, wire.OnlineIPPolicy{
		Revision: 3,
		Users: []wire.OnlineIPUserPolicy{
			{UserID: 42, MaxOnlineIPs: 1, Action: "reject", AllowedIPs: []string{"1.1.1.1"}},
		},
	})
	repAfterStale := mgr.CollectOnlineIPReport()
	if repAfterStale.PolicyRevision != 5 {
		t.Fatalf("stale policy rev=3 must not regress PolicyRevision, got %d", repAfterStale.PolicyRevision)
	}

	// 断连清空后重置为 0，随后 rev=1 可以正常生效
	mgr.ClearOnlineIPPolicy(ctx)
	if got := mgr.CollectOnlineIPReport().PolicyRevision; got != 0 {
		t.Fatalf("expected PolicyRevision=0 after ClearOnlineIPPolicy, got %d", got)
	}
	mgr.ApplyOnlineIPPolicy(ctx, wire.OnlineIPPolicy{Revision: 1})
	if got := mgr.CollectOnlineIPReport().PolicyRevision; got != 1 {
		t.Fatalf("expected PolicyRevision=1 after reset, got %d", got)
	}
}

// TestCodexAudit_M20_FailedApplyPreservesRevisionAndAppliedJSON 验证 M20（Agent 侧）：
// 配置应用失败时（res.OK == false），不得将 Manager.Revision() 推进到失败的 revision，
// 且不得覆盖磁盘上的上一份可用 applied.json。
func TestCodexAudit_M20_FailedApplyPreservesRevisionAndAppliedJSON(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	mgr := manager.New(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	port := freePort(t)
	// rev=1 正常应用成功
	res1 := mgr.Apply(ctx, wire.ConfigApply{
		Revision: 1,
		Inbounds: []wire.InboundSpec{
			{
				Tag:      "socks-ok",
				Protocol: wire.ProtoSocks5,
				Listen:   "127.0.0.1",
				Port:     port,
				Settings: json.RawMessage(`{"udp":false}`),
				Users:    []wire.UserCred{{ID: 1, Name: "u1", Username: "u1", Password: "p1"}},
			},
		},
	})
	if !res1.OK || mgr.Revision() != 1 {
		t.Fatalf("expected rev=1 OK, got res=%+v rev=%d", res1, mgr.Revision())
	}

	// rev=2 包含非法协议导致应用失败
	res2 := mgr.Apply(ctx, wire.ConfigApply{
		Revision: 2,
		Inbounds: []wire.InboundSpec{
			{
				Tag:      "socks-ok",
				Protocol: wire.ProtoSocks5,
				Listen:   "127.0.0.1",
				Port:     port,
				Settings: json.RawMessage(`{"udp":false}`),
				Users:    []wire.UserCred{{ID: 1, Name: "u1", Username: "u1", Password: "p1"}},
			},
			{
				Tag:      "bad-inb",
				Protocol: "nonexistent-proto",
				Listen:   "127.0.0.1",
				Port:     freePort(t),
			},
		},
	})
	if res2.OK {
		t.Fatalf("expected rev=2 apply to fail, got %+v", res2)
	}
	if res2.Revision != 2 {
		t.Fatalf("ConfigResult.Revision should report attempted rev=2, got %d", res2.Revision)
	}
	// 关键断言：已应用版本必须保持在 1，applied.json 必须保持 rev=1
	if got := mgr.Revision(); got != 1 {
		t.Fatalf("Manager.Revision() must stay at last applied rev=1 on failed apply, got %d", got)
	}
	b, err := os.ReadFile(filepath.Join(dir, "applied.json"))
	if err != nil {
		t.Fatalf("read applied.json: %v", err)
	}
	var saved wire.ConfigApply
	if err := json.Unmarshal(b, &saved); err != nil {
		t.Fatalf("unmarshal applied.json: %v", err)
	}
	if saved.Revision != 1 {
		t.Fatalf("applied.json must preserve last good rev=1, got %d", saved.Revision)
	}
}
