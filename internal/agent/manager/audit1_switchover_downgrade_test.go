package manager

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/wire"
)

// TestSwitchoverDowngradeDeletesAllThreeNFTTablesAndRecoversOnFailure 按 Upgrader.Switchover 真实调用顺序验证：
// 1. 降级时先删 ipblock / iplist / portguard 三张表，再执行 PrepareSwitchover（期间并发 Sync 不得把表重建回来）；
// 2. 切换失败触发 RecoverSwitchover 后，三张表均能重新接管并重建。
func TestSwitchoverDowngradeDeletesAllThreeNFTTablesAndRecoversOnFailure(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	rIB := &scriptFakeNFTRunner{}
	rIL := &scriptFakeNFTRunner{}
	rPG := &scriptFakeNFTRunner{}

	m := newTestPortGuardManager(t, dataDir, rPG, []int{22})
	defer m.Close()

	m.ipBlockNFT = nft.NewIPBlockManagerWithRunner(rIB, slog.Default())
	m.ipListNFT = nft.NewIPListManagerWithRunner(rIL, slog.Default())

	// 放一个监听入站（端口 8443）并写入 applied.json，使 ipblock / iplist / RecoverSwitchover 都有活跃端口
	m.mu.Lock()
	m.inbounds["socks-1"] = &managedInbound{
		spec:    wire.InboundSpec{Tag: "socks-1", Protocol: wire.ProtoSocks5, Port: 8443},
		inbound: &nopInbound{tag: "socks-1"},
	}
	m.mu.Unlock()

	markScripts := func(r *scriptFakeNFTRunner) int {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.scripts)
	}
	scriptsSince := func(r *scriptFakeNFTRunner, idx int) []string {
		r.mu.Lock()
		defer r.mu.Unlock()
		return append([]string(nil), r.scripts[idx:]...)
	}
	hasSubstr := func(list []string, sub string) bool {
		for _, s := range list {
			if strings.Contains(s, sub) {
				return true
			}
		}
		return false
	}

	// 1. 激活三张表：ipblock / iplist / portguard
	m.ApplyIPBlocks(ctx, wire.IPBlockApply{
		Revision: 1,
		Entries: []wire.IPBlockEntry{{
			ID:        1,
			Prefix:    "203.0.113.10/32",
			ExpiresAt: time.Now().Add(time.Hour).Unix(),
		}},
	})
	m.ipListStateMu.Lock()
	m.ipListItems = []nft.IPListSyncItem{{
		ID:     1,
		SHA256: "abc",
		V4:     []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	}}
	m.ipListStateMu.Unlock()
	m.SyncIPListNFT(ctx)

	m.ApplyPortGuard(ctx, wire.PortGuardApply{Revision: 1, Enabled: true, ConfirmSec: 30})
	m.ApplyPortGuard(ctx, wire.PortGuardApply{Revision: 1, Enabled: true, Confirmed: true})

	if !hasSubstr(scriptsSince(rIB, 0), "add chain inet zproxy_ipblock") {
		t.Fatalf("expected ipblock table built before switchover")
	}
	if !hasSubstr(scriptsSince(rIL, 0), "add chain inet zproxy_iplist") {
		t.Fatalf("expected iplist table built before switchover")
	}
	if !m.portGuardNFT.Active() {
		t.Fatalf("expected portguard table active before switchover")
	}

	ibBefore := markScripts(rIB)
	ilBefore := markScripts(rIL)
	pgBefore := markScripts(rPG)

	var order []string
	var ibAfterPrep, ilAfterPrep, pgAfterPrep []string
	var ibBeforeRecover, ilBeforeRecover, pgBeforeRecover int

	u := upgrade.NewUpgrader(upgrade.Config{
		CurrentVersion: "0.0.19",
		DataDir:        dataDir,
		Log:            slog.Default(),
		Hooks: upgrade.Hooks{
			OnDowngrade: func() {
				order = append(order, "OnDowngrade")
				m.CleanupIPBlockNFTForDowngrade()
			},
			PrepareSwitchover: func() {
				order = append(order, "PrepareSwitchover")
				m.PrepareSwitchover()
				// 验证 PrepareSwitchover 期间（已 Detach）并发 Sync 不会把表重建回来
				m.SyncIPBlockNFT(ctx)
				m.SyncIPListNFT(ctx)
				m.SyncPortGuardNFT(ctx)
				ibAfterPrep = scriptsSince(rIB, ibBefore)
				ilAfterPrep = scriptsSince(rIL, ilBefore)
				pgAfterPrep = scriptsSince(rPG, pgBefore)
			},
			RecoverSwitchover: func(rctx context.Context) {
				order = append(order, "RecoverSwitchover")
				// 恢复测试入站端口供 SyncIPBlockNFT / SyncIPListNFT 重建规则
				m.mu.Lock()
				m.inbounds["socks-1"] = &managedInbound{
					spec:    wire.InboundSpec{Tag: "socks-1", Protocol: wire.ProtoSocks5, Port: 8443},
					inbound: &nopInbound{tag: "socks-1"},
				}
				m.mu.Unlock()
				ibBeforeRecover = markScripts(rIB)
				ilBeforeRecover = markScripts(rIL)
				pgBeforeRecover = markScripts(rPG)
				m.RecoverSwitchover(rctx)
			},
		},
	})

	// 用不存在的新二进制触发真实 Switchover：OnDowngrade → PrepareSwitchover → Start 失败 → RecoverSwitchover
	err := u.Switchover(ctx, "/nonexistent-zproxy-agent-downgrade-bin", "0.0.18", nil)
	if err == nil {
		t.Fatal("expected Switchover to fail for nonexistent binary")
	}

	// 断言调用顺序
	if len(order) != 3 || order[0] != "OnDowngrade" || order[1] != "PrepareSwitchover" || order[2] != "RecoverSwitchover" {
		t.Fatalf("unexpected Switchover hook order: %v", order)
	}

	// 断言降级阶段三张表均已执行删表脚本，且 PrepareSwitchover 期间未重建
	if !hasSubstr(ibAfterPrep, "delete table inet zproxy_ipblock") || hasSubstr(ibAfterPrep, "add chain inet zproxy_ipblock") {
		t.Fatalf("ipblock downgrade scripts unexpected: %v", ibAfterPrep)
	}
	if !hasSubstr(ilAfterPrep, "delete table inet zproxy_iplist") || hasSubstr(ilAfterPrep, "add chain inet zproxy_iplist") {
		t.Fatalf("iplist downgrade scripts unexpected: %v", ilAfterPrep)
	}
	if !hasSubstr(pgAfterPrep, "delete table inet zproxy_portguard") || hasSubstr(pgAfterPrep, "add chain inet zproxy_portguard") {
		t.Fatalf("portguard downgrade scripts unexpected: %v", pgAfterPrep)
	}

	// 断言切换失败后 RecoverSwitchover 重新建回了三张表
	if !hasSubstr(scriptsSince(rIB, ibBeforeRecover), "add chain inet zproxy_ipblock") {
		t.Fatalf("expected RecoverSwitchover to rebuild ipblock table, got: %v", scriptsSince(rIB, ibBeforeRecover))
	}
	if !hasSubstr(scriptsSince(rIL, ilBeforeRecover), "add chain inet zproxy_iplist") {
		t.Fatalf("expected RecoverSwitchover to rebuild iplist table, got: %v", scriptsSince(rIL, ilBeforeRecover))
	}
	if !m.portGuardNFT.Active() || !hasSubstr(scriptsSince(rPG, pgBeforeRecover), "add chain inet zproxy_portguard") {
		t.Fatalf("expected RecoverSwitchover to rebuild portguard table, active=%v scripts=%v",
			m.portGuardNFT.Active(), scriptsSince(rPG, pgBeforeRecover))
	}
}
