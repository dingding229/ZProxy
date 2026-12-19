package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

func TestRL2PortBlockConflictSuggestAndAutoFollow(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "rl2.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "jp-landing", Address: "203.0.113.10", TokenHash: "hash-l"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relayNode, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "hk-relay", Address: "198.51.100.20", TokenHash: "hash-r"})
	if err != nil {
		t.Fatalf("CreateNode relay: %v", err)
	}

	// 在中转节点先占一个端口 30005（普通转发），验证端口建议自动顺延到 [30006, 30015]
	blocker, err := st.CreateForward(ctx, Forward{
		NodeID: relayNode.ID, Name: "blocker", Listen: "::", Port: 30005,
		Network: wire.ForwardNetTCP, Targets: []wire.ForwardTarget{{Addr: "198.51.100.99:443", Weight: 1}},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateForward blocker: %v", err)
	}

	// 落地节点创建 SS2022 chacha20 范围入站 [30000, 30009]（N=10）
	ssInb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: landing.ID, Tag: "ss2022-chacha", Protocol: wire.ProtoSS2022, Listen: "::", Port: 0,
		SettingsJSON: `{"method":"2022-blake3-chacha20-poly1305","udp":true,"port_range_start":30000,"port_range_end":30009}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound ss2022: %v", err)
	}

	// 1. 端口建议应避开 30005，顺延到 30006-30015
	sugs, err := st.SuggestRelayPorts(ctx, ssInb.ID, []int64{relayNode.ID})
	if err != nil {
		t.Fatalf("SuggestRelayPorts: %v", err)
	}
	if len(sugs) != 1 || sugs[0].Port != 30006 || sugs[0].PortEnd != 30015 || !sugs[0].ConflictAvoided {
		t.Fatalf("unexpected suggest result: %+v", sugs)
	}

	// 2. 手动指定撞到 blocker(30005) 的起点 30000 应报 PortConflictError
	if _, _, err := st.CreateRelayForwards(ctx, ssInb.ID, []RelayCreateItem{{NodeID: relayNode.ID, Port: 30000}}); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("expected ErrPortConflict for overlapping block, got %v", err)
	}

	// 3. 自动选端口创建中转块 [30006, 30015]
	created, _, err := st.CreateRelayForwards(ctx, ssInb.ID, []RelayCreateItem{{NodeID: relayNode.ID}})
	if err != nil {
		t.Fatalf("CreateRelayForwards: %v", err)
	}
	if len(created) != 1 || created[0].Port != 30006 || created[0].PortSpan != 10 || created[0].PortEnd() != 30015 {
		t.Fatalf("unexpected created range relay: %+v", created)
	}
	relayFwd := created[0]

	// 4. 双向冲突检查：在中转节点上新建普通转发、单端口入站、范围入站撞进 [30006, 30015] 均应冲突
	if _, err := st.CreateForward(ctx, Forward{
		NodeID: relayNode.ID, Name: "hit-mid", Listen: "::", Port: 30010,
		Network: wire.ForwardNetTCP, Targets: []wire.ForwardTarget{{Addr: "198.51.100.99:80", Weight: 1}},
		Enabled: true,
	}); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("generic forward hitting relay block: expected ErrPortConflict, got %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: relayNode.ID, Tag: "hit-inb", Protocol: wire.ProtoSocks5, Listen: "::", Port: 30015,
		SettingsJSON: `{"udp":false}`, Enabled: true,
	}, nil); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("inbound hitting relay block end: expected ErrPortConflict, got %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: relayNode.ID, Tag: "hit-range", Protocol: wire.ProtoSnell, Listen: "::", Port: 0,
		SettingsJSON: `{"version":6,"port_range_start":30012,"port_range_end":30020}`, Enabled: true,
	}, nil); !errors.Is(err, ErrPortConflict) {
		t.Fatalf("range inbound overlapping relay block: expected ErrPortConflict, got %v", err)
	}

	// 5. 在 30017 放一个障碍，扩大落地入站范围到 [30000, 30011]（N=12 -> 中转需 [30006, 30017]）应返回 ErrRelayPortConflict
	blocker2, err := st.CreateForward(ctx, Forward{
		NodeID: relayNode.ID, Name: "blocker2", Listen: "::", Port: 30017,
		Network: wire.ForwardNetTCP, Targets: []wire.ForwardTarget{{Addr: "198.51.100.99:444", Weight: 1}},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateForward blocker2: %v", err)
	}
	ssExpand := ssInb
	ssExpand.SettingsJSON = `{"method":"2022-blake3-chacha20-poly1305","udp":true,"port_range_start":30000,"port_range_end":30011}`
	_, _, err = st.UpdateInboundWithRelaysAndSplit(ctx, ssExpand, nil)
	var rpce *RelayPortConflictError
	if !errors.As(err, &rpce) || !errors.Is(err, ErrRelayPortConflict) {
		t.Fatalf("expected RelayPortConflictError on range expansion, got %v", err)
	}
	if rpce.RelayNodeID != relayNode.ID || rpce.Start != 30006 || rpce.End != 30017 {
		t.Fatalf("unexpected RelayPortConflictError fields: %+v", rpce)
	}

	// 删掉 blocker2 后，再次扩大范围应成功，port_span 变为 12
	if err := st.DeleteForward(ctx, blocker2.ID); err != nil {
		t.Fatalf("DeleteForward blocker2: %v", err)
	}
	_ = blocker
	updatedInb, affected, err := st.UpdateInboundWithRelaysAndSplit(ctx, ssExpand, nil)
	if err != nil {
		t.Fatalf("UpdateInboundWithRelays after clearing blocker2: %v", err)
	}
	if len(affected) != 1 || affected[0] != relayNode.ID {
		t.Fatalf("expected affected relay node %d, got %v", relayNode.ID, affected)
	}
	afterExpand, err := st.GetForward(ctx, relayFwd.ID)
	if err != nil {
		t.Fatalf("GetForward after expand: %v", err)
	}
	if afterExpand.PortSpan != 12 || afterExpand.PortEnd() != 30017 {
		t.Fatalf("expected port_span=12 port_end=30017, got span=%d end=%d", afterExpand.PortSpan, afterExpand.PortEnd())
	}
	_ = updatedInb

	// 6. 套餐绑定与用户删除在同一事务内递增中转节点 revision
	plan, err := st.CreatePlan(ctx, Plan{
		Name: "p-rl2", PeriodKind: PeriodNone, CountMode: CountModeBoth, Multiplier: 1,
		SubNodeIDs: mustSubNodeIDsForInbounds(t, st, ssInb.ID),
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	beforeNode, _ := st.GetNode(ctx, relayNode.ID)
	u1, err := st.CreateUser(ctx, User{
		Name: "alice", Enabled: true, SubToken: "tok-a", UUID: "u-a",
		SSKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", AnyTLSPass: "p-a",
		SocksUser: "sa", SocksPass: "sp", SnellPSK: "psk-a",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u1.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("CreateUserPlan: %v", err)
	}
	afterCreateNode, _ := st.GetNode(ctx, relayNode.ID)
	if afterCreateNode.Revision <= beforeNode.Revision {
		t.Fatalf("expected relay node revision bump on CreateUserPlan: before=%d after=%d", beforeNode.Revision, afterCreateNode.Revision)
	}

	if err := st.DeleteUser(ctx, u1.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	afterDelNode, _ := st.GetNode(ctx, relayNode.ID)
	if afterDelNode.Revision <= afterCreateNode.Revision {
		t.Fatalf("expected relay node revision bump on DeleteUser: before=%d after=%d", afterCreateNode.Revision, afterDelNode.Revision)
	}

	// 7. UpdateForward 可改块起点并锁定 port_span
	moved := afterExpand
	moved.Port = 31000
	moved.PortSpan = 1 // 尝试篡改应被忽略，沿用库中 port_span=12
	movedRes, _, err := st.UpdateForwardWithCascade(ctx, moved, nil)
	if err != nil {
		t.Fatalf("UpdateForward move block: %v", err)
	}
	if movedRes.Port != 31000 || movedRes.PortSpan != 12 || movedRes.PortEnd() != 31011 {
		t.Fatalf("unexpected moved relay: %+v", movedRes)
	}
}
