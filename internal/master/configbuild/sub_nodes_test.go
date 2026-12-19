package configbuild

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestBuildForNodeSubNodeConsistency(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "cb.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "JP", Address: "1.1.1.1", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	relayNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "HK", Address: "2.2.2.2", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}

	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: landing.ID, Tag: "s5", Name: "JP S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18080, SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	relays, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{{NodeID: relayNode.ID, Port: 28080, Name: "hk"}})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	if err != nil {
		t.Fatalf("list sub_nodes: %v", err)
	}
	var directSN, relaySN store.SubNode
	for _, sn := range sns {
		if sn.Kind == store.SubNodeKindDirect {
			directSN = sn
		} else if sn.ForwardID != nil && *sn.ForwardID == relays[0].ID {
			relaySN = sn
		}
	}

	u1, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true, SubToken: "t1", UUID: "u1", SocksUser: "a", SocksPass: "p1"})
	if err != nil {
		t.Fatalf("create u1: %v", err)
	}
	u2, err := st.CreateUser(ctx, store.User{Name: "bob", Enabled: true, SubToken: "t2", UUID: "u2", SocksUser: "b", SocksPass: "p2"})
	if err != nil {
		t.Fatalf("create u2: %v", err)
	}

	// 无套餐 -> 两个用户都不在落地 Agent 配置里
	cfg, err := BuildForNode(ctx, st, landing.ID)
	if err != nil {
		t.Fatalf("BuildForNode initial: %v", err)
	}
	if len(cfg.Inbounds) != 1 || len(cfg.Inbounds[0].Users) != 0 {
		t.Fatalf("expected 0 users on landing inbound without plan, got %+v", cfg.Inbounds)
	}

	// 套餐只勾中转节点，且直连节点全局隐藏 -> 落地 Agent 必须有 u1，没有 u2
	hide := false
	if _, err := st.UpdateSubNode(ctx, directSN.ID, &hide, nil, nil); err != nil {
		t.Fatalf("hide direct: %v", err)
	}
	p, err := st.CreatePlan(ctx, store.Plan{Name: "RelayOnly", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{relaySN.ID}})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	up, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u1.ID, PlanID: p.ID}, time.UTC)
	if err != nil {
		t.Fatalf("bind plan: %v", err)
	}

	cfg, err = BuildForNode(ctx, st, landing.ID)
	if err != nil {
		t.Fatalf("BuildForNode with relay plan: %v", err)
	}
	if len(cfg.Inbounds) != 1 || len(cfg.Inbounds[0].Users) != 1 || cfg.Inbounds[0].Users[0].ID != u1.ID {
		t.Fatalf("expected only u1(%d) on landing inbound, got %+v", u1.ID, cfg.Inbounds[0].Users)
	}

	// 解绑套餐 -> 落地 Agent 立即清空 u1 凭据
	if _, _, err := st.DeleteUserPlan(ctx, up.ID); err != nil {
		t.Fatalf("unbind plan: %v", err)
	}
	cfg, err = BuildForNode(ctx, st, landing.ID)
	if err != nil {
		t.Fatalf("BuildForNode after unbind: %v", err)
	}
	if len(cfg.Inbounds) != 1 || len(cfg.Inbounds[0].Users) != 0 {
		t.Fatalf("expected 0 users after unbind, got %+v", cfg.Inbounds[0].Users)
	}
	_ = u2
}
