package subscription

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestBuildNodesForUserSubNodesVisibilitySortAndUnion(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sub.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNode(ctx, "JP", "1.1.1.1", "h1")
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	relay1Node, err := st.CreateNode(ctx, "HK1", "2.2.2.2", "h2")
	if err != nil {
		t.Fatalf("create relay1: %v", err)
	}
	relay2Node, err := st.CreateNode(ctx, "SG2", "3.3.3.3", "h3")
	if err != nil {
		t.Fatalf("create relay2: %v", err)
	}

	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID: landing.ID, Tag: "s5", Name: "JP S5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18080, SettingsJSON: `{"udp":true}`, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	r1, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{{NodeID: relay1Node.ID, Port: 28080, Name: "hk1"}})
	if err != nil {
		t.Fatalf("create r1: %v", err)
	}
	r2, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{{NodeID: relay2Node.ID, Port: 28081, Name: "sg2"}})
	if err != nil {
		t.Fatalf("create r2: %v", err)
	}

	sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	if err != nil || len(sns) != 3 {
		t.Fatalf("list sub_nodes: %v, len=%d", err, len(sns))
	}
	var directSN, r1SN, r2SN store.SubNode
	for _, sn := range sns {
		if sn.Kind == store.SubNodeKindDirect {
			directSN = sn
		} else if sn.ForwardID != nil && *sn.ForwardID == r1[0].ID {
			r1SN = sn
		} else if sn.ForwardID != nil && *sn.ForwardID == r2[0].ID {
			r2SN = sn
		}
	}

	user, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true, SubToken: "tok", UUID: "u1", SocksUser: "a", SocksPass: "p"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 无套餐 -> 订阅为空
	nodes, err := BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser no plan: %v", err)
	}
	if len(nodes) != 0 {
		t.Fatalf("expected 0 nodes for no-plan user, got %d", len(nodes))
	}

	// 两个套餐并集：p1 含 direct+r1，p2 含 r2
	p1, err := st.CreatePlan(ctx, store.Plan{Name: "P1", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{directSN.ID, r1SN.ID}})
	if err != nil {
		t.Fatalf("create p1: %v", err)
	}
	p2, err := st.CreatePlan(ctx, store.Plan{Name: "P2", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{r2SN.ID}})
	if err != nil {
		t.Fatalf("create p2: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: p1.ID}, time.UTC); err != nil {
		t.Fatalf("bind p1: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: p2.ID}, time.UTC); err != nil {
		t.Fatalf("bind p2: %v", err)
	}

	// 自定义排序：r2(5) -> direct(15) -> r1(25)
	if err := st.ReorderSubNodes(ctx, []store.SubNodeSortItem{
		{ID: r2SN.ID, Sort: 5},
		{ID: directSN.ID, Sort: 15},
		{ID: r1SN.ID, Sort: 25},
	}); err != nil {
		t.Fatalf("reorder: %v", err)
	}
	nodes, err = BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser union: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}
	if nodes[0].Server != "3.3.3.3" || nodes[1].Server != "1.1.1.1" || nodes[2].Server != "2.2.2.2" {
		t.Fatalf("unexpected subscription order: %q, %q, %q", nodes[0].Server, nodes[1].Server, nodes[2].Server)
	}

	// 隐藏 directSN -> 只输出 r2 和 r1
	hide := false
	if _, err := st.UpdateSubNode(ctx, directSN.ID, &hide, nil); err != nil {
		t.Fatalf("hide direct: %v", err)
	}
	nodes, err = BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser hidden direct: %v", err)
	}
	if len(nodes) != 2 || nodes[0].Server != "3.3.3.3" || nodes[1].Server != "2.2.2.2" {
		t.Fatalf("expected [3.3.3.3, 2.2.2.2] after hiding direct, got %+v", nodes)
	}
}
