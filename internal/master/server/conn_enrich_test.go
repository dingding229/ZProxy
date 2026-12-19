package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestEnrichForwardConnections_Single_Range_MultiHop_Deleted(t *testing.T) {
	srv, st, _ := setupInbSortTestServer(t)
	ctx := context.Background()

	// 节点：落地节点、第一跳中转、第二跳中转
	landNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo Land", Address: "198.51.100.21", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create landNode: %v", err)
	}
	hop1Node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo Hop1", Address: "198.51.100.22", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create hop1Node: %v", err)
	}
	hop2Node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo Hop2", Address: "198.51.100.23", TokenHash: "h3"})
	if err != nil {
		t.Fatalf("create hop2Node: %v", err)
	}

	user, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 1. 普通单端口入站 + 单端口中转
	singleInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landNode.ID,
		Tag:          "demo-socks-10800",
		Name:         "Demo Socks",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         10800,
		SettingsJSON: `{"udp":true}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create singleInb: %v", err)
	}
	singleFwds, _, err := st.CreateRelayForwards(ctx, singleInb.ID, []store.RelayCreateItem{
		{NodeID: hop1Node.ID, Port: 11800, Name: "Demo Single Relay", Network: "tcp+udp"},
	})
	if err != nil || len(singleFwds) != 1 {
		t.Fatalf("create single relay: %v", err)
	}
	singleFwd := singleFwds[0]

	// 2. Snell 端口段入站（30000..30020）+ 两跳中转（hop1 -> land, hop2 -> hop1）
	snellSettings, _ := json.Marshal(map[string]any{
		"version":          6,
		"mode":             "default",
		"obfs":             "off",
		"port_range_start": 30000,
		"port_range_end":   30020,
	})
	snellInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landNode.ID,
		Tag:          "demo-snell-30000",
		Name:         "Demo Snell",
		Protocol:     wire.ProtoSnell,
		Listen:       "::",
		Port:         0,
		SettingsJSON: string(snellSettings),
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create snellInb: %v", err)
	}
	allSNs, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatalf("list sub nodes: %v", err)
	}
	var allSNIDs []int64
	for _, sn := range allSNs {
		allSNIDs = append(allSNIDs, sn.ID)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name:       "Demo Plan",
		PeriodKind: store.PeriodNone,
		CountMode:  store.CountModeBoth,
		Multiplier: 1,
		SubNodeIDs: allSNIDs,
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: user.ID,
		PlanID: plan.ID,
	}, nil); err != nil {
		t.Fatalf("create user plan: %v", err)
	}
	if _, err := st.ReconcileAllRangeInboundUserPorts(ctx); err != nil {
		t.Fatalf("sync inbound user ports: %v", err)
	}
	ups, err := st.ListUserPortsByInbound(ctx, snellInb.ID)
	if err != nil || len(ups) == 0 {
		t.Fatalf("expected user port assigned for alice, got %+v err=%v", ups, err)
	}
	aliceOffset := ups[0].Port - 30000

	hop1Fwds, _, err := st.CreateRelayForwards(ctx, snellInb.ID, []store.RelayCreateItem{
		{NodeID: hop1Node.ID, Port: 21000, Name: "Demo Hop1 Snell", Network: "tcp+udp"},
	})
	if err != nil || len(hop1Fwds) != 1 {
		t.Fatalf("create hop1 snell relay: %v", err)
	}
	hop1Fwd := hop1Fwds[0]

	hop2Fwds, _, err := st.CreateChainedRelayForwards(ctx, hop1Fwd.ID, []store.RelayCreateItem{
		{NodeID: hop2Node.ID, Port: 22000, Name: "Demo Hop2 Snell", Network: "tcp+udp"},
	})
	if err != nil || len(hop2Fwds) != 1 {
		t.Fatalf("create hop2 snell relay: %v", err)
	}
	hop2Fwd := hop2Fwds[0]

	// 构造 6 条连接：单端口转发、第一跳端口段转发、第二跳多跳端口段转发、已删除转发、跨节点错配、普通入站
	nids := []int64{hop1Node.ID, hop1Node.ID, hop2Node.ID, hop1Node.ID, landNode.ID, landNode.ID}
	conns := []wire.ConnInfo{
		{ID: "c1", UserID: 0, InboundTag: fmt.Sprintf("fwd-%d", singleFwd.ID)},
		{ID: "c2", UserID: 0, InboundTag: fmt.Sprintf("fwd-%d-%d", hop1Fwd.ID, aliceOffset)},
		{ID: "c3", UserID: 0, InboundTag: fmt.Sprintf("fwd-%d-%d", hop2Fwd.ID, aliceOffset)},
		{ID: "c4", UserID: 0, InboundTag: "fwd-99999-0"},
		{ID: "c5", UserID: 0, InboundTag: fmt.Sprintf("fwd-%d", singleFwd.ID)}, // singleFwd 属于 hop1Node，不属于 landNode
		{ID: "c6", UserID: user.ID, InboundTag: "demo-socks-10800"},
	}

	res := srv.enrichConnections(ctx, nids, conns)

	// c1: 单端口转发
	if !res[0].IsForward || res[0].ForwardID != singleFwd.ID || res[0].ForwardName != "Demo Single Relay" || res[0].ResolvedUserID != 0 || res[0].ForwardDeleted {
		t.Fatalf("c1 single forward mismatch: %+v", res[0])
	}
	// c2: 一跳端口段转发反查出 alice
	if !res[1].IsForward || res[1].ForwardID != hop1Fwd.ID || res[1].ForwardName != "Demo Hop1 Snell" || res[1].ResolvedUserID != user.ID {
		t.Fatalf("c2 hop1 range forward mismatch: %+v (want user %d)", res[1], user.ID)
	}
	// c3: 二跳多跳端口段转发同样反查出 alice
	if !res[2].IsForward || res[2].ForwardID != hop2Fwd.ID || res[2].ForwardName != "Demo Hop2 Snell" || res[2].ResolvedUserID != user.ID {
		t.Fatalf("c3 hop2 multi-hop forward mismatch: %+v (want user %d)", res[2], user.ID)
	}
	// c4: 已删除转发
	if !res[3].IsForward || !res[3].ForwardDeleted || res[3].ForwardName != "" {
		t.Fatalf("c4 deleted forward mismatch: %+v", res[3])
	}
	// c5: 节点不匹配，不得误匹配其他节点转发
	if !res[4].IsForward || !res[4].ForwardDeleted {
		t.Fatalf("c5 cross-node forward should be marked deleted/unmatched: %+v", res[4])
	}
	// c6: 普通入站
	if res[5].IsForward {
		t.Fatalf("c6 regular inbound should not be marked forward: %+v", res[5])
	}
}
