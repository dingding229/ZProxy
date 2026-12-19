package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestExtEntryUserHTTPPutOmitVsNullHistoryAndTopology(t *testing.T) {
	srv, st, cookie := setupInbSortTestServer(t)
	ctx := context.Background()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "203.0.113.10", TokenHash: "tok-extuser-http"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "snell-jp", Protocol: wire.ProtoSnell, Port: 20000,
		SettingsJSON: `{"version":5,"port_range_start":20000,"port_range_end":20009}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create snell inbound: %v", err)
	}
	userA, err := st.CreateUser(ctx, store.User{Name: "demo-alice", SubToken: "tok-srv-a", UUID: "22222222-2222-2222-2222-222222222201", SocksUser: "srv-sa", SocksPass: "pa", Enabled: true})
	if err != nil {
		t.Fatalf("create userA: %v", err)
	}
	userB, err := st.CreateUser(ctx, store.User{Name: "demo-bob", SubToken: "tok-srv-b", UUID: "22222222-2222-2222-2222-222222222202", SocksUser: "srv-sb", SocksPass: "pb", Enabled: true})
	if err != nil {
		t.Fatalf("create userB: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO user_ports (node_id, user_id, inbound_id, port) VALUES (?, ?, ?, 20000), (?, ?, ?, 20004)`,
		node.ID, userA.ID, inb.ID, node.ID, userB.ID, inb.ID); err != nil {
		t.Fatalf("insert user_ports: %v", err)
	}

	// 1. POST 创建绑定给 userB 的外部入口
	wCreate := portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/inbounds/%d/ext-entries", inb.ID), cookie, map[string]any{
		"name":    "Ext-Bob",
		"host":    "203.0.113.60",
		"port":    35000,
		"user_id": userB.ID,
		"enabled": true,
	})
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST ext-entry: %d %s", wCreate.Code, wCreate.Body.String())
	}
	var createResp struct {
		ExtEntry store.ExtEntry `json:"ext_entry"`
	}
	if err := json.Unmarshal(wCreate.Body.Bytes(), &createResp); err != nil {
		t.Fatalf("decode create resp: %v", err)
	}
	ee := createResp.ExtEntry
	if ee.UserID == nil || *ee.UserID != userB.ID || ee.UserName != "demo-bob" || ee.UserPort != 20004 || ee.UserPortUnassigned || ee.PortSpan != 1 || ee.PortEnd != 35000 || ee.TargetListenPort != 20004 {
		t.Fatalf("unexpected created ext_entry: %+v", ee)
	}

	// 2. PUT 省略 user_id → 保持绑定 userB 不变
	wPutOmit := portCheckReq(t, srv, http.MethodPut, fmt.Sprintf("/api/ext-entries/%d", ee.ID), cookie, map[string]any{
		"name": "Ext-Bob-Renamed",
	})
	if wPutOmit.Code != http.StatusOK {
		t.Fatalf("PUT omit user_id: %d %s", wPutOmit.Code, wPutOmit.Body.String())
	}
	var putOmitResp struct {
		ExtEntry store.ExtEntry `json:"ext_entry"`
	}
	if err := json.Unmarshal(wPutOmit.Body.Bytes(), &putOmitResp); err != nil {
		t.Fatalf("decode put omit resp: %v", err)
	}
	if putOmitResp.ExtEntry.UserID == nil || *putOmitResp.ExtEntry.UserID != userB.ID || putOmitResp.ExtEntry.Name != "Ext-Bob-Renamed" {
		t.Fatalf("PUT omit must preserve user_id=%d, got %+v", userB.ID, putOmitResp.ExtEntry)
	}

	// 3. PUT 显式传 user_id: null → 切回整段（port_span=10, user_id=nil）
	wPutNull := portCheckReq(t, srv, http.MethodPut, fmt.Sprintf("/api/ext-entries/%d", ee.ID), cookie, map[string]any{
		"user_id": nil,
	})
	if wPutNull.Code != http.StatusOK {
		t.Fatalf("PUT null user_id: %d %s", wPutNull.Code, wPutNull.Body.String())
	}
	var putNullResp struct {
		ExtEntry store.ExtEntry `json:"ext_entry"`
	}
	if err := json.Unmarshal(wPutNull.Body.Bytes(), &putNullResp); err != nil {
		t.Fatalf("decode put null resp: %v", err)
	}
	if putNullResp.ExtEntry.UserID != nil || putNullResp.ExtEntry.PortSpan != 10 || putNullResp.ExtEntry.PortEnd != 35009 {
		t.Fatalf("PUT null must revert to full range, got %+v", putNullResp.ExtEntry)
	}

	// 重新绑定回 userB，验证 /api/sub-nodes 与 /api/users/{id}/sub-nodes
	wRebind := portCheckReq(t, srv, http.MethodPut, fmt.Sprintf("/api/ext-entries/%d", ee.ID), cookie, map[string]any{
		"user_id": userB.ID,
	})
	if wRebind.Code != http.StatusOK {
		t.Fatalf("PUT rebind userB: %d %s", wRebind.Code, wRebind.Body.String())
	}

	// 建套餐包含该外部订阅节点，分配给 A 和 B
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "ExtUserPlan", PeriodKind: "none", CountMode: "both", Multiplier: 1,
		SubNodeIDs: []int64{ee.SubNodeID},
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: userA.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("assign plan A: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: userB.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("assign plan B: %v", err)
	}

	// /api/users/{A}/sub-nodes 不包含绑定给 B 的外部入口；/api/users/{B}/sub-nodes 包含且 mapped_port=35000
	wSubA := portCheckReq(t, srv, http.MethodGet, fmt.Sprintf("/api/users/%d/sub-nodes", userA.ID), cookie, nil)
	if wSubA.Code != http.StatusOK || strings.Contains(wSubA.Body.String(), "Ext-Bob") {
		t.Fatalf("user A sub-nodes must not include user B's bound ext entry: %d %s", wSubA.Code, wSubA.Body.String())
	}
	wSubB := portCheckReq(t, srv, http.MethodGet, fmt.Sprintf("/api/users/%d/sub-nodes", userB.ID), cookie, nil)
	if wSubB.Code != http.StatusOK {
		t.Fatalf("user B sub-nodes: %d %s", wSubB.Code, wSubB.Body.String())
	}
	var subBResp struct {
		SubNodes []store.SubNode `json:"sub_nodes"`
	}
	if err := json.Unmarshal(wSubB.Body.Bytes(), &subBResp); err != nil {
		t.Fatalf("decode user B sub-nodes: %v", err)
	}
	if len(subBResp.SubNodes) != 1 || subBResp.SubNodes[0].MappedPort != 35000 || subBResp.SubNodes[0].ExtEntryUserName != "demo-bob" {
		t.Fatalf("user B sub-nodes mismatch: %+v", subBResp.SubNodes)
	}

	// 4. 拓扑归属：同一来源 IP 203.0.113.60，userB 归为 hidden_ext/via=ext_entry，userA 绝不能归到 userB 的外部入口
	now := store.Now()
	extFull, err := st.GetExtEntry(ctx, ee.ID)
	if err != nil {
		t.Fatalf("GetExtEntry: %v", err)
	}
	topoIn := topologyBuildInput{
		NowUnix:      now,
		Nodes:        []store.Node{node},
		NodeStatuses: map[int64]hub.NodeStatus{node.ID: {Online: true}},
		Inbounds:     []store.Inbound{inb},
		ExtEntries:   []store.ExtEntry{extFull},
		SubNodes:     subBResp.SubNodes,
		SubNodeUsers: map[int64][]store.UserIDName{
			ee.SubNodeID: {{ID: userA.ID, Name: userA.Name}, {ID: userB.ID, Name: userB.Name}},
		},
		UserNames: map[int64]string{userA.ID: userA.Name, userB.ID: userB.Name},
		ConnSnap: &topologyConnSnapshot{
			CollectedAt: time.Unix(now, 0),
			ConnsByNode: map[int64][]topologyConnSample{
				node.ID: {
					{NodeID: node.ID, Conn: wire.ConnInfo{ID: "ca", InboundTag: "snell-jp", UserID: userA.ID, Source: "203.0.113.60:40001", Destination: "example.com:443"}},
					{NodeID: node.ID, Conn: wire.ConnInfo{ID: "cb", InboundTag: "snell-jp", UserID: userB.ID, Source: "203.0.113.60:40002", Destination: "example.com:443"}},
				},
			},
			PartialSet: map[int64]bool{},
		},
	}
	g := buildTopologyGraph(topoIn)
	lk := g.LinkByID[fmt.Sprintf("ext:%d", ee.ID)]
	if extFull.UserPort <= 0 || lk.To.Port == nil || *lk.To.Port != extFull.UserPort || lk.UserCount != 1 {
		t.Fatalf("topology ext link expected to.port=%d user_count=1, got %+v", extFull.UserPort, lk)
	}
	src := buildTopologySources(topoIn, g)
	byU := map[int64]topologyUserSourcesDTO{}
	for _, u := range src.Users {
		byU[u.UserID] = u
	}
	if byU[userB.ID].Via != "ext_entry" || byU[userB.ID].Sources[0].Kind != "hidden_ext" || byU[userB.ID].Sources[0].IP != nil {
		t.Fatalf("userB expected via=ext_entry hidden_ext(nil ip), got %+v", byU[userB.ID])
	}
	if len(byU[userB.ID].Routes) != 1 || byU[userB.ID].Routes[0].Ambiguous || len(byU[userB.ID].Routes[0].LinkIDs) != 1 || byU[userB.ID].Routes[0].LinkIDs[0] != fmt.Sprintf("ext:%d", ee.ID) {
		t.Fatalf("userB expected unique ext link, got %+v", byU[userB.ID].Routes)
	}
	// userA 来源命中 userB 的外部入口 IP：绝不能显示为普通访客 IP，应记 hidden_ext 且不关联具体入口、链路和订阅节点
	if byU[userA.ID].Sources[0].Kind != "hidden_ext" || byU[userA.ID].Sources[0].IP != nil || len(byU[userA.ID].Sources[0].SubNodeIDs) != 0 {
		t.Fatalf("userA hitting userB's ext IP must be hidden_ext with nil IP and no sub_node_ids, got %+v", byU[userA.ID].Sources)
	}
	if len(byU[userA.ID].Routes) != 1 || !byU[userA.ID].Routes[0].Ambiguous || len(byU[userA.ID].Routes[0].LinkIDs) != 0 {
		t.Fatalf("userA hitting userB's ext IP must not associate ext link, got %+v", byU[userA.ID].Routes)
	}

	// 5. 删除用户后通过 config_history 恢复快照 → 返回明确中文错误
	snapRaw, _ := json.Marshal(store.ExtEntrySnapshot{
		ID: ee.ID, InboundID: &inb.ID, UserID: &userB.ID, Name: "Ext-Bob", Host: "203.0.113.60", Port: 35000, Enabled: true,
	})
	if err := st.DeleteUser(ctx, userB.ID); err != nil {
		t.Fatalf("delete userB: %v", err)
	}
	_, rerr := srv.restoreExtEntryFromHistory(ctx, fmt.Sprintf("%d", ee.ID), snapRaw)
	if rerr == nil || !strings.Contains(rerr.Error(), "关联的用户已不存在") {
		t.Fatalf("expected clear Chinese error on restore with deleted user, got %v", rerr)
	}
}

// TestExtEntryUserTopologyNoExtIPLeakAcrossAllThreePaths 验证直连、转发实时连接、转发日志回退三条路径上，
// 来源 IP 命中绑定给他人（userB）的外部入口时，绝不把外部服务器 IP 作为访客 IP 输出给 userA，
// 均记为 hidden_ext（ip=nil）且不关联具体入口、链路或订阅节点。
func TestExtEntryUserTopologyNoExtIPLeakAcrossAllThreePaths(t *testing.T) {
	now := int64(1700030000)
	relay := store.Node{ID: 1, Name: "Demo HK", Address: "198.51.100.10", ReportedIPv4: "198.51.100.10", Enabled: true}
	landing := store.Node{ID: 2, Name: "Demo JP", Address: "203.0.113.10", Enabled: true}

	inbSnell := store.Inbound{
		ID: 10, NodeID: 2, Tag: "snell-jp", Protocol: wire.ProtoSnell, Port: 20000,
		SettingsJSON: `{"version":5,"port_range_start":20000,"port_range_end":20009}`, Enabled: true,
	}
	fwd := store.Forward{
		ID: 100, NodeID: 1, Name: "HK->JP", Port: 21000, PortSpan: 10, Network: "tcp",
		Enabled: true, ConnLog: true, RelayInboundID: int64Ptr(10), RelayLandingNodeID: 2,
		Targets: []wire.ForwardTarget{{Addr: "203.0.113.10:20000"}},
	}
	chains := map[int64]store.ForwardChain{
		100: {
			Hops:           []store.ChainHop{{ForwardID: 100, NodeID: 1, Port: 21000}},
			LandingInbound: inbSnell,
			LandingNode:    landing,
		},
	}

	userAID, userBID := int64(1), int64(2)
	extDirectB := store.ExtEntry{
		ID: 1, InboundID: int64Ptr(10), UserID: &userBID, Name: "Ext-Direct-Bob",
		Host: "203.0.113.60", Port: 35001, Enabled: true, EffectiveEnabled: true,
		SubNodeID: 201, LandingInboundID: 10, LandingNodeID: 2, LandingInboundPort: 20000,
		TargetNodeID: 2, TargetNodeAddress: "203.0.113.10", TargetListenPort: 20003, UserPort: 20003,
	}
	extFwdB := store.ExtEntry{
		ID: 2, ForwardID: int64Ptr(100), UserID: &userBID, Name: "Ext-Fwd-Bob",
		Host: "203.0.113.61", Port: 35002, Enabled: true, EffectiveEnabled: true,
		SubNodeID: 202, LandingInboundID: 10, LandingNodeID: 2, LandingInboundPort: 20000,
		TargetNodeID: 1, TargetNodeAddress: "198.51.100.10", TargetListenPort: 21003, UserPort: 20003,
		Chain: chains[100].Hops,
	}
	subNodes := []store.SubNode{
		{ID: 1, Kind: store.SubNodeKindDirect, InboundID: 10, LandingNodeID: 2, InboundPort: 20000, Visible: true},
		{ID: 2, Kind: store.SubNodeKindRelay, InboundID: 10, ForwardID: int64Ptr(100), LandingNodeID: 2, RelayNodeID: 1, Visible: true},
		{ID: 201, Kind: store.SubNodeKindExternal, InboundID: 10, ExtEntryID: int64Ptr(1), ExtEntryUserID: &userBID, LandingNodeID: 2, Visible: true},
		{ID: 202, Kind: store.SubNodeKindExternal, InboundID: 10, ExtEntryID: int64Ptr(2), ExtEntryUserID: &userBID, LandingNodeID: 2, Visible: true},
	}

	baseIn := topologyBuildInput{
		NowUnix:      now,
		Nodes:        []store.Node{relay, landing},
		NodeStatuses: map[int64]hub.NodeStatus{1: {Online: true}, 2: {Online: true}},
		Inbounds:     []store.Inbound{inbSnell},
		Forwards:     []store.Forward{fwd},
		Chains:       chains,
		SubNodes:     subNodes,
		ExtEntries:   []store.ExtEntry{extDirectB, extFwdB},
		UserNames:    map[int64]string{userAID: "demo-alice", userBID: "demo-bob"},
		UserPorts: []store.InboundUserPort{
			{InboundID: 10, UserID: userAID, Port: 20000}, // offset 0
			{InboundID: 10, UserID: userBID, Port: 20003}, // offset 3
		},
	}

	// 1. 直连路径：userA 来源为 extDirectB 的 IP (203.0.113.60)
	inDirect := baseIn
	inDirect.ConnSnap = &topologyConnSnapshot{
		CollectedAt: time.Unix(now, 0),
		ConnsByNode: map[int64][]topologyConnSample{
			2: {{NodeID: 2, Conn: wire.ConnInfo{ID: "d1", InboundTag: "snell-jp", UserID: userAID, Source: "203.0.113.60:40001", Destination: "example.com:443"}}},
		},
		PartialSet: map[int64]bool{},
	}
	srcDirect := buildTopologySources(inDirect, buildTopologyGraph(inDirect))
	uDirect := srcDirect.Users[0]
	if uDirect.Sources[0].Kind != "hidden_ext" || uDirect.Sources[0].IP != nil || len(uDirect.Sources[0].SubNodeIDs) != 0 {
		t.Fatalf("direct path: expected hidden_ext(nil ip, no sub_nodes), got %+v", uDirect.Sources)
	}
	if !uDirect.Routes[0].Ambiguous || len(uDirect.Routes[0].LinkIDs) != 0 {
		t.Fatalf("direct path: must not attach ext link, got %+v", uDirect.Routes)
	}

	// 2. 转发实时连接路径：userA 经 fwd-100-0，第一跳实时来源为 extFwdB 的 IP (203.0.113.61)
	inFwdLive := baseIn
	inFwdLive.ConnSnap = &topologyConnSnapshot{
		CollectedAt: time.Unix(now, 0),
		ConnsByNode: map[int64][]topologyConnSample{
			1: {{NodeID: 1, Conn: wire.ConnInfo{ID: "f1", InboundTag: "fwd-100-0", Source: "203.0.113.61:41001", Destination: "203.0.113.10:20000"}}},
			2: {{NodeID: 2, Conn: wire.ConnInfo{ID: "l1", InboundTag: "snell-jp", UserID: userAID, Source: "198.51.100.10:51001", Destination: "example.com:443"}}},
		},
		PartialSet: map[int64]bool{},
	}
	srcFwdLive := buildTopologySources(inFwdLive, buildTopologyGraph(inFwdLive))
	uFwdLive := srcFwdLive.Users[0]
	if uFwdLive.Sources[0].Kind != "hidden_ext" || uFwdLive.Sources[0].IP != nil || len(uFwdLive.Sources[0].SubNodeIDs) != 0 {
		t.Fatalf("fwd live path: expected hidden_ext(nil ip, no sub_nodes), got %+v", uFwdLive.Sources)
	}
	if !uFwdLive.Routes[0].Ambiguous || strings.Contains(strings.Join(uFwdLive.Routes[0].LinkIDs, ","), "ext:") {
		t.Fatalf("fwd live path: must not attach ext:2 link to userA, got %+v", uFwdLive.Routes)
	}

	// 3. 转发日志回退路径：relay partial，第一跳 forward_conn_logs 中 userA 端口 20000 的来源为 extFwdB 的 IP (203.0.113.61)
	inFwdRecent := baseIn
	inFwdRecent.RecentConnLogs = []store.ForwardConnLog{
		{ID: 1, Ts: now - 10, ForwardID: 100, Network: "tcp", Source: "203.0.113.61:42001", Target: "203.0.113.10:20000"},
	}
	inFwdRecent.ConnSnap = &topologyConnSnapshot{
		CollectedAt: time.Unix(now, 0),
		ConnsByNode: map[int64][]topologyConnSample{
			2: {{NodeID: 2, Conn: wire.ConnInfo{ID: "l2", InboundTag: "snell-jp", UserID: userAID, Source: "198.51.100.10:51002", Destination: "example.com:443"}}},
		},
		PartialNodes: []topologyPartialNodeDTO{{NodeID: 1, Name: "Demo HK", Reason: "timeout"}},
		PartialSet:   map[int64]bool{1: true},
	}
	srcFwdRecent := buildTopologySources(inFwdRecent, buildTopologyGraph(inFwdRecent))
	uFwdRecent := srcFwdRecent.Users[0]
	if len(uFwdRecent.Sources) != 1 || uFwdRecent.Sources[0].Kind != "hidden_ext" || uFwdRecent.Sources[0].IP != nil || len(uFwdRecent.Sources[0].SubNodeIDs) != 0 {
		t.Fatalf("fwd recent log path: expected hidden_ext(nil ip, no sub_nodes), got %+v", uFwdRecent.Sources)
	}
}
