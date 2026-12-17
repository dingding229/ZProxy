package subscription

import (
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestExpandNodesUserBoundExternalEntry(t *testing.T) {
	node := store.Node{ID: 1, Name: "Demo JP", Address: "203.0.113.10", Enabled: true}
	inbSnell := store.Inbound{
		ID: 10, NodeID: 1, Tag: "snell-jp", Name: "Snell JP", Protocol: wire.ProtoSnell, Port: 20000,
		SettingsJSON: `{"version":5,"port_range_start":20000,"port_range_end":20009}`, Enabled: true,
	}

	userA := store.User{ID: 1, Name: "demo-alice", SnellPSK: "psk-alice", Enabled: true}
	userB := store.User{ID: 2, Name: "demo-bob", SnellPSK: "psk-bob", Enabled: true}

	extID := int64(50)
	subNodes := []store.SubNode{
		{ID: 1, Kind: store.SubNodeKindDirect, InboundID: 10, Visible: true, Sort: 10},
		{
			ID: 2, Kind: store.SubNodeKindExternal, InboundID: 10, ExtEntryID: &extID,
			ExtEntryName: "Ext-Bob", ExtEntryHost: "203.0.113.60", ExtEntryPort: 38888,
			ExtEntryUserID: &userB.ID, ExtEntryUserName: userB.Name,
			Visible: true, Sort: 20,
		},
	}
	extEntries := map[int64][]store.ExtEntrySub{
		10: {{
			ID: extID, InboundID: &inbSnell.ID, UserID: &userB.ID, LandingInboundID: 10,
			Name: "Ext-Bob", Host: "203.0.113.60", Port: 38888, Enabled: true, EffectiveEnabled: true,
		}},
	}

	// 1. 用户 A（即使套餐包含该外部订阅节点）看不到绑定给用户 B 的外部入口
	nodesA := ExpandNodes(ExpandInput{
		User:       userA,
		Nodes:      map[int64]store.Node{1: node},
		Inbounds:   []store.Inbound{inbSnell},
		ExtEntries: extEntries,
		UserPorts:  map[int64]int{10: 20000},
		SubNodes:   subNodes,
	})
	for _, n := range nodesA {
		if n.Entry == EntryExternal {
			t.Fatalf("user A must NOT see external entry bound to user B: %+v", n)
		}
	}

	// 2. 用户 B（落地端口 20003，offset=3）看到该外部入口，且端口就是 38888（不加偏移 3）
	nodesB := ExpandNodes(ExpandInput{
		User:       userB,
		Nodes:      map[int64]store.Node{1: node},
		Inbounds:   []store.Inbound{inbSnell},
		ExtEntries: extEntries,
		UserPorts:  map[int64]int{10: 20003},
		SubNodes:   subNodes,
	})
	var foundExtB *Node
	for i := range nodesB {
		if nodesB[i].Entry == EntryExternal {
			foundExtB = &nodesB[i]
		}
	}
	if foundExtB == nil {
		t.Fatal("user B must see its bound external entry")
	}
	if foundExtB.Server != "203.0.113.60" || foundExtB.Port != 38888 {
		t.Fatalf("user B external entry expected 203.0.113.60:38888 (no offset), got %s:%d", foundExtB.Server, foundExtB.Port)
	}

	// 3. 用户 B 当前未分配端口时，不输出
	nodesBNoPort := ExpandNodes(ExpandInput{
		User:       userB,
		Nodes:      map[int64]store.Node{1: node},
		Inbounds:   []store.Inbound{inbSnell},
		ExtEntries: extEntries,
		UserPorts:  map[int64]int{},
		SubNodes:   subNodes,
	})
	for _, n := range nodesBNoPort {
		if n.Entry == EntryExternal {
			t.Fatalf("unassigned user B must NOT get external entry: %+v", n)
		}
	}

	// 4. 预览名称里的端口为绑定外部端口 38888（不加偏移）
	_, disp := RenderSubNodeNames(subNodes[1], "", "{relay}:{port}")
	if disp != "Ext-Bob:38888" {
		t.Fatalf("preview display name expected Ext-Bob:38888, got %q", disp)
	}
}
