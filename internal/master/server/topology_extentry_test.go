package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestTopologyExtEntriesGraphPathsAndAttribution 覆盖外部入口接入的全部核心场景：
// 1. 直连落地外部入口：ext_entries[]、links[](ext_no_agent 且不计入 links_unknown)、paths[] 2 跳、via=ext_entry、hidden_ext(ip=null，不查 Geo)；
// 2. 指向单跳/多跳中转的外部入口：paths[] 3/4 跳、不影响原有中转唯一路径、下游故障时外部订阅节点计入 sub_node_ids 与 affected_sub_nodes；
// 3. 共用端口经中转：第一跳全外部入口→hidden_ext+link_ids 前置 ext:<id>；混合→保持 unknown_relay；
// 4. 域名异步解析：未解析按普通访客，解析命中后归为 hidden_ext；
// 5. 同 IP 匹配多个外部入口：不写 ext link、ambiguous=true；
// 6. 停用/下游停用→disabled；目标已删除安全不报错；
// 7. 同一用户同时直连与经外部入口→via=mixed、两条 route 分开统计、合计=落地连接数；
// 8. 外部入口 IP 同时是自有中转服务器→中转判定优先。
func TestTopologyExtEntriesGraphPathsAndAttribution(t *testing.T) {
	now := int64(1700010000)

	entry := store.Node{ID: 1, Name: "entry", Address: "198.51.100.1", ReportedIPv4: "198.51.100.1", Enabled: true}
	relay := store.Node{ID: 2, Name: "relay", Address: "198.51.100.2", ReportedIPv4: "198.51.100.2", Enabled: true}
	landing := store.Node{ID: 3, Name: "landing", Address: "203.0.113.3", Enabled: true}

	inb := store.Inbound{ID: 10, NodeID: 3, Tag: "vless-10", Protocol: wire.ProtoVLESS, Port: 443, Enabled: true}
	inbMultiExt := store.Inbound{ID: 11, NodeID: 3, Tag: "vless-11", Protocol: wire.ProtoVLESS, Port: 8443, Enabled: true}

	fwdR := store.Forward{ID: 102, NodeID: 2, Name: "r->l", Port: 20002, Network: "tcp", Enabled: true, HealthCheck: true, RelayInboundID: int64Ptr(10), RelayLandingNodeID: 3, Targets: []wire.ForwardTarget{{Addr: "203.0.113.3:443"}}}
	fwdE := store.Forward{ID: 101, NodeID: 1, Name: "e->r", Port: 20001, Network: "tcp", Enabled: true, RelayForwardID: int64Ptr(102), Targets: []wire.ForwardTarget{{Addr: "198.51.100.2:20002"}}}

	chains := map[int64]store.ForwardChain{
		102: {Hops: []store.ChainHop{{ForwardID: 102, NodeID: 2, Port: 20002}}, LandingInbound: inb, LandingNode: landing},
		101: {Hops: []store.ChainHop{{ForwardID: 101, NodeID: 1, Port: 20001}, {ForwardID: 102, NodeID: 2, Port: 20002}}, LandingInbound: inb, LandingNode: landing},
	}

	// 外部入口集合
	// ext 1: 直连落地入站 10（IP 字面量 203.0.113.50）
	extDirect := store.ExtEntry{
		ID: 1, InboundID: int64Ptr(10), Name: "Ext-Direct", Host: "203.0.113.50", Port: 30001,
		Enabled: true, EffectiveEnabled: true, SubNodeID: 201,
		LandingInboundID: 10, LandingNodeID: 3, LandingInboundPort: 443,
		TargetNodeID: 3, TargetNodeAddress: "203.0.113.3", TargetListenPort: 443, TargetNetwork: "tcp",
	}
	// ext 2: 指向单跳中转 fwd 102（域名 ext.example.com，无 source_ips）
	extRelay1 := store.ExtEntry{
		ID: 2, ForwardID: int64Ptr(102), Name: "Ext-Relay1", Host: "ext.example.com", Port: 30002,
		Enabled: true, EffectiveEnabled: true, SubNodeID: 202,
		LandingInboundID: 10, LandingNodeID: 3, LandingInboundPort: 443,
		TargetNodeID: 2, TargetNodeAddress: "198.51.100.2", TargetListenPort: 20002, TargetNetwork: "tcp",
		Chain: chains[102].Hops,
	}
	// ext 3: 指向 2 跳中转 fwd 101（source_ips=203.0.113.60）
	extRelay2 := store.ExtEntry{
		ID: 3, ForwardID: int64Ptr(101), Name: "Ext-Relay2", Host: "edge.example.com", SourceIPs: "203.0.113.60", Port: 30003,
		Enabled: true, EffectiveEnabled: true, SubNodeID: 203,
		LandingInboundID: 10, LandingNodeID: 3, LandingInboundPort: 443,
		TargetNodeID: 1, TargetNodeAddress: "198.51.100.1", TargetListenPort: 20001, TargetNetwork: "tcp",
		Chain: chains[101].Hops,
	}
	// ext 4 & ext 5: 同一 IP 203.0.113.70 指向同一落地入站 11 → 同 IP 多入口应 ambiguous=true 且不写 ext link
	extDupA := store.ExtEntry{
		ID: 4, InboundID: int64Ptr(11), Name: "Ext-DupA", Host: "203.0.113.70", Port: 30004,
		Enabled: true, EffectiveEnabled: true, SubNodeID: 204,
		LandingInboundID: 11, LandingNodeID: 3, LandingInboundPort: 8443,
		TargetNodeID: 3, TargetNodeAddress: "203.0.113.3", TargetListenPort: 8443, TargetNetwork: "tcp",
	}
	extDupB := store.ExtEntry{
		ID: 5, InboundID: int64Ptr(11), Name: "Ext-DupB", Host: "203.0.113.70", Port: 30005,
		Enabled: true, EffectiveEnabled: true, SubNodeID: 205,
		LandingInboundID: 11, LandingNodeID: 3, LandingInboundPort: 8443,
		TargetNodeID: 3, TargetNodeAddress: "203.0.113.3", TargetListenPort: 8443, TargetNetwork: "tcp",
	}
	// ext 6: 已停用（或下游停用）→ disabled
	extDisabled := store.ExtEntry{
		ID: 6, InboundID: int64Ptr(10), Name: "Ext-Disabled", Host: "203.0.113.80", Port: 30006,
		Enabled: false, EffectiveEnabled: false, SubNodeID: 206,
		LandingInboundID: 10, LandingNodeID: 3, LandingInboundPort: 443,
		TargetNodeID: 3, TargetNodeAddress: "203.0.113.3", TargetListenPort: 443, TargetNetwork: "tcp",
	}
	// ext 7: 指向已删除目标（TargetNodeID=0）→ 安全不报错
	extDangling := store.ExtEntry{
		ID: 7, InboundID: int64Ptr(9999), Name: "Ext-Dangling", Host: "203.0.113.81", Port: 30007,
		Enabled: true, EffectiveEnabled: false,
	}
	// ext 8: Host 恰好等于我们自己的中转服务器 IP 198.51.100.2（指向落地入站 10）→ 中转判定必须优先于外部入口
	extSameAsRelay := store.ExtEntry{
		ID: 8, InboundID: int64Ptr(10), Name: "Ext-SameAsRelay", Host: "198.51.100.2", Port: 30008,
		Enabled: true, EffectiveEnabled: true, SubNodeID: 208,
		LandingInboundID: 10, LandingNodeID: 3, LandingInboundPort: 443,
		TargetNodeID: 3, TargetNodeAddress: "203.0.113.3", TargetListenPort: 443, TargetNetwork: "tcp",
	}

	subNodes := []store.SubNode{
		{ID: 1, Kind: store.SubNodeKindDirect, InboundID: 10, LandingNodeID: 3, InboundPort: 443, Visible: true, DisplayName: "Direct"},
		{ID: 2, Kind: store.SubNodeKindRelay, InboundID: 10, ForwardID: int64Ptr(102), LandingNodeID: 3, RelayNodeID: 2, Visible: true, DisplayName: "Relay->Land"},
		{ID: 3, Kind: store.SubNodeKindRelay, InboundID: 10, ForwardID: int64Ptr(101), LandingNodeID: 3, RelayNodeID: 1, Visible: true, DisplayName: "Entry->Relay->Land"},
		{ID: 201, Kind: store.SubNodeKindExternal, InboundID: 10, ExtEntryID: int64Ptr(1), LandingNodeID: 3, InboundPort: 443, ExtEntryPort: 30001, Visible: true, DisplayName: "Ext-Direct"},
		{ID: 202, Kind: store.SubNodeKindExternal, InboundID: 10, ExtEntryID: int64Ptr(2), LandingNodeID: 3, InboundPort: 443, ExtEntryPort: 30002, Visible: true, DisplayName: "Ext-Relay1"},
		{ID: 203, Kind: store.SubNodeKindExternal, InboundID: 10, ExtEntryID: int64Ptr(3), LandingNodeID: 3, InboundPort: 443, ExtEntryPort: 30003, Visible: true, DisplayName: "Ext-Relay2"},
		{ID: 204, Kind: store.SubNodeKindExternal, InboundID: 11, ExtEntryID: int64Ptr(4), LandingNodeID: 3, InboundPort: 8443, ExtEntryPort: 30004, Visible: true, DisplayName: "Ext-DupA"},
		{ID: 205, Kind: store.SubNodeKindExternal, InboundID: 11, ExtEntryID: int64Ptr(5), LandingNodeID: 3, InboundPort: 8443, ExtEntryPort: 30005, Visible: true, DisplayName: "Ext-DupB"},
	}

	var geoCalledWithExtIP bool
	geoLookup := func(ip string) (string, string, string) {
		if strings.HasPrefix(ip, "203.0.113.") {
			geoCalledWithExtIP = true
		}
		return "US", "CA", "ExampleISP"
	}

	// 场景 1：fwdR 健康检查失败（down），校验 ext 2 / ext 3 的订阅节点计入 fwd:102 的 sub_node_ids 和 summary.affected_sub_nodes；
	// 同时检验 ext_entry 链路状态、不计入 links_unknown、paths 跳数与角色深度不受影响。
	in := topologyBuildInput{
		NowUnix: now,
		Nodes:   []store.Node{entry, relay, landing},
		NodeStatuses: map[int64]hub.NodeStatus{
			1: {Online: true},
			2: {Online: true, Heartbeat: &wire.Heartbeat{
				ForwardHealth: []wire.ForwardHealth{
					{ForwardID: 102, Targets: []wire.TargetHealth{{Addr: "203.0.113.3:443", OK: false, Error: "refused", CheckedAt: now - 5}}},
				},
			}},
			3: {Online: true},
		},
		Inbounds:   []store.Inbound{inb, inbMultiExt},
		Forwards:   []store.Forward{fwdE, fwdR},
		Chains:     chains,
		SubNodes:   subNodes,
		ExtEntries: []store.ExtEntry{extDirect, extRelay1, extRelay2, extDupA, extDupB, extDisabled, extDangling, extSameAsRelay},
		ExtResolvedIPs: map[string][]netip.Addr{
			"ext.example.com": {netip.MustParseAddr("203.0.113.55")},
		},
		UserNames: map[int64]string{
			1: "u-direct-ext",
			2: "u-mixed",
			3: "u-multi-ext-relay",
			4: "u-dup-ext",
		},
		SubNodeUsers: map[int64][]store.UserIDName{
			201: {{ID: 1, Name: "u-direct-ext"}},
			203: {{ID: 3, Name: "u-multi-ext-relay"}},
		},
		ConnSnap: &topologyConnSnapshot{
			CollectedAt:  time.Unix(now, 0),
			HasPrevDelta: true,
			ConnsByNode: map[int64][]topologyConnSample{
				// Entry 上 fwd-101 实时连接全部来自 ext 3 (203.0.113.60)
				1: {{NodeID: 1, Conn: wire.ConnInfo{ID: "e1", InboundTag: "fwd-101", Source: "203.0.113.60:40001"}}},
				// Relay 上 fwd-102 实时连接全部来自 Entry (198.51.100.1) → 唯一确定 2 跳 E->R->L
				2: {{NodeID: 2, Conn: wire.ConnInfo{ID: "r1", InboundTag: "fwd-102", Source: "198.51.100.1:40002"}}},
				3: {
					// user 1: 仅经 ext 1 (203.0.113.50) 直连落地
					{NodeID: 3, Conn: wire.ConnInfo{ID: "l1", InboundTag: "vless-10", UserID: 1, Source: "203.0.113.50:50001", Destination: "a.example.com:443"}, Rate: &topologyConnRate{UpBps: 10, DownBps: 20}},
					// user 2: 同时普通直连 (192.0.2.2) 与经 ext 1 (203.0.113.50) → via=mixed，两条 route
					{NodeID: 3, Conn: wire.ConnInfo{ID: "l2a", InboundTag: "vless-10", UserID: 2, Source: "192.0.2.2:50002", Destination: "b.example.com:443"}, Rate: &topologyConnRate{UpBps: 5, DownBps: 5}},
					{NodeID: 3, Conn: wire.ConnInfo{ID: "l2b", InboundTag: "vless-10", UserID: 2, Source: "203.0.113.50:50003", Destination: "b.example.com:443"}, Rate: &topologyConnRate{UpBps: 15, DownBps: 15}},
					// user 3: 经 ext 3 -> Entry -> Relay -> Landing（落地看到 Relay IP 198.51.100.2，即使 ext 8 也配了 198.51.100.2 仍优先按中转判定！）
					{NodeID: 3, Conn: wire.ConnInfo{ID: "l3", InboundTag: "vless-10", UserID: 3, Source: "198.51.100.2:50004", Destination: "c.example.com:443"}, Rate: &topologyConnRate{UpBps: 20, DownBps: 30}},
					// user 4: 经同 IP 多入口 (203.0.113.70 -> ext 4 & ext 5)
					{NodeID: 3, Conn: wire.ConnInfo{ID: "l4", InboundTag: "vless-11", UserID: 4, Source: "203.0.113.70:50005", Destination: "d.example.com:443"}},
				},
			},
			PartialSet: map[int64]bool{},
		},
		GeoLookup: geoLookup,
	}

	g := buildTopologyGraph(in)

	// 校验 ext_entries[]
	if len(g.Response.ExtEntries) != 8 {
		t.Fatalf("expected 8 ext_entries, got %d", len(g.Response.ExtEntries))
	}
	extDTOByID := map[int64]topologyExtEntryDTO{}
	for _, e := range g.Response.ExtEntries {
		extDTOByID[e.ID] = e
	}
	if extDTOByID[1].TargetServerID != 3 || extDTOByID[1].TargetLinkID != nil || extDTOByID[1].TargetPort != 443 {
		t.Fatalf("ext 1 DTO mismatch: %+v", extDTOByID[1])
	}
	if extDTOByID[3].TargetServerID != 1 || extDTOByID[3].TargetLinkID == nil || *extDTOByID[3].TargetLinkID != "fwd:101" || extDTOByID[3].TargetPort != 20001 {
		t.Fatalf("ext 3 DTO mismatch: %+v", extDTOByID[3])
	}

	// 校验 ext_entry 链路状态、速率/连接数/延迟为 nil、不计入 summary.links_unknown
	lk1 := g.LinkByID["ext:1"]
	if lk1.Kind != "ext_entry" || lk1.Status != "unknown" || lk1.Reason == nil || *lk1.Reason != "ext_no_agent" {
		t.Fatalf("ext:1 unexpected status/reason: %+v", lk1)
	}
	if lk1.Connections != nil || lk1.UpBps != nil || lk1.DownBps != nil || lk1.LatencyMs != nil {
		t.Fatalf("ext:1 metrics must be nil: %+v", lk1)
	}
	if lk1.UserCount != 1 || len(lk1.SubNodeIDs) != 1 || lk1.SubNodeIDs[0] != 201 {
		t.Fatalf("ext:1 sub_node_ids/user_count mismatch: %+v", lk1)
	}
	if lk6 := g.LinkByID["ext:6"]; lk6.Status != "disabled" {
		t.Fatalf("ext:6 disabled expected status=disabled, got %s", lk6.Status)
	}
	if lk7 := g.LinkByID["ext:7"]; lk7.Status != "disabled" || lk7.To.ServerID != nil {
		t.Fatalf("ext:7 dangling target expected safe disabled, got %+v", lk7)
	}
	// fwd:101 为 unknown（1 条），全部启用 ext_entry 不计入 links_unknown！
	if g.Response.Summary.LinksUnknown != 1 {
		t.Fatalf("summary.links_unknown must exclude ext_entry links, got %d want 1", g.Response.Summary.LinksUnknown)
	}
	// fwd:102 故障，受影响的可见订阅节点应包含 relay sub_nodes (2, 3) + 外部订阅节点 (202, 203) = 4 个
	if g.Response.Summary.AffectedSubNodes != 4 {
		t.Fatalf("summary.affected_sub_nodes=%d, want 4 (including ext sub_nodes 202, 203)", g.Response.Summary.AffectedSubNodes)
	}

	// 校验 paths[] 跳数
	pathBySN := map[int64]topologyPathDTO{}
	for _, p := range g.Response.Paths {
		pathBySN[p.SubNodeID] = p
	}
	if p := pathBySN[201]; p.Kind != "external" || len(p.Hops) != 2 || p.Hops[0].ExtEntryID == nil || *p.Hops[0].ExtEntryID != 1 || *p.Hops[0].LinkID != "ext:1" || *p.Hops[1].ServerID != 3 {
		t.Fatalf("path 201 (ext->landing) mismatch: %+v", p)
	}
	if p := pathBySN[202]; len(p.Hops) != 3 || *p.Hops[0].LinkID != "ext:2" || *p.Hops[1].LinkID != "fwd:102" || *p.Hops[2].ServerID != 3 {
		t.Fatalf("path 202 (ext->relay->landing) mismatch: %+v", p)
	}
	if p := pathBySN[203]; len(p.Hops) != 4 || *p.Hops[0].LinkID != "ext:3" || *p.Hops[1].LinkID != "fwd:101" || *p.Hops[2].LinkID != "fwd:102" || *p.Hops[3].ServerID != 3 {
		t.Fatalf("path 203 (ext->entry->relay->landing) mismatch: %+v", p)
	}

	// 校验 sources 归属
	src := buildTopologySources(in, g)
	if src.TotalConnections != 5 {
		t.Fatalf("total_connections=%d, want 5", src.TotalConnections)
	}
	if geoCalledWithExtIP {
		t.Fatal("GeoLookup must NEVER be called with external server IP")
	}
	byU := map[int64]topologyUserSourcesDTO{}
	for _, u := range src.Users {
		byU[u.UserID] = u
	}

	// user 1: 直连落地外部入口
	u1 := byU[1]
	if u1.Via != "ext_entry" || len(u1.Sources) != 1 || u1.Sources[0].Kind != "hidden_ext" || u1.Sources[0].IP != nil {
		t.Fatalf("u1 expected via=ext_entry hidden_ext(nil ip), got %+v", u1)
	}
	if len(u1.Routes) != 1 || u1.Routes[0].Ambiguous || len(u1.Routes[0].LinkIDs) != 1 || u1.Routes[0].LinkIDs[0] != "ext:1" {
		t.Fatalf("u1 route mismatch: %+v", u1.Routes)
	}

	// user 2: 直连 + 外部入口 → via=mixed, 2 routes, total conns=2
	u2 := byU[2]
	if u2.Via != "mixed" || u2.Connections != 2 || len(u2.Routes) != 2 {
		t.Fatalf("u2 expected via=mixed conns=2 routes=2, got %+v", u2)
	}

	// user 3: ext 3 -> Entry -> Relay -> Landing（中转优先于 ext 8，且第一跳全来自 ext 3 → via=ext_entry, hidden_ext, link_ids=[ext:3, fwd:101, fwd:102]）
	u3 := byU[3]
	if u3.Via != "ext_entry" || len(u3.Sources) != 1 || u3.Sources[0].Kind != "hidden_ext" || u3.Sources[0].IP != nil {
		t.Fatalf("u3 expected via=ext_entry hidden_ext, got %+v", u3)
	}
	if len(u3.Routes) != 1 || u3.Routes[0].Ambiguous || strings.Join(u3.Routes[0].LinkIDs, ",") != "ext:3,fwd:101,fwd:102" {
		t.Fatalf("u3 expected link_ids=[ext:3,fwd:101,fwd:102], got %+v", u3.Routes)
	}

	// user 4: 同 IP 匹配 ext 4 & ext 5 → hidden_ext, ambiguous=true, link_ids=[]
	u4 := byU[4]
	if u4.Via != "ext_entry" || len(u4.Sources) != 1 || u4.Sources[0].Kind != "hidden_ext" || u4.Sources[0].IP != nil {
		t.Fatalf("u4 expected hidden_ext, got %+v", u4)
	}
	if len(u4.Routes) != 1 || !u4.Routes[0].Ambiguous || len(u4.Routes[0].LinkIDs) != 0 {
		t.Fatalf("u4 expected ambiguous=true link_ids=[], got %+v", u4.Routes)
	}

	// 场景 2：共用端口经中转，第一跳同时有外部入口 IP 和普通访客 IP → 混合保持 unknown_relay
	inMix := in
	inMix.ConnSnap = &topologyConnSnapshot{
		CollectedAt: time.Unix(now, 0),
		ConnsByNode: map[int64][]topologyConnSample{
			1: {
				{NodeID: 1, Conn: wire.ConnInfo{ID: "e1", InboundTag: "fwd-101", Source: "203.0.113.60:40001"}},
				{NodeID: 1, Conn: wire.ConnInfo{ID: "e2", InboundTag: "fwd-101", Source: "192.0.2.99:40002"}},
			},
			2: {{NodeID: 2, Conn: wire.ConnInfo{ID: "r1", InboundTag: "fwd-102", Source: "198.51.100.1:40002"}}},
			3: {{NodeID: 3, Conn: wire.ConnInfo{ID: "l3", InboundTag: "vless-10", UserID: 3, Source: "198.51.100.2:50004"}}},
		},
		PartialSet: map[int64]bool{},
	}
	srcMix := buildTopologySources(inMix, buildTopologyGraph(inMix))
	if srcMix.Users[0].Via != "relay" || srcMix.Users[0].Sources[0].Kind != "unknown_relay" {
		t.Fatalf("mixed shared-port first hop must stay relay/unknown_relay, got %+v", srcMix.Users[0])
	}
}

// TestTopologyExtHostAsyncDNSCache 覆盖域名型外部入口 DNS 缓存：
// 1. 首次未缓存域名在统一 500ms 上限内等待并立即拿到结果；多个慢域名共用同一个上限（不是逐个累加）；无域名入口零等待；
// 2. 缓存过期后先立即返回旧地址，同时后台刷新为新地址；
// 3. 刷新失败或返回空结果时保留旧地址（1 分钟后再试），不用空结果覆盖。
func TestTopologyExtHostAsyncDNSCache(t *testing.T) {
	var (
		clockMu sync.Mutex
		now     = time.Unix(1700020000, 0)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	mgr := newTopologyManager()
	mgr.now = nowFn
	mgr.dnsFirstWait = 120 * time.Millisecond

	var (
		modeMu sync.Mutex
		mode   = "ok1"
		calls  atomic.Int32
	)
	mgr.dnsLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		calls.Add(1)
		switch host {
		case "fast.example.com":
			modeMu.Lock()
			m := mode
			modeMu.Unlock()
			switch m {
			case "ok1":
				return []netip.Addr{netip.MustParseAddr("203.0.113.55")}, nil
			case "ok2":
				return []netip.Addr{netip.MustParseAddr("203.0.113.56")}, nil
			default:
				return nil, errors.New("dns temporary failure")
			}
		case "slow1.example.com", "slow2.example.com", "slow3.example.com":
			select {
			case <-time.After(600 * time.Millisecond):
				return []netip.Addr{netip.MustParseAddr("203.0.113.99")}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		default:
			return nil, nil
		}
	}

	// 1. 无域名入口时零等待直接返回
	t0 := time.Now()
	if got := mgr.resolveExtHostsForTopology(context.Background(), context.Background(), []store.ExtEntry{
		{ID: 1, Host: "203.0.113.10", Enabled: true, EffectiveEnabled: true},
	}); len(got) != 0 {
		t.Fatalf("ip-only ext entries expected nil map, got %v", got)
	}
	if time.Since(t0) > 20*time.Millisecond {
		t.Fatalf("ip-only ext entries must not wait")
	}

	// 2. 首次未缓存快速域名：在统一等待上限内同步拿到解析结果
	res1 := mgr.resolveExtHostsForTopology(context.Background(), context.Background(), []store.ExtEntry{
		{ID: 2, Host: "fast.example.com", Enabled: false, EffectiveEnabled: false}, // 停用入口也应解析
	})
	if got := res1["fast.example.com"]; len(got) != 1 || got[0].String() != "203.0.113.55" {
		t.Fatalf("first-time resolve expected 203.0.113.55, got %v", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 lookup call, got %d", calls.Load())
	}

	// 3. 过期后返回旧值并后台刷新为新地址
	advance(11 * time.Minute)
	modeMu.Lock()
	mode = "ok2"
	modeMu.Unlock()
	stale, hit, _ := mgr.lookupExtHostAsync(context.Background(), "fast.example.com")
	if !hit || len(stale) != 1 || stale[0].String() != "203.0.113.55" {
		t.Fatalf("expired entry must return stale IP 203.0.113.55 immediately, got hit=%v addrs=%v", hit, stale)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cur := mgr.getCachedExtHostIPs("fast.example.com"); len(cur) == 1 && cur[0].String() == "203.0.113.56" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cur := mgr.getCachedExtHostIPs("fast.example.com"); len(cur) != 1 || cur[0].String() != "203.0.113.56" {
		t.Fatalf("background refresh did not update to 203.0.113.56, got %v", cur)
	}

	// 4. 再次过期但刷新失败：保留旧地址 203.0.113.56，1 分钟内不重复刷，不被空结果覆盖
	advance(11 * time.Minute)
	modeMu.Lock()
	mode = "fail"
	modeMu.Unlock()
	callsBeforeFail := calls.Load()
	stale2, hit2, _ := mgr.lookupExtHostAsync(context.Background(), "fast.example.com")
	if !hit2 || len(stale2) != 1 || stale2[0].String() != "203.0.113.56" {
		t.Fatalf("expired entry before fail expected stale 203.0.113.56, got hit=%v addrs=%v", hit2, stale2)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mgr.dnsMu.Lock()
		busy := len(mgr.dnsInFlight) > 0
		mgr.dnsMu.Unlock()
		if !busy && calls.Load() > callsBeforeFail {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cur := mgr.getCachedExtHostIPs("fast.example.com"); len(cur) != 1 || cur[0].String() != "203.0.113.56" {
		t.Fatalf("failed refresh must preserve previous IP 203.0.113.56, got %v", cur)
	}
	// 30s 后仍在 1 分钟失败重试间隔内，返回旧值且不再触发刷新
	advance(30 * time.Second)
	callsAfterFail := calls.Load()
	kept, hit3, _ := mgr.lookupExtHostAsync(context.Background(), "fast.example.com")
	if !hit3 || len(kept) != 1 || kept[0].String() != "203.0.113.56" || calls.Load() != callsAfterFail {
		t.Fatalf("within 1m fail TTL expected preserved 203.0.113.56 without new lookup, got hit=%v addrs=%v calls=%d/%d", hit3, kept, calls.Load(), callsAfterFail)
	}

	// 5. 3 个慢域名共用同一个 120ms 上限（绝不是 3×120ms）
	tStart := time.Now()
	_ = mgr.resolveExtHostsForTopology(context.Background(), context.Background(), []store.ExtEntry{
		{ID: 10, Host: "slow1.example.com", Enabled: true, EffectiveEnabled: true},
		{ID: 11, Host: "slow2.example.com", Enabled: true, EffectiveEnabled: true},
		{ID: 12, Host: "slow3.example.com", Enabled: true, EffectiveEnabled: true},
	})
	elapsed := time.Since(tStart)
	if elapsed < 100*time.Millisecond || elapsed > 300*time.Millisecond {
		t.Fatalf("3 slow domains must share single ~120ms budget, took %v", elapsed)
	}
}

// TestTopologyExtDisabledStillHiddenAndEnabledPreferred 覆盖返工小修 3：
// 1. 仅匹配已停用外部入口时，仍归为 hidden_ext / via=ext_entry（不把外部服务器 IP 当访客，不查 Geo），链路状态仍为 disabled；
// 2. 同一 IP 同时匹配启用与停用的外部入口时，优先仅取启用入口，避免不必要的 ambiguous。
func TestTopologyExtDisabledStillHiddenAndEnabledPreferred(t *testing.T) {
	now := int64(1700021000)
	landing := store.Node{ID: 1, Name: "landing", Address: "203.0.113.1", Enabled: true}
	inbA := store.Inbound{ID: 10, NodeID: 1, Tag: "vless-a", Protocol: wire.ProtoVLESS, Port: 443, Enabled: true}
	inbB := store.Inbound{ID: 11, NodeID: 1, Tag: "vless-b", Protocol: wire.ProtoVLESS, Port: 8443, Enabled: true}

	// 入站 A 上只有 1 个已停用的外部入口（203.0.113.80）
	extOnlyDisabled := store.ExtEntry{
		ID: 1, InboundID: int64Ptr(10), Name: "Ext-DisabledOnly", Host: "203.0.113.80", Port: 30001,
		Enabled: false, EffectiveEnabled: false, SubNodeID: 101,
		LandingInboundID: 10, LandingNodeID: 1, LandingInboundPort: 443,
		TargetNodeID: 1, TargetNodeAddress: "203.0.113.1", TargetListenPort: 443, TargetNetwork: "tcp",
	}
	// 入站 B 上同一 IP 203.0.113.81 同时有 1 个启用 + 1 个停用的外部入口 → 应优先仅选启用入口 ext:2，ambiguous=false
	extEnabled := store.ExtEntry{
		ID: 2, InboundID: int64Ptr(11), Name: "Ext-Enabled", Host: "203.0.113.81", Port: 30002,
		Enabled: true, EffectiveEnabled: true, SubNodeID: 102,
		LandingInboundID: 11, LandingNodeID: 1, LandingInboundPort: 8443,
		TargetNodeID: 1, TargetNodeAddress: "203.0.113.1", TargetListenPort: 8443, TargetNetwork: "tcp",
	}
	extDisabledSameIP := store.ExtEntry{
		ID: 3, InboundID: int64Ptr(11), Name: "Ext-DisabledDup", Host: "203.0.113.81", Port: 30003,
		Enabled: false, EffectiveEnabled: false, SubNodeID: 103,
		LandingInboundID: 11, LandingNodeID: 1, LandingInboundPort: 8443,
		TargetNodeID: 1, TargetNodeAddress: "203.0.113.1", TargetListenPort: 8443, TargetNetwork: "tcp",
	}

	var geoCalled bool
	in := topologyBuildInput{
		NowUnix:      now,
		Nodes:        []store.Node{landing},
		NodeStatuses: map[int64]hub.NodeStatus{1: {Online: true}},
		Inbounds:     []store.Inbound{inbA, inbB},
		ExtEntries:   []store.ExtEntry{extOnlyDisabled, extEnabled, extDisabledSameIP},
		UserNames:    map[int64]string{1: "u-disabled-ext", 2: "u-prefer-enabled"},
		ConnSnap: &topologyConnSnapshot{
			CollectedAt: time.Unix(now, 0),
			ConnsByNode: map[int64][]topologyConnSample{
				1: {
					{NodeID: 1, Conn: wire.ConnInfo{ID: "c1", InboundTag: "vless-a", UserID: 1, Source: "203.0.113.80:40001", Destination: "example.com:443"}},
					{NodeID: 1, Conn: wire.ConnInfo{ID: "c2", InboundTag: "vless-b", UserID: 2, Source: "203.0.113.81:40002", Destination: "example.com:443"}},
				},
			},
			PartialSet: map[int64]bool{},
		},
		GeoLookup: func(ip string) (string, string, string) {
			geoCalled = true
			return "US", "", ""
		},
	}

	g := buildTopologyGraph(in)
	if lk := g.LinkByID["ext:1"]; lk.Status != "disabled" {
		t.Fatalf("disabled ext:1 link must remain status=disabled, got %s", lk.Status)
	}
	src := buildTopologySources(in, g)
	if geoCalled {
		t.Fatal("GeoLookup must NOT be called for disabled external entry IP")
	}
	byU := map[int64]topologyUserSourcesDTO{}
	for _, u := range src.Users {
		byU[u.UserID] = u
	}

	u1 := byU[1]
	if u1.Via != "ext_entry" || len(u1.Sources) != 1 || u1.Sources[0].Kind != "hidden_ext" || u1.Sources[0].IP != nil {
		t.Fatalf("u1 via disabled ext entry expected via=ext_entry hidden_ext(nil ip), got %+v", u1)
	}
	if len(u1.Routes) != 1 || u1.Routes[0].Ambiguous || len(u1.Routes[0].LinkIDs) != 1 || u1.Routes[0].LinkIDs[0] != "ext:1" {
		t.Fatalf("u1 route mismatch: %+v", u1.Routes)
	}

	u2 := byU[2]
	if u2.Via != "ext_entry" || len(u2.Sources) != 1 || u2.Sources[0].Kind != "hidden_ext" || u2.Sources[0].IP != nil {
		t.Fatalf("u2 expected hidden_ext, got %+v", u2)
	}
	if len(u2.Routes) != 1 || u2.Routes[0].Ambiguous || len(u2.Routes[0].LinkIDs) != 1 || u2.Routes[0].LinkIDs[0] != "ext:2" {
		t.Fatalf("u2 must prefer enabled ext:2 over disabled ext:3 without ambiguous, got %+v", u2.Routes)
	}
}

// TestTopologyExtEntriesHTTPIntegration 校验真实 Store + HTTP API：/api/topology、/links/ext:{id}、POST /probe(400)。
func TestTopologyExtEntriesHTTPIntegration(t *testing.T) {
	srv, st, cookie := setupInbSortTestServer(t)
	ctx := context.Background()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "ext-land", Address: "203.0.113.10", TokenHash: "tok-hash-ext-land"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "socks-ext", Protocol: wire.ProtoSocks5, Port: 18105, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	ext, err := st.CreateExtEntry(ctx, store.ExtEntryInput{
		InboundID: int64Ptr(inb.ID), Name: "HK-Ext", Host: "203.0.113.88", Port: 30001, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create ext entry: %v", err)
	}

	recTopo := portCheckReq(t, srv, http.MethodGet, "/api/topology", cookie, nil)
	if recTopo.Code != http.StatusOK {
		t.Fatalf("GET /api/topology: %d %s", recTopo.Code, recTopo.Body.String())
	}
	var topo topologyResponseDTO
	if err := json.Unmarshal(recTopo.Body.Bytes(), &topo); err != nil {
		t.Fatalf("decode topology: %v", err)
	}
	if len(topo.ExtEntries) != 1 || topo.ExtEntries[0].ID != ext.ID || topo.ExtEntries[0].TargetServerID != node.ID {
		t.Fatalf("unexpected ext_entries in HTTP response: %+v", topo.ExtEntries)
	}
	extLinkID := fmt.Sprintf("ext:%d", ext.ID)
	recDetail := portCheckReq(t, srv, http.MethodGet, "/api/topology/links/"+extLinkID, cookie, nil)
	if recDetail.Code != http.StatusOK {
		t.Fatalf("GET link detail %s: %d %s", extLinkID, recDetail.Code, recDetail.Body.String())
	}
	var detail topologyLinkDetailResponseDTO
	if err := json.Unmarshal(recDetail.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.Link.Kind != "ext_entry" || detail.Link.Reason == nil || *detail.Link.Reason != "ext_no_agent" || len(detail.SubNodes) != 1 {
		t.Fatalf("unexpected ext link detail: %+v", detail)
	}

	recProbe := portCheckReq(t, srv, http.MethodPost, "/api/topology/links/"+extLinkID+"/probe", cookie, map[string]any{})
	if recProbe.Code != http.StatusBadRequest || !strings.Contains(recProbe.Body.String(), "unsupported_ext_entry") {
		t.Fatalf("expected 400 unsupported_ext_entry, got %d %s", recProbe.Code, recProbe.Body.String())
	}
}
