package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestTopologyRework1_MultiHopSourceLiveAndRecentAndPerForwardSQL 覆盖返工项 1：
// 1. 多跳链优先使用第一跳 conn.list 的 fwd-<第一跳id>-<offset> 实时连接（kind=live，列出多个 IP，不重复产生 unknown_relay）；
// 2. 第一跳无实时数据时回退查第一跳 forward_conn_logs（按下一跳端口换算 offset，列出多个近期 IP，过滤自有服务器 IP，绝不用最后一跳日志）；
// 3. ListRecentForwardConnLogsBatch 单条 SQL 按 (forward_id, target, source) 去重且每条转发独立限额，不被繁忙转发挤掉。
func TestTopologyRework1_MultiHopSourceLiveAndRecentAndPerForwardSQL(t *testing.T) {
	now := int64(1700002000)
	entry := store.Node{ID: 1, Name: "entry", Address: "198.51.100.1", ReportedIPv4: "198.51.100.1", Enabled: true}
	relay := store.Node{ID: 2, Name: "relay", Address: "198.51.100.2", ReportedIPv4: "198.51.100.2", Enabled: true}
	landing := store.Node{ID: 3, Name: "landing", Address: "203.0.113.3", Enabled: true}
	otherSrv := store.Node{ID: 4, Name: "other", Address: "198.51.100.99", Enabled: true}

	inbSnell := store.Inbound{
		ID: 11, NodeID: 3, Tag: "snell-range", Protocol: wire.ProtoSnell, Port: 0,
		SettingsJSON: `{"port_range_start":30001,"port_range_end":30010}`, Enabled: true,
	}
	// 多跳：Entry(fwd 201, port 20100..20109 -> 198.51.100.2:20200) -> Relay(fwd 202, port 20200..20209 -> 203.0.113.3:30001) -> Landing(inb 11)
	fwdRelay := store.Forward{
		ID: 202, NodeID: 2, Name: "relay-snell", Port: 20200, PortSpan: 10, Network: "tcp",
		Enabled: true, ConnLog: true, RelayInboundID: int64Ptr(11),
		Targets: []wire.ForwardTarget{{Addr: "203.0.113.3:30001"}},
	}
	fwdEntry := store.Forward{
		ID: 201, NodeID: 1, Name: "entry-snell", Port: 20100, PortSpan: 10, Network: "tcp",
		Enabled: true, ConnLog: true, RelayForwardID: int64Ptr(202),
		Targets: []wire.ForwardTarget{{Addr: "198.51.100.2:20200"}},
	}

	snMulti := store.SubNode{
		ID: 10, Kind: store.SubNodeKindRelay, InboundID: 11, ForwardID: int64Ptr(201),
		LandingNodeID: 3, RelayNodeID: 1, Visible: true, DisplayName: "Entry->Relay->Land",
	}
	chains := map[int64]store.ForwardChain{
		201: {
			Hops: []store.ChainHop{
				{ForwardID: 201, NodeID: 1, Port: 20100},
				{ForwardID: 202, NodeID: 2, Port: 20200},
			},
			LandingInbound: inbSnell,
			LandingNode:    landing,
		},
	}

	// 用户 2 分配端口 30003 → offset = 2
	baseIn := topologyBuildInput{
		NowUnix:      now,
		Nodes:        []store.Node{entry, relay, landing, otherSrv},
		NodeStatuses: map[int64]hub.NodeStatus{1: {Online: true}, 2: {Online: true}, 3: {Online: true}, 4: {Online: true}},
		Inbounds:     []store.Inbound{inbSnell},
		Forwards:     []store.Forward{fwdEntry, fwdRelay},
		Chains:       chains,
		SubNodes:     []store.SubNode{snMulti},
		UserNames:    map[int64]string{2: "bob"},
		UserPorts:    []store.InboundUserPort{{InboundID: 11, UserID: 2, Port: 30003}},
	}

	// Case A: 第一跳实时连接存在 2 个不同访客 IP → kind=live 列出全部 2 个 IP，不产生 unknown_relay，不把 entry/relay IP 当访客
	inLive := baseIn
	inLive.ConnSnap = &topologyConnSnapshot{
		CollectedAt:  time.Unix(now, 0),
		HasPrevDelta: true,
		ConnsByNode: map[int64][]topologyConnSample{
			1: {
				{NodeID: 1, Conn: wire.ConnInfo{ID: "e1", InboundTag: "fwd-201-2", Source: "192.0.2.10:40001", Destination: "198.51.100.2:20202", Start: now - 30}, Rate: &topologyConnRate{UpBps: 100, DownBps: 200}},
				{NodeID: 1, Conn: wire.ConnInfo{ID: "e2", InboundTag: "fwd-201-2", Source: "192.0.2.11:40002", Destination: "198.51.100.2:20202", Start: now - 10}, Rate: &topologyConnRate{UpBps: 50, DownBps: 50}},
			},
			2: {
				{NodeID: 2, Conn: wire.ConnInfo{ID: "r1", InboundTag: "fwd-202-2", Source: "198.51.100.1:50001", Destination: "203.0.113.3:30003", Start: now - 30}},
				{NodeID: 2, Conn: wire.ConnInfo{ID: "r2", InboundTag: "fwd-202-2", Source: "198.51.100.1:50002", Destination: "203.0.113.3:30003", Start: now - 10}},
			},
			3: {
				{NodeID: 3, Conn: wire.ConnInfo{ID: "l1", InboundTag: "snell-range", UserID: 2, Source: "198.51.100.2:60001", Destination: "example.com:443", Start: now - 30}, Rate: &topologyConnRate{UpBps: 100, DownBps: 200}},
				{NodeID: 3, Conn: wire.ConnInfo{ID: "l2", InboundTag: "snell-range", UserID: 2, Source: "198.51.100.2:60002", Destination: "example.org:443", Start: now - 10}, Rate: &topologyConnRate{UpBps: 50, DownBps: 50}},
			},
		},
		PartialSet: map[int64]bool{},
	}
	gLive := buildTopologyGraph(inLive)
	srcLive := buildTopologySources(inLive, gLive)
	if srcLive.TotalConnections != 2 || len(srcLive.Users) != 1 {
		t.Fatalf("Case A: expected total=2 users=1, got total=%d users=%d", srcLive.TotalConnections, len(srcLive.Users))
	}
	bobLive := srcLive.Users[0]
	if len(bobLive.Sources) != 2 {
		t.Fatalf("Case A: expected 2 live sources (no duplicate unknown_relay), got %+v", bobLive.Sources)
	}
	seenLive := map[string]bool{}
	for _, s := range bobLive.Sources {
		if s.Kind != "live" || s.IP == nil {
			t.Fatalf("Case A: expected kind=live with IP, got %+v", s)
		}
		seenLive[*s.IP] = true
	}
	if !seenLive["192.0.2.10"] || !seenLive["192.0.2.11"] {
		t.Fatalf("Case A: missing expected visitor IPs, got %+v", seenLive)
	}

	// Case B: 第一跳 partial（无实时数据）→ 回退查第一跳日志（target=198.51.100.2:20202），列出多个近期 IP，过滤自有服务器 IP，绝不查最后一跳日志
	inRecent := baseIn
	inRecent.RecentConnLogs = []store.ForwardConnLog{
		// 最后一跳日志里的来源是 entry 服务器 IP，绝对不能被当作访客
		{ID: 1, Ts: now - 5, ForwardID: 202, Network: "tcp", Source: "198.51.100.1:50001", Target: "203.0.113.3:30003"},
		// 第一跳日志：两个真实访客 IP + 一个自有服务器 IP（应被忽略）
		{ID: 2, Ts: now - 10, ForwardID: 201, Network: "tcp", Source: "192.0.2.20:41001", Target: "198.51.100.2:20202"},
		{ID: 3, Ts: now - 20, ForwardID: 201, Network: "tcp", Source: "192.0.2.21:41002", Target: "198.51.100.2:20202"},
		{ID: 4, Ts: now - 8, ForwardID: 201, Network: "tcp", Source: "198.51.100.99:41003", Target: "198.51.100.2:20202"},
	}
	inRecent.ConnSnap = &topologyConnSnapshot{
		CollectedAt: time.Unix(now, 0),
		ConnsByNode: map[int64][]topologyConnSample{
			3: {{NodeID: 3, Conn: wire.ConnInfo{ID: "l1", InboundTag: "snell-range", UserID: 2, Source: "198.51.100.2:60001", Destination: "example.com:443", Start: now - 30}}},
		},
		PartialNodes: []topologyPartialNodeDTO{{NodeID: 1, Name: "entry", Reason: "timeout"}},
		PartialSet:   map[int64]bool{1: true},
	}
	gRecent := buildTopologyGraph(inRecent)
	srcRecent := buildTopologySources(inRecent, gRecent)
	bobRecent := srcRecent.Users[0]
	if len(bobRecent.Sources) != 2 {
		t.Fatalf("Case B: expected 2 recent visitor IPs (filtering own server IP), got %+v", bobRecent.Sources)
	}
	seenRecent := map[string]bool{}
	for _, s := range bobRecent.Sources {
		if s.Kind != "recent" || s.IP == nil {
			t.Fatalf("Case B: expected kind=recent, got %+v", s)
		}
		seenRecent[*s.IP] = true
	}
	if !seenRecent["192.0.2.20"] || !seenRecent["192.0.2.21"] {
		t.Fatalf("Case B: expected 192.0.2.20 and 192.0.2.21, got %+v", seenRecent)
	}

	// Case C: 验证 SQLite 单条 SQL 每转发独立限额与按去掉端口后的 IP 去重（真实 ip:port 格式，含 IPv6）
	_, st, _ := setupInbSortTestServer(t)
	ctx := context.Background()
	n1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "sql-n1", Address: "198.51.100.1", TokenHash: "tok-hash-sql-n1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	fBusy, err := st.CreateForward(ctx, store.Forward{NodeID: n1.ID, Name: "busy", Port: 21001, Network: "tcp", Enabled: true, Targets: []wire.ForwardTarget{{Addr: "203.0.113.1:443"}}})
	if err != nil {
		t.Fatalf("create fBusy: %v", err)
	}
	fQuiet, err := st.CreateForward(ctx, store.Forward{NodeID: n1.ID, Name: "quiet", Port: 21002, Network: "tcp", Enabled: true, Targets: []wire.ForwardTarget{{Addr: "203.0.113.2:443"}}})
	if err != nil {
		t.Fatalf("create fQuiet: %v", err)
	}
	// 1) 同一转发 fBusy：用户 A 同一 IP 300 条不同临时端口的新日志 + 用户 B 较旧 IPv4 + 用户 C 较旧 IPv6（2 个不同端口）
	for i := 0; i < 300; i++ {
		if _, err := st.DB.ExecContext(ctx, `INSERT INTO forward_conn_logs (ts, forward_id, network, source, target) VALUES (?, ?, 'tcp', ?, '203.0.113.1:443')`,
			now-int64(i), fBusy.ID, fmt.Sprintf("192.0.2.10:%d", 30000+i)); err != nil {
			t.Fatalf("insert busy user A log: %v", err)
		}
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO forward_conn_logs (ts, forward_id, network, source, target) VALUES (?, ?, 'tcp', '198.51.100.77:41000', '203.0.113.1:443')`,
		now-600, fBusy.ID); err != nil {
		t.Fatalf("insert busy user B log: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO forward_conn_logs (ts, forward_id, network, source, target) VALUES (?, ?, 'tcp', '[2001:db8::1]:42000', '203.0.113.1:443')`,
		now-650, fBusy.ID); err != nil {
		t.Fatalf("insert busy user C v6 log1: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO forward_conn_logs (ts, forward_id, network, source, target) VALUES (?, ?, 'tcp', '[2001:db8::1]:42001', '203.0.113.1:443')`,
		now-620, fBusy.ID); err != nil {
		t.Fatalf("insert busy user C v6 log2: %v", err)
	}
	// 2) 另一转发 fQuiet：同 IP 不同端口的两条日志 + 另一 IP 一条日志
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO forward_conn_logs (ts, forward_id, network, source, target) VALUES (?, ?, 'tcp', '198.51.100.55:51001', '203.0.113.2:443')`, now-500, fQuiet.ID); err != nil {
		t.Fatalf("insert quiet log1: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO forward_conn_logs (ts, forward_id, network, source, target) VALUES (?, ?, 'tcp', '198.51.100.55:51002', '203.0.113.2:443')`, now-400, fQuiet.ID); err != nil {
		t.Fatalf("insert quiet log2: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO forward_conn_logs (ts, forward_id, network, source, target) VALUES (?, ?, 'tcp', '198.51.100.56:51003', '203.0.113.2:443')`, now-450, fQuiet.ID); err != nil {
		t.Fatalf("insert quiet log3: %v", err)
	}

	rows, err := st.ListRecentForwardConnLogsBatch(ctx, []int64{fBusy.ID, fQuiet.ID}, now-3600, 200)
	if err != nil {
		t.Fatalf("ListRecentForwardConnLogsBatch: %v", err)
	}
	var (
		busyACnt, busyBCnt, busyCCnt int
		quietCnt                     int
	)
	for _, r := range rows {
		_, ipStr, ok := parseIPFromAddr(r.Source)
		if !ok {
			t.Fatalf("unexpected non-ip source %q", r.Source)
		}
		if r.ForwardID == fBusy.ID {
			switch ipStr {
			case "192.0.2.10":
				busyACnt++
				if r.Ts != now {
					t.Fatalf("user A expected latest ts %d, got %d", now, r.Ts)
				}
			case "198.51.100.77":
				busyBCnt++
			case "2001:db8::1":
				busyCCnt++
				if r.Ts != now-620 {
					t.Fatalf("user C IPv6 expected latest ts %d, got %d", now-620, r.Ts)
				}
			default:
				t.Fatalf("unexpected busy source %q", r.Source)
			}
		} else if r.ForwardID == fQuiet.ID {
			quietCnt++
			if ipStr == "198.51.100.55" && r.Ts != now-400 {
				t.Fatalf("expected latest ts %d for dedup source 198.51.100.55, got %d", now-400, r.Ts)
			}
		}
	}
	if busyACnt != 1 || busyBCnt != 1 || busyCCnt != 1 {
		t.Fatalf("expected busy forward deduped to A=1 B=1 C(v6)=1, got A=%d B=%d C=%d", busyACnt, busyBCnt, busyCCnt)
	}
	if quietCnt != 2 {
		t.Fatalf("expected quiet forward to retain all 2 deduped sources (not starved by busy), got %d", quietCnt)
	}
}

// TestTopologyRework2_LocalAddrsPrivateTargetAndSessionRemoteIP 覆盖返工项 2：
// LocalAddrsJSON 按 []wire.LocalAddr 解析；私网地址仅在「启用转发指向该落地且目标是私网地址」时算作中转 IP；
// SendThrough 与会话 RemoteIP 也纳入识别。
func TestTopologyRework2_LocalAddrsPrivateTargetAndSessionRemoteIP(t *testing.T) {
	now := int64(1700003000)
	// R1 通过内网 10.10.0.2 转发到落地 L1，本机网卡有 10.10.0.1
	r1 := store.Node{
		ID: 1, Name: "relay-lan", Address: "198.51.100.1", Enabled: true,
		LocalAddrsJSON: `[{"ip":"10.10.0.1","iface":"eth1","family":"ipv4"},{"ip":"172.17.0.1","iface":"docker0","family":"ipv4"}]`,
	}
	// R2 通过公网 203.0.113.2 转发到落地 L1，本机网卡也有 172.17.0.1（不能误判为 R2）
	r2 := store.Node{
		ID: 2, Name: "relay-pub", Address: "198.51.100.2", Enabled: true,
		LocalAddrsJSON: `[{"ip":"172.17.0.1","iface":"docker0","family":"ipv4"}]`,
	}
	// R3 通过公网转发到 L1，配置了 SendThrough 且会话 RemoteIP 不同
	r3 := store.Node{ID: 3, Name: "relay-egress", Address: "198.51.100.3", Enabled: true}
	l1 := store.Node{ID: 10, Name: "landing", Address: "203.0.113.2", Enabled: true}

	inb := store.Inbound{ID: 100, NodeID: 10, Tag: "vless-100", Protocol: wire.ProtoVLESS, Port: 443, Enabled: true}
	f1 := store.Forward{ID: 1, NodeID: 1, Name: "f-lan", Port: 20001, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(100), RelayLandingNodeID: 10, Targets: []wire.ForwardTarget{{Addr: "10.10.0.2:443"}}}
	f2 := store.Forward{ID: 2, NodeID: 2, Name: "f-pub", Port: 20002, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(100), RelayLandingNodeID: 10, Targets: []wire.ForwardTarget{{Addr: "203.0.113.2:443"}}}
	f3 := store.Forward{ID: 3, NodeID: 3, Name: "f-st", Port: 20003, Network: "tcp", Enabled: true, SendThrough: "198.51.100.77", RelayInboundID: int64Ptr(100), RelayLandingNodeID: 10, Targets: []wire.ForwardTarget{{Addr: "203.0.113.2:443"}}}

	in := topologyBuildInput{
		NowUnix: now,
		Nodes:   []store.Node{r1, r2, r3, l1},
		NodeStatuses: map[int64]hub.NodeStatus{
			1: {Online: true}, 2: {Online: true}, 3: {Online: true}, 10: {Online: true},
		},
		SessionAddrs: map[int64]hub.SessionAddrSnapshot{
			3: {RemoteIP: "198.51.100.88"},
		},
		Inbounds: []store.Inbound{inb},
		Forwards: []store.Forward{f1, f2, f3},
		UserNames: map[int64]string{1: "u-lan", 2: "u-sendthrough", 3: "u-remoteip"},
		ConnSnap: &topologyConnSnapshot{
			CollectedAt: time.Unix(now, 0),
			ConnsByNode: map[int64][]topologyConnSample{
				10: {
					{NodeID: 10, Conn: wire.ConnInfo{ID: "c1", InboundTag: "vless-100", UserID: 1, Source: "10.10.0.1:44444", Destination: "example.com:443"}},
					{NodeID: 10, Conn: wire.ConnInfo{ID: "c2", InboundTag: "vless-100", UserID: 2, Source: "198.51.100.77:44445", Destination: "example.com:443"}},
					{NodeID: 10, Conn: wire.ConnInfo{ID: "c3", InboundTag: "vless-100", UserID: 3, Source: "198.51.100.88:44446", Destination: "example.com:443"}},
				},
			},
			PartialSet: map[int64]bool{},
		},
	}

	g := buildTopologyGraph(in)
	// 检查 R2 的 172.17.0.1 没有被加入（仅 R1 走私网目标所以只有 R1 包含 172.17.0.1，R2 绝不包含）
	addr172, _, _ := parseIPFromAddr("172.17.0.1")
	for _, sid := range g.RelayIPsToServer[10][addr172] {
		if sid == 2 {
			t.Fatalf("R2 uses public target and must NOT register private LocalAddr 172.17.0.1")
		}
	}
	src := buildTopologySources(in, g)
	for _, u := range src.Users {
		if u.Via != "relay" {
			t.Fatalf("user %s expected via=relay (recognizing LocalAddr/SendThrough/RemoteIP), got via=%s sources=%+v", u.Username, u.Via, u.Sources)
		}
	}
}

// TestTopologyRework3_ChainOutboundNoDoubleCount 覆盖返工项 3：
// 服务器 A 的 type=node 出站经 ViaUserID 指向服务器 B 的入站：
// B 上来自 A 的转接连接不计入 summary、sources、destinations；A 的连接正常计入；ViaUser 自己直连 B 的保留。
func TestTopologyRework3_ChainOutboundNoDoubleCount(t *testing.T) {
	now := int64(1700004000)
	srvA := store.Node{ID: 1, Name: "srv-A", Address: "198.51.100.1", ReportedIPv4: "198.51.100.1", Enabled: true}
	srvB := store.Node{ID: 2, Name: "srv-B", Address: "203.0.113.2", Enabled: true}

	inbA := store.Inbound{ID: 10, NodeID: 1, Tag: "vless-a", Protocol: wire.ProtoVLESS, Port: 443, Enabled: true}
	inbB := store.Inbound{ID: 20, NodeID: 2, Tag: "vless-b", Protocol: wire.ProtoVLESS, Port: 8443, Enabled: true}
	viaUID := int64(99)
	ob := store.Outbound{
		ID: 5, Name: "to-B", Type: "node", NodeID: int64Ptr(1),
		TargetInboundID: int64Ptr(20), ViaUserID: &viaUID,
	}

	in := topologyBuildInput{
		NowUnix:      now,
		Nodes:        []store.Node{srvA, srvB},
		NodeStatuses: map[int64]hub.NodeStatus{1: {Online: true}, 2: {Online: true}},
		Inbounds:     []store.Inbound{inbA, inbB},
		Outbounds:    []store.Outbound{ob},
		UserNames:    map[int64]string{1: "alice", 99: "via-user"},
		ConnSnap: &topologyConnSnapshot{
			CollectedAt:  time.Unix(now, 0),
			HasPrevDelta: true,
			ConnsByNode: map[int64][]topologyConnSample{
				1: {
					{NodeID: 1, Conn: wire.ConnInfo{ID: "a1", InboundTag: "vless-a", UserID: 1, Source: "192.0.2.10:30001", Destination: "chat.example.com:443"}, Rate: &topologyConnRate{UpBps: 100, DownBps: 400}},
				},
				2: {
					// 服务器间转接：user_id=99 且 source 属于 srv-A → 必须排除
					{NodeID: 2, Conn: wire.ConnInfo{ID: "b-via", InboundTag: "vless-b", UserID: 99, Source: "198.51.100.1:40001", Destination: "chat.example.com:443"}, Rate: &topologyConnRate{UpBps: 100, DownBps: 400}},
					// via-user 自己直连 B → 必须保留
					{NodeID: 2, Conn: wire.ConnInfo{ID: "b-direct", InboundTag: "vless-b", UserID: 99, Source: "192.0.2.99:40002", Destination: "direct.example.com:443"}, Rate: &topologyConnRate{UpBps: 10, DownBps: 20}},
				},
			},
			PartialSet: map[int64]bool{},
		},
	}

	g := buildTopologyGraph(in)
	if g.Response.Summary.Connections != 2 {
		t.Fatalf("summary.connections=%d, want 2 (excluding chain outbound inter-server leg)", g.Response.Summary.Connections)
	}
	if g.Response.Summary.LandingBps == nil || *g.Response.Summary.LandingBps != 530 {
		t.Fatalf("summary.landing_bps=%v, want 530 (500 from A + 30 from B direct)", g.Response.Summary.LandingBps)
	}

	src := buildTopologySources(in, g)
	if src.TotalConnections != 2 {
		t.Fatalf("sources.total_connections=%d, want 2", src.TotalConnections)
	}
	for _, u := range src.Users {
		if u.UserID == 99 {
			if u.Connections != 1 || u.Via != "direct" {
				t.Fatalf("via-user should only have 1 direct conn, got %+v", u)
			}
		}
	}

	dst := buildTopologyDestinations(in, g)
	byHost := map[string]int{}
	for _, it := range dst.Items {
		byHost[it.Host] = it.Connections
	}
	if byHost["chat.example.com"] != 1 || byHost["direct.example.com"] != 1 {
		t.Fatalf("destinations double-counted chain outbound: %+v", byHost)
	}
}

// TestTopologyRework4_PartialNodePerConnRateTimestamp 覆盖返工项 4：
// 节点超时（partial）保留旧计数器及其 SampledAt，恢复时按各自间隔计算速率，不虚高；
// 且每台节点使用各自的采集返回时间。
func TestTopologyRework4_PartialNodePerConnRateTimestamp(t *testing.T) {
	mgr := newTopologyManager()
	t0 := time.Unix(1700005000, 0)

	// 第 1 次：节点 1 在 t0 返回，节点 2 在 t0+1s 返回
	mgr.buildAndStoreSnapshot(t0.Add(1*time.Second), map[int64]fetchedNodeConns{
		1: {CollectedAt: t0, Conns: []wire.ConnInfo{{ID: "c1", UserID: 1, Up: 1000, Down: 2000, Start: 1699999000}}},
		2: {CollectedAt: t0.Add(1 * time.Second), Conns: []wire.ConnInfo{{ID: "c2", UserID: 2, Up: 500, Down: 500, Start: 1699999000}}},
	}, nil)

	// 第 2 次（t0+5s）：节点 1 超时 partial，节点 2 在 t0+5s 返回（dt=4s，增长 400 → 100 B/s）
	s2 := mgr.buildAndStoreSnapshot(t0.Add(5*time.Second), map[int64]fetchedNodeConns{
		2: {CollectedAt: t0.Add(5 * time.Second), Conns: []wire.ConnInfo{{ID: "c2", UserID: 2, Up: 900, Down: 900, Start: 1699999000}}},
	}, []topologyPartialNodeDTO{{NodeID: 1, Name: "n1", Reason: "timeout"}})
	if r2 := s2.ConnsByNode[2][0].Rate; r2 == nil || r2.UpBps != 100 || r2.DownBps != 100 {
		t.Fatalf("node 2 at s2 expected 100/100 B/s (dt=4s), got %+v", r2)
	}

	// 第 3 次（t0+10s）：节点 1 恢复（距 t0 已 10s，增长 1000/2000 → 必须为 100/200 B/s，不能按 5s 算成 200/400！）
	// 节点 2 在 t0+11s 返回（距 t0+5s 为 6s，增长 600 → 100 B/s）
	s3 := mgr.buildAndStoreSnapshot(t0.Add(11*time.Second), map[int64]fetchedNodeConns{
		1: {CollectedAt: t0.Add(10 * time.Second), Conns: []wire.ConnInfo{{ID: "c1", UserID: 1, Up: 2000, Down: 4000, Start: 1699999000}}},
		2: {CollectedAt: t0.Add(11 * time.Second), Conns: []wire.ConnInfo{{ID: "c2", UserID: 2, Up: 1500, Down: 1500, Start: 1699999000}}},
	}, nil)
	if r1 := s3.ConnsByNode[1][0].Rate; r1 == nil || r1.UpBps != 100 || r1.DownBps != 200 {
		t.Fatalf("node 1 after partial expected 100/200 B/s (dt=10s), got %+v", r1)
	}
	if r2 := s3.ConnsByNode[2][0].Rate; r2 == nil || r2.UpBps != 100 || r2.DownBps != 100 {
		t.Fatalf("node 2 at s3 expected 100/100 B/s (dt=6s), got %+v", r2)
	}
}

// TestTopologyRework5_ConcurrentInitAndPanicRecovery 覆盖返工项 5：
// 1. 从零并发调用 ensureTopologyManager 无数据竞争且返回同一实例；
// 2. 拉取过程 panic 时 defer 正确清理 inFlight 并唤醒等待者，不永久卡死。
func TestTopologyRework5_ConcurrentInitAndPanicRecovery(t *testing.T) {
	srv := &Server{}
	const n = 20
	results := make([]*topologyManager, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx] = srv.ensureTopologyManager()
		}(i)
	}
	close(start)
	wg.Wait()
	if results[0] == nil {
		t.Fatal("expected non-nil topologyManager")
	}
	for i := 1; i < n; i++ {
		if results[i] != results[0] {
			t.Fatalf("concurrent ensureTopologyManager returned different instances")
		}
	}

	// panic 恢复测试：srv.hub 为 nil 会导致 fetchAllNodeConnsForTopology panic，验证 inFlight 被清理
	mgr := srv.ensureTopologyManager()
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_ = mgr.acquireConnSnapshot(context.Background(), srv, nil)
	}()
	if !panicked {
		t.Fatal("expected panic with nil hub")
	}
	mgr.mu.Lock()
	inFlight := mgr.inFlight
	mgr.mu.Unlock()
	if inFlight != nil {
		t.Fatal("inFlight must be cleared after panic so subsequent callers do not deadlock")
	}
}

// TestTopologyRework6_FactBasedAmbiguityElimination 覆盖返工项 6：
// Entry->Relay->Landing 与 Relay->Landing 共存时，用实时连接来源事实排除不可能候选，仅两种来源并存或 partial 时为 ambiguous。
func TestTopologyRework6_FactBasedAmbiguityElimination(t *testing.T) {
	now := int64(1700006000)
	entry := store.Node{ID: 1, Name: "entry", Address: "198.51.100.1", ReportedIPv4: "198.51.100.1", Enabled: true}
	relay := store.Node{ID: 2, Name: "relay", Address: "198.51.100.2", ReportedIPv4: "198.51.100.2", Enabled: true}
	landing := store.Node{ID: 3, Name: "landing", Address: "203.0.113.3", Enabled: true}

	inb := store.Inbound{ID: 10, NodeID: 3, Tag: "vless-10", Protocol: wire.ProtoVLESS, Port: 443, Enabled: true}
	fwdR := store.Forward{ID: 102, NodeID: 2, Name: "r->l", Port: 20002, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(10), RelayLandingNodeID: 3, Targets: []wire.ForwardTarget{{Addr: "203.0.113.3:443"}}}
	fwdE := store.Forward{ID: 101, NodeID: 1, Name: "e->r", Port: 20001, Network: "tcp", Enabled: true, RelayForwardID: int64Ptr(102), Targets: []wire.ForwardTarget{{Addr: "198.51.100.2:20002"}}}

	snRL := store.SubNode{ID: 1, Kind: store.SubNodeKindRelay, InboundID: 10, ForwardID: int64Ptr(102), LandingNodeID: 3, RelayNodeID: 2, Visible: true}
	snERL := store.SubNode{ID: 2, Kind: store.SubNodeKindRelay, InboundID: 10, ForwardID: int64Ptr(101), LandingNodeID: 3, RelayNodeID: 1, Visible: true}
	chains := map[int64]store.ForwardChain{
		102: {Hops: []store.ChainHop{{ForwardID: 102, NodeID: 2, Port: 20002}}, LandingInbound: inb, LandingNode: landing},
		101: {Hops: []store.ChainHop{{ForwardID: 101, NodeID: 1, Port: 20001}, {ForwardID: 102, NodeID: 2, Port: 20002}}, LandingInbound: inb, LandingNode: landing},
	}

	makeIn := func(relayConns []topologyConnSample, partialSet map[int64]bool, fwdEEnabled bool) topologyBuildInput {
		fe := fwdE
		fe.Enabled = fwdEEnabled
		return topologyBuildInput{
			NowUnix:      now,
			Nodes:        []store.Node{entry, relay, landing},
			NodeStatuses: map[int64]hub.NodeStatus{1: {Online: true}, 2: {Online: true}, 3: {Online: true}},
			Inbounds:     []store.Inbound{inb},
			Forwards:     []store.Forward{fe, fwdR},
			Chains:       chains,
			SubNodes:     []store.SubNode{snRL, snERL},
			UserNames:    map[int64]string{1: "alice"},
			ConnSnap: &topologyConnSnapshot{
				CollectedAt: time.Unix(now, 0),
				ConnsByNode: map[int64][]topologyConnSample{
					2: relayConns,
					3: {{NodeID: 3, Conn: wire.ConnInfo{ID: "l1", InboundTag: "vless-10", UserID: 1, Source: "198.51.100.2:55555", Destination: "example.com:443"}}},
				},
				PartialSet: partialSet,
			},
		}
	}

	// Case A: fwd-102 来源全是 Entry IP → 唯一确定 E->R->L (ambiguous=false)
	inA := makeIn([]topologyConnSample{
		{NodeID: 2, Conn: wire.ConnInfo{ID: "r1", InboundTag: "fwd-102", Source: "198.51.100.1:40001"}},
	}, map[int64]bool{}, true)
	rA := buildTopologySources(inA, buildTopologyGraph(inA)).Users[0].Routes[0]
	if rA.Ambiguous || rA.FirstServerID != 1 || len(rA.LinkIDs) != 2 || rA.LinkIDs[0] != "fwd:101" || rA.LinkIDs[1] != "fwd:102" {
		t.Fatalf("Case A expected unique E->R->L, got %+v", rA)
	}

	// Case B: fwd-102 同时有 Entry IP 和直连访客 IP → ambiguous=true, first_server_id=2（最后一跳中转）
	inB := makeIn([]topologyConnSample{
		{NodeID: 2, Conn: wire.ConnInfo{ID: "r1", InboundTag: "fwd-102", Source: "198.51.100.1:40001"}},
		{NodeID: 2, Conn: wire.ConnInfo{ID: "r2", InboundTag: "fwd-102", Source: "192.0.2.88:40002"}},
	}, map[int64]bool{}, true)
	rB := buildTopologySources(inB, buildTopologyGraph(inB)).Users[0].Routes[0]
	if !rB.Ambiguous || rB.FirstServerID != 2 || len(rB.LinkIDs) != 0 {
		t.Fatalf("Case B expected ambiguous with first_server_id=2, got %+v", rB)
	}

	// Case C: fwd-102 来源全是访客 IP（无 Entry IP）→ 唯一确定 R->L (ambiguous=false)
	inC := makeIn([]topologyConnSample{
		{NodeID: 2, Conn: wire.ConnInfo{ID: "r2", InboundTag: "fwd-102", Source: "192.0.2.88:40002"}},
	}, map[int64]bool{}, true)
	rC := buildTopologySources(inC, buildTopologyGraph(inC)).Users[0].Routes[0]
	if rC.Ambiguous || rC.FirstServerID != 2 || len(rC.LinkIDs) != 1 || rC.LinkIDs[0] != "fwd:102" {
		t.Fatalf("Case C expected unique R->L, got %+v", rC)
	}

	// Case D: Relay 处于 partial_nodes → 不做排除，保持 ambiguous=true
	inD := makeIn(nil, map[int64]bool{2: true}, true)
	rD := buildTopologySources(inD, buildTopologyGraph(inD)).Users[0].Routes[0]
	if !rD.Ambiguous || rD.FirstServerID != 2 {
		t.Fatalf("Case D expected ambiguous when relay is partial, got %+v", rD)
	}

	// Case E: fwd-101 已停用 → E->R->L 不算候选，唯一确定 R->L
	inE := makeIn(nil, map[int64]bool{}, false)
	rE := buildTopologySources(inE, buildTopologyGraph(inE)).Users[0].Routes[0]
	if rE.Ambiguous || rE.FirstServerID != 2 || len(rE.LinkIDs) != 1 || rE.LinkIDs[0] != "fwd:102" {
		t.Fatalf("Case E expected unique R->L when fwdE disabled, got %+v", rE)
	}
}

// TestTopologyRework7_8_9_10_11_TargetsPortSpanManualAndStatus 覆盖返工项 7、8、9、10、11：
// 7: 优先 f.Targets / RelayForwardTargetHostPort 公网 Listen / 链式出站用 Address+EffectivePublicPort 不用 relay_address
// 8: 端口段中转无已分配端口→unknown(no_assigned_ports) 且 probe 返回 400；有已分配端口→探测实际用户端口并合并多条 ForwardHealth
// 9: 手动检测缓存仅在目标与 SendThrough 未变时生效
// 10: 停用起点服务器→disabled；NeedsReentry 出站→unknown(需要重新选择目标)；隐藏订阅节点不计入 affected_sub_nodes
// 11: 手动检测 metric_source="manual"
func TestTopologyRework7_8_9_10_11_TargetsPortSpanManualAndStatus(t *testing.T) {
	now := int64(1700007000)

	n1 := store.Node{ID: 1, Name: "src-enabled", Address: "198.51.100.1", Enabled: true}
	nDisabled := store.Node{ID: 2, Name: "src-disabled", Address: "198.51.100.2", Enabled: false}
	nMid := store.Node{ID: 3, Name: "mid-pub-listen", Address: "198.51.100.3", RelayAddress: "10.0.0.3", Enabled: true}
	nLand := store.Node{ID: 4, Name: "land", Address: "203.0.113.4", RelayAddress: "10.0.0.4", Enabled: true}

	inbVless := store.Inbound{ID: 10, NodeID: 4, Tag: "vless-10", Protocol: wire.ProtoVLESS, Port: 443, PublicPort: 8443, Enabled: true}
	inbSnellEmpty := store.Inbound{ID: 11, NodeID: 4, Tag: "snell-empty", Protocol: wire.ProtoSnell, Port: 0, SettingsJSON: `{"port_range_start":31000,"port_range_end":31009}`, Enabled: true}
	inbSnellUsed := store.Inbound{ID: 12, NodeID: 4, Tag: "snell-used", Protocol: wire.ProtoSnell, Port: 0, SettingsJSON: `{"port_range_start":32000,"port_range_end":32009}`, Enabled: true}

	// Item 7a: 中转优先用 f.Targets；7b: f.Targets 为空时走 RelayForwardTargetHostPort（命中上游公网 Listen）
	fwdMid := store.Forward{ID: 100, NodeID: 3, Name: "mid", Listen: "198.51.100.33", Port: 25000, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(10)}
	fwdFromTargets := store.Forward{ID: 101, NodeID: 1, Name: "use-targets", Port: 20001, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(10), Targets: []wire.ForwardTarget{{Addr: "203.0.113.99:9443"}}}
	fwdFallbackListen := store.Forward{ID: 102, NodeID: 1, Name: "fallback-listen", Port: 20002, Network: "tcp", Enabled: true, RelayForwardID: int64Ptr(100)}
	// Item 8: 端口段中转（无已分配端口 vs 有已分配端口 offset=3）
	fwdSpanEmpty := store.Forward{ID: 103, NodeID: 1, Name: "span-empty", Port: 21000, PortSpan: 10, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(11), Targets: []wire.ForwardTarget{{Addr: "10.0.0.4:31000"}}}
	fwdSpanUsed := store.Forward{ID: 104, NodeID: 1, Name: "span-used", Port: 22000, PortSpan: 10, Network: "tcp", Enabled: true, HealthCheck: true, RelayInboundID: int64Ptr(12), Targets: []wire.ForwardTarget{{Addr: "10.0.0.4:32000"}}}
	// Item 10: 起点服务器已停用 + 隐藏订阅节点
	fwdDisabledSrc := store.Forward{ID: 105, NodeID: 2, Name: "src-disabled", Port: 20005, Network: "tcp", Enabled: true, Targets: []wire.ForwardTarget{{Addr: "203.0.113.4:443"}}}
	fwdDownHidden := store.Forward{ID: 106, NodeID: 1, Name: "down-hidden", Port: 20006, Network: "tcp", Enabled: true, HealthCheck: true, RelayInboundID: int64Ptr(10), Targets: []wire.ForwardTarget{{Addr: "203.0.113.4:443"}}}
	// Item 9 & 11: 手动检测缓存目标一致 vs 目标已变更
	fwdManualSame := store.Forward{ID: 107, NodeID: 1, Name: "manual-same", Port: 20007, Network: "tcp", SendThrough: "198.51.100.1", Enabled: true, Targets: []wire.ForwardTarget{{Addr: "203.0.113.7:443"}}}
	fwdManualChanged := store.Forward{ID: 108, NodeID: 1, Name: "manual-changed", Port: 20008, Network: "tcp", SendThrough: "198.51.100.1", Enabled: true, Targets: []wire.ForwardTarget{{Addr: "203.0.113.88:443"}}}

	// Item 7c & 10: 链式出站用 Address + EffectivePublicPort()（203.0.113.4:8443，不用 relay_address 10.0.0.4）；NeedsReentry -> unknown
	obChain := store.Outbound{ID: 1, Name: "chain-ok", Type: "node", NodeID: int64Ptr(1), TargetInboundID: int64Ptr(10), ViaUserID: int64Ptr(1)}
	obReentry := store.Outbound{ID: 2, Name: "chain-reentry", Type: "node", NodeID: int64Ptr(1), TargetInboundID: int64Ptr(10), ViaUserID: int64Ptr(1), NeedsReentry: true}

	snHidden := store.SubNode{ID: 50, Kind: store.SubNodeKindRelay, InboundID: 10, ForwardID: int64Ptr(106), LandingNodeID: 4, RelayNodeID: 1, Visible: false}
	snVisible := store.SubNode{ID: 51, Kind: store.SubNodeKindRelay, InboundID: 10, ForwardID: int64Ptr(106), LandingNodeID: 4, RelayNodeID: 1, Visible: true}

	g := buildTopologyGraph(topologyBuildInput{
		NowUnix: now,
		Nodes:   []store.Node{n1, nDisabled, nMid, nLand},
		NodeStatuses: map[int64]hub.NodeStatus{
			1: {
				Online: true,
				Heartbeat: &wire.Heartbeat{
					ForwardHealth: []wire.ForwardHealth{
						// 端口段展开后多条同 ForwardID=104 的健康检查合并
						{ForwardID: 104, Targets: []wire.TargetHealth{{Addr: "10.0.0.4:32003", OK: true, LatencyMs: 15, CheckedAt: now - 5}}},
						{ForwardID: 104, Targets: []wire.TargetHealth{{Addr: "10.0.0.4:32005", OK: true, LatencyMs: 25, CheckedAt: now - 5}}},
						{ForwardID: 106, Targets: []wire.TargetHealth{{Addr: "203.0.113.4:443", OK: false, Error: "refused", CheckedAt: now - 5}}},
					},
				},
			},
			2: {Online: false},
			3: {Online: true},
			4: {Online: true},
		},
		Inbounds:  []store.Inbound{inbVless, inbSnellEmpty, inbSnellUsed},
		Forwards:  []store.Forward{fwdMid, fwdFromTargets, fwdFallbackListen, fwdSpanEmpty, fwdSpanUsed, fwdDisabledSrc, fwdDownHidden, fwdManualSame, fwdManualChanged},
		Outbounds: []store.Outbound{obChain, obReentry},
		SubNodes:  []store.SubNode{snHidden, snVisible},
		Chains: map[int64]store.ForwardChain{
			106: {Hops: []store.ChainHop{{ForwardID: 106, NodeID: 1, Port: 20006}}, LandingInbound: inbVless, LandingNode: nLand},
		},
		UserPorts: []store.InboundUserPort{
			{InboundID: 12, UserID: 1, Port: 32003}, // offset 3
			{InboundID: 12, UserID: 2, Port: 32005}, // offset 5
		},
		// 故意给占位起始端口 10.0.0.4:31000 放一条全丢包 TCPing：绝不能把 fwdSpanEmpty 误判为 down！
		ProbeTargets: []store.ProbeTarget{{ID: 1, Kind: store.ProbeKindCustom, Addr: "10.0.0.4:31000", Enabled: true}},
		ProbeMatrix:  []store.ProbeMatrixCell{{NodeID: 1, TargetID: 1, Sent: 5, Lost: 5, LossPct: 100, LastTS: now - 10, Error: "refused"}},
		ManualProbes: map[string]topologyManualProbe{
			"fwd:107": {
				LinkID: "fwd:107", CheckedAt: now - 10, Status: "ok", LatencyMs: float64Ptr(12),
				TargetAddrs: normalizeProbeTargetAddrs([]string{"203.0.113.7:443"}), SendThrough: "198.51.100.1",
			},
			"fwd:108": {
				LinkID: "fwd:108", CheckedAt: now - 10, Status: "ok", LatencyMs: float64Ptr(12),
				// 旧目标与当前 203.0.113.88:443 不一致 → 不应生效
				TargetAddrs: normalizeProbeTargetAddrs([]string{"203.0.113.8:443"}), SendThrough: "198.51.100.1",
			},
		},
	})

	// Item 7 checks
	if lk := g.LinkByID["fwd:101"]; lk.To.Host != "203.0.113.99" || lk.To.Port == nil || *lk.To.Port != 9443 {
		t.Fatalf("Item 7a: expected f.Targets 203.0.113.99:9443, got %+v", lk.To)
	}
	if lk := g.LinkByID["fwd:102"]; lk.To.Host != "198.51.100.33" || lk.To.Port == nil || *lk.To.Port != 25000 {
		t.Fatalf("Item 7b: expected upstream public Listen 198.51.100.33:25000, got %+v", lk.To)
	}
	if lk := g.LinkByID["out:1"]; lk.To.Host != "203.0.113.4" || lk.To.Port == nil || *lk.To.Port != 8443 {
		t.Fatalf("Item 7c: chain outbound must use Address+EffectivePublicPort (203.0.113.4:8443), got %+v", lk.To)
	}

	// Item 8 checks
	if lk := g.LinkByID["fwd:103"]; lk.Status != "unknown" || lk.Reason == nil || *lk.Reason != "no_assigned_ports" {
		t.Fatalf("Item 8: empty port-span forward must be unknown(no_assigned_ports), not down, got status=%s reason=%v", lk.Status, lk.Reason)
	}
	if !g.LinkNoAssignedPorts["fwd:103"] {
		t.Fatalf("Item 8: expected LinkNoAssignedPorts[fwd:103]=true")
	}
	if got := g.LinkProbeTargets["fwd:104"]; len(got) != 1 || got[0] != "10.0.0.4:32003" {
		t.Fatalf("Item 8: port-span probe target must be allocated port 10.0.0.4:32003, got %v", got)
	}
	if lk := g.LinkByID["fwd:104"]; lk.Status != "ok" || len(lk.Targets) != 2 || lk.LatencyMs == nil || *lk.LatencyMs != 20 {
		t.Fatalf("Item 8: expected merged ForwardHealth (2 targets, avg 20ms), got status=%s targets=%d lat=%v", lk.Status, len(lk.Targets), lk.LatencyMs)
	}

	// Item 9 & 11 checks
	if lk := g.LinkByID["fwd:107"]; lk.Status != "ok" || lk.MetricSource == nil || *lk.MetricSource != "manual" {
		t.Fatalf("Item 9/11: matching manual probe must apply with metric_source=manual, got status=%s src=%v", lk.Status, lk.MetricSource)
	}
	if lk := g.LinkByID["fwd:108"]; lk.Status != "unknown" || lk.MetricSource != nil {
		t.Fatalf("Item 9: stale manual probe with changed target must be ignored, got status=%s src=%v", lk.Status, lk.MetricSource)
	}

	// Item 10 checks
	if lk := g.LinkByID["fwd:105"]; lk.Status != "disabled" || lk.Reason == nil || *lk.Reason != "source_disabled" {
		t.Fatalf("Item 10: disabled source server must be disabled(source_disabled), got status=%s reason=%v", lk.Status, lk.Reason)
	}
	if lk := g.LinkByID["out:2"]; lk.Status != "unknown" || lk.Reason == nil || *lk.Reason != "needs_reentry" || lk.ReasonText == nil || *lk.ReasonText != "需要重新选择目标" {
		t.Fatalf("Item 10: NeedsReentry outbound must be unknown(需要重新选择目标), got status=%s reason=%v text=%v", lk.Status, lk.Reason, lk.ReasonText)
	}
	if g.Response.Summary.AffectedSubNodes != 1 {
		t.Fatalf("Item 10: hidden sub_node must NOT be counted in affected_sub_nodes, got %d want 1", g.Response.Summary.AffectedSubNodes)
	}

	// Item 8 HTTP probe error check: 端口段无已分配端口时 POST /probe 返回 400 no_assigned_ports
	srv, st, cookie := setupInbSortTestServer(t)
	ctx := context.Background()
	wA := portCheckReq(t, srv, http.MethodPost, "/api/nodes", cookie, map[string]any{"name": "p-a", "address": "198.51.100.1"})
	if wA.Code != http.StatusCreated {
		t.Fatalf("create nodeA: %d %s", wA.Code, wA.Body.String())
	}
	var outA struct {
		Node  struct{ ID int64 `json:"id"` } `json:"node"`
		Token string                         `json:"token"`
	}
	if err := json.Unmarshal(wA.Body.Bytes(), &outA); err != nil {
		t.Fatalf("decode nodeA: %v", err)
	}
	nodeB, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "p-b", Address: "203.0.113.2", TokenHash: "tok-hash-p-b"})
	if err != nil {
		t.Fatalf("create nodeB: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: nodeB.ID, Tag: "snell-p", Protocol: wire.ProtoSnell, Port: 0,
		SettingsJSON: `{"port_range_start":35000,"port_range_end":35009}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create snell inbound: %v", err)
	}
	wFwd := portCheckReq(t, srv, http.MethodPost, "/api/forwards", cookie, map[string]any{
		"node_id":          outA.Node.ID,
		"name":             "snell-fwd",
		"port":             25000,
		"network":          "tcp",
		"relay_inbound_id": inb.ID,
		"enabled":          true,
	})
	if wFwd.Code != http.StatusCreated {
		t.Fatalf("create snell relay fwd: %d %s", wFwd.Code, wFwd.Body.String())
	}
	var fwdResp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(wFwd.Body.Bytes(), &fwdResp); err != nil {
		t.Fatalf("decode snell relay fwd: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	closeA := connectMockTopologyAgent(t, ts, outA.Token, []string{wire.CapTCPDialProbe}, nil, nil)
	defer closeA()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.Online(outA.Node.ID) {
			if n, err := st.GetNode(ctx, outA.Node.ID); err == nil && store.NodeHasCapability(n.CapabilitiesJSON, wire.CapTCPDialProbe) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	rec := portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/topology/links/fwd:%d/probe", fwdResp.ID), cookie, map[string]any{})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no_assigned_ports") {
		t.Fatalf("expected 400 no_assigned_ports, got %d %s", rec.Code, rec.Body.String())
	}
}
