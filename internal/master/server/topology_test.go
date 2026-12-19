package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func connectMockTopologyAgent(
	t *testing.T,
	ts *httptest.Server,
	nodeToken string,
	caps []string,
	onConnList func() []wire.ConnInfo,
	onProbe func(req wire.ProbeRun) wire.ProbeRunResp,
) func() {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + wire.AgentWSPath
	ctx, cancel := context.WithCancel(context.Background())
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + nodeToken}},
	})
	if err != nil {
		cancel()
		t.Fatalf("dial agent ws: %v", err)
	}
	helloBytes, _ := wire.Encode(wire.TypeHello, "", wire.Hello{
		ProtocolVersion: wire.ProtocolVersion,
		AgentVersion:    "1.0.5",
		Capabilities:    caps,
	})
	if err := conn.Write(ctx, websocket.MessageText, helloBytes); err != nil {
		cancel()
		_ = conn.CloseNow()
		t.Fatalf("write hello: %v", err)
	}
	if _, _, err := conn.Read(ctx); err != nil {
		cancel()
		_ = conn.CloseNow()
		t.Fatalf("read welcome: %v", err)
	}
	hbBytes, _ := wire.Encode(wire.TypeHeartbeat, "", wire.Heartbeat{
		Time:     time.Now().Unix(),
		CPUPct:   12.5,
		MemUsed:  128 << 20,
		MemTotal: 512 << 20,
		NetRxBps: 2048,
		NetTxBps: 1024,
	})
	if err := conn.Write(ctx, websocket.MessageText, hbBytes); err != nil {
		cancel()
		_ = conn.CloseNow()
		t.Fatalf("write heartbeat: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				return
			}
			env, err := wire.Decode(raw)
			if err != nil {
				continue
			}
			switch env.Type {
			case wire.TypeConnList:
				var conns []wire.ConnInfo
				if onConnList != nil {
					conns = onConnList()
				}
				b, _ := wire.Encode(wire.TypeConnListResp, env.ID, wire.ConnListResp{Conns: conns})
				_ = conn.Write(ctx, websocket.MessageText, b)
			case wire.TypeProbeRun:
				req, derr := wire.DecodeData[wire.ProbeRun](env)
				if derr != nil {
					continue
				}
				var resp wire.ProbeRunResp
				if onProbe != nil {
					resp = onProbe(req)
				}
				b, _ := wire.Encode(wire.TypeProbeRunResp, env.ID, resp)
				_ = conn.Write(ctx, websocket.MessageText, b)
			}
		}
	}()

	return func() {
		cancel()
		_ = conn.CloseNow()
		<-done
	}
}

func TestTopologyStatusDeterminationAndTCPingExactMatch(t *testing.T) {
	now := int64(1700000100)
	node1 := store.Node{ID: 1, Name: "entry-1", Address: "198.51.100.1", Enabled: true}
	node2 := store.Node{ID: 2, Name: "landing-2", Address: "203.0.113.2", Enabled: true}
	node3 := store.Node{ID: 3, Name: "offline-3", Address: "198.51.100.3", Enabled: true}

	inb2 := store.Inbound{ID: 20, NodeID: 2, Tag: "vless-20", Protocol: wire.ProtoVLESS, Port: 443, Enabled: true}

	fwdDisabled := store.Forward{ID: 1, NodeID: 1, Name: "disabled", Port: 10001, Network: "tcp", Enabled: false, RelayInboundID: int64Ptr(20)}
	fwdOfflineSrc := store.Forward{ID: 2, NodeID: 3, Name: "offline-src", Port: 10002, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(20)}
	fwdHealthOK := store.Forward{ID: 3, NodeID: 1, Name: "health-ok", Port: 10003, Network: "tcp", Enabled: true, HealthCheck: true, RelayInboundID: int64Ptr(20)}
	fwdHealthDown := store.Forward{ID: 4, NodeID: 1, Name: "health-down", Port: 10004, Network: "tcp", Enabled: true, HealthCheck: true, Targets: []wire.ForwardTarget{{Addr: "203.0.113.10:8443"}}}
	fwdHealthPartial := store.Forward{ID: 5, NodeID: 1, Name: "health-partial", Port: 10005, Network: "tcp", Enabled: true, HealthCheck: true, Targets: []wire.ForwardTarget{{Addr: "203.0.113.11:443"}, {Addr: "203.0.113.12:443"}}}
	fwdHealthStale := store.Forward{ID: 6, NodeID: 1, Name: "health-stale", Port: 10006, Network: "tcp", Enabled: true, HealthCheck: true, Targets: []wire.ForwardTarget{{Addr: "203.0.113.13:443"}}}
	fwdTCPingExact := store.Forward{ID: 7, NodeID: 1, Name: "tcping-exact", Port: 10007, Network: "tcp", Enabled: true, HealthCheck: false, Targets: []wire.ForwardTarget{{Addr: "[2001:db8::9]:8443"}}}
	fwdTCPingWrongPort := store.Forward{ID: 8, NodeID: 1, Name: "tcping-wrong-port", Port: 10008, Network: "tcp", Enabled: true, HealthCheck: false, Targets: []wire.ForwardTarget{{Addr: "[2001:db8::9]:9443"}}}
	fwdNoProbe := store.Forward{ID: 9, NodeID: 1, Name: "no-probe", Port: 10009, Network: "tcp", Enabled: true, HealthCheck: false, Targets: []wire.ForwardTarget{{Addr: "203.0.113.99:443"}}}

	statuses := map[int64]hub.NodeStatus{
		1: {
			Online: true,
			Heartbeat: &wire.Heartbeat{
				ForwardHealth: []wire.ForwardHealth{
					{ForwardID: 3, Targets: []wire.TargetHealth{{Addr: "203.0.113.2:443", OK: true, LatencyMs: 25, CheckedAt: now - 5}}},
					{ForwardID: 4, Targets: []wire.TargetHealth{{Addr: "203.0.113.10:8443", OK: false, Error: "refused", CheckedAt: now - 5}}},
					{ForwardID: 5, Targets: []wire.TargetHealth{
						{Addr: "203.0.113.11:443", OK: true, LatencyMs: 30, CheckedAt: now - 5},
						{Addr: "203.0.113.12:443", OK: false, Error: "timeout", CheckedAt: now - 5},
					}},
					// 超过 3 个周期（>45s）视为过期
					{ForwardID: 6, Targets: []wire.TargetHealth{{Addr: "203.0.113.13:443", OK: true, LatencyMs: 12, CheckedAt: now - 60}}},
				},
			},
		},
		2: {Online: true},
		3: {Online: false},
	}

	g := buildTopologyGraph(topologyBuildInput{
		NowUnix:      now,
		Nodes:        []store.Node{node1, node2, node3},
		NodeCountry:  map[int64]string{1: "HK", 2: "JP", 3: "US"},
		NodeStatuses: statuses,
		Inbounds:     []store.Inbound{inb2},
		Forwards: []store.Forward{
			fwdDisabled, fwdOfflineSrc, fwdHealthOK, fwdHealthDown,
			fwdHealthPartial, fwdHealthStale, fwdTCPingExact, fwdTCPingWrongPort, fwdNoProbe,
		},
		ProbeTargets: []store.ProbeTarget{
			{ID: 100, Name: "v6-target", Kind: store.ProbeKindCustom, Addr: "[2001:db8::9]:8443", Enabled: true},
		},
		ProbeMatrix: []store.ProbeMatrixCell{
			// 延迟 250ms >= 200ms 应判为 degraded，且仅匹配 exact host:port（不模糊匹配 9443）
			{NodeID: 1, TargetID: 100, Sent: 5, Lost: 0, LossPct: 0, AvgMs: 250, JitterMs: 12, LastTS: now - 10},
		},
		ProbeSettings: store.ProbeSettings{IntervalSec: 60, Count: 5},
	})

	wantStatus := map[string]string{
		"fwd:1": "disabled",
		"fwd:2": "down",
		"fwd:3": "ok",
		"fwd:4": "down",
		"fwd:5": "degraded",
		"fwd:6": "unknown",
		"fwd:7": "degraded",
		"fwd:8": "unknown",
		"fwd:9": "unknown",
	}
	for id, want := range wantStatus {
		lk, ok := g.LinkByID[id]
		if !ok {
			t.Fatalf("missing link %s", id)
		}
		if lk.Status != want {
			t.Errorf("link %s: status=%q, want %q (reason=%v)", id, lk.Status, want, lk.Reason)
		}
	}
	if lk := g.LinkByID["fwd:2"]; lk.Reason == nil || *lk.Reason != "source_offline" {
		t.Errorf("fwd:2 expected reason=source_offline, got %v", lk.Reason)
	}
	if lk := g.LinkByID["fwd:7"]; lk.MetricSource == nil || *lk.MetricSource != "probe" {
		t.Errorf("fwd:7 expected metric_source=probe, got %v", lk.MetricSource)
	}
	if lk := g.LinkByID["fwd:8"]; lk.MetricSource != nil {
		t.Errorf("fwd:8 wrong port must NOT fuzzy-match TCPing, got metric_source=%q", *lk.MetricSource)
	}
	if lk := g.LinkByID["fwd:9"]; lk.MetricSource != nil {
		t.Errorf("fwd:9 must NOT report ok or metric_source without probe/health")
	}
	if g.Response.ExtEntries == nil || len(g.Response.ExtEntries) != 0 {
		t.Errorf("expected empty non-nil ext_entries slice, got %#v", g.Response.ExtEntries)
	}
}

func TestTopologyRateDeltaFirstNullAndNegativeGuard(t *testing.T) {
	mgr := newTopologyManager()
	t0 := time.Unix(1700000000, 0)

	// 1. 首次快照：速率必须为 nil
	s1 := mgr.buildAndStoreSnapshot(t0, map[int64]fetchedNodeConns{
		1: {CollectedAt: t0, Conns: []wire.ConnInfo{{ID: "c1", UserID: 1, Up: 1000, Down: 2000, Start: 1699999900}}},
	}, nil)
	if s1.HasPrevDelta {
		t.Fatal("first snapshot must have HasPrevDelta=false")
	}
	if s1.ConnsByNode[1][0].Rate != nil {
		t.Fatalf("first snapshot conn rate must be nil, got %+v", s1.ConnsByNode[1][0].Rate)
	}

	// 2. 4 秒后正常增长：up=(5000-1000)/4=1000, down=(10000-2000)/4=2000
	t1 := t0.Add(4 * time.Second)
	s2 := mgr.buildAndStoreSnapshot(t1, map[int64]fetchedNodeConns{
		1: {CollectedAt: t1, Conns: []wire.ConnInfo{
			{ID: "c1", UserID: 1, Up: 5000, Down: 10000, Start: 1699999900},
			{ID: "c2", UserID: 2, Up: 500, Down: 500, Start: 1700000002}, // 新连接无前值
		}},
	}, nil)
	r1 := s2.ConnsByNode[1][0].Rate
	if r1 == nil || r1.UpBps != 1000 || r1.DownBps != 2000 {
		t.Fatalf("expected c1 rate 1000/2000, got %+v", r1)
	}
	if s2.ConnsByNode[1][1].Rate != nil {
		t.Fatalf("brand new conn c2 must have nil rate, got %+v", s2.ConnsByNode[1][1].Rate)
	}

	// 3. 负差值 / Start 变化（连接重建或 Agent 重启）：必须返回 nil，不得出现负数
	t2 := t0.Add(8 * time.Second)
	s3 := mgr.buildAndStoreSnapshot(t2, map[int64]fetchedNodeConns{
		1: {CollectedAt: t2, Conns: []wire.ConnInfo{
			{ID: "c1", UserID: 1, Up: 100, Down: 200, Start: 1699999900}, // 计数器回退
			{ID: "c2", UserID: 2, Up: 900, Down: 900, Start: 1700000006}, // Start 变化（重建）
		}},
	}, nil)
	if s3.ConnsByNode[1][0].Rate != nil || s3.ConnsByNode[1][1].Rate != nil {
		t.Fatalf("negative diff or recreated conn must produce nil rate, got %+v %+v",
			s3.ConnsByNode[1][0].Rate, s3.ConnsByNode[1][1].Rate)
	}
}

func TestTopologyUserAttributionNoDoubleCountAndPerUserPort(t *testing.T) {
	now := int64(1700001000)
	entry := store.Node{ID: 1, Name: "relay-hk", Address: "198.51.100.10", ReportedIPv4: "198.51.100.10", Enabled: true}
	landing := store.Node{ID: 2, Name: "land-jp", Address: "203.0.113.20", Enabled: true}

	inbShared := store.Inbound{ID: 10, NodeID: 2, Tag: "vless-shared", Protocol: wire.ProtoVLESS, Port: 443, Enabled: true}
	inbSnell := store.Inbound{ID: 11, NodeID: 2, Tag: "snell-range", Protocol: wire.ProtoSnell, Port: 0, SettingsJSON: `{"port_range_start":30001,"port_range_end":30010}`, Enabled: true}

	fwdShared := store.Forward{ID: 101, NodeID: 1, Name: "relay-vless", Port: 20001, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(10)}
	fwdSnell := store.Forward{ID: 102, NodeID: 1, Name: "relay-snell", Port: 20100, PortSpan: 10, Network: "tcp", Enabled: true, ConnLog: true, RelayInboundID: int64Ptr(11)}

	snDirect := store.SubNode{ID: 1, Kind: store.SubNodeKindDirect, InboundID: 10, LandingNodeID: 2, InboundPort: 443, DisplayName: "JP Direct"}
	snRelayShared := store.SubNode{ID: 2, Kind: store.SubNodeKindRelay, InboundID: 10, ForwardID: int64Ptr(101), LandingNodeID: 2, RelayNodeID: 1, DisplayName: "HK->JP VLESS"}
	snRelaySnell := store.SubNode{ID: 3, Kind: store.SubNodeKindRelay, InboundID: 11, ForwardID: int64Ptr(102), LandingNodeID: 2, RelayNodeID: 1, DisplayName: "HK->JP Snell"}

	chains := map[int64]store.ForwardChain{
		101: {
			Hops:           []store.ChainHop{{ForwardID: 101, NodeID: 1, Port: 20001}},
			LandingInbound: inbShared,
			LandingNode:    landing,
		},
		102: {
			Hops:           []store.ChainHop{{ForwardID: 102, NodeID: 1, Port: 20100}},
			LandingInbound: inbSnell,
			LandingNode:    landing,
		},
	}

	snap := &topologyConnSnapshot{
		CollectedAt:  time.Unix(now, 0),
		HasPrevDelta: true,
		ConnsByNode: map[int64][]topologyConnSample{
			// 中转机上的 fwd-* 连接：绝不能与落地连接重复计入 total_connections！
			1: {
				{NodeID: 1, Conn: wire.ConnInfo{ID: "f1", InboundTag: "fwd-101", UserID: 0, Source: "192.0.2.50:55555", Destination: "203.0.113.20:443", Start: now - 30}, Rate: &topologyConnRate{UpBps: 100, DownBps: 200}},
				{NodeID: 1, Conn: wire.ConnInfo{ID: "f2", InboundTag: "fwd-102-0", UserID: 0, Source: "192.0.2.60:55556", Destination: "203.0.113.20:30001", Start: now - 20}, Rate: &topologyConnRate{UpBps: 50, DownBps: 50}},
			},
			// 落地机上的 3 条真实代理连接：
			// - user 1：直连（192.0.2.1） + 经中转共享端口 VLESS（198.51.100.10） -> via=mixed，中转侧必须为 unknown_relay
			// - user 2：经中转独占端口 Snell（198.51.100.10），由 forward_conn_logs 目标端口 30001 反查出 192.0.2.60 -> kind=recent
			2: {
				{NodeID: 2, Conn: wire.ConnInfo{ID: "l1", InboundTag: "vless-shared", UserID: 1, Source: "192.0.2.1:12345", Destination: "example.com:443", Start: now - 40}, Rate: &topologyConnRate{UpBps: 10, DownBps: 20}},
				{NodeID: 2, Conn: wire.ConnInfo{ID: "l2", InboundTag: "vless-shared", UserID: 1, Source: "198.51.100.10:54321", Destination: "example.org:443", Start: now - 30}, Rate: &topologyConnRate{UpBps: 100, DownBps: 200}},
				{NodeID: 2, Conn: wire.ConnInfo{ID: "l3", InboundTag: "snell-range", UserID: 2, Source: "198.51.100.10:54322", Destination: "example.com:443", Start: now - 20}, Rate: &topologyConnRate{UpBps: 50, DownBps: 50}},
			},
		},
		PartialNodes: []topologyPartialNodeDTO{},
		PartialSet:   map[int64]bool{},
	}

	in := topologyBuildInput{
		NowUnix:      now,
		Nodes:        []store.Node{entry, landing},
		NodeCountry:  map[int64]string{1: "HK", 2: "JP"},
		NodeStatuses: map[int64]hub.NodeStatus{1: {Online: true}, 2: {Online: true}},
		Inbounds:     []store.Inbound{inbShared, inbSnell},
		Forwards:     []store.Forward{fwdShared, fwdSnell},
		Chains:       chains,
		SubNodes:     []store.SubNode{snDirect, snRelayShared, snRelaySnell},
		UserNames:    map[int64]string{1: "alice", 2: "bob"},
		UserPorts:    []store.InboundUserPort{{InboundID: 11, UserID: 2, Port: 30001}},
		RecentConnLogs: []store.ForwardConnLog{
			{ID: 1, Ts: now - 15, ForwardID: 102, Network: "tcp", Source: "192.0.2.60:40000", Target: "203.0.113.20:30001"},
		},
		ConnSnap: snap,
		GeoLookup: func(ip string) (string, string, string) {
			return "CN", "上海", "Telecom"
		},
	}

	g := buildTopologyGraph(in)
	if g.Response.Summary.Connections != 3 {
		t.Fatalf("summary.connections must equal landing count 3 (no double counting), got %d", g.Response.Summary.Connections)
	}

	srcResp := buildTopologySources(in, g)
	if srcResp.TotalConnections != 3 {
		t.Fatalf("sources.total_connections=%d, want 3", srcResp.TotalConnections)
	}
	if len(srcResp.Users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(srcResp.Users))
	}

	byUser := map[int64]topologyUserSourcesDTO{}
	for _, u := range srcResp.Users {
		byUser[u.UserID] = u
	}

	alice := byUser[1]
	if alice.Connections != 2 || alice.Via != "mixed" {
		t.Fatalf("alice expected conns=2 via=mixed, got %+v", alice)
	}
	var sawLive, sawUnknownRelay bool
	for _, s := range alice.Sources {
		if s.Kind == "live" && s.IP != nil && *s.IP == "192.0.2.1" {
			sawLive = true
		}
		if s.Kind == "unknown_relay" && s.IP == nil {
			sawUnknownRelay = true
		}
	}
	if !sawLive || !sawUnknownRelay {
		t.Fatalf("alice expected both live(192.0.2.1) and unknown_relay(nil IP), got %+v", alice.Sources)
	}

	bob := byUser[2]
	if bob.Connections != 1 || bob.Via != "relay" {
		t.Fatalf("bob expected conns=1 via=relay, got %+v", bob)
	}
	// 第一跳存在实时连接 fwd-102-0，优先返回 kind=live 及真实连接数/速率
	if len(bob.Sources) != 1 || bob.Sources[0].Kind != "live" || bob.Sources[0].IP == nil || *bob.Sources[0].IP != "192.0.2.60" {
		t.Fatalf("bob expected live source 192.0.2.60 from first-hop fwd-102-0, got %+v", bob.Sources)
	}
	if bob.Sources[0].Connections == nil || *bob.Sources[0].Connections != 1 || bob.Sources[0].Bps == nil || *bob.Sources[0].Bps != 100 {
		t.Fatalf("bob live source expected conns=1 bps=100, got %+v", bob.Sources[0])
	}

	dstResp := buildTopologyDestinations(in, g)
	if len(dstResp.Items) != 2 || dstResp.Items[0].Host != "example.com" || dstResp.Items[0].Connections != 2 {
		t.Fatalf("unexpected destinations: %+v", dstResp)
	}
}

func TestTopologyCycleAndDeletedTargetSafe(t *testing.T) {
	// 故意构造循环 relay_forward_id (1 -> 2 -> 1) 与指向已删除 inbound (999) 的转发，确保不报错不死循环
	n1 := store.Node{ID: 1, Name: "n1", Address: "198.51.100.1", Enabled: true}
	n2 := store.Node{ID: 2, Name: "n2", Address: "198.51.100.2", Enabled: true}
	f1 := store.Forward{ID: 1, NodeID: 1, Name: "c1", Port: 1001, Network: "tcp", Enabled: true, RelayForwardID: int64Ptr(2)}
	f2 := store.Forward{ID: 2, NodeID: 2, Name: "c2", Port: 1002, Network: "tcp", Enabled: true, RelayForwardID: int64Ptr(1)}
	f3 := store.Forward{ID: 3, NodeID: 1, Name: "dangling", Port: 1003, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(999)}

	g := buildTopologyGraph(topologyBuildInput{
		NowUnix:      store.Now(),
		Nodes:        []store.Node{n1, n2},
		NodeStatuses: map[int64]hub.NodeStatus{1: {Online: true}, 2: {Online: true}},
		Forwards:     []store.Forward{f1, f2, f3},
	})
	if len(g.Response.Servers) != 2 || len(g.Response.Links) != 3 {
		t.Fatalf("unexpected graph sizes: servers=%d links=%d", len(g.Response.Servers), len(g.Response.Links))
	}
}

func TestTopologyHTTPPermissionsCacheCoalesceAndProbe(t *testing.T) {
	ctx := context.Background()
	srv, st, cookie := setupInbSortTestServer(t)

	// 1. 权限校验：未登录返回 401
	for _, ep := range []string{
		"/api/topology",
		"/api/topology/sources",
		"/api/topology/destinations",
		"/api/topology/links/fwd:1",
	} {
		rec := portCheckReq(t, srv, http.MethodGet, ep, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s: got %d, want 401", ep, rec.Code)
		}
	}
	recUnauthProbe := portCheckReq(t, srv, http.MethodPost, "/api/topology/links/fwd:1/probe", nil, nil)
	if recUnauthProbe.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST probe: got %d, want 401", recUnauthProbe.Code)
	}

	// 2. 创建 3 台服务器：新 Agent（支持 CapTCPDialProbe）、旧 Agent（无该能力）、离线服务器
	createNode := func(name, addr string) (int64, string) {
		w := portCheckReq(t, srv, http.MethodPost, "/api/nodes", cookie, map[string]any{
			"name":    name,
			"address": addr,
		})
		if w.Code != http.StatusCreated {
			t.Fatalf("create node %s: %d %s", name, w.Code, w.Body.String())
		}
		var out struct {
			Node struct {
				ID int64 `json:"id"`
			} `json:"node"`
			Token string `json:"token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode create node: %v", err)
		}
		return out.Node.ID, out.Token
	}
	nodeNewID, tokNew := createNode("topo-new", "198.51.100.11")
	nodeOldID, tokOld := createNode("topo-old", "198.51.100.12")
	nodeOffID, _ := createNode("topo-off", "198.51.100.13")

	fwdNewTCP, err := st.CreateForward(ctx, store.Forward{
		NodeID: nodeNewID, Name: "new-tcp", Port: 21001, Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: "203.0.113.50:443"}}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create fwdNewTCP: %v", err)
	}
	fwdNewUDP, err := st.CreateForward(ctx, store.Forward{
		NodeID: nodeNewID, Name: "new-udp", Port: 21002, Network: wire.ForwardNetUDP,
		Targets: []wire.ForwardTarget{{Addr: "203.0.113.50:443"}}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create fwdNewUDP: %v", err)
	}
	fwdOldTCP, err := st.CreateForward(ctx, store.Forward{
		NodeID: nodeOldID, Name: "old-tcp", Port: 21003, Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: "203.0.113.50:443"}}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create fwdOldTCP: %v", err)
	}
	fwdOffTCP, err := st.CreateForward(ctx, store.Forward{
		NodeID: nodeOffID, Name: "off-tcp", Port: 21004, Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: "203.0.113.50:443"}}, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create fwdOffTCP: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var connListCalls atomic.Int32
	var oldProbeCalls atomic.Int32
	var newProbeCalls atomic.Int32

	closeNew := connectMockTopologyAgent(t, ts, tokNew, []string{wire.CapTCPDialProbe},
		func() []wire.ConnInfo {
			connListCalls.Add(1)
			time.Sleep(40 * time.Millisecond) // 制造短暂重叠窗口验证 singleflight 合并
			return []wire.ConnInfo{}
		},
		func(req wire.ProbeRun) wire.ProbeRunResp {
			newProbeCalls.Add(1)
			ms := 18.5
			return wire.ProbeRunResp{
				Kind: wire.ProbeKindTCPDial,
				TCPDial: &wire.TCPDialResp{
					Results: []wire.TCPDialTargetResult{{
						Addr: "203.0.113.50:443", Success: 3, Failed: 0,
						MinMs: &ms, AvgMs: &ms, MaxMs: &ms, CheckedAt: time.Now().Unix(),
					}},
				},
			}
		},
	)
	defer closeNew()

	closeOld := connectMockTopologyAgent(t, ts, tokOld, nil,
		func() []wire.ConnInfo { return nil },
		func(req wire.ProbeRun) wire.ProbeRunResp {
			oldProbeCalls.Add(1)
			return wire.ProbeRunResp{Kind: req.Kind}
		},
	)
	defer closeOld()

	// 等待两台 Agent 上线并持久化 capabilities
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if srv.hub.Online(nodeNewID) && srv.hub.Online(nodeOldID) {
			if n, err := st.GetNode(ctx, nodeNewID); err == nil && store.NodeHasCapability(n.CapabilitiesJSON, wire.CapTCPDialProbe) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 3. 并发 10 个管理员请求 GET /api/topology，singleflight + 4s 缓存必须只向新 Agent 发 1 次 conn.list
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := portCheckReq(t, srv, http.MethodGet, "/api/topology", cookie, nil)
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent GET /api/topology: got %d %s", rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()
	if got := connListCalls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced conn.list RPC across 10 concurrent callers, got %d", got)
	}

	// 4. 立即检测各类错误路径
	// 4a. 外部入口 -> 400 unsupported_ext_entry
	if rec := portCheckReq(t, srv, http.MethodPost, "/api/topology/links/ext:1/probe", cookie, map[string]any{}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unsupported_ext_entry") {
		t.Fatalf("ext probe: got %d %s", rec.Code, rec.Body.String())
	}
	// 4b. 纯 UDP -> 400 unsupported_udp
	if rec := portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/topology/links/fwd:%d/probe", fwdNewUDP.ID), cookie, map[string]any{}); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unsupported_udp") {
		t.Fatalf("udp probe: got %d %s", rec.Code, rec.Body.String())
	}
	// 4c. 离线服务器 -> 409 node_offline
	if rec := portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/topology/links/fwd:%d/probe", fwdOffTCP.ID), cookie, map[string]any{}); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "node_offline") {
		t.Fatalf("offline probe: got %d %s", rec.Code, rec.Body.String())
	}
	// 4d. 旧 Agent（无 probe.tcp_dial.v1）-> 409 agent_upgrade_required，且绝不下发 probe.run
	if rec := portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/topology/links/fwd:%d/probe", fwdOldTCP.ID), cookie, map[string]any{}); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "agent_upgrade_required") {
		t.Fatalf("old agent probe: got %d %s", rec.Code, rec.Body.String())
	}
	if oldProbeCalls.Load() != 0 {
		t.Fatalf("old agent must NEVER receive probe.run, got %d calls", oldProbeCalls.Load())
	}

	// 5. 新 Agent 立即检测成功 -> 200 OK，更新展示内存态，不写 Hub ForwardHealth，5 秒内再次检测 -> 429
	probePath := fmt.Sprintf("/api/topology/links/fwd:%d/probe", fwdNewTCP.ID)
	recOK := portCheckReq(t, srv, http.MethodPost, probePath, cookie, map[string]any{})
	if recOK.Code != http.StatusOK {
		t.Fatalf("new agent probe failed: %d %s", recOK.Code, recOK.Body.String())
	}
	var pResp topologyLinkProbeResponseDTO
	if err := json.Unmarshal(recOK.Body.Bytes(), &pResp); err != nil {
		t.Fatalf("decode probe resp: %v", err)
	}
	if pResp.Status != "ok" || pResp.LatencyMs == nil || *pResp.LatencyMs != 18.5 {
		t.Fatalf("unexpected probe resp: %+v", pResp)
	}
	if newProbeCalls.Load() != 1 {
		t.Fatalf("expected 1 probe call on new agent, got %d", newProbeCalls.Load())
	}

	// 验证 Hub ForwardHealth 未被污染
	_, _, hubHealth := srv.hub.ForwardRuntime(nodeNewID, fwdNewTCP.ID)
	if len(hubHealth) != 0 {
		t.Fatalf("manual probe must NOT pollute Hub ForwardHealth, got %+v", hubHealth)
	}

	// 验证 GET /api/topology 展示了内存中的立即检测结果
	recTopo := portCheckReq(t, srv, http.MethodGet, "/api/topology", cookie, nil)
	var topoResp topologyResponseDTO
	if err := json.Unmarshal(recTopo.Body.Bytes(), &topoResp); err != nil {
		t.Fatalf("decode topology resp: %v", err)
	}
	foundOK := false
	for _, lk := range topoResp.Links {
		if lk.ID == fmt.Sprintf("fwd:%d", fwdNewTCP.ID) && lk.Status == "ok" && lk.LatencyMs != nil && *lk.LatencyMs == 18.5 {
			if lk.MetricSource == nil || *lk.MetricSource != "manual" {
				t.Fatalf("expected manual probe metric_source=manual, got %v", lk.MetricSource)
			}
			foundOK = true
		}
	}
	if !foundOK {
		t.Fatalf("expected GET /api/topology to reflect manual probe override, got %+v", topoResp.Links)
	}

	// 5 秒内限频 -> 429 rate_limited
	recRL := portCheckReq(t, srv, http.MethodPost, probePath, cookie, map[string]any{})
	if recRL.Code != http.StatusTooManyRequests || !strings.Contains(recRL.Body.String(), "rate_limited") {
		t.Fatalf("expected 429 rate_limited within 5s, got %d %s", recRL.Code, recRL.Body.String())
	}

	// 6. 链路详情接口 GET /api/topology/links/{id}
	recDetail := portCheckReq(t, srv, http.MethodGet, fmt.Sprintf("/api/topology/links/fwd:%d", fwdNewTCP.ID), cookie, nil)
	if recDetail.Code != http.StatusOK {
		t.Fatalf("GET link detail: got %d %s", recDetail.Code, recDetail.Body.String())
	}
	recNotFound := portCheckReq(t, srv, http.MethodGet, "/api/topology/links/fwd:999999", cookie, nil)
	if recNotFound.Code != http.StatusNotFound {
		t.Fatalf("unknown link detail: got %d, want 404", recNotFound.Code)
	}
}

func BenchmarkBuildTopology40Servers80Links20kConns(b *testing.B) {
	now := int64(1700005000)
	const (
		numServers = 40
		numLinks   = 80
		numConns   = 20000
	)
	nodes := make([]store.Node, numServers)
	nodeCountry := make(map[int64]string, numServers)
	statuses := make(map[int64]hub.NodeStatus, numServers)
	inbounds := make([]store.Inbound, 0, numServers)
	for i := 0; i < numServers; i++ {
		id := int64(i + 1)
		nodes[i] = store.Node{
			ID:           id,
			Name:         fmt.Sprintf("srv-%02d", id),
			Address:      fmt.Sprintf("198.51.100.%d", i+1),
			ReportedIPv4: fmt.Sprintf("198.51.100.%d", i+1),
			Enabled:      true,
		}
		nodeCountry[id] = "JP"
		statuses[id] = hub.NodeStatus{
			Online: true,
			Heartbeat: &wire.Heartbeat{
				CPUPct: 20, MemUsed: 256 << 20, MemTotal: 1024 << 20, NetRxBps: 100000, NetTxBps: 50000,
			},
		}
		inbounds = append(inbounds, store.Inbound{
			ID: id, NodeID: id, Tag: fmt.Sprintf("vless-%d", id), Protocol: wire.ProtoVLESS, Port: 443, Enabled: true,
		})
	}

	forwards := make([]store.Forward, numLinks)
	chains := make(map[int64]store.ForwardChain, numLinks)
	subNodes := make([]store.SubNode, 0, numLinks)
	for i := 0; i < numLinks; i++ {
		fid := int64(i + 1)
		fromID := int64((i % 20) + 1)
		toID := int64(21 + (i % 20))
		forwards[i] = store.Forward{
			ID: fid, NodeID: fromID, Name: fmt.Sprintf("link-%02d", fid),
			Port: 20000 + i, Network: "tcp", Enabled: true, RelayInboundID: int64Ptr(toID),
		}
		chains[fid] = store.ForwardChain{
			Hops:           []store.ChainHop{{ForwardID: fid, NodeID: fromID, Port: 20000 + i}},
			LandingInbound: inbounds[toID-1],
			LandingNode:    nodes[toID-1],
		}
		subNodes = append(subNodes, store.SubNode{
			ID: fid, Kind: store.SubNodeKindRelay, InboundID: toID, ForwardID: int64Ptr(fid),
			LandingNodeID: toID, RelayNodeID: fromID, DisplayName: fmt.Sprintf("SN-%02d", fid), Visible: true,
		})
	}

	// 再加 40 个外部入口（20 个指向落地入站，20 个指向中转转发）
	extEntries := make([]store.ExtEntry, 0, 40)
	for i := 0; i < 40; i++ {
		eid := int64(i + 1)
		snID := int64(numLinks + i + 1)
		if i < 20 {
			inbID := int64(21 + i)
			extEntries = append(extEntries, store.ExtEntry{
				ID: eid, InboundID: int64Ptr(inbID), Name: fmt.Sprintf("ext-inb-%02d", eid),
				Host: fmt.Sprintf("203.0.113.%d", 100+i), Port: 30000 + i, Enabled: true, EffectiveEnabled: true,
				SubNodeID: snID, LandingInboundID: inbID, LandingNodeID: inbID, LandingInboundPort: 443,
				TargetNodeID: inbID, TargetNodeAddress: nodes[inbID-1].Address, TargetListenPort: 443, TargetNetwork: "tcp",
			})
			subNodes = append(subNodes, store.SubNode{
				ID: snID, Kind: store.SubNodeKindExternal, InboundID: inbID, ExtEntryID: int64Ptr(eid),
				LandingNodeID: inbID, InboundPort: 443, ExtEntryPort: 30000 + i, DisplayName: fmt.Sprintf("EXT-%02d", eid), Visible: true,
			})
		} else {
			fid := int64((i - 20) + 1)
			f := forwards[fid-1]
			toID := *f.RelayInboundID
			extEntries = append(extEntries, store.ExtEntry{
				ID: eid, ForwardID: int64Ptr(fid), Name: fmt.Sprintf("ext-fwd-%02d", eid),
				Host: fmt.Sprintf("203.0.113.%d", 100+i), Port: 31000 + i, Enabled: true, EffectiveEnabled: true,
				SubNodeID: snID, LandingInboundID: toID, LandingNodeID: toID, LandingInboundPort: 443,
				TargetNodeID: f.NodeID, TargetNodeAddress: nodes[f.NodeID-1].Address, TargetListenPort: f.Port, TargetNetwork: "tcp",
				Chain: chains[fid].Hops,
			})
			subNodes = append(subNodes, store.SubNode{
				ID: snID, Kind: store.SubNodeKindExternal, InboundID: toID, ExtEntryID: int64Ptr(eid),
				LandingNodeID: toID, InboundPort: 443, ExtEntryPort: 31000 + i, DisplayName: fmt.Sprintf("EXT-%02d", eid), Visible: true,
			})
		}
	}

	userNames := make(map[int64]string, 200)
	for u := int64(1); u <= 200; u++ {
		userNames[u] = fmt.Sprintf("user-%03d", u)
	}

	connsByNode := make(map[int64][]topologyConnSample, numServers)
	for i := 0; i < numConns; i++ {
		if i%2 == 0 {
			// 中转连接
			fid := int64((i % numLinks) + 1)
			fromID := forwards[fid-1].NodeID
			connsByNode[fromID] = append(connsByNode[fromID], topologyConnSample{
				NodeID: fromID,
				Conn: wire.ConnInfo{
					ID: fmt.Sprintf("f-%d", i), InboundTag: fmt.Sprintf("fwd-%d", fid),
					UserID: 0, Source: fmt.Sprintf("192.0.2.%d:%d", (i%250)+1, 10000+(i%50000)),
					Destination: fmt.Sprintf("198.51.100.%d:443", 21+(i%20)), Start: now - 10,
				},
				Rate: &topologyConnRate{UpBps: 100, DownBps: 200},
			})
		} else {
			// 落地连接
			toID := int64(21 + (i % 20))
			uid := int64((i % 200) + 1)
			srcIP := fmt.Sprintf("198.51.100.%d", (i%20)+1)
			if i%5 == 0 {
				srcIP = fmt.Sprintf("192.0.2.%d", (i%250)+1)
			}
			connsByNode[toID] = append(connsByNode[toID], topologyConnSample{
				NodeID: toID,
				Conn: wire.ConnInfo{
					ID: fmt.Sprintf("l-%d", i), InboundTag: fmt.Sprintf("vless-%d", toID),
					UserID: uid, Source: fmt.Sprintf("%s:%d", srcIP, 10000+(i%50000)),
					Destination: fmt.Sprintf("svc-%d.example.com:443", i%80), Start: now - 10,
				},
				Rate: &topologyConnRate{UpBps: 100, DownBps: 200},
			})
		}
	}

	in := topologyBuildInput{
		NowUnix:      now,
		Nodes:        nodes,
		NodeCountry:  nodeCountry,
		NodeStatuses: statuses,
		Inbounds:     inbounds,
		Forwards:     forwards,
		Chains:       chains,
		SubNodes:     subNodes,
		ExtEntries:   extEntries,
		UserNames:    userNames,
		ConnSnap: &topologyConnSnapshot{
			CollectedAt:  time.Unix(now, 0),
			HasPrevDelta: true,
			ConnsByNode:  connsByNode,
			PartialNodes: []topologyPartialNodeDTO{},
			PartialSet:   map[int64]bool{},
		},
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g := buildTopologyGraph(in)
		_ = buildTopologySources(in, g)
		_ = buildTopologyDestinations(in, g)
	}
}

func TestTopologySubNodeNamesMatchSubNodesAPI(t *testing.T) {
	srv, st, cookie := setupInbSortTestServer(t)
	ctx := context.Background()

	// 设置自定义全局模板，验证拓扑与 /api/sub-nodes 使用同一渲染逻辑
	if err := st.SetSetting(ctx, "sub_name_template_direct", "{node} | {protocol}"); err != nil {
		t.Fatalf("set direct tmpl: %v", err)
	}
	if err := st.SetSetting(ctx, "sub_name_template_relay", "{relay} -> {node} | {protocol}"); err != nil {
		t.Fatalf("set relay tmpl: %v", err)
	}

	entryNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo Entry", Address: "198.51.100.11", TokenHash: "tok-entry-subname"})
	if err != nil {
		t.Fatalf("create entry node: %v", err)
	}
	landNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo Landing", Address: "203.0.113.22", TokenHash: "tok-land-subname"})
	if err != nil {
		t.Fatalf("create land node: %v", err)
	}
	recInb := portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/nodes/%d/inbounds", landNode.ID), cookie, map[string]any{
		"tag": "socks-land", "name": "Landing Socks5", "protocol": wire.ProtoSocks5,
		"listen": "::", "port": 19408, "settings": map[string]any{"udp": false}, "enabled": true,
	})
	if recInb.Code != http.StatusCreated {
		t.Fatalf("create inbound: %d %s", recInb.Code, recInb.Body.String())
	}
	var inbResp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(recInb.Body.Bytes(), &inbResp); err != nil {
		t.Fatalf("unmarshal inbound: %v", err)
	}
	recFwd := portCheckReq(t, srv, http.MethodPost, "/api/forwards", cookie, map[string]any{
		"node_id": entryNode.ID, "name": "Entry->Land", "listen": "::", "port": 19410,
		"network": "tcp", "relay_inbound_id": inbResp.ID, "health_check": true, "enabled": true,
	})
	if recFwd.Code != http.StatusCreated {
		t.Fatalf("create forward: %d %s", recFwd.Code, recFwd.Body.String())
	}
	var fwd struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(recFwd.Body.Bytes(), &fwd); err != nil {
		t.Fatalf("unmarshal forward: %v", err)
	}
	recExt := portCheckReq(t, srv, http.MethodPost, fmt.Sprintf("/api/forwards/%d/ext-entries", fwd.ID), cookie, map[string]any{
		"name": "Demo Ext", "host": "198.51.100.99", "port": 30001, "enabled": true,
	})
	if recExt.Code != http.StatusCreated {
		t.Fatalf("create ext entry: %d %s", recExt.Code, recExt.Body.String())
	}

	// 读取所有订阅节点，把其中一条直连节点设为自定义名称（含占位符）
	recSN := portCheckReq(t, srv, http.MethodGet, "/api/sub-nodes", cookie, nil)
	if recSN.Code != http.StatusOK {
		t.Fatalf("GET /api/sub-nodes: %d %s", recSN.Code, recSN.Body.String())
	}
	var snList struct {
		SubNodes []store.SubNode `json:"sub_nodes"`
	}
	if err := json.Unmarshal(recSN.Body.Bytes(), &snList); err != nil {
		t.Fatalf("unmarshal sub-nodes: %v", err)
	}
	if len(snList.SubNodes) < 3 {
		t.Fatalf("expected >=3 sub_nodes (direct+relay+external), got %d", len(snList.SubNodes))
	}
	for _, sn := range snList.SubNodes {
		if sn.Kind == store.SubNodeKindDirect {
			recUpd := portCheckReq(t, srv, http.MethodPut, fmt.Sprintf("/api/sub-nodes/%d", sn.ID), cookie, map[string]any{
				"name": "自定义直连-{protocol}",
			})
			if recUpd.Code != http.StatusOK {
				t.Fatalf("PUT /api/sub-nodes/%d: %d %s", sn.ID, recUpd.Code, recUpd.Body.String())
			}
			break
		}
	}

	// 重新获取 /api/sub-nodes 作为真值
	recSN2 := portCheckReq(t, srv, http.MethodGet, "/api/sub-nodes", cookie, nil)
	if recSN2.Code != http.StatusOK {
		t.Fatalf("GET /api/sub-nodes (2): %d %s", recSN2.Code, recSN2.Body.String())
	}
	snList.SubNodes = nil
	if err := json.Unmarshal(recSN2.Body.Bytes(), &snList); err != nil {
		t.Fatalf("unmarshal sub-nodes (2): %v", err)
	}
	wantByID := make(map[int64]string, len(snList.SubNodes))
	for _, sn := range snList.SubNodes {
		if sn.DisplayName == "" || strings.HasPrefix(sn.DisplayName, "sub-") {
			t.Fatalf("unexpected sub_node %d display_name=%q", sn.ID, sn.DisplayName)
		}
		wantByID[sn.ID] = sn.DisplayName
	}

	// 1) 校验 GET /api/topology 的 paths[].name 与 /api/sub-nodes display_name 完全一致
	recTopo := portCheckReq(t, srv, http.MethodGet, "/api/topology", cookie, nil)
	if recTopo.Code != http.StatusOK {
		t.Fatalf("GET /api/topology: %d %s", recTopo.Code, recTopo.Body.String())
	}
	var topoResp topologyResponseDTO
	if err := json.Unmarshal(recTopo.Body.Bytes(), &topoResp); err != nil {
		t.Fatalf("unmarshal topology: %v", err)
	}
	if len(topoResp.Paths) != len(wantByID) {
		t.Fatalf("paths count %d != sub_nodes count %d", len(topoResp.Paths), len(wantByID))
	}
	for _, p := range topoResp.Paths {
		want, ok := wantByID[p.SubNodeID]
		if !ok {
			t.Fatalf("unexpected path sub_node_id=%d", p.SubNodeID)
		}
		if p.Name != want {
			t.Fatalf("path[%d] name=%q != display_name=%q", p.SubNodeID, p.Name, want)
		}
	}

	// 2) 校验 GET /api/topology/links/fwd:{id} 的 sub_nodes[].name 与 /api/sub-nodes display_name 完全一致
	recDetail := portCheckReq(t, srv, http.MethodGet, fmt.Sprintf("/api/topology/links/fwd:%d", fwd.ID), cookie, nil)
	if recDetail.Code != http.StatusOK {
		t.Fatalf("GET link detail: %d %s", recDetail.Code, recDetail.Body.String())
	}
	var detailResp topologyLinkDetailResponseDTO
	if err := json.Unmarshal(recDetail.Body.Bytes(), &detailResp); err != nil {
		t.Fatalf("unmarshal link detail: %v", err)
	}
	if len(detailResp.SubNodes) < 2 {
		t.Fatalf("expected >=2 sub_nodes on relay forward (relay + external), got %d", len(detailResp.SubNodes))
	}
	for _, sn := range detailResp.SubNodes {
		want := wantByID[sn.ID]
		if sn.Name != want {
			t.Fatalf("link detail sub_node[%d] name=%q != display_name=%q", sn.ID, sn.Name, want)
		}
	}
}
