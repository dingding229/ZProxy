package subscription

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestExtEntrySubscriptionOutputAllProtocolsAndNoLeak(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sub-ext.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 服务器：落地 JP（IPv4 198.51.100.10）、中转 HK（198.51.100.20）、中转 SG（198.51.100.30）
	jp, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo JP", Address: "198.51.100.10", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create jp: %v", err)
	}
	hk, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo HK", Address: "198.51.100.20", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create hk: %v", err)
	}
	sg, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "Demo SG", Address: "198.51.100.30", TokenHash: "h3"})
	if err != nil {
		t.Fatalf("create sg: %v", err)
	}

	// 1. VLESS + TLS + 显式服务器域名
	vlessTLS, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: jp.ID, Tag: "vless-tls", Name: "JP VLESS TLS", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 443,
		SettingsJSON: `{"transport":{"type":"ws","path":"/ws"},"security":{"type":"tls","server_name":"jp-tls.example.net"}}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create vless-tls: %v", err)
	}

	// 2. VLESS + REALITY
	vlessReality, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: jp.ID, Tag: "vless-reality", Name: "JP REALITY", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 8443,
		SettingsJSON: `{"decryption":"none","transport":{"type":"tcp"},"security":{"type":"reality","reality":{"dest":"www.example.com:443","server_names":["www.example.com"],"private_key":"cO5v7N5g1v0x5Q8x6v8Q1v0x5Q8x6v8Q1v0x5Q8x6l0","short_ids":["aabbccdd"]}}}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create vless-reality: %v", err)
	}

	// 3. Hysteria2 带端口跳跃
	hy2, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: jp.ID, Tag: "hy2-jp", Name: "JP Hy2", Protocol: wire.ProtoHysteria2,
		Listen: "::", Port: 18443,
		SettingsJSON: `{"port_hop_start":30000,"port_hop_end":30010,"obfs_password":"secret","udp":true}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create hy2: %v", err)
	}

	// 4. Snell v5 端口段 20000-20004 (span=5)
	snellInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: jp.ID, Tag: "snell-jp", Name: "JP Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 20000,
		SettingsJSON: `{"version":5,"port_range_start":20000,"port_range_end":20004}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create snell: %v", err)
	}

	// 5. XHTTP 上下行分离（上行 VLESS XHTTP security=none -> 下行 REALITY）
	xhttpUp, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: jp.ID, Tag: "xhttp-up", Name: "JP XHTTP Split", Protocol: wire.ProtoVLESS,
		Listen: "::", Port: 9443,
		SettingsJSON: `{"security":{"type":"none"},"transport":{"type":"xhttp","path":"/xhttp","host":"up.example.net"}}`,
		Enabled:      true,
	}, &store.XHTTPSplit{
		DownloadInboundID: vlessReality.ID,
		CDNHost:           "cdn.example.net",
		CDNPort:           443,
		DownloadHost:      "dl.example.net",
	})
	if err != nil {
		t.Fatalf("create xhttp-up: %v", err)
	}

	// 单跳中转 HK -> vlessTLS；两跳中转 SG -> HK -> vlessTLS
	rel1, _, err := st.CreateRelayForwards(ctx, vlessTLS.ID, []store.RelayCreateItem{
		{NodeID: hk.ID, Port: 21001, Name: "HK->JP"},
	})
	if err != nil {
		t.Fatalf("create rel1: %v", err)
	}
	rel2, _, err := st.CreateChainedRelayForwards(ctx, rel1[0].ID, []store.RelayCreateItem{
		{NodeID: sg.ID, Port: 21002, Name: "SG->HK->JP"},
	})
	if err != nil {
		t.Fatalf("create rel2: %v", err)
	}

	// 用户与全量直连/中转基线（无外部入口时记录基线输出）
	user, err := st.CreateUser(ctx, store.User{Name: "alice", UUID: "11111111-1111-1111-1111-111111111111", SubToken: "tok-alice", SocksUser: "alice-socks", SocksPass: "p1", SnellPSK: "psk-alice-secret", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	allBaseSN, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatalf("list base sub_nodes: %v", err)
	}
	var baseSNIDs []int64
	for _, sn := range allBaseSN {
		baseSNIDs = append(baseSNIDs, sn.ID)
	}
	planBase, err := st.CreatePlan(ctx, store.Plan{
		Name: "Base", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1,
		SubNodeIDs: baseSNIDs,
	})
	if err != nil {
		t.Fatalf("create planBase: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: planBase.ID}, nil); err != nil {
		t.Fatalf("assign planBase: %v", err)
	}

	baseNodesBefore, err := BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser baseline: %v", err)
	}
	baseClashBefore := Render(TargetClash, baseNodesBefore).Content
	baseURIBefore := Render(TargetURI, baseNodesBefore).Content

	// 添加外部入口
	extTLS, err := st.CreateExtEntry(ctx, store.ExtEntryInput{
		InboundID: &vlessTLS.ID, Name: "Ext-TLS", Host: "203.0.113.5", Port: 30001, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extTLS: %v", err)
	}
	extReality, err := st.CreateExtEntry(ctx, store.ExtEntryInput{
		InboundID: &vlessReality.ID, Name: "Ext-Reality", Host: "203.0.113.5", Port: 30002, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extReality: %v", err)
	}
	extHy2, err := st.CreateExtEntry(ctx, store.ExtEntryInput{
		InboundID: &hy2.ID, Name: "Ext-Hy2", Host: "203.0.113.5", Port: 30003, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extHy2: %v", err)
	}
	extSnell, err := st.CreateExtEntry(ctx, store.ExtEntryInput{
		InboundID: &snellInb.ID, Name: "Ext-Snell", Host: "203.0.113.5", Port: 31000, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extSnell: %v", err)
	}
	extXHTTP, err := st.CreateExtEntry(ctx, store.ExtEntryInput{
		InboundID: &xhttpUp.ID, Name: "Ext-XHTTP", Host: "203.0.113.5", Port: 30004, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create extXHTTP: %v", err)
	}
	ext2Hop, err := st.CreateExtEntry(ctx, store.ExtEntryInput{
		ForwardID: &rel2[0].ID, Name: "Ext-2Hop", Host: "203.0.113.9", Port: 30005, Enabled: true,
	})
	if err != nil {
		t.Fatalf("create ext2Hop: %v", err)
	}

	// 未将外部入口加入 planBase 前，alice 的订阅必须与基线逐字节一致
	baseNodesUnassigned, err := BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser unassigned: %v", err)
	}
	if Render(TargetClash, baseNodesUnassigned).Content != baseClashBefore {
		t.Fatalf("clash output changed when ext_entries exist but are not in user's plan")
	}
	if Render(TargetURI, baseNodesUnassigned).Content != baseURIBefore {
		t.Fatalf("uri output changed when ext_entries exist but are not in user's plan")
	}

	// 新建只包含外部入口的套餐，分配给用户 bob：验证 bob 只看到外部节点，看不到直连或中转
	bob, err := st.CreateUser(ctx, store.User{Name: "bob", UUID: "22222222-2222-2222-2222-222222222222", SubToken: "tok-bob", SocksUser: "bob-socks", SocksPass: "p2", SnellPSK: "psk-bob-secret", Enabled: true})
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}
	planExtOnly, err := st.CreatePlan(ctx, store.Plan{
		Name: "ExtOnly", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1,
		SubNodeIDs: []int64{
			extTLS.SubNodeID, extReality.SubNodeID, extHy2.SubNodeID,
			extSnell.SubNodeID, extXHTTP.SubNodeID, ext2Hop.SubNodeID,
		},
	})
	if err != nil {
		t.Fatalf("create planExtOnly: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: bob.ID, PlanID: planExtOnly.ID}, nil); err != nil {
		t.Fatalf("assign planExtOnly to bob: %v", err)
	}

	bobNodes, err := BuildNodesForUser(ctx, st, bob, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser bob: %v", err)
	}
	if len(bobNodes) != 6 {
		var names []string
		for _, n := range bobNodes {
			names = append(names, n.RelayNode+"("+n.Protocol+")")
		}
		t.Fatalf("expected 6 external nodes for bob, got %d: %v", len(bobNodes), names)
	}

	bobPorts, _ := st.ListUserPortsByUser(ctx, bob.ID)
	bobSnellPort := bobPorts[snellInb.ID]
	wantSnellExtPort := 31000 + (bobSnellPort - 20000)

	byKey := make(map[string]Node, len(bobNodes))
	for _, n := range bobNodes {
		if n.Entry != EntryExternal {
			t.Fatalf("bob should only see external nodes, got entry=%q name=%q", n.Entry, n.Name)
		}
		if !strings.HasPrefix(n.OrderKey, "zp:x:") {
			t.Fatalf("expected zp:x: order key, got %q", n.OrderKey)
		}
		byKey[n.RelayNode] = n
	}

	// 验证显式服务器域名保留 SNI，连接地址为外部 host
	nTLS := byKey["Ext-TLS"]
	if nTLS.Server != "203.0.113.5" || nTLS.Port != 30001 || nTLS.SNI != "jp-tls.example.net" || nTLS.WSHost != "jp-tls.example.net" {
		t.Fatalf("Ext-TLS mismatch: %+v", nTLS)
	}
	// 验证 REALITY SNI 不变
	nReal := byKey["Ext-Reality"]
	if nReal.Server != "203.0.113.5" || nReal.Port != 30002 || nReal.SNI != "www.example.com" {
		t.Fatalf("Ext-Reality mismatch: %+v", nReal)
	}
	// 验证 Hysteria2 去掉端口跳跃
	nHy2 := byKey["Ext-Hy2"]
	if nHy2.Server != "203.0.113.5" || nHy2.Port != 30003 || nHy2.PortHopping != "" || nHy2.Combo != ComboHysteria2Salamander {
		t.Fatalf("Ext-Hy2 mismatch: %+v", nHy2)
	}
	// 验证 Snell 端口段偏移
	nSnell := byKey["Ext-Snell"]
	if nSnell.Server != "203.0.113.5" || nSnell.Port != wantSnellExtPort {
		t.Fatalf("Ext-Snell port = %d, want %d (userPort=%d)", nSnell.Port, wantSnellExtPort, bobSnellPort)
	}
	// 验证 XHTTP 上下行分离：上行改为外部 host:port，下行保持原直连地址 dl.example.net:8443
	nXHTTP := byKey["Ext-XHTTP"]
	if nXHTTP.Server != "203.0.113.5" || nXHTTP.Port != 30004 || nXHTTP.XHTTPSplit == nil || nXHTTP.XHTTPSplit.Address != "dl.example.net" || nXHTTP.XHTTPSplit.Port != 8443 {
		t.Fatalf("Ext-XHTTP mismatch: server=%s port=%d split=%+v", nXHTTP.Server, nXHTTP.Port, nXHTTP.XHTTPSplit)
	}
	// 验证两跳外部入口：无中转地址与落地地址残留
	n2Hop := byKey["Ext-2Hop"]
	if n2Hop.Server != "203.0.113.9" || n2Hop.Port != 30005 || n2Hop.SNI != "jp-tls.example.net" {
		t.Fatalf("Ext-2Hop mismatch: %+v", n2Hop)
	}
	renderedClash := Render(TargetClash, []Node{n2Hop}).Content
	for _, forbidden := range []string{"198.51.100.10", "198.51.100.20", "198.51.100.30"} {
		if strings.Contains(renderedClash, forbidden) {
			t.Fatalf("Ext-2Hop clash output leaked internal address %s:\n%s", forbidden, renderedClash)
		}
	}

	// 验证订阅范围：仅直连排除外部入口，仅中转包含外部入口
	bobDirectOnly := bob
	bobDirectOnly.SubEntries = store.SubEntriesDirect
	if ns, err := BuildNodesForUser(ctx, st, bobDirectOnly, nil); err != nil || len(ns) != 0 {
		t.Fatalf("direct-only should exclude external entries, got %d err=%v", len(ns), err)
	}
	bobRelayOnly := bob
	bobRelayOnly.SubEntries = store.SubEntriesRelay
	if ns, err := BuildNodesForUser(ctx, st, bobRelayOnly, nil); err != nil || len(ns) != 6 {
		t.Fatalf("relay-only should include external entries, got %d err=%v", len(ns), err)
	}

	// 验证停用中间一跳（rel1[0]）后，Ext-2Hop 自动从订阅中消失；恢复后重新出现
	if _, _, err := st.SetForwardEnabledWithCascade(ctx, rel1[0].ID, false); err != nil {
		t.Fatalf("disable rel1: %v", err)
	}
	if ns, err := BuildNodesForUser(ctx, st, bob, nil); err != nil || len(ns) != 5 {
		t.Fatalf("expected 5 nodes after disabling intermediate hop, got %d err=%v", len(ns), err)
	}
	if _, _, err := st.SetForwardEnabledWithCascade(ctx, rel1[0].ID, true); err != nil {
		t.Fatalf("re-enable rel1: %v", err)
	}
	if ns, err := BuildNodesForUser(ctx, st, bob, nil); err != nil || len(ns) != 6 {
		t.Fatalf("expected 6 nodes after re-enabling intermediate hop, got %d err=%v", len(ns), err)
	}
}
