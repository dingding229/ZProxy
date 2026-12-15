package server

import (
	"encoding/json"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestCollectRelayDetectCandidatesDedupAndFilter(t *testing.T) {
	localJSON, _ := json.Marshal([]wire.LocalAddr{
		{IP: "127.0.0.1", Iface: "lo", Family: "ipv4", Scope: "host"},
		{IP: "::1", Iface: "lo", Family: "ipv6", Scope: "host"},
		{IP: "169.254.1.1", Iface: "eth0", Family: "ipv4", Scope: "link"},
		{IP: "fe80::1", Iface: "eth0", Family: "ipv6", Scope: "link"},
		{IP: "0.0.0.0", Iface: "eth0", Family: "ipv4", Scope: "unspecified"},
		{IP: "224.0.0.1", Iface: "eth0", Family: "ipv4", Scope: "multicast"},
		{IP: "10.10.0.2", Iface: "eth1", Family: "ipv4", Scope: "private"},
		{IP: "100.64.0.9", Iface: "wg0", Family: "ipv4", Scope: "private"},
		{IP: "203.0.113.10", Iface: "eth0", Family: "ipv4", Scope: "public"}, // duplicates Address
		{IP: "2001:db8::10", Iface: "eth0", Family: "ipv6", Scope: "public"},
	})
	node := store.Node{
		Address:        "203.0.113.10",
		RelayAddress:   "10.10.0.2",
		ReportedIPv4:   "203.0.113.10",
		ReportedIPv6:   "2001:db8::10",
		LocalAddrsJSON: string(localJSON),
	}
	cands, defPub := collectRelayDetectCandidates(node, []string{"relay.example.test", "10.10.0.2"})
	if defPub != "203.0.113.10" {
		t.Fatalf("expected default public 203.0.113.10, got %q", defPub)
	}

	seen := make(map[string]relayCandidateSpec)
	for _, c := range cands {
		if _, dup := seen[c.Address]; dup {
			t.Fatalf("duplicate candidate %q in %+v", c.Address, cands)
		}
		seen[c.Address] = c
	}
	for _, bad := range []string{"127.0.0.1", "::1", "169.254.1.1", "fe80::1", "0.0.0.0", "224.0.0.1"} {
		if _, exists := seen[bad]; exists {
			t.Fatalf("excluded IP %q must not appear in candidates", bad)
		}
	}
	if seen["10.10.0.2"].Scope != "private" || seen["100.64.0.9"].Scope != "private" {
		t.Fatalf("expected private scope for 10.10.0.2 and 100.64.0.9: %+v", seen)
	}
	if seen["203.0.113.10"].Scope != "public" || !seen["203.0.113.10"].IsPublicDefault {
		t.Fatalf("expected 203.0.113.10 to be public default: %+v", seen["203.0.113.10"])
	}
	if seen["relay.example.test"].SourceKind != "extra" || seen["relay.example.test"].Scope != "public" {
		t.Fatalf("expected domain extra candidate: %+v", seen["relay.example.test"])
	}
}

func TestBuildRelayDetectSummaryRecommendations(t *testing.T) {
	sources := []relayDetectSourceInfo{
		{NodeID: 2, NodeName: "relay-a", Status: "ok"},
		{NodeID: 3, NodeName: "relay-b", Status: "ok"},
	}
	cands := []relayCandidateSpec{
		{Address: "203.0.113.10", Label: "公网地址", SourceKind: "address", Scope: "public", IsPublicDefault: true},
		{Address: "10.10.0.2", Label: "eth1", SourceKind: "local_addr", Scope: "private"},
		{Address: "10.10.0.3", Label: "eth2", SourceKind: "local_addr", Scope: "private"},
	}

	// 1. 私网延迟显著更低（>=20% 且 >=3ms）-> 推荐最大延迟最低的私网地址
	outcomes1 := map[int64]relayDialOutcome{
		2: {sourceID: 2, status: "ok", byAddr: map[string]wire.RelayDialResult{
			"203.0.113.10": {Address: "203.0.113.10", Status: wire.RelayProbeStatusVerified, LatencyMs: 25},
			"10.10.0.2":    {Address: "10.10.0.2", Status: wire.RelayProbeStatusVerified, LatencyMs: 12},
			"10.10.0.3":    {Address: "10.10.0.3", Status: wire.RelayProbeStatusVerified, LatencyMs: 8},
		}},
		3: {sourceID: 3, status: "ok", byAddr: map[string]wire.RelayDialResult{
			"203.0.113.10": {Address: "203.0.113.10", Status: wire.RelayProbeStatusVerified, LatencyMs: 30},
			"10.10.0.2":    {Address: "10.10.0.2", Status: wire.RelayProbeStatusVerified, LatencyMs: 10},
			"10.10.0.3":    {Address: "10.10.0.3", Status: wire.RelayProbeStatusVerified, LatencyMs: 15},
		}},
	}
	res1, rec1 := buildRelayDetectSummary(cands, sources, outcomes1, true, 2)
	if rec1 == nil || rec1.LeaveEmpty || rec1.Address != "10.10.0.2" {
		t.Fatalf("expected 10.10.0.2 (max=12ms < 10.10.0.3 max=15ms), got rec=%+v res=%+v", rec1, res1)
	}

	// 2. 公网延迟 20ms，私网 18ms（未低 20% 且未低 3ms）-> 推荐留空
	outcomes2 := map[int64]relayDialOutcome{
		2: {sourceID: 2, status: "ok", byAddr: map[string]wire.RelayDialResult{
			"203.0.113.10": {Address: "203.0.113.10", Status: wire.RelayProbeStatusVerified, LatencyMs: 20},
			"10.10.0.2":    {Address: "10.10.0.2", Status: wire.RelayProbeStatusVerified, LatencyMs: 18},
		}},
		3: {sourceID: 3, status: "ok", byAddr: map[string]wire.RelayDialResult{
			"203.0.113.10": {Address: "203.0.113.10", Status: wire.RelayProbeStatusVerified, LatencyMs: 20},
			"10.10.0.2":    {Address: "10.10.0.2", Status: wire.RelayProbeStatusVerified, LatencyMs: 18},
		}},
	}
	_, rec2 := buildRelayDetectSummary(cands[:2], sources, outcomes2, true, 2)
	if rec2 == nil || !rec2.LeaveEmpty {
		t.Fatalf("expected leave_empty recommendation, got %+v", rec2)
	}

	// 3. 公网延迟 5ms，私网 3ms（低 40%，但只低 2ms < 3ms）-> 仍推荐留空
	outcomes3 := map[int64]relayDialOutcome{
		2: {sourceID: 2, status: "ok", byAddr: map[string]wire.RelayDialResult{
			"203.0.113.10": {Address: "203.0.113.10", Status: wire.RelayProbeStatusVerified, LatencyMs: 5},
			"10.10.0.2":    {Address: "10.10.0.2", Status: wire.RelayProbeStatusVerified, LatencyMs: 3},
		}},
		3: {sourceID: 3, status: "ok", byAddr: map[string]wire.RelayDialResult{
			"203.0.113.10": {Address: "203.0.113.10", Status: wire.RelayProbeStatusVerified, LatencyMs: 5},
			"10.10.0.2":    {Address: "10.10.0.2", Status: wire.RelayProbeStatusVerified, LatencyMs: 3},
		}},
	}
	_, rec3 := buildRelayDetectSummary(cands[:2], sources, outcomes3, true, 2)
	if rec3 == nil || !rec3.LeaveEmpty {
		t.Fatalf("expected leave_empty when delta < 3ms, got %+v", rec3)
	}

	// 4. 部分转发节点不通 -> partial 且不推荐，并标明不通节点；仅 reachable/mismatch 也不推荐
	outcomes4 := map[int64]relayDialOutcome{
		2: {sourceID: 2, status: "ok", byAddr: map[string]wire.RelayDialResult{
			"203.0.113.10": {Address: "203.0.113.10", Status: wire.RelayProbeStatusReachable, LatencyMs: 10},
			"10.10.0.2":    {Address: "10.10.0.2", Status: wire.RelayProbeStatusVerified, LatencyMs: 2},
			"10.10.0.3":    {Address: "10.10.0.3", Status: wire.RelayProbeStatusMismatch, Error: "mismatch"},
		}},
		3: {sourceID: 3, status: "ok", byAddr: map[string]wire.RelayDialResult{
			"203.0.113.10": {Address: "203.0.113.10", Status: wire.RelayProbeStatusReachable, LatencyMs: 12},
			"10.10.0.2":    {Address: "10.10.0.2", Status: wire.RelayProbeStatusUnreachable, Error: "timeout"},
			"10.10.0.3":    {Address: "10.10.0.3", Status: wire.RelayProbeStatusMismatch, Error: "mismatch"},
		}},
	}
	res4, rec4 := buildRelayDetectSummary(cands, sources, outcomes4, true, 2)
	if rec4 != nil {
		t.Fatalf("expected no recommendation for partial/reachable/mismatch, got %+v", rec4)
	}
	byAddr4 := make(map[string]relayDetectCandidateResp)
	for _, r := range res4 {
		byAddr4[r.Address] = r
	}
	if byAddr4["10.10.0.2"].Status != "partial" || len(byAddr4["10.10.0.2"].UnreachableNodes) != 1 || byAddr4["10.10.0.2"].UnreachableNodes[0] != "relay-b" {
		t.Fatalf("expected 10.10.0.2 partial with relay-b unreachable, got %+v", byAddr4["10.10.0.2"])
	}
	if byAddr4["203.0.113.10"].Status != "reachable" || byAddr4["10.10.0.3"].Status != "mismatch" {
		t.Fatalf("unexpected statuses: %+v", byAddr4)
	}
}

func TestFindDirectPrevHopRelayNodeIDsMultiHop(t *testing.T) {
	// A(1) -> B(2) -> 落地(3)
	inbID := int64(100)
	fwdBID := int64(20)
	forwards := []store.Forward{
		{
			ID:                 fwdBID,
			NodeID:             2, // B
			Enabled:            true,
			RelayInboundID:     &inbID,
			RelayLandingNodeID: 3, // 落地
		},
		{
			ID:                 10,
			NodeID:             1, // A
			Enabled:            true,
			RelayForwardID:     &fwdBID, // 下一跳是 B 的转发
			RelayLandingNodeID: 3,       // 注意：RelayLandingNodeID 对多跳是最终落地 3，不能直接用来算落地来源
		},
	}

	// 识别 B(2) 时：来源必须是 A(1)
	srcB := findDirectPrevHopRelayNodeIDs(2, forwards)
	if len(srcB) != 1 || !srcB[1] {
		t.Fatalf("expected direct prev hop for B(2) to be {1}, got %v", srcB)
	}

	// 识别 落地(3) 时：来源必须是 B(2)，不能包含隔了一跳的 A(1)
	srcLand := findDirectPrevHopRelayNodeIDs(3, forwards)
	if len(srcLand) != 1 || !srcLand[2] || srcLand[1] {
		t.Fatalf("expected direct prev hop for Landing(3) to be {2} (without A=1), got %v", srcLand)
	}
}

func TestCollectRelayDetectCandidatesPriorityAndBridgeSkip(t *testing.T) {
	localAddrs := []wire.LocalAddr{
		{IP: "172.17.0.1", Iface: "docker0", Family: "ipv4", Scope: "private"},
		{IP: "172.18.0.1", Iface: "br-1234abcd", Family: "ipv4", Scope: "private"},
		{IP: "172.19.0.1", Iface: "veth0a1b2c", Family: "ipv4", Scope: "private"},
		{IP: "192.168.122.1", Iface: "virbr0", Family: "ipv4", Scope: "private"},
		{IP: "10.244.0.1", Iface: "cni0", Family: "ipv4", Scope: "private"},
		{IP: "10.244.1.0", Iface: "flannel.1", Family: "ipv4", Scope: "private"},
		{IP: "10.99.0.1", Iface: "tun0", Family: "ipv4", Scope: "private"},
		{IP: "100.64.0.5", Iface: "tailscale0", Family: "ipv4", Scope: "private"},
		{IP: "10.8.0.2", Iface: "wg0", Family: "ipv4", Scope: "private"},
		{IP: "10.147.20.3", Iface: "zt0", Family: "ipv4", Scope: "private"},
		{IP: "10.10.0.1", Iface: "eth1", Family: "ipv4", Scope: "private"},
		{IP: "203.0.113.10", Iface: "eth0", Family: "ipv4", Scope: "public"},
	}
	// 追加多个 tun 虚拟网卡使总数超过 16，验证优先截断低优先级虚拟网卡，保留手填/公网/物理/VPN 网卡
	for i := 2; i <= 10; i++ {
		localAddrs = append(localAddrs, wire.LocalAddr{
			IP:     "10.99.0." + string(rune('0'+i)),
			Iface:  "tun" + string(rune('0'+i)),
			Family: "ipv4",
			Scope:  "private",
		})
	}
	localJSON, _ := json.Marshal(localAddrs)
	node := store.Node{
		Address:        "203.0.113.10",
		ReportedIPv4:   "203.0.113.10",
		LocalAddrsJSON: string(localJSON),
	}
	cands, _ := collectRelayDetectCandidates(node, []string{"198.51.100.99"})
	if len(cands) > relayDetectMaxCandidates {
		t.Fatalf("expected <= %d candidates, got %d", relayDetectMaxCandidates, len(cands))
	}

	byAddr := make(map[string]relayCandidateSpec, len(cands))
	for _, c := range cands {
		byAddr[c.Address] = c
	}
	// 容器网桥必须跳过
	for _, skipped := range []string{"172.17.0.1", "172.18.0.1", "172.19.0.1", "192.168.122.1", "10.244.0.1", "10.244.1.0"} {
		if _, ok := byAddr[skipped]; ok {
			t.Fatalf("container bridge IP %s must be skipped by default", skipped)
		}
	}
	// 手填、公网、物理私网、tailscale/wg/zt 必须保留，且手填排最前
	if cands[0].Address != "198.51.100.99" {
		t.Fatalf("expected extra address first, got %+v", cands[0])
	}
	for _, kept := range []string{"203.0.113.10", "10.10.0.1", "100.64.0.5", "10.8.0.2", "10.147.20.3"} {
		if _, ok := byAddr[kept]; !ok {
			t.Fatalf("expected %s to be kept in candidates", kept)
		}
	}
	if !byAddr["203.0.113.10"].SelfReportedPublic {
		t.Fatalf("expected 203.0.113.10 SelfReportedPublic=true")
	}
	if byAddr["198.51.100.99"].SelfReportedPublic || byAddr["10.10.0.1"].SelfReportedPublic {
		t.Fatalf("extra and private candidates must NOT have SelfReportedPublic=true")
	}
}

func TestBuildRelayDetectSummaryPublicSelfReportedBusinessPort(t *testing.T) {
	sources := []relayDetectSourceInfo{
		{NodeID: 2, NodeName: "relay-a", Status: "ok"},
	}
	cands := []relayCandidateSpec{
		{Address: "203.0.113.10", Label: "公网 IPv4", SourceKind: "reported_ipv4", Scope: "public", IsPublicDefault: true, SelfReportedPublic: true},
		{Address: "10.10.0.2", Label: "eth1", SourceKind: "local_addr", Scope: "private", SelfReportedPublic: false},
		{Address: "198.51.100.88", Label: "手填", SourceKind: "extra", Scope: "public", SelfReportedPublic: false},
	}
	// 所有候选仅通过回退业务端口连通（reachable）
	outcomes := map[int64]relayDialOutcome{
		2: {sourceID: 2, status: "ok", byAddr: map[string]wire.RelayDialResult{
			"203.0.113.10":  {Address: "203.0.113.10", Status: wire.RelayProbeStatusReachable, LatencyMs: 14},
			"10.10.0.2":     {Address: "10.10.0.2", Status: wire.RelayProbeStatusReachable, LatencyMs: 2},
			"198.51.100.88": {Address: "198.51.100.88", Status: wire.RelayProbeStatusReachable, LatencyMs: 5},
		}},
	}
	res, rec := buildRelayDetectSummary(cands, sources, outcomes, true, 1)
	byAddr := make(map[string]relayDetectCandidateResp)
	for _, r := range res {
		byAddr[r.Address] = r
	}
	// 公网自报地址通过业务端口确认 -> verified + VerifiedViaBusinessPort=true + 可参与推荐（此处推荐留空）
	if byAddr["203.0.113.10"].Status != "verified" || !byAddr["203.0.113.10"].VerifiedViaBusinessPort {
		t.Fatalf("expected self-reported public IP verified via business port, got %+v", byAddr["203.0.113.10"])
	}
	if rec == nil || !rec.LeaveEmpty {
		t.Fatalf("expected leave_empty recommendation for self-reported public default, got %+v", rec)
	}
	// 私网与手填地址仍只能是 reachable，不参与推荐
	if byAddr["10.10.0.2"].Status != "reachable" || byAddr["198.51.100.88"].Status != "reachable" {
		t.Fatalf("private and extra candidates must remain reachable only, got %+v", byAddr)
	}
}
