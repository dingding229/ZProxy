package hub

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestOnlineIPLimitRelayNodeIPScoping(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 节点：
	// - landing: 落地节点 (203.0.113.10)
	// - otherLanding: 另一个落地节点 (203.0.113.11)，没有任何转发指向它
	// - homeRouter: 家用路由器节点 (203.0.113.50)，没有任何转发指向 landing
	// - hop1: 多跳第一跳 (198.51.100.10)，转发指向 hop2
	// - hop2: 多跳最后一跳 (198.51.100.20)，转发直接指向 landing，同时带多条私网 LocalAddrs
	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "landing", Address: "203.0.113.10", TokenHash: "tok-landing"})
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	otherLanding, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "other-landing", Address: "203.0.113.11", TokenHash: "tok-other"})
	if err != nil {
		t.Fatalf("create otherLanding: %v", err)
	}
	homeRouter, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "home-router", Address: "203.0.113.50", TokenHash: "tok-home"})
	if err != nil {
		t.Fatalf("create homeRouter: %v", err)
	}
	if err := st.UpdateNodeReportedIP(ctx, homeRouter.ID, "203.0.113.50", "", 1700000000); err != nil {
		t.Fatalf("update homeRouter reported ip: %v", err)
	}
	hop1, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "hop1", Address: "198.51.100.10", TokenHash: "tok-hop1"})
	if err != nil {
		t.Fatalf("create hop1: %v", err)
	}
	if err := st.UpdateNodeReportedIP(ctx, hop1.ID, "198.51.100.10", "", 1700000000); err != nil {
		t.Fatalf("update hop1 reported ip: %v", err)
	}
	hop2, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "hop2", Address: "198.51.100.20", TokenHash: "tok-hop2"})
	if err != nil {
		t.Fatalf("create hop2: %v", err)
	}
	if err := st.UpdateNodeReportedIP(ctx, hop2.ID, "198.51.100.20", "", 1700000000); err != nil {
		t.Fatalf("update hop2 reported ip: %v", err)
	}
	hop2LocalAddrs, _ := json.Marshal([]wire.LocalAddr{
		{IP: "10.0.0.5", Iface: "eth0", Family: "ipv4", Scope: "private"},
		{IP: "172.16.1.2", Iface: "docker0", Family: "ipv4", Scope: "private"},
		{IP: "192.168.1.10", Iface: "br-lan", Family: "ipv4", Scope: "private"},
		{IP: "100.64.0.8", Iface: "tailscale0", Family: "ipv4", Scope: "private"},
		{IP: "fd00::1", Iface: "br-lan", Family: "ipv6", Scope: "private"},
		{IP: "fe80::1", Iface: "eth0", Family: "ipv6", Scope: "link"},
		{IP: "198.51.100.21", Iface: "eth0", Family: "ipv4", Scope: "public"},
	})
	if err := st.UpdateNodeLocalAddrs(ctx, hop2.ID, string(hop2LocalAddrs)); err != nil {
		t.Fatalf("update hop2 local addrs: %v", err)
	}

	// 在 landing 与 otherLanding 上各建一个入站
	landingInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landing.ID,
		Tag:          "snell-land",
		Name:         "Snell Land",
		Protocol:     wire.ProtoSnell,
		Port:         0,
		SettingsJSON: `{"version":6,"mode":"default","port_range_start":32000,"port_range_end":32005}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create landing inbound: %v", err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       otherLanding.ID,
		Tag:          "snell-other",
		Name:         "Snell Other",
		Protocol:     wire.ProtoSnell,
		Port:         0,
		SettingsJSON: `{"version":6,"mode":"default","port_range_start":32000,"port_range_end":32005}`,
		Enabled:      true,
	}, nil); err != nil {
		t.Fatalf("create other inbound: %v", err)
	}

	// 建立多跳链：hop1 -> hop2 -> landingInb
	createdHop2, _, err := st.CreateRelayForwards(ctx, landingInb.ID, []store.RelayCreateItem{
		{NodeID: hop2.ID, Port: 42000},
	})
	if err != nil || len(createdHop2) != 1 {
		t.Fatalf("create relay hop2: %v (len=%d)", err, len(createdHop2))
	}
	fwdHop2 := createdHop2[0]
	fwdHop1, err := st.CreateForward(ctx, store.Forward{
		NodeID:   hop1.ID,
		Name:     "hop1-to-hop2",
		Port:     43000,
		PortSpan: 6,
		Network:  "tcp",
		Targets:  []wire.ForwardTarget{{Addr: "198.51.100.20:42000", Weight: 1}},
		Enabled:  true,
	})
	if err != nil {
		t.Fatalf("create fwdHop1: %v", err)
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE forwards SET relay_forward_id = ? WHERE id = ?`, fwdHop2.ID, fwdHop1.ID); err != nil {
		t.Fatalf("link fwdHop1 -> fwdHop2: %v", err)
	}

	u, err := st.CreateUser(ctx, store.User{
		Name:      "snell-user",
		Enabled:   true,
		SubToken:  "tok-snell-relay",
		UUID:      "11111111-1111-1111-1111-111111111111",
		SocksUser: "snell-user",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	// 授权该用户访问全部订阅节点
	subNodes, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatalf("list sub nodes: %v", err)
	}
	var snIDs []int64
	for _, sn := range subNodes {
		snIDs = append(snIDs, sn.ID)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name:           "test-plan",
		MaxOnlineIPs:   1,
		OnlineIPAction: wire.OnlineIPActionReject,
		SubNodeIDs:     snIDs,
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatalf("bind plan: %v", err)
	}

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	h := New(st, nil)
	h.now = func() time.Time { return now }

	// ① 无转发节点（homeRouter）照常计数；② 有转发的最后一跳（hop2 公网 IP）在 landing 不计；
	// ④ 多跳第一跳（hop1）不是直接连到 landing 的最后一跳，照常计数；
	// ⑤ hop2 的私网本机地址（10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7, fe80::/10）因目标为公网，全部不排除、照常计数。
	h.RecordOnlineIPReport(ctx, landing.ID, wire.OnlineIPReport{
		Users: []wire.OnlineIPUserReport{{
			UserID: u.ID,
			IPs: []string{
				"203.0.113.50",  // homeRouter（无转发）-> 必须计数
				"198.51.100.10", // hop1（多跳非最后一跳）-> 必须计数
				"198.51.100.20", // hop2（直接连到 landing 的最后一跳）-> 必须排除
				"198.51.100.21", // hop2 公网 LocalAddr -> 必须排除
				"10.0.0.5",      // hop2 私网 LocalAddr -> 目标为公网，必须计数
				"172.16.1.2",    // hop2 私网 LocalAddr -> 必须计数
				"192.168.1.10",  // hop2 私网 LocalAddr -> 必须计数
				"100.64.0.8",    // hop2 CGNAT LocalAddr -> 必须计数
				"fd00::1",       // hop2 ULA LocalAddr -> 必须计数
				"fe80::1",       // hop2 链路本地 LocalAddr -> 必须计数
			},
		}},
	})

	gotIPs := make([]string, 0)
	for _, entry := range h.ListUserOnlineIPs(ctx, u.ID) {
		gotIPs = append(gotIPs, entry.IP)
	}
	for _, wantCounted := range []string{"203.0.113.50", "198.51.100.10", "10.0.0.5", "172.16.1.2", "192.168.1.10", "100.64.0.8", "fd00::1", "fe80::1"} {
		if !slices.Contains(gotIPs, wantCounted) {
			t.Fatalf("expected %s to be counted, got %v", wantCounted, gotIPs)
		}
	}
	for _, wantExcluded := range []string{"198.51.100.20", "198.51.100.21"} {
		if slices.Contains(gotIPs, wantExcluded) {
			t.Fatalf("expected direct-hop relay IP %s to be excluded on landing, got %v", wantExcluded, gotIPs)
		}
	}

	// 检查按节点定制的 reject 白名单：
	// - landing 上应放行 hop2 公网 IP，但不放行 homeRouter/hop1/私网 LocalAddrs
	// - otherLanding 无任何转发指向它，不应放行 hop2
	h.onlineIP.mu.Lock()
	basePol := h.onlineIP.lastPolicy
	landingRelay := h.onlineIP.lastRelayIPs[landing.ID]
	otherRelay := h.onlineIP.lastRelayIPs[otherLanding.ID]
	h.onlineIP.mu.Unlock()

	polLanding := policyForNode(basePol, landingRelay)
	polOther := policyForNode(basePol, otherRelay)
	if len(polLanding.Users) != 1 || len(polOther.Users) != 1 {
		t.Fatalf("expected 1 policy user on both nodes, got landing=%+v other=%+v", polLanding.Users, polOther.Users)
	}
	if !slices.Contains(polLanding.Users[0].AllowedIPs, "198.51.100.20") || !slices.Contains(polLanding.Users[0].AllowedIPs, "198.51.100.21") {
		t.Fatalf("expected hop2 public IPs whitelisted on landing, got %v", polLanding.Users[0].AllowedIPs)
	}
	if slices.Contains(polLanding.Users[0].AllowedIPs, "198.51.100.10") || slices.Contains(polLanding.Users[0].AllowedIPs, "192.168.1.10") {
		t.Fatalf("unexpected hop1 or private local addr in landing whitelist: %v", polLanding.Users[0].AllowedIPs)
	}
	if slices.Contains(polOther.Users[0].AllowedIPs, "198.51.100.20") {
		t.Fatalf("otherLanding has no inbound relay from hop2, must NOT whitelist 198.51.100.20: %v", polOther.Users[0].AllowedIPs)
	}

	// 同一 IP（198.51.100.20）若出现在没有转发关系的 otherLanding 上，应按上报节点分别判断 -> 照常计数！
	h.RecordOnlineIPReport(ctx, otherLanding.ID, wire.OnlineIPReport{
		Users: []wire.OnlineIPUserReport{{
			UserID: u.ID,
			IPs:    []string{"198.51.100.20"},
		}},
	})
	foundHop2OnOther := false
	for _, entry := range h.ListUserOnlineIPs(ctx, u.ID) {
		if entry.IP == "198.51.100.20" {
			foundHop2OnOther = slices.Equal(entry.NodeIDs, []int64{otherLanding.ID})
		}
	}
	if !foundHop2OnOther {
		t.Fatalf("expected 198.51.100.20 to be counted when reported by otherLanding, got %+v", h.ListUserOnlineIPs(ctx, u.ID))
	}

	// ③ 转发停用后恢复计数（并在缓存过期后 <=30s 生效）
	if _, _, err := st.SetForwardEnabledWithCascade(ctx, fwdHop2.ID, false); err != nil {
		t.Fatalf("disable fwdHop2: %v", err)
	}
	// 推进时钟超过缓存 TTL（15s），验证无需手动清缓存也会在 30s 内生效
	now = now.Add(20 * time.Second)
	h.RecordOnlineIPReport(ctx, landing.ID, wire.OnlineIPReport{
		Users: []wire.OnlineIPUserReport{{
			UserID: u.ID,
			IPs:    []string{"198.51.100.20"},
		}},
	})
	foundOnLandingAfterDisable := false
	for _, entry := range h.ListUserOnlineIPs(ctx, u.ID) {
		if entry.IP == "198.51.100.20" && slices.Contains(entry.NodeIDs, landing.ID) {
			foundOnLandingAfterDisable = true
		}
	}
	if !foundOnLandingAfterDisable {
		t.Fatalf("expected 198.51.100.20 to be counted on landing after disabling forward, got %+v", h.ListUserOnlineIPs(ctx, u.ID))
	}
	h.onlineIP.mu.Lock()
	landingRelayAfterDisable := h.onlineIP.lastRelayIPs[landing.ID]
	h.onlineIP.mu.Unlock()
	if len(landingRelayAfterDisable) != 0 {
		t.Fatalf("expected landing relay whitelist empty after disabling forward, got %v", landingRelayAfterDisable)
	}

	// ⑤ 补充：转发目标走私网地址连到 landing 时，hop2 私网本机地址被排除
	if _, err := st.DB.ExecContext(ctx, `UPDATE forwards SET enabled = 1, relay_target_host = ? WHERE id = ?`, "10.0.0.10", fwdHop2.ID); err != nil {
		t.Fatalf("enable private target fwdHop2: %v", err)
	}
	now = now.Add(20 * time.Second)
	relayMapPriv := h.relaySourceIPsByTarget(ctx)
	if _, ok := relayMapPriv[landing.ID]["10.0.0.5"]; !ok {
		t.Fatalf("expected private local addr 10.0.0.5 included when forward targets private address, got %v", relayMapPriv[landing.ID])
	}

	// 额外确认：max_online_ips=0（不限）时策略清空
	zero := 0
	if err := st.UpdateUserOnlineIPLimit(ctx, u.ID, &zero, "reject"); err != nil {
		t.Fatalf("update user max_online_ips=0: %v", err)
	}
	h.ReconcileOnlineIPPolicies(ctx)
	h.onlineIP.mu.Lock()
	polAfterUnlimited := h.onlineIP.lastPolicy
	h.onlineIP.mu.Unlock()
	if len(polAfterUnlimited.Users) != 0 {
		t.Fatalf("expected no policy when max_online_ips=0, got %+v", polAfterUnlimited.Users)
	}
}
