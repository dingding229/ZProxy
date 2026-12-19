package subscription

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestFlagPlaceholderWithEffectiveCountryResolver(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 节点 1：地区自动（country_code=""），模拟 IP 库识别为 HK
	autoNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "HK-Auto", Address: "203.0.113.10", TokenHash: "tok1"})
	if err != nil {
		t.Fatal(err)
	}
	// 节点 2：手动设置 JP，即使 IP 库返回 US 也必须手动优先
	manualNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "JP-Manual", Address: "203.0.113.20", TokenHash: "tok2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, manualNode.ID, manualNode.Name, manualNode.Address, "", manualNode.EgressIPs, "JP", true, 0, manualNode.RouteSetID, store.NodeQuotaConfig{}, nil); err != nil {
		t.Fatal(err)
	}
	// 节点 3：地区自动且 IP 库查不到，渲染后不应留多余空格
	unknownNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "NoGeo", Address: "203.0.113.30", TokenHash: "tok3"})
	if err != nil {
		t.Fatal(err)
	}

	inbAuto, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: autoNode.ID, Tag: "auto-s5", Name: "HK-Auto | SOCKS5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18001, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	inbManual, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: manualNode.ID, Tag: "manual-s5", Name: "JP-Manual | SOCKS5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18002, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	inbUnknown, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: unknownNode.ID, Tag: "unknown-s5", Name: "NoGeo | SOCKS5", Protocol: wire.ProtoSocks5,
		Listen: "::", Port: 18003, SettingsJSON: `{}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	u, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	allSNs, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatal(err)
	}
	snIDs := make([]int64, 0, len(allSNs))
	for _, sn := range allSNs {
		snIDs = append(snIDs, sn.ID)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "all", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, SubNodeIDs: snIDs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatal(err)
	}

	tmpl := "{flag} {node} | {protocol}"
	if err := st.SetSetting(ctx, SettingNameTemplateDirect, tmpl); err != nil {
		t.Fatal(err)
	}

	var lookupCalls atomic.Int32
	fakeResolver := func(node store.Node) string {
		if manual := strings.ToUpper(strings.TrimSpace(node.CountryCode)); manual != "" {
			return manual
		}
		lookupCalls.Add(1)
		switch node.Address {
		case "203.0.113.10":
			return "HK"
		case "203.0.113.20":
			return "US"
		default:
			return ""
		}
	}

	built, err := BuildNodesForUserWithResolver(ctx, st, u, nil, fakeResolver)
	if err != nil {
		t.Fatalf("BuildNodesForUserWithResolver: %v", err)
	}
	byInbound := make(map[int64]string, len(built))
	for _, n := range built {
		byInbound[n.InboundID] = n.Name
	}

	if got := byInbound[inbAuto.ID]; got != "🇭🇰 HK-Auto | Socks5" {
		t.Fatalf("auto-geo node name = %q, want %q", got, "🇭🇰 HK-Auto | Socks5")
	}
	if got := byInbound[inbManual.ID]; got != "🇯🇵 JP-Manual | Socks5" {
		t.Fatalf("manual-region node name = %q, want %q (manual must override geo)", got, "🇯🇵 JP-Manual | Socks5")
	}
	if got := byInbound[inbUnknown.ID]; got != "NoGeo | Socks5" {
		t.Fatalf("unknown-geo node name = %q, want %q (must not leave extra space)", got, "NoGeo | Socks5")
	}

	// 验证管理端 RenderSubNodeNamesWithResolver 与订阅输出名称完全一致
	for _, sn := range allSNs {
		_, disp := RenderSubNodeNamesWithResolver(sn, tmpl, DefaultNameTemplateRelay, fakeResolver)
		if disp != byInbound[sn.InboundID] {
			t.Fatalf("inbound %d: admin display_name %q != subscription output %q", sn.InboundID, disp, byInbound[sn.InboundID])
		}
	}

	// 验证 ipgeo 不可用（resolver=nil）时：自动节点无国旗且无多余空格，手动节点仍有国旗
	builtNoGeo, err := BuildNodesForUserWithResolver(ctx, st, u, nil, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUserWithResolver(nil): %v", err)
	}
	byInbNoGeo := make(map[int64]string, len(builtNoGeo))
	for _, n := range builtNoGeo {
		byInbNoGeo[n.InboundID] = n.Name
	}
	if got := byInbNoGeo[inbAuto.ID]; got != "HK-Auto | Socks5" {
		t.Fatalf("no-geo auto node name = %q, want %q", got, "HK-Auto | Socks5")
	}
	if got := byInbNoGeo[inbManual.ID]; got != "🇯🇵 JP-Manual | Socks5" {
		t.Fatalf("no-geo manual node name = %q, want %q", got, "🇯🇵 JP-Manual | Socks5")
	}
}
