package configbuild

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestOutboundDualSendThroughCapabilityGating(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "egress-cap.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	nNew, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-new", Address: "203.0.113.1", TokenHash: "tok-new"})
	if err != nil {
		t.Fatalf("CreateNode new: %v", err)
	}
	nOld, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-old", Address: "203.0.113.2", TokenHash: "tok-old"})
	if err != nil {
		t.Fatalf("CreateNode old: %v", err)
	}
	if err := st.UpdateNodeCapabilities(ctx, nNew.ID, []string{wire.CapOutboundSendThroughDual}); err != nil {
		t.Fatalf("UpdateNodeCapabilities: %v", err)
	}

	obDirect, err := st.CreateOutbound(ctx, store.Outbound{
		Name:         "dual-direct",
		Type:         wire.OutboundTypeDirect,
		SettingsJSON: `{"send_through_v4":"203.0.113.10","send_through_v6":"2001:db8::10","domain_strategy":"prefer_v4"}`,
	})
	if err != nil {
		t.Fatalf("CreateOutbound direct: %v", err)
	}
	obV6Only, err := st.CreateOutbound(ctx, store.Outbound{
		Name:         "v6-direct",
		Type:         wire.OutboundTypeDirect,
		SettingsJSON: `{"send_through_v6":"2001:db8::20"}`,
	})
	if err != nil {
		t.Fatalf("CreateOutbound v6: %v", err)
	}
	obSocks, err := st.CreateOutbound(ctx, store.Outbound{
		Name:         "dual-socks",
		Type:         wire.OutboundTypeSocks5,
		SettingsJSON: `{"server":"198.51.100.5","port":1080,"send_through_v4":"203.0.113.10","send_through_v6":"2001:db8::10"}`,
	})
	if err != nil {
		t.Fatalf("CreateOutbound socks5: %v", err)
	}
	rs, _, err := st.CreateRouteSet(ctx, store.RouteSet{Name: "rs-egress", DefaultOutbound: wire.OutboundTagDirect}, []store.RouteRule{
		{Position: 1, Enabled: true, Outbound: obDirect.Tag(), ConditionsJSON: `{"domain":["a.example.com"]}`},
		{Position: 2, Enabled: true, Outbound: obV6Only.Tag(), ConditionsJSON: `{"domain":["b.example.com"]}`},
		{Position: 3, Enabled: true, Outbound: obSocks.Tag(), ConditionsJSON: `{"domain":["c.example.com"]}`},
	})
	if err != nil {
		t.Fatalf("CreateRouteSet: %v", err)
	}

	nNew, _ = st.GetNode(ctx, nNew.ID)
	nNew.RouteSetID = &rs.ID
	nOld, _ = st.GetNode(ctx, nOld.ID)
	nOld.RouteSetID = &rs.ID

	// 1. 新 Agent（支持 CapOutboundSendThroughDual）：完整保留 send_through_v4 与 send_through_v6
	itemsNew, _, _, err := BuildRoutingForNode(ctx, st, nNew, nil)
	if err != nil {
		t.Fatalf("BuildRoutingForNode new: %v", err)
	}
	byTagNew := map[string]wire.OutboundItem{}
	for _, it := range itemsNew {
		byTagNew[it.Tag] = it
	}
	var dNew wire.DirectOutboundSettings
	_ = json.Unmarshal(byTagNew[obDirect.Tag()].Settings, &dNew)
	if dNew.SendThroughV4 != "203.0.113.10" || dNew.SendThroughV6 != "2001:db8::10" {
		t.Fatalf("new agent direct settings mismatch: %+v", dNew)
	}
	var sNew wire.Socks5OutboundSettings
	_ = json.Unmarshal(byTagNew[obSocks.Tag()].Settings, &sNew)
	if sNew.SendThroughV4 != "203.0.113.10" || sNew.SendThroughV6 != "2001:db8::10" {
		t.Fatalf("new agent socks5 settings mismatch: %+v", sNew)
	}

	// 2. 老 Agent（不支持 CapOutboundSendThroughDual）：direct 降级为单个 send_through（V4 优先），socks5 剥离 v4/v6
	itemsOld, _, _, err := BuildRoutingForNode(ctx, st, nOld, nil)
	if err != nil {
		t.Fatalf("BuildRoutingForNode old: %v", err)
	}
	byTagOld := map[string]wire.OutboundItem{}
	for _, it := range itemsOld {
		byTagOld[it.Tag] = it
	}
	var dOld wire.DirectOutboundSettings
	_ = json.Unmarshal(byTagOld[obDirect.Tag()].Settings, &dOld)
	if dOld.SendThrough != "203.0.113.10" || dOld.SendThroughV4 != "" || dOld.SendThroughV6 != "" {
		t.Fatalf("old agent dual direct should downgrade to V4 send_through, got: %+v", dOld)
	}
	var v6Old wire.DirectOutboundSettings
	_ = json.Unmarshal(byTagOld[obV6Only.Tag()].Settings, &v6Old)
	if v6Old.SendThrough != "2001:db8::20" || v6Old.SendThroughV4 != "" || v6Old.SendThroughV6 != "" {
		t.Fatalf("old agent v6-only direct should downgrade to V6 send_through, got: %+v", v6Old)
	}
	var sOld wire.Socks5OutboundSettings
	_ = json.Unmarshal(byTagOld[obSocks.Tag()].Settings, &sOld)
	if sOld.SendThroughV4 != "" || sOld.SendThroughV6 != "" {
		t.Fatalf("old agent socks5 should strip send_through_v4/v6, got: %+v", sOld)
	}
}
