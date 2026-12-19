package configbuild

import (
	"context"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestForwardSendThroughCapabilityStripping(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "cfg-fwdip.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "landing", Address: "198.51.100.10", TokenHash: "tok-land"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relayNew, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay-new", Address: "203.0.113.10", TokenHash: "tok-new"})
	if err != nil {
		t.Fatalf("CreateNode relayNew: %v", err)
	}
	relayOld, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "relay-old", Address: "203.0.113.20", TokenHash: "tok-old"})
	if err != nil {
		t.Fatalf("CreateNode relayOld: %v", err)
	}

	if err := st.UpdateNodeCapabilities(ctx, relayNew.ID, []string{wire.CapForwardSendThrough}); err != nil {
		t.Fatalf("UpdateNodeCapabilities new: %v", err)
	}
	// relayOld 无 forward.send_through.v1 能力
	if err := st.UpdateNodeCapabilities(ctx, relayOld.ID, []string{wire.CapOutboundSendThroughDual}); err != nil {
		t.Fatalf("UpdateNodeCapabilities old: %v", err)
	}

	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       landing.ID,
		Tag:          "inb-1",
		Name:         "Inb1",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         1080,
		SettingsJSON: `{}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	if _, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{
		{NodeID: relayNew.ID, Port: 20001, Listen: "203.0.113.10", SendThrough: "203.0.113.11"},
		{NodeID: relayOld.ID, Port: 20002, Listen: "203.0.113.20", SendThrough: "203.0.113.21"},
	}); err != nil {
		t.Fatalf("CreateRelayForwards: %v", err)
	}

	// 新 Agent：保留 SendThrough
	cfgNew, err := BuildForNode(ctx, st, relayNew.ID)
	if err != nil {
		t.Fatalf("BuildForNode new: %v", err)
	}
	if len(cfgNew.Forwards) != 1 || cfgNew.Forwards[0].SendThrough != "203.0.113.11" || cfgNew.Forwards[0].Listen != "203.0.113.10" {
		t.Fatalf("new agent forwards = %+v, want listen=203.0.113.10 send_through=203.0.113.11", cfgNew.Forwards)
	}

	// 旧 Agent：自动剥离 SendThrough，但保留 Listen
	cfgOld, err := BuildForNode(ctx, st, relayOld.ID)
	if err != nil {
		t.Fatalf("BuildForNode old: %v", err)
	}
	if len(cfgOld.Forwards) != 1 || cfgOld.Forwards[0].SendThrough != "" || cfgOld.Forwards[0].Listen != "203.0.113.20" {
		t.Fatalf("old agent forwards = %+v, want listen=203.0.113.20 send_through=\"\"", cfgOld.Forwards)
	}

	// 纯函数 Build 覆盖端口范围中转展开的剥离与透传
	rangeInb := store.Inbound{
		ID:           99,
		NodeID:       landing.ID,
		Tag:          "snell-range",
		Protocol:     wire.ProtoSnell,
		SettingsJSON: `{"port_range_start":30000,"port_range_end":30010}`,
		Enabled:      true,
	}
	rangeFwd := store.Forward{
		ID:             500,
		NodeID:         relayNew.ID,
		Listen:         "203.0.113.10",
		SendThrough:    "203.0.113.11",
		Port:           40000,
		PortSpan:       11,
		Network:        wire.ForwardNetTCP,
		Enabled:        true,
		RelayInboundID: &rangeInb.ID,
	}
	baseIn := Input{
		Revision: 1,
		Forwards: []store.Forward{rangeFwd},
		Users:    []store.User{{ID: 7, Name: "u1", SnellPSK: "psk1", Enabled: true}},
		RelayLandings: map[int64]RelayLandingContext{
			rangeFwd.ID: {
				LandingNode: landing,
				Inbound:     rangeInb,
				UserPorts:   map[int64]int{7: 30002},
				PlanAccess:  map[int64]store.PlanRateLimit{7: {}},
			},
		},
	}

	baseIn.SupportsForwardSendThrough = true
	resNew := Build(baseIn)
	if len(resNew.Forwards) != 1 || resNew.Forwards[0].SendThrough != "203.0.113.11" {
		t.Fatalf("range relay new agent forwards = %+v, want send_through=203.0.113.11", resNew.Forwards)
	}

	baseIn.SupportsForwardSendThrough = false
	resOld := Build(baseIn)
	if len(resOld.Forwards) != 1 || resOld.Forwards[0].SendThrough != "" {
		t.Fatalf("range relay old agent forwards = %+v, want stripped send_through", resOld.Forwards)
	}
}
