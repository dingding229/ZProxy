package store

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestIPLCMigrationColumnsAndDefaults(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "iplc-mig.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	checkCol := func(table, col string) {
		t.Helper()
		rows, err := st.DB.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
		if err != nil {
			t.Fatalf("PRAGMA table_info(%s): %v", table, err)
		}
		defer rows.Close()
		found := false
		for rows.Next() {
			var cid int
			var name, ctype string
			var notnull, pk int
			var dflt any
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				t.Fatalf("scan table_info(%s): %v", table, err)
			}
			if name == col {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected column %s.%s after migration", table, col)
		}
	}

	checkCol("nodes", "egress_ips")
	checkCol("inbounds", "public_port")
	checkCol("forwards", "public_port")

	n, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "iplc-n1", Address: "203.0.113.1", TokenHash: "tok-h1"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	if n.EgressIPs != "" {
		t.Fatalf("default egress_ips = %q, want empty", n.EgressIPs)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       n.ID,
		Tag:          "s5-1",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         1080,
		SettingsJSON: `{"udp":false}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	if inb.PublicPort != 0 || inb.EffectivePublicPort() != 1080 {
		t.Fatalf("default inbound public_port = %d / eff = %d", inb.PublicPort, inb.EffectivePublicPort())
	}
}

func TestNormalizeEgressIPs(t *testing.T) {
	ips, joined, err := NormalizeEgressIPs(" 203.0.113.10,\n 2001:db8::1，::ffff:198.51.100.2 ; 203.0.113.10 \t 10.10.0.5 ")
	if err != nil {
		t.Fatalf("NormalizeEgressIPs valid: %v", err)
	}
	want := []string{"10.10.0.5", "198.51.100.2", "2001:db8::1", "203.0.113.10"}
	if !reflect.DeepEqual(ips, want) {
		t.Fatalf("got %v, want %v", ips, want)
	}
	if joined != strings.Join(want, ",") {
		t.Fatalf("joined = %q, want %q", joined, strings.Join(want, ","))
	}

	for _, bad := range []string{"not-an-ip", "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "fe80::1%eth0"} {
		if _, _, err := NormalizeEgressIPs(bad); err == nil {
			t.Fatalf("expected error for invalid egress IP %q", bad)
		}
	}
}

func TestIPLCRelayTargetPortSelectionAndCascade(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "iplc-relay.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "iplc-landing", Address: "198.51.100.10", TokenHash: "h-land"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	mid, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "iplc-mid", Address: "198.51.100.20", TokenHash: "h-mid"})
	if err != nil {
		t.Fatalf("CreateNode mid: %v", err)
	}
	edge, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "iplc-edge", Address: "198.51.100.30", TokenHash: "h-edge"})
	if err != nil {
		t.Fatalf("CreateNode edge: %v", err)
	}

	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       landing.ID,
		Tag:          "s5-land",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         15000,
		PublicPort:   25000,
		SettingsJSON: `{"udp":false}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	// 1. 落地节点无 relay_address -> 中转连 address + public_port (198.51.100.10:25000)
	midRelays, _, err := st.CreateRelayForwards(ctx, inb.ID, []RelayCreateItem{
		{NodeID: mid.ID, Port: 16000, PublicPort: 26000},
	})
	if err != nil {
		t.Fatalf("CreateRelayForwards: %v", err)
	}
	if len(midRelays) != 1 || midRelays[0].Targets[0].Addr != "198.51.100.10:25000" {
		t.Fatalf("expected relay target 198.51.100.10:25000, got %+v", midRelays)
	}
	if midRelays[0].Port != 16000 || midRelays[0].PublicPort != 26000 {
		t.Fatalf("unexpected mid relay ports: port=%d public_port=%d", midRelays[0].Port, midRelays[0].PublicPort)
	}

	// 2. 落地节点设置 relay_address -> 中转自动切换为 relay_address + 真实监听端口 (10.20.0.10:15000)
	landing, aff, _, err := st.UpdateNodeConfigTxWithRegion(ctx, landing.ID, landing.Name, landing.Address, "10.20.0.10", landing.EgressIPs, landing.CountryCode, true, 0, landing.RouteSetID, NodeQuotaConfig{}, nil)
	if err != nil || len(aff) != 1 {
		t.Fatalf("UpdateNodeWithRelay set relay_address: aff=%v err=%v", aff, err)
	}
	midFwd, _ := st.GetForward(ctx, midRelays[0].ID)
	if midFwd.Targets[0].Addr != "10.20.0.10:15000" {
		t.Fatalf("expected relay_address target with listen port 10.20.0.10:15000, got %s", midFwd.Targets[0].Addr)
	}

	// 3. 清空落地节点 relay_address -> 自动切回 address + public_port (198.51.100.10:25000)
	landing, _, _, err = st.UpdateNodeConfigTxWithRegion(ctx, landing.ID, landing.Name, landing.Address, "", landing.EgressIPs, landing.CountryCode, true, 0, landing.RouteSetID, NodeQuotaConfig{}, nil)
	if err != nil {
		t.Fatalf("UpdateNodeWithRelay clear relay_address: %v", err)
	}
	midFwd, _ = st.GetForward(ctx, midRelays[0].ID)
	if midFwd.Targets[0].Addr != "198.51.100.10:25000" {
		t.Fatalf("expected fallback to address:public_port 198.51.100.10:25000, got %s", midFwd.Targets[0].Addr)
	}

	// 4. 修改落地入站 public_port -> 中转目标自动同步到新对外端口
	inb.PublicPort = 25001
	inb, aff, err = st.UpdateInboundWithRelaysAndSplit(ctx, inb, nil)
	if err != nil || len(aff) != 1 {
		t.Fatalf("UpdateInboundWithRelays public_port: aff=%v err=%v", aff, err)
	}
	midFwd, _ = st.GetForward(ctx, midRelays[0].ID)
	if midFwd.Targets[0].Addr != "198.51.100.10:25001" {
		t.Fatalf("expected updated public_port target 198.51.100.10:25001, got %s", midFwd.Targets[0].Addr)
	}

	// 5. 多层中转（relay_forward_id）：edge -> mid -> landing
	// mid 无 relay_address -> edge 连 mid.Address:mid.PublicPort (198.51.100.20:26000)
	edgeRelays, _, err := st.CreateChainedRelayForwards(ctx, midFwd.ID, []RelayCreateItem{
		{NodeID: edge.ID, Port: 17000, PublicPort: 27000},
	})
	if err != nil {
		t.Fatalf("CreateChainedRelayForwards: %v", err)
	}
	if edgeRelays[0].Targets[0].Addr != "198.51.100.20:26000" {
		t.Fatalf("expected chained target 198.51.100.20:26000, got %s", edgeRelays[0].Targets[0].Addr)
	}

	// 6. mid 设置 relay_address -> edge 自动切换为 mid.RelayAddress:mid.Port (10.20.0.20:16000)
	_, _, _, err = st.UpdateNodeConfigTxWithRegion(ctx, mid.ID, mid.Name, mid.Address, "10.20.0.20", mid.EgressIPs, mid.CountryCode, true, 0, mid.RouteSetID, NodeQuotaConfig{}, nil)
	if err != nil {
		t.Fatalf("UpdateNodeWithRelay mid: %v", err)
	}
	edgeFwd, _ := st.GetForward(ctx, edgeRelays[0].ID)
	if edgeFwd.Targets[0].Addr != "10.20.0.20:16000" {
		t.Fatalf("expected chained relay_address target 10.20.0.20:16000, got %s", edgeFwd.Targets[0].Addr)
	}

	// 7. 清空 mid.relay_address 并修改 mid.PublicPort -> edge 级联同步到新对外端口
	_, _, _, err = st.UpdateNodeConfigTxWithRegion(ctx, mid.ID, mid.Name, mid.Address, "", mid.EgressIPs, mid.CountryCode, true, 0, mid.RouteSetID, NodeQuotaConfig{}, nil)
	if err != nil {
		t.Fatalf("UpdateNodeWithRelay clear mid: %v", err)
	}
	midFwd, _ = st.GetForward(ctx, midFwd.ID)
	midFwd.PublicPort = 26002
	_, affDown, err := st.UpdateForwardWithCascade(ctx, midFwd, nil)
	if err != nil || len(affDown) != 1 {
		t.Fatalf("UpdateForwardWithCascade: affDown=%v err=%v", affDown, err)
	}
	edgeFwd, _ = st.GetForward(ctx, edgeFwd.ID)
	if edgeFwd.Targets[0].Addr != "198.51.100.20:26002" {
		t.Fatalf("expected cascaded public_port target 198.51.100.20:26002, got %s", edgeFwd.Targets[0].Addr)
	}

	// 8. ListRelayEntriesForInbounds 携带 PublicPort
	entries, err := st.ListRelayEntriesForInbounds(ctx, []int64{inb.ID})
	if err != nil {
		t.Fatalf("ListRelayEntriesForInbounds: %v", err)
	}
	foundEdge := false
	for _, e := range entries[inb.ID] {
		if e.ForwardID == edgeFwd.ID {
			foundEdge = true
			if e.ListenPort != 17000 || e.PublicPort != 27000 || e.EffectivePublicPort() != 27000 {
				t.Fatalf("unexpected relay entry ports: %+v", e)
			}
		}
	}
	if !foundEdge {
		t.Fatalf("edge relay entry not found in %+v", entries[inb.ID])
	}
}
