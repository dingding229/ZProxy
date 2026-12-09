package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

func TestRelayForwardSpecAllProtocols(t *testing.T) {
	landing := Node{ID: 1, Name: "jp-1", Address: "203.0.113.10"}
	landingWithRelayAddr := Node{ID: 1, Name: "jp-1", Address: "203.0.113.10", RelayAddress: "10.20.0.5"}
	landingIPv6 := Node{ID: 1, Name: "jp-1", Address: "2001:db8::1"}

	cases := []struct {
		name        string
		inb         Inbound
		node        Node
		wantAddr    string
		wantNet     string
		wantUnsupp  bool
	}{
		{"vless", Inbound{Protocol: wire.ProtoVLESS, Port: 443, SettingsJSON: `{"udp":true}`}, landing, "203.0.113.10:443", "tcp", false},
		{"trojan", Inbound{Protocol: wire.ProtoTrojan, Port: 443, SettingsJSON: `{"udp":true}`}, landing, "203.0.113.10:443", "tcp", false},
		{"vmess", Inbound{Protocol: wire.ProtoVMess, Port: 8443, SettingsJSON: `{"udp":true}`}, landing, "203.0.113.10:8443", "tcp", false},
		{"anytls", Inbound{Protocol: wire.ProtoAnyTLS, Port: 8443, SettingsJSON: `{}`}, landing, "203.0.113.10:8443", "tcp", false},
		{"hysteria2", Inbound{Protocol: wire.ProtoHysteria2, Port: 18443, SettingsJSON: `{"udp":true}`}, landing, "203.0.113.10:18443", "udp", false},
		{"socks5 tcp only", Inbound{Protocol: wire.ProtoSocks5, Port: 1080, SettingsJSON: `{"udp":false}`}, landing, "203.0.113.10:1080", "tcp", false},
		{"socks5 tcp+udp default tcp", Inbound{Protocol: wire.ProtoSocks5, Port: 1080, SettingsJSON: `{"udp":true}`}, landing, "203.0.113.10:1080", "tcp", false},
		{"shadowsocks tcp", Inbound{Protocol: wire.ProtoShadowsocks, Port: 8388, SettingsJSON: `{"method":"aes-128-gcm","udp":false}`}, landing, "203.0.113.10:8388", "tcp", false},
		{"shadowsocks tcp+udp default tcp", Inbound{Protocol: wire.ProtoShadowsocks, Port: 8388, SettingsJSON: `{"method":"aes-128-gcm","udp":true}`}, landing, "203.0.113.10:8388", "tcp", false},
		{"ss2022 aes tcp", Inbound{Protocol: wire.ProtoSS2022, Port: 9000, SettingsJSON: `{"method":"2022-blake3-aes-128-gcm","udp":false}`}, landing, "203.0.113.10:9000", "tcp", false},
		{"ss2022 aes tcp+udp default tcp", Inbound{Protocol: wire.ProtoSS2022, Port: 9000, SettingsJSON: `{"method":"2022-blake3-aes-256-gcm","udp":true}`}, landing, "203.0.113.10:9000", "tcp", false},
		{"ss2022 chacha20 tcp", Inbound{Protocol: wire.ProtoSS2022, Port: 0, SettingsJSON: `{"method":"2022-blake3-chacha20-poly1305","udp":false,"port_range_start":20000,"port_range_end":20010}`}, landing, "203.0.113.10:20000", "tcp", false},
		{"ss2022 chacha20 tcp+udp default tcp", Inbound{Protocol: wire.ProtoSS2022, Port: 0, SettingsJSON: `{"method":"2022-blake3-chacha20-poly1305","udp":true,"port_range_start":20000,"port_range_end":20010}`}, landing, "203.0.113.10:20000", "tcp", false},
		{"snell default tcp", Inbound{Protocol: wire.ProtoSnell, Port: 0, SettingsJSON: `{"version":6,"port_range_start":30000,"port_range_end":30010}`}, landing, "203.0.113.10:30000", "tcp", false},
		{"invalid zero port", Inbound{Protocol: wire.ProtoVLESS, Port: 0, SettingsJSON: `{}`}, landing, "", "", true},
		{"relay_address preferred", Inbound{Protocol: wire.ProtoVLESS, Port: 443}, landingWithRelayAddr, "10.20.0.5:443", "tcp", false},
		{"ipv6 address bracketed", Inbound{Protocol: wire.ProtoVLESS, Port: 443}, landingIPv6, "[2001:db8::1]:443", "tcp", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			targets, netw, err := RelayForwardSpec(tc.inb, tc.node)
			if tc.wantUnsupp {
				if !errors.Is(err, ErrRelayUnsupported) {
					t.Fatalf("expected ErrRelayUnsupported, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(targets) != 1 || targets[0].Addr != tc.wantAddr || netw != tc.wantNet {
				t.Fatalf("got targets=%+v net=%q, want addr=%q net=%q", targets, netw, tc.wantAddr, tc.wantNet)
			}
		})
	}
}

func TestRelayAutoFollowBatchAtomicityConvertAndM7Query(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNode(ctx, "landing", "203.0.113.10", "h-landing")
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relay1, err := st.CreateNode(ctx, "relay-1", "198.51.100.1", "h-relay-1")
	if err != nil {
		t.Fatalf("CreateNode relay1: %v", err)
	}
	relay2, err := st.CreateNode(ctx, "relay-2", "198.51.100.2", "h-relay-2")
	if err != nil {
		t.Fatalf("CreateNode relay2: %v", err)
	}

	inb, err := st.CreateInbound(ctx, Inbound{
		NodeID:       landing.ID,
		Tag:          "socks-main",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         15000,
		SettingsJSON: `{"udp":false}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	// 在 relay1 上预先占用 15000/tcp，验证端口建议会顺延到 15001
	if _, err := st.CreateForward(ctx, Forward{
		NodeID:  relay1.ID,
		Name:    "blocker",
		Listen:  "::",
		Port:    15000,
		Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: "10.0.0.9:80", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	}); err != nil {
		t.Fatalf("CreateForward blocker: %v", err)
	}

	sugg, err := st.SuggestRelayPorts(ctx, inb.ID, []int64{relay1.ID, relay2.ID})
	if err != nil {
		t.Fatalf("SuggestRelayPorts: %v", err)
	}
	if len(sugg) != 2 || sugg[0].Port != 15001 || !sugg[0].ConflictAvoided || sugg[1].Port != 15000 || sugg[1].ConflictAvoided {
		t.Fatalf("unexpected port suggestions: %+v", sugg)
	}

	// 批量创建原子性：第 2 条指向落地节点自身，整批应回滚，relay1 不应有新规则
	_, _, err = st.CreateRelayForwards(ctx, inb.ID, []RelayCreateItem{
		{NodeID: relay1.ID, Port: 0},
		{NodeID: landing.ID, Port: 0},
	})
	if !errors.Is(err, ErrRelaySameNode) {
		t.Fatalf("expected ErrRelaySameNode, got %v", err)
	}
	relaysAfterFail, _ := st.ListRelaysByInbound(ctx, inb.ID)
	if len(relaysAfterFail) != 0 {
		t.Fatalf("batch create was not atomic: found %d relays", len(relaysAfterFail))
	}

	// 正常批量创建到 relay1 (自动顺延 15001) 和 relay2 (15000)
	created, affected, err := st.CreateRelayForwards(ctx, inb.ID, []RelayCreateItem{
		{NodeID: relay1.ID, Port: 0},
		{NodeID: relay2.ID, Port: 0},
	})
	if err != nil {
		t.Fatalf("CreateRelayForwards: %v", err)
	}
	if len(created) != 2 || len(affected) != 2 || created[0].Port != 15001 || created[1].Port != 15000 {
		t.Fatalf("unexpected created relays: %+v affected=%v", created, affected)
	}

	// 验证 CHECK 约束：kind='relay' 且 relay_inbound_id IS NULL 必须失败
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO forwards (node_id, name, listen, port, network, targets, balance, kind, relay_inbound_id, created_at, updated_at)
		 VALUES (?, 'bad', '::', 19999, 'tcp', '[]', 'roundrobin', 'relay', NULL, 1, 1)`,
		relay1.ID,
	); err == nil {
		t.Fatalf("expected CHECK constraint failure for relay with NULL relay_inbound_id")
	}

	// 触发 1：入站端口变化 15000 -> 15010
	r1Before, _ := st.GetNode(ctx, relay1.ID)
	inb.Port = 15010
	inb, aff, err := st.UpdateInboundWithRelays(ctx, inb, nil)
	if err != nil || len(aff) != 2 {
		t.Fatalf("UpdateInbound port: aff=%v err=%v", aff, err)
	}
	f1, _ := st.GetForward(ctx, created[0].ID)
	if f1.Targets[0].Addr != "203.0.113.10:15010" {
		t.Fatalf("relay target did not follow port change: got %s", f1.Targets[0].Addr)
	}
	r1After, _ := st.GetNode(ctx, relay1.ID)
	if r1After.Revision != r1Before.Revision+1 {
		t.Fatalf("relay node revision did not bump: %d -> %d", r1Before.Revision, r1After.Revision)
	}

	// 触发 2：入站开启 UDP (NF1：中转保留用户选择的 network，不被覆盖)
	inb.SettingsJSON = `{"udp":true}`
	inb, _, err = st.UpdateInboundWithRelays(ctx, inb, nil)
	if err != nil {
		t.Fatalf("UpdateInbound udp: %v", err)
	}
	f1, _ = st.GetForward(ctx, created[0].ID)
	if f1.Network != wire.ForwardNetTCP {
		t.Fatalf("relay network should be preserved on UDP toggle: got %s", f1.Network)
	}

	// 触发 3：入站协议变化 socks5 -> hysteria2 (network 变为 udp)
	inb.Protocol = wire.ProtoHysteria2
	inb.SettingsJSON = `{"cert_pem":"c","key_pem":"k","udp":true}`
	inb, _, err = st.UpdateInboundWithRelays(ctx, inb, nil)
	if err != nil {
		t.Fatalf("UpdateInbound protocol: %v", err)
	}
	f1, _ = st.GetForward(ctx, created[0].ID)
	if f1.Network != wire.ForwardNetUDP {
		t.Fatalf("relay network did not follow protocol change: got %s", f1.Network)
	}

	// 触发 4：落地节点设置 relay_address -> 目标地址跟随
	landing, aff, err = st.UpdateNodeWithRelay(ctx, landing.ID, landing.Name, landing.Address, "10.99.0.1", true, 0)
	if err != nil || len(aff) != 2 {
		t.Fatalf("UpdateNodeWithRelay: aff=%v err=%v", aff, err)
	}
	f1, _ = st.GetForward(ctx, created[0].ID)
	if f1.Targets[0].Addr != "10.99.0.1:15010" {
		t.Fatalf("relay target did not follow relay_address change: got %s", f1.Targets[0].Addr)
	}

	// 触发 5：入站停用/启用 -> 中转自身 enabled 不变，但下发列表与 M7 查询 EffectiveEnabled 跟随
	inb.Enabled = false
	inb, _, err = st.UpdateInboundWithRelays(ctx, inb, nil)
	if err != nil {
		t.Fatalf("UpdateInbound disable: %v", err)
	}
	f1, _ = st.GetForward(ctx, created[0].ID)
	if !f1.Enabled {
		t.Fatalf("relay own enabled flag should stay true when landing inbound disabled")
	}
	enabledOnR2, _ := st.ListEnabledForwardsByNode(ctx, relay2.ID)
	if len(enabledOnR2) != 0 {
		t.Fatalf("expected 0 effective enabled forwards on relay2 when landing disabled, got %d", len(enabledOnR2))
	}
	m7Map, err := st.ListRelayEntriesForInbounds(ctx, []int64{inb.ID})
	if err != nil || len(m7Map[inb.ID]) != 2 || m7Map[inb.ID][0].EffectiveEnabled {
		t.Fatalf("unexpected M7 entries when disabled: %+v err=%v", m7Map, err)
	}

	inb.Enabled = true
	inb, _, err = st.UpdateInboundWithRelays(ctx, inb, nil)
	if err != nil {
		t.Fatalf("UpdateInbound re-enable: %v", err)
	}
	enabledOnR2, _ = st.ListEnabledForwardsByNode(ctx, relay2.ID)
	if len(enabledOnR2) != 1 {
		t.Fatalf("expected 1 effective enabled forward on relay2 after re-enable, got %d", len(enabledOnR2))
	}
	m7Map, _ = st.ListRelayEntriesForInbounds(ctx, []int64{inb.ID})
	if !m7Map[inb.ID][0].EffectiveEnabled || m7Map[inb.ID][0].RelayNodeAddress != "198.51.100.1" {
		t.Fatalf("unexpected M7 entries after re-enable: %+v", m7Map[inb.ID][0])
	}

	// Convert generic -> relay 成功与失败分支
	genGood, err := st.CreateForward(ctx, Forward{
		NodeID:  relay2.ID,
		Name:    "manual-relay",
		Listen:  "::",
		Port:    16000,
		Network: wire.ForwardNetUDP,
		Targets: []wire.ForwardTarget{{Addr: "10.99.0.1:15010", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateForward genGood: %v", err)
	}
	genBad, err := st.CreateForward(ctx, Forward{
		NodeID:  relay2.ID,
		Name:    "manual-wrong",
		Listen:  "::",
		Port:    16001,
		Network: wire.ForwardNetUDP,
		Targets: []wire.ForwardTarget{{Addr: "10.99.0.2:15010", Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateForward genBad: %v", err)
	}
	if _, err := st.ConvertForwardToRelay(ctx, genBad.ID, inb.ID); !errors.Is(err, ErrRelayConvertTarget) {
		t.Fatalf("expected ErrRelayConvertTarget for wrong target, got %v", err)
	}
	converted, err := st.ConvertForwardToRelay(ctx, genGood.ID, inb.ID)
	if err != nil || converted.Kind != ForwardKindRelay || converted.RelayInboundID == nil || *converted.RelayInboundID != inb.ID {
		t.Fatalf("ConvertForwardToRelay failed: %+v err=%v", converted, err)
	}

	// 级联删除入站 -> 3 条中转入口均被删除且受影响中转节点 revision 递增
	deletedRelays, affDel, err := st.DeleteInboundWithRelays(ctx, inb.ID)
	if err != nil {
		t.Fatalf("DeleteInboundWithRelays: %v", err)
	}
	if len(deletedRelays) != 3 || len(affDel) != 2 {
		t.Fatalf("expected 3 deleted relays across 2 nodes, got %d / %v", len(deletedRelays), affDel)
	}
	remaining, _ := st.ListForwardsByFilter(ctx, 0, ForwardKindRelay)
	if len(remaining) != 0 {
		t.Fatalf("expected 0 relays after cascade delete, got %d", len(remaining))
	}
}
