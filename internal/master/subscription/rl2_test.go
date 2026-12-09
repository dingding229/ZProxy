package subscription

import (
	"encoding/base64"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestRL2SubscriptionPortMappingAllFormats(t *testing.T) {
	landing := store.Node{ID: 1, Name: "JP", Address: "jp.example.com", Enabled: true, Sort: 1}
	user := store.User{
		ID: 10, Name: "alice", Enabled: true, SubEntries: store.SubEntriesBoth,
		SSKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		SnellPSK: "snell-psk-rl2-test-key",
	}

	ssInb := store.Inbound{
		ID: 100, NodeID: landing.ID, Tag: "ss2022-chacha", Protocol: wire.ProtoSS2022, Port: 0, Enabled: true, AllUsers: true,
		SettingsJSON: `{"method":"2022-blake3-chacha20-poly1305","udp":true,"port_range_start":20000,"port_range_end":20009}`,
	}
	snellInb := store.Inbound{
		ID: 101, NodeID: landing.ID, Tag: "snell-v6", Protocol: wire.ProtoSnell, Port: 0, Enabled: true, AllUsers: true,
		SettingsJSON: `{"version":6,"mode":"default","port_range_start":30000,"port_range_end":30009}`,
	}
	unassignedInb := store.Inbound{
		ID: 102, NodeID: landing.ID, Tag: "snell-unassigned", Protocol: wire.ProtoSnell, Port: 0, Enabled: true, AllUsers: true,
		SettingsJSON: `{"version":6,"mode":"default","port_range_start":31000,"port_range_end":31009}`,
	}

	relays := map[int64][]store.RelayEntry{
		ssInb.ID: {{
			ForwardID: 1, ForwardName: "hk-ss", InboundID: ssInb.ID,
			RelayNodeID: 2, RelayNodeName: "HK", RelayNodeAddress: "hk.example.com",
			ListenPort: 25000, PortSpan: 10, Network: wire.ForwardNetTCPUDP, EffectiveEnabled: true,
		}},
		snellInb.ID: {{
			ForwardID: 2, ForwardName: "hk-snell", InboundID: snellInb.ID,
			RelayNodeID: 2, RelayNodeName: "HK", RelayNodeAddress: "hk.example.com",
			ListenPort: 35000, PortSpan: 10, Network: wire.ForwardNetTCPUDP, EffectiveEnabled: true,
		}},
		unassignedInb.ID: {{
			ForwardID: 3, ForwardName: "hk-unassigned", InboundID: unassignedInb.ID,
			RelayNodeID: 2, RelayNodeName: "HK", RelayNodeAddress: "hk.example.com",
			ListenPort: 36000, PortSpan: 10, Network: wire.ForwardNetTCPUDP, EffectiveEnabled: true,
		}},
	}

	// 用户端口：ssInb -> 20003 (offset=3 => 中转 25003), snellInb -> 30007 (offset=7 => 中转 35007), unassignedInb 无端口
	nodes := ExpandNodes(ExpandInput{
		User:      user,
		Nodes:     map[int64]store.Node{landing.ID: landing},
		Inbounds:  []store.Inbound{ssInb, snellInb, unassignedInb},
		Relays:    relays,
		UserPorts: map[int64]int{ssInb.ID: 20003, snellInb.ID: 30007},
	})

	// 期望共 4 条：2 直连 + 2 中转（unassignedInb 直连与中转均不输出）
	if len(nodes) != 4 {
		t.Fatalf("expected 4 nodes, got %d: %+v", len(nodes), nodes)
	}

	var gotSSRelay, gotSnellRelay *Node
	for i := range nodes {
		n := &nodes[i]
		if n.InboundID == unassignedInb.ID {
			t.Fatalf("unassigned inbound must not be emitted: %+v", n)
		}
		if n.Entry == EntryRelay && n.InboundID == ssInb.ID {
			gotSSRelay = n
		}
		if n.Entry == EntryRelay && n.InboundID == snellInb.ID {
			gotSnellRelay = n
		}
	}
	if gotSSRelay == nil || gotSSRelay.Server != "hk.example.com" || gotSSRelay.Port != 25003 {
		t.Fatalf("unexpected ss2022 relay node: %+v", gotSSRelay)
	}
	if gotSnellRelay == nil || gotSnellRelay.Server != "hk.example.com" || gotSnellRelay.Port != 35007 {
		t.Fatalf("unexpected snell relay node: %+v", gotSnellRelay)
	}

	// 验证全部订阅格式输出映射后的中转端口
	clashRes := Render(TargetClash, nodes)
	if !strings.Contains(clashRes.Content, "port: 25003") || !strings.Contains(clashRes.Content, "port: 35007") {
		t.Fatalf("clash missing mapped relay ports:\n%s", clashRes.Content)
	}
	sbRes := Render(TargetSingBox, nodes)
	if !strings.Contains(sbRes.Content, `"server_port": 25003`) || !strings.Contains(sbRes.Content, `"server_port": 35007`) {
		t.Fatalf("sing-box missing mapped relay ports:\n%s", sbRes.Content)
	}
	surgeRes := Render(TargetSurge, nodes)
	if !strings.Contains(surgeRes.Content, "hk.example.com, 35007") {
		t.Fatalf("surge missing mapped snell relay port:\n%s", surgeRes.Content)
	}
	uriRes := Render(TargetURI, nodes)
	uriDecoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(uriRes.Content))
	if err != nil {
		t.Fatalf("decode uri base64: %v", err)
	}
	if !strings.Contains(string(uriDecoded), "@hk.example.com:25003") {
		t.Fatalf("uri missing mapped ss2022 relay port:\n%s", string(uriDecoded))
	}
}
