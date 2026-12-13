package subscription

import (
	"encoding/base64"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestIPLCPublicPortInSubscription(t *testing.T) {
	user := store.User{
		ID:        1,
		Name:      "alice",
		Enabled:   true,
		SocksUser: "alice",
		SocksPass: "secret",
		SnellPSK:  "psk-test-123456",
		SSKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
	}
	landing := store.Node{ID: 1, Name: "IPLC-HK", Address: "iplc-entry.example.com", Enabled: true}

	in := ExpandInput{
		User: user,
		Nodes: map[int64]store.Node{
			landing.ID: landing,
		},
		Inbounds: []store.Inbound{
			{
				ID:           10,
				NodeID:       landing.ID,
				Tag:          "s5-mapped",
				Name:         "HK SOCKS5",
				Protocol:     wire.ProtoSocks5,
				Listen:       "::",
				Port:         10080,
				PublicPort:   20080,
				SettingsJSON: `{"udp":false}`,
				AllUsers:     true,
				Enabled:      true,
			},
			{
				ID:           11,
				NodeID:       landing.ID,
				Tag:          "s5-direct",
				Name:         "HK SOCKS5 Direct",
				Protocol:     wire.ProtoSocks5,
				Listen:       "::",
				Port:         10081,
				PublicPort:   0,
				SettingsJSON: `{"udp":false}`,
				AllUsers:     true,
				Enabled:      true,
			},
			{
				ID:           12,
				NodeID:       landing.ID,
				Tag:          "snell-mapped",
				Name:         "HK Snell",
				Protocol:     wire.ProtoSnell,
				Listen:       "::",
				Port:         0,
				PublicPort:   40000,
				SettingsJSON: `{"version":5,"port_range_start":30000,"port_range_end":30010}`,
				AllUsers:     true,
				Enabled:      true,
			},
		},
		UserPorts: map[int64]int{
			12: 30003, // offset = 3 -> public_port = 40003
		},
		Relays: map[int64][]store.RelayEntry{
			10: {
				{
					ForwardID:        100,
					InboundID:        10,
					RelayNodeID:      2,
					RelayNodeName:    "IPLC-SZ",
					RelayNodeAddress: "sz-entry.example.com",
					ListenPort:       18080,
					PublicPort:       28080,
					PortSpan:         1,
					Network:          wire.ForwardNetTCP,
					EffectiveEnabled: true,
				},
			},
		},
	}

	nodes := ExpandNodes(in)
	byInbound := make(map[string]Node)
	for _, n := range nodes {
		key := string(n.Entry) + ":" + n.InboundTag
		byInbound[key] = n
	}

	if got := byInbound["direct:s5-mapped"]; got.Server != "iplc-entry.example.com" || got.Port != 20080 {
		t.Fatalf("mapped direct inbound: got %s:%d, want iplc-entry.example.com:20080", got.Server, got.Port)
	}
	if got := byInbound["direct:s5-direct"]; got.Server != "iplc-entry.example.com" || got.Port != 10081 {
		t.Fatalf("unmapped direct inbound: got %s:%d, want iplc-entry.example.com:10081", got.Server, got.Port)
	}
	if got := byInbound["direct:snell-mapped"]; got.Port != 40003 {
		t.Fatalf("mapped range inbound: got port %d, want 40003", got.Port)
	}
	if got := byInbound["relay:s5-mapped"]; got.Server != "sz-entry.example.com" || got.Port != 28080 {
		t.Fatalf("mapped relay forward: got %s:%d, want sz-entry.example.com:28080", got.Server, got.Port)
	}

	rawURI := Render(TargetURI, nodes).Content
	decodedBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rawURI))
	if err != nil {
		t.Fatalf("base64 decode URI output: %v (raw=%q)", err, rawURI)
	}
	uriOut := string(decodedBytes)
	if !strings.Contains(uriOut, "iplc-entry.example.com:20080") {
		t.Fatalf("URI output missing mapped direct port 20080:\n%s", uriOut)
	}
	if !strings.Contains(uriOut, "sz-entry.example.com:28080") {
		t.Fatalf("URI output missing mapped relay port 28080:\n%s", uriOut)
	}
	if strings.Contains(uriOut, ":10080") || strings.Contains(uriOut, ":18080") {
		t.Fatalf("URI output leaked real listen port instead of public_port:\n%s", uriOut)
	}
}
