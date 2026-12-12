package subscription

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestRelaySubscriptionNeverLeaksLandingAddress 验证 S-01：
// 仅中转订阅（sub_entries="relay"）在四种客户端格式（URI / Clash / sing-box / Surge）中，
// 任何字段均不得泄露落地节点真实 IP 或域名（覆盖默认回退 SNI、WS/XHTTP Host、XHTTP Split 下载地址、ShadowTLS SNI）。
func TestRelaySubscriptionNeverLeaksLandingAddress(t *testing.T) {
	cases := []struct {
		name        string
		landingAddr string
		relayAddr   string
	}{
		{name: "landing_ip_relay_ip", landingAddr: "203.0.113.10", relayAddr: "198.51.100.20"},
		{name: "landing_ip_relay_domain", landingAddr: "203.0.113.11", relayAddr: "relay.example.net"},
		{name: "landing_domain_relay_domain", landingAddr: "secret-landing.internal.example", relayAddr: "relay.example.net"},
	}

	// 合法 X25519 私钥（32 字节 base64url）供 XHTTP Split 下行 REALITY 使用
	privKey := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			landingNode := store.Node{
				ID:      1,
				Name:    "HK-Landing",
				Address: tc.landingAddr,
				Enabled: true,
			}
			user := store.User{
				ID:         1,
				Name:       "alice",
				Enabled:    true,
				SubEntries: store.SubEntriesRelay,
				UUID:       "11111111-1111-1111-1111-111111111111",
				AnyTLSPass: "anytls-pass",
				SSKey:      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				SocksUser:  "alice",
				SocksPass:  "socks-pass",
			}

			inbounds := []store.Inbound{
				// 1. VLESS + TLS (无证书 DNS SAN -> resolveTLSMeta 回退使用 landingNode.Address 作为 SNI)
				{
					ID:           10,
					NodeID:       1,
					Tag:          "vless-tls",
					Name:         "HK | VLESS TLS",
					Protocol:     wire.ProtoVLESS,
					Port:         443,
					Enabled:      true,
					SettingsJSON: `{"transport":{"type":"ws","ws":{"path":"/ws","host":"` + tc.landingAddr + `"}},"security":{"type":"tls"}}`,
				},
				// 2. Trojan + TLS
				{
					ID:           11,
					NodeID:       1,
					Tag:          "trojan-tls",
					Name:         "HK | Trojan",
					Protocol:     wire.ProtoTrojan,
					Port:         8443,
					Enabled:      true,
					SettingsJSON: `{"transport":{"type":"tcp"},"security":{"type":"tls"}}`,
				},
				// 3. Hysteria2 (默认 SNI 回退 landingNode.Address)
				{
					ID:           12,
					NodeID:       1,
					Tag:          "hy2",
					Name:         "HK | Hy2",
					Protocol:     wire.ProtoHysteria2,
					Port:         9443,
					Enabled:      true,
					SettingsJSON: `{}`,
				},
				// 4. AnyTLS + TLS
				{
					ID:           13,
					NodeID:       1,
					Tag:          "anytls",
					Name:         "HK | AnyTLS",
					Protocol:     wire.ProtoAnyTLS,
					Port:         10443,
					Enabled:      true,
					SettingsJSON: `{"security":"tls"}`,
				},
				// 5. VLESS + XHTTP Split (DownloadHost 为空 -> 回退 DownloadNodeAddress/landingNode.Address)
				{
					ID:           14,
					NodeID:       1,
					Tag:          "vless-xhttp-split",
					Name:         "HK | XHTTP Split",
					Protocol:     wire.ProtoVLESS,
					Port:         20443,
					Enabled:      true,
					SettingsJSON: `{"transport":{"type":"xhttp","xhttp":{"path":"/xh","host":"` + tc.landingAddr + `"}},"security":{"type":"tls"}}`,
				},
				// 6. SS2022 + ShadowTLS (SNI 为落地地址)
				{
					ID:           15,
					NodeID:       1,
					Tag:          "ss-stls",
					Name:         "HK | SS STLS",
					Protocol:     wire.ProtoSS2022,
					Port:         30443,
					Enabled:      true,
					SettingsJSON: `{"method":"2022-blake3-aes-128-gcm","server_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","shadow_tls":{"enabled":true,"version":3,"password":"stls-pass","handshake_server":"` + tc.landingAddr + `"}}`,
				},
			}

			relays := make(map[int64][]store.RelayEntry, len(inbounds))
			for idx, inb := range inbounds {
				relays[inb.ID] = []store.RelayEntry{
					{
						ForwardID:        int64(100 + idx),
						RelayNodeName:    "CN-Relay",
						RelayNodeAddress: tc.relayAddr,
						ListenPort:       40000 + idx,
						EffectiveEnabled: true,
					},
				}
			}

			splits := map[int64]store.XHTTPSplitDetail{
				14: {
					Split: store.XHTTPSplit{
						InboundID:         14,
						DownloadInboundID: 99,
						CDNHost:           "cdn.example.com",
						CDNPort:           443,
						DownloadHost:      "",
					},
					DownloadNodeAddress: tc.landingAddr,
					DownloadInbound: store.Inbound{
						ID:           99,
						NodeID:       1,
						Protocol:     wire.ProtoVLESS,
						Port:         4443,
						Enabled:      true,
						SettingsJSON: `{"transport":{"type":"xhttp"},"security":{"type":"reality","reality":{"private_key":"` + privKey + `","server_names":["www.microsoft.com"],"short_ids":["abcd"]}}}`,
					},
				},
			}

			nodes := ExpandNodes(ExpandInput{
				User:        user,
				Nodes:       map[int64]store.Node{1: landingNode},
				Inbounds:    inbounds,
				Relays:      relays,
				XHTTPSplits: splits,
			})
			if len(nodes) != len(inbounds) {
				t.Fatalf("expected %d relay nodes, got %d", len(inbounds), len(nodes))
			}

			// 对四种客户端格式做全量渲染并扫描，任何字段/原始文本都不得出现落地地址
			targets := []Target{TargetURI, TargetClash, TargetSingBox, TargetSurge}
			for _, tgt := range targets {
				res := Render(tgt, nodes)
				if res.Content == "" {
					t.Fatalf("target=%s rendered empty content", tgt)
				}
				if strings.Contains(strings.ToLower(res.Content), strings.ToLower(tc.landingAddr)) {
					t.Fatalf("target=%s leaked landing address %q in subscription:\n%s", tgt, tc.landingAddr, res.Content)
				}
			}
		})
	}
}

// TestReservedTagCollisionAvoidance 验证 S-02：
// Clash / sing-box / Surge 中节点名与内置策略组、出站 tag 或 ShadowTLS detour tag 重名时不会产生冲突。
func TestReservedTagCollisionAvoidance(t *testing.T) {
	baseNode := func(name string) Node {
		return Node{
			Name:     name,
			Protocol: wire.ProtoTrojan,
			Combo:    ComboTrojanTCPTLS,
			Server:   "198.51.100.1",
			Port:     443,
			Password: "secret",
			Security: "tls",
			SNI:      "example.com",
		}
	}

	// 1. Clash: 节点名为 Proxy / Auto / DIRECT
	clashNodes := []Node{baseNode("Proxy"), baseNode("Auto"), baseNode("DIRECT"), baseNode("HK")}
	clashOut := renderClash(TargetClash, clashNodes)
	var clashDoc struct {
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(clashOut), &clashDoc); err != nil {
		t.Fatalf("clash yaml unmarshal: %v\n%s", err, clashOut)
	}
	seenClash := map[string]bool{}
	for _, p := range clashDoc.Proxies {
		name, _ := p["name"].(string)
		lower := strings.ToLower(name)
		if lower == "proxy" || lower == "auto" || lower == "direct" {
			t.Fatalf("clash proxy collided with reserved name %q:\n%s", name, clashOut)
		}
		if seenClash[lower] {
			t.Fatalf("duplicate clash proxy name %q:\n%s", name, clashOut)
		}
		seenClash[lower] = true
	}

	// 2. sing-box: 节点名为 direct / proxy / auto 以及与 ShadowTLS detour tag 冲突
	stlsNode := Node{
		Name:     "HK",
		Protocol: wire.ProtoShadowsocks,
		Combo:    ComboShadowsocksAEAD,
		Server:   "198.51.100.2",
		Port:     443,
		Method:   "aes-256-gcm",
		Password: "pass",
		ShadowTLS: &ShadowTLSNode{
			Version:  3,
			Password: "stls",
			SNI:      "example.com",
		},
	}
	sbNodes := []Node{baseNode("direct"), baseNode("proxy"), baseNode("auto"), stlsNode, baseNode("HK-shadowtls")}
	sbOut := renderSingBox(TargetSingBox, sbNodes)
	var sbDoc struct {
		Outbounds []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(sbOut), &sbDoc); err != nil {
		t.Fatalf("sing-box json unmarshal: %v\n%s", err, sbOut)
	}
	seenSB := map[string]bool{}
	for _, ob := range sbDoc.Outbounds {
		lower := strings.ToLower(ob.Tag)
		if seenSB[lower] {
			t.Fatalf("duplicate sing-box outbound tag %q:\n%s", ob.Tag, sbOut)
		}
		seenSB[lower] = true
	}

	// 3. Surge: 节点名为 Proxy / Auto / DIRECT
	surgeNodes := []Node{baseNode("Proxy"), baseNode("Auto"), baseNode("DIRECT")}
	surgeOut := renderSurge(surgeNodes)
	inProxySection := false
	for _, line := range strings.Split(surgeOut, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "[Proxy]" {
			inProxySection = true
			continue
		}
		if strings.HasPrefix(trim, "[") {
			inProxySection = false
			continue
		}
		if inProxySection && trim != "" {
			eq := strings.Index(trim, "=")
			if eq <= 0 {
				t.Fatalf("invalid Surge proxy line: %q", line)
			}
			name := strings.ToLower(strings.TrimSpace(trim[:eq]))
			if name == "proxy" || name == "auto" || name == "direct" {
				t.Fatalf("Surge proxy collided with reserved name %q:\n%s", name, surgeOut)
			}
		}
	}
}

// TestSurgeSanitizeCommentPrefix 验证 S-03：
// Surge 节点名以 # / ; / [ 开头时会被清理，避免 [Proxy] 行被当成 INI 注释或节头导致配置失效。
func TestSurgeSanitizeCommentPrefix(t *testing.T) {
	nodes := []Node{
		{Name: "#1 香港", Protocol: wire.ProtoTrojan, Combo: ComboTrojanTCPTLS, Server: "198.51.100.1", Port: 443, Password: "p", Security: "tls", SNI: "a.example"},
		{Name: ";备用节点", Protocol: wire.ProtoTrojan, Combo: ComboTrojanTCPTLS, Server: "198.51.100.2", Port: 443, Password: "p", Security: "tls", SNI: "b.example"},
		{Name: "[VIP] 日本", Protocol: wire.ProtoTrojan, Combo: ComboTrojanTCPTLS, Server: "198.51.100.3", Port: 443, Password: "p", Security: "tls", SNI: "c.example"},
		{Name: "###", Protocol: wire.ProtoTrojan, Combo: ComboTrojanTCPTLS, Server: "198.51.100.4", Port: 443, Password: "p", Security: "tls", SNI: "d.example"},
	}
	out := renderSurge(nodes)
	inProxy := false
	proxyCount := 0
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "[Proxy]" {
			inProxy = true
			continue
		}
		if trim == "[Proxy Group]" {
			inProxy = false
			continue
		}
		if inProxy && trim != "" {
			if strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") || strings.HasPrefix(trim, "[") {
				t.Fatalf("Surge [Proxy] line starts with INI special char: %q\nfull output:\n%s", trim, out)
			}
			proxyCount++
		}
	}
	if proxyCount != len(nodes) {
		t.Fatalf("expected %d proxy lines in Surge output, got %d:\n%s", len(nodes), proxyCount, out)
	}
}
