package subscription

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestShadowTLSSubscriptions(t *testing.T) {
	ssKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	srvKey := base64.StdEncoding.EncodeToString(make([]byte, 16))
	u := store.User{
		ID:            1,
		Name:          "alice",
		Enabled:       true,
		SSKey:         ssKey,
		SnellPSK:      "snell-psk-1234567890",
		ShadowTLSPass: "stls-user-pass-xyz",
	}
	node := store.Node{
		ID:      1,
		Name:    "JP",
		Address: "jp.example.com",
		Enabled: true,
	}

	stls := &wire.ShadowTLSSettings{
		Enabled:    true,
		Version:    3,
		Handshake:  "www.apple.com:443",
		StrictMode: true,
	}
	ss2022Settings, _ := json.Marshal(wire.SS2022Settings{
		Method:    "2022-blake3-aes-128-gcm",
		ServerKey: srvKey,
		UDP:       true,
		ShadowTLS: stls,
	})
	ssSettings, _ := json.Marshal(wire.ShadowsocksSettings{
		Method:    "aes-256-gcm",
		UDP:       true,
		ShadowTLS: stls,
	})
	snellSettings, _ := json.Marshal(wire.SnellSettings{
		Version:        5,
		Obfs:           "off",
		PortRangeStart: 30000,
		PortRangeEnd:   30100,
		ShadowTLS:      stls,
	})

	in := ExpandInput{
		User:  u,
		Nodes: map[int64]store.Node{node.ID: node},
		Inbounds: []store.Inbound{
			{ID: 10, NodeID: 1, Tag: "ss2022-stls", Name: "SS2022 STLS", Protocol: wire.ProtoSS2022, Port: 8443, SettingsJSON: string(ss2022Settings), AllUsers: true, Enabled: true},
			{ID: 11, NodeID: 1, Tag: "ss-stls", Name: "SS STLS", Protocol: wire.ProtoShadowsocks, Port: 8444, SettingsJSON: string(ssSettings), AllUsers: true, Enabled: true},
			{ID: 12, NodeID: 1, Tag: "snell-stls", Name: "Snell STLS", Protocol: wire.ProtoSnell, Port: 0, SettingsJSON: string(snellSettings), AllUsers: true, Enabled: true},
		},
		UserPorts: map[int64]int{12: 30001},
	}
	nodes := ExpandNodes(in)

	// 1. Surge
	surgeRes := Render(TargetSurge, nodes)
	for _, want := range []string{
		"shadow-tls-password=stls-user-pass-xyz",
		"shadow-tls-sni=www.apple.com",
		"shadow-tls-version=3",
	} {
		if !strings.Contains(surgeRes.Content, want) {
			t.Fatalf("surge output missing %q:\n%s", want, surgeRes.Content)
		}
	}
	for _, pn := range surgeRes.Nodes {
		if !pn.Included {
			t.Fatalf("surge should include %s, got excluded: %s", pn.Name, pn.Reason)
		}
	}

	// 2. Mihomo
	mihomoRes := Render(TargetMihomo, nodes)
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(mihomoRes.Content), &clashDoc); err != nil {
		t.Fatalf("unmarshal mihomo yaml: %v", err)
	}
	if len(clashDoc.Proxies) != 3 {
		t.Fatalf("mihomo proxies = %d, want 3", len(clashDoc.Proxies))
	}
	for _, p := range clashDoc.Proxies {
		switch p["type"] {
		case "ss":
			if p["plugin"] != "shadow-tls" {
				t.Fatalf("ss proxy missing plugin=shadow-tls: %#v", p)
			}
			opts, _ := p["plugin-opts"].(map[string]any)
			if opts["host"] != "www.apple.com" || opts["password"] != "stls-user-pass-xyz" || opts["version"] != 3 {
				t.Fatalf("unexpected ss plugin-opts: %#v", opts)
			}
		case "snell":
			opts, _ := p["obfs-opts"].(map[string]any)
			if opts["mode"] != "shadow-tls" || opts["host"] != "www.apple.com" || opts["password"] != "stls-user-pass-xyz" || opts["version"] != 3 {
				t.Fatalf("unexpected snell obfs-opts: %#v", opts)
			}
		}
	}

	// 3. sing-box
	sbRes := Render(TargetSingBox, nodes)
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(sbRes.Content), &sbDoc); err != nil {
		t.Fatalf("unmarshal singbox json: %v", err)
	}
	stlsCount := 0
	detourCount := 0
	for _, ob := range sbDoc.Outbounds {
		if ob["type"] == "shadowtls" {
			stlsCount++
			if ob["password"] != "stls-user-pass-xyz" {
				t.Fatalf("unexpected shadowtls password: %#v", ob)
			}
		}
		if d, ok := ob["detour"].(string); ok && strings.HasSuffix(d, "-shadowtls") {
			detourCount++
			if _, hasServer := ob["server"]; hasServer {
				t.Fatalf("detoured outbound should omit server: %#v", ob)
			}
		}
		if ob["type"] == "selector" || ob["type"] == "urltest" {
			members, _ := ob["outbounds"].([]any)
			for _, m := range members {
				if s, _ := m.(string); strings.HasSuffix(s, "-shadowtls") {
					t.Fatalf("shadowtls detour tag %q must not appear in %s", s, ob["type"])
				}
			}
		}
	}
	if stlsCount != 3 || detourCount != 3 {
		t.Fatalf("sing-box stlsCount=%d detourCount=%d, want 3/3\n%s", stlsCount, detourCount, sbRes.Content)
	}

	// 4. Unsupported formats (URI / Stash) skip and explain in diagnostics
	uriRes := Render(TargetURI, nodes)
	if len(uriRes.Nodes) != 3 {
		t.Fatalf("uri diagnostic nodes = %d, want 3", len(uriRes.Nodes))
	}
	for _, pn := range uriRes.Nodes {
		if pn.Included {
			t.Fatalf("uri should exclude ShadowTLS node %s", pn.Name)
		}
		if pn.Reason == "" {
			t.Fatalf("uri excluded node %s should have diagnostic reason", pn.Name)
		}
	}
}
