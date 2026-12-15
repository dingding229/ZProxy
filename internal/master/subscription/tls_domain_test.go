package subscription

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestTLSServerNameDirectRelayAndAutoFallback(t *testing.T) {
	user := store.User{
		ID: 1, Name: "alice", Enabled: true, UUID: "11111111-1111-1111-1111-111111111111",
		SubEntries: store.SubEntriesBoth,
	}
	wildcardCert := store.Certificate{
		ID:      10,
		Name:    "example.net",
		Domains: []string{"*.example.net", "example.net"},
	}

	// 1) 显式填写 server_name（且落地地址与 server_name 相同，验证中转不会把 SNI/Host 抹掉）
	inbExplicit := store.Inbound{
		ID:       100,
		NodeID:   1,
		Tag:      "vless-ws-tls",
		Protocol: wire.ProtoVLESS,
		Port:     443,
		Enabled:  true,
		CertID:   wildcardCert.ID,
		SettingsJSON: `{
			"decryption":"none",
			"udp":true,
			"transport":{"type":"ws","path":"/ws"},
			"security":{"type":"tls","cert_id":10,"server_name":"hk.example.net"}
		}`,
	}
	// 2) 留空 server_name，且节点地址本身是被通配符证书覆盖的域名 jp.example.net -> SNI 优先取节点地址
	inbAutoNodeDomain := store.Inbound{
		ID:       101,
		NodeID:   2,
		Tag:      "trojan-auto",
		Protocol: wire.ProtoTrojan,
		Port:     443,
		Enabled:  true,
		CertID:   wildcardCert.ID,
		SettingsJSON: `{
			"udp":true,
			"transport":{"type":"tcp"},
			"security":{"type":"tls","cert_id":10}
		}`,
	}

	nodes := ExpandNodes(ExpandInput{
		User: user,
		Nodes: map[int64]store.Node{
			1: {ID: 1, Name: "HK", Address: "hk.example.net", Enabled: true, Sort: 1},
			2: {ID: 2, Name: "JP", Address: "jp.example.net", Enabled: true, Sort: 2},
			3: {ID: 3, Name: "RelaySH", Address: "198.51.100.20", Enabled: true, Sort: 3},
		},
		Inbounds: []store.Inbound{inbExplicit, inbAutoNodeDomain},
		Relays: map[int64][]store.RelayEntry{
			100: {
				{
					ForwardID:        500,
					RelayNodeID:      3,
					RelayNodeName:    "RelaySH",
					EntryNodeName:    "RelaySH",
					RelayNodeAddress: "198.51.100.20",
					ListenPort:       28443,
					EffectiveEnabled: true,
				},
			},
		},
		Certs: map[int64]store.Certificate{10: wildcardCert},
	})

	if len(nodes) != 3 {
		t.Fatalf("expected 3 expanded nodes (direct + relay for #100, direct for #101), got %d", len(nodes))
	}
	direct100, relay100, direct101 := nodes[0], nodes[1], nodes[2]

	// 直连：Server / SNI / WSHost 均为 hk.example.net
	if direct100.Entry != EntryDirect || direct100.Server != "hk.example.net" || direct100.SNI != "hk.example.net" || direct100.WSHost != "hk.example.net" {
		t.Fatalf("unexpected direct node: server=%q sni=%q wshost=%q", direct100.Server, direct100.SNI, direct100.WSHost)
	}
	// 中转：Server 为中转入口 IP，SNI 与 WSHost 保持 hk.example.net（未被 matchesLanding 抹掉）
	if relay100.Entry != EntryRelay || relay100.Server != "198.51.100.20" || relay100.SNI != "hk.example.net" || relay100.WSHost != "hk.example.net" {
		t.Fatalf("unexpected relay node: server=%q sni=%q wshost=%q", relay100.Server, relay100.SNI, relay100.WSHost)
	}
	// 留空自动逻辑：节点地址 jp.example.net 被 *.example.net 覆盖 -> SNI 优先使用 jp.example.net
	if direct101.SNI != "jp.example.net" {
		t.Fatalf("expected auto SNI to prefer node domain jp.example.net, got %q", direct101.SNI)
	}

	// 验证 Clash 输出
	clashRes := Render(TargetClash, []Node{direct100, relay100})
	var clashDoc struct {
		Proxies []struct {
			Server     string `yaml:"server"`
			Servername string `yaml:"servername"`
			WSOpts     struct {
				Headers map[string]string `yaml:"headers"`
			} `yaml:"ws-opts"`
		} `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(clashRes.Content), &clashDoc); err != nil {
		t.Fatalf("unmarshal clash: %v\n%s", err, clashRes.Content)
	}
	if len(clashDoc.Proxies) != 2 {
		t.Fatalf("expected 2 clash proxies, got %d", len(clashDoc.Proxies))
	}
	if clashDoc.Proxies[0].Server != "hk.example.net" || clashDoc.Proxies[0].Servername != "hk.example.net" || clashDoc.Proxies[0].WSOpts.Headers["Host"] != "hk.example.net" {
		t.Fatalf("unexpected clash direct proxy: %+v", clashDoc.Proxies[0])
	}
	if clashDoc.Proxies[1].Server != "198.51.100.20" || clashDoc.Proxies[1].Servername != "hk.example.net" || clashDoc.Proxies[1].WSOpts.Headers["Host"] != "hk.example.net" {
		t.Fatalf("unexpected clash relay proxy: %+v", clashDoc.Proxies[1])
	}

	// 验证 sing-box 输出
	sbRes := Render(TargetSingBox, []Node{direct100, relay100})
	var sbDoc struct {
		Outbounds []struct {
			Type   string `json:"type"`
			Server string `json:"server"`
			TLS    *struct {
				ServerName string `json:"server_name"`
			} `json:"tls"`
			Transport *struct {
				Headers map[string]string `json:"headers"`
			} `json:"transport"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(sbRes.Content), &sbDoc); err != nil {
		t.Fatalf("unmarshal sing-box: %v\n%s", err, sbRes.Content)
	}
	var vlessObs []struct {
		server, sni, host string
	}
	for _, ob := range sbDoc.Outbounds {
		if ob.Type == "vless" {
			var sni, host string
			if ob.TLS != nil {
				sni = ob.TLS.ServerName
			}
			if ob.Transport != nil {
				host = ob.Transport.Headers["Host"]
			}
			vlessObs = append(vlessObs, struct{ server, sni, host string }{ob.Server, sni, host})
		}
	}
	if len(vlessObs) != 2 ||
		vlessObs[0].server != "hk.example.net" || vlessObs[0].sni != "hk.example.net" || vlessObs[0].host != "hk.example.net" ||
		vlessObs[1].server != "198.51.100.20" || vlessObs[1].sni != "hk.example.net" || vlessObs[1].host != "hk.example.net" {
		t.Fatalf("unexpected sing-box vless outbounds: %+v", vlessObs)
	}

	// 验证通用 URI 输出
	uriRes := Render(TargetURI, []Node{direct100, relay100})
	rawURI, err := base64.StdEncoding.DecodeString(strings.TrimSpace(uriRes.Content))
	if err != nil {
		t.Fatalf("decode uri base64: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawURI)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 uri lines, got %d: %s", len(lines), string(rawURI))
	}
	u0, err := url.Parse(lines[0])
	if err != nil {
		t.Fatalf("parse uri[0]: %v", err)
	}
	u1, err := url.Parse(lines[1])
	if err != nil {
		t.Fatalf("parse uri[1]: %v", err)
	}
	if u0.Hostname() != "hk.example.net" || u0.Query().Get("sni") != "hk.example.net" || u0.Query().Get("host") != "hk.example.net" {
		t.Fatalf("unexpected direct uri: %s", lines[0])
	}
	if u1.Hostname() != "198.51.100.20" || u1.Query().Get("sni") != "hk.example.net" || u1.Query().Get("host") != "hk.example.net" {
		t.Fatalf("unexpected relay uri: %s", lines[1])
	}
}
