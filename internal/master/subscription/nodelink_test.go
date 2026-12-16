package subscription

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"zproxy/internal/wire"
)

func buildNodeLinkTestNodes() []Node {
	return []Node{
		{
			Name:         "Demo HK | Snell",
			Entry:        EntryDirect,
			Protocol:     wire.ProtoSnell,
			Combo:        ComboSnellV5,
			Server:       "203.0.113.10",
			Port:         50004,
			UDP:          true,
			SnellVersion: 5,
			SnellObfs:    "off",
			SnellPSK:     "example-snell-psk-01",
		},
		{
			// 同名节点，测试按索引对应与去重名称逐字节一致
			Name:         "Demo HK | Snell",
			Entry:        EntryRelay,
			RelayNode:    "Demo Relay",
			Protocol:     wire.ProtoSnell,
			Combo:        ComboSnellV5,
			Server:       "203.0.113.11",
			Port:         50005,
			UDP:          true,
			SnellVersion: 5,
			SnellObfs:    "off",
			SnellPSK:     "example-snell-psk-02",
		},
		{
			Name:      "Demo JP | SS2022 AES",
			Entry:     EntryDirect,
			Protocol:  wire.ProtoSS2022,
			Combo:     ComboSS2022AES,
			Server:    "203.0.113.12",
			Port:      18388,
			UDP:       true,
			Method:    "2022-blake3-aes-128-gcm",
			Password:  "c2VydmVyLWtleS0xMjM0NTY=:dXNlci1rZXktMTIzNDU2Nzg=",
			ServerKey: "c2VydmVyLWtleS0xMjM0NTY=",
			UserKey:   "dXNlci1rZXktMTIzNDU2Nzg=",
		},
		{
			// Loon / QX 不支持 ss2022 chacha20，用于验证中间跳过节点不错位
			Name:     "Demo JP | SS2022 ChaCha20",
			Entry:    EntryDirect,
			Protocol: wire.ProtoSS2022,
			Combo:    ComboSS2022ChaCha20,
			Server:   "203.0.113.13",
			Port:     18389,
			UDP:      true,
			Method:   "2022-blake3-chacha20-poly1305",
			Password: "dXNlci1jaGFjaGEyMC1rZXktMTIzNDU2Nzg5MDEyMzQ1",
			UserKey:  "dXNlci1jaGFjaGEyMC1rZXktMTIzNDU2Nzg5MDEyMzQ1",
		},
		{
			Name:        "Demo SG | VLESS Reality",
			Entry:       EntryDirect,
			Protocol:    wire.ProtoVLESS,
			Combo:       ComboVLESSTCPRealityVis,
			Server:      "203.0.113.14",
			Port:        443,
			UDP:         true,
			UUID:        "11111111-1111-1111-1111-111111111111",
			Transport:   "tcp",
			Security:    "reality",
			Flow:        "xtls-rprx-vision",
			SNI:         "www.example.com",
			Fingerprint: "chrome",
			PublicKey:   "example-reality-public-key",
			ShortID:     "abcd1234",
			SpiderX:     "/",
		},
		{
			Name:     "Demo US | Hysteria2",
			Entry:    EntryDirect,
			Protocol: wire.ProtoHysteria2,
			Combo:    ComboHysteria2,
			Server:   "203.0.113.15",
			Port:     8443,
			UDP:      true,
			Password: "example-hy2-password",
			Security: "tls",
			SNI:      "hy2.example.com",
		},
		{
			Name:     "Demo EU | Socks5",
			Entry:    EntryDirect,
			Protocol: wire.ProtoSocks5,
			Combo:    ComboSocks5,
			Server:   "203.0.113.16",
			Port:     1080,
			UDP:      true,
			Username: "demo-user",
			Password: "demo-socks-password",
		},
		{
			// 再次构造同名 Trojan 节点
			Name:      "Demo HK | Trojan",
			Entry:     EntryDirect,
			Protocol:  wire.ProtoTrojan,
			Combo:     ComboTrojanTCPTLS,
			Server:    "203.0.113.17",
			Port:      443,
			UDP:       true,
			Password:  "example-trojan-pass-1",
			Transport: "tcp",
			Security:  "tls",
			SNI:       "tr1.example.com",
		},
		{
			Name:      "Demo HK | Trojan",
			Entry:     EntryRelay,
			RelayNode: "Demo Relay",
			Protocol:  wire.ProtoTrojan,
			Combo:     ComboTrojanTCPTLS,
			Server:    "203.0.113.18",
			Port:      8443,
			UDP:       true,
			Password:  "example-trojan-pass-2",
			Transport: "tcp",
			Security:  "tls",
			SNI:       "tr2.example.com",
		},
		{
			// InfoOnly 节点绝不返回 link
			Name:     "剩余流量: 100 GB",
			Entry:    EntryInfo,
			InfoOnly: true,
			Protocol: ProtoInfo,
		},
	}
}

func extractSurgeOrLoonProxyLines(content string) []string {
	var out []string
	inProxy := false
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inProxy = strings.EqualFold(line, "[Proxy]")
			continue
		}
		if inProxy {
			out = append(out, raw)
		}
	}
	return out
}

func TestPreviewNodeLinks_ExactMatchAndNoMisalignment(t *testing.T) {
	nodes := buildNodeLinkTestNodes()
	infoIdx := len(nodes) - 1

	// 1. 行格式类 target：全部非空 link 依次逐字节等于整份输出解析出的非信息节点行
	lineTargets := []Target{TargetURI, TargetV2Ray, TargetShadowrocket, TargetSurge, TargetLoon, TargetQX}
	for _, target := range lineTargets {
		t.Run(string(target), func(t *testing.T) {
			res := Render(target, nodes)
			if len(res.Nodes) != len(nodes) {
				t.Fatalf("preview node count mismatch: got %d, want %d", len(res.Nodes), len(nodes))
			}
			// InfoOnly 节点永远不返回 link
			if res.Nodes[infoIdx].Link != "" {
				t.Fatalf("InfoOnly node must not have link, got %q", res.Nodes[infoIdx].Link)
			}

			var gotLinks []string
			for i, pn := range res.Nodes {
				if strings.HasSuffix(pn.Link, "\n") || strings.HasSuffix(pn.Link, "\r") {
					t.Fatalf("node[%d] link has trailing newline: %q", i, pn.Link)
				}
				if !pn.Included {
					if pn.Link != "" {
						t.Fatalf("unsupported node[%d] (%s) must have empty link, got %q", i, pn.Name, pn.Link)
					}
					continue
				}
				if nodes[i].InfoOnly {
					continue
				}
				if pn.Link == "" {
					t.Fatalf("supported node[%d] (%s) missing link", i, pn.Name)
				}
				// 校验下标没有错位：link 里必须包含该节点自身的 server
				if !strings.Contains(pn.Link, nodes[i].Server) && !strings.HasPrefix(pn.Link, "vmess://") {
					t.Fatalf("node[%d] (%s) link misaligned: want server %s in %q", i, pn.Name, nodes[i].Server, pn.Link)
				}
				gotLinks = append(gotLinks, pn.Link)
			}

			var fullLines []string
			switch target {
			case TargetURI, TargetV2Ray, TargetShadowrocket:
				decoded, err := base64.StdEncoding.DecodeString(res.Content)
				if err != nil {
					t.Fatalf("decode base64 for %s: %v", target, err)
				}
				for _, line := range strings.Split(string(decoded), "\n") {
					if line != "" && !strings.Contains(line, infoNodeServer) {
						fullLines = append(fullLines, line)
					}
				}
			case TargetSurge, TargetLoon:
				for _, line := range extractSurgeOrLoonProxyLines(res.Content) {
					if !strings.Contains(line, infoNodeServer) {
						fullLines = append(fullLines, line)
					}
				}
			case TargetQX:
				for _, line := range strings.Split(strings.TrimRight(res.Content, "\n"), "\n") {
					if line != "" && !strings.Contains(line, infoNodeServer) {
						fullLines = append(fullLines, line)
					}
				}
			}

			if len(gotLinks) != len(fullLines) {
				t.Fatalf("link count mismatch: got %d, full lines %d\ngot=%v\nfull=%v", len(gotLinks), len(fullLines), gotLinks, fullLines)
			}
			for i := range gotLinks {
				if gotLinks[i] != fullLines[i] {
					t.Fatalf("line[%d] byte mismatch:\ngot:  %q\nwant: %q", i, gotLinks[i], fullLines[i])
				}
			}
		})
	}

	// 2. Clash 系 target：link 可直接作为 YAML 解析，且字段与整份 proxies 一致
	for _, target := range []Target{TargetClash, TargetMihomo, TargetStash} {
		t.Run(string(target), func(t *testing.T) {
			res := Render(target, nodes)
			if res.Nodes[infoIdx].Link != "" {
				t.Fatalf("InfoOnly node must not have link in %s", target)
			}
			var fullDoc struct {
				Proxies []map[string]any `yaml:"proxies"`
			}
			if err := yaml.Unmarshal([]byte(res.Content), &fullDoc); err != nil {
				t.Fatalf("unmarshal full clash yaml: %v", err)
			}
			var realProxies []map[string]any
			for _, p := range fullDoc.Proxies {
				if p["server"] != infoNodeServer {
					realProxies = append(realProxies, p)
				}
			}
			var linkProxies []map[string]any
			for i, pn := range res.Nodes {
				if !pn.Included || nodes[i].InfoOnly {
					if pn.Link != "" {
						t.Fatalf("node[%d] must have empty link, got %q", i, pn.Link)
					}
					continue
				}
				if !strings.HasPrefix(pn.Link, "- {") || strings.ContainsAny(pn.Link, "\r\n") {
					t.Fatalf("clash link must be single-line flow YAML starting with '- {', got %q", pn.Link)
				}
				var parsed []map[string]any
				if err := yaml.Unmarshal([]byte(pn.Link), &parsed); err != nil || len(parsed) != 1 {
					t.Fatalf("unmarshal clash link %q: err=%v len=%d", pn.Link, err, len(parsed))
				}
				if parsed[0]["server"] != nodes[i].Server {
					t.Fatalf("clash node[%d] misaligned: got server %v, want %s", i, parsed[0]["server"], nodes[i].Server)
				}
				linkProxies = append(linkProxies, parsed[0])
			}
			if !reflect.DeepEqual(linkProxies, realProxies) {
				t.Fatalf("clash links do not match full proxies:\ngot:  %#v\nwant: %#v", linkProxies, realProxies)
			}
		})
	}

	// 3. sing-box 与 egern 不提供 link
	for _, target := range []Target{TargetSingBox, TargetEgern} {
		t.Run(string(target), func(t *testing.T) {
			res := Render(target, nodes)
			for i, pn := range res.Nodes {
				if pn.Link != "" {
					t.Fatalf("%s node[%d] must have empty link, got %q", target, i, pn.Link)
				}
			}
		})
	}
}
