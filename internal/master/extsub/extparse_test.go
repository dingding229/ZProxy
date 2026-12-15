package extsub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"zproxy/internal/master/subscription"
	"zproxy/internal/wire"
)

func TestExtParse_UserExampleAndRegressionCases(t *testing.T) {
	// 1. 用户反馈示例行（含 emoji、->、|、等号两侧空格、version=5，UDP 默认应为 true）
	sample := `🇲🇴 Demo GZ -> Demo MO | Snell = snell, 203.0.113.9, 50004, psk = 0123456789abcdef0123456789abcdef, version = 5`
	res := ParseContentDetailed([]byte(sample))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 1 || len(res.Bundle.Skipped) != 0 {
		t.Fatalf("sample line failed: status=%s err=%q nodes=%d skipped=%+v", res.Status, res.Error, len(res.Bundle.Nodes), res.Bundle.Skipped)
	}
	sn := res.Bundle.Nodes[0]
	if sn.Name != "🇲🇴 Demo GZ -> Demo MO | Snell" || sn.Protocol != wire.ProtoSnell || sn.Server != "203.0.113.9" || sn.Port != 50004 ||
		sn.SnellPSK != "0123456789abcdef0123456789abcdef" || sn.SnellVersion != 5 || !sn.UDP {
		t.Fatalf("unexpected snell node: %+v", sn)
	}

	// 2. 第一行是 AnyTLS + 第二行 Snell（原 looksLikeSurgeProxy 缺 anytls 导致整段失败）
	anytlsFirst := strings.Join([]string{
		`A = anytls, 203.0.113.10, 443, password=demo-anytls-pass, sni=any.example.com`,
		sample,
	}, "\n")
	res = ParseContentDetailed([]byte(anytlsFirst))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 2 || len(res.Bundle.Skipped) != 0 {
		t.Fatalf("anytls first failed: status=%s err=%q nodes=%d skipped=%+v", res.Status, res.Error, len(res.Bundle.Nodes), res.Bundle.Skipped)
	}
	if res.Bundle.Nodes[0].Protocol != wire.ProtoAnyTLS || res.Bundle.Nodes[0].SNI != "any.example.com" || res.Bundle.Nodes[0].UDP {
		t.Fatalf("unexpected anytls node: %+v", res.Bundle.Nodes[0])
	}

	// 3. 首行是 // 注释 + # 注释 + ; 注释 + 空行
	withComments := strings.Join([]string{
		`// leading slash comment`,
		`# hash comment`,
		`; semicolon comment`,
		``,
		sample,
	}, "\n")
	res = ParseContentDetailed([]byte(withComments))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 1 || len(res.Bundle.Skipped) != 0 {
		t.Fatalf("with comments failed: status=%s err=%q nodes=%d skipped=%+v", res.Status, res.Error, len(res.Bundle.Nodes), res.Bundle.Skipped)
	}

	// 4. 混合内容：URI + Surge/Loon 各种协议 + 不支持协议 + 无法识别行 + 注释
	mixed := strings.Join([]string{
		`// 混合订阅示例`,
		`trojan://demo-tr-pass@203.0.113.11:443?sni=tr.example.com#Demo-Trojan`,
		sample,
		`Demo-HY2 = hy2, 203.0.113.12, 8443, password=demo-hy2-pass, sni=hy2.example.com, obfs=salamander, obfs-password=obfs-pw`,
		`Demo-VLESS = vless, 203.0.113.13, 443, "11111111-1111-1111-1111-111111111111", transport=tcp, over-tls=true, sni=vl.example.com, flow=xtls-rprx-vision`,
		`Demo-S5TLS = socks5-tls, 203.0.113.14, 1080, username=u1, password=p1, sni=s5.example.com, skip-cert-verify=true`,
		`Demo-TUIC = tuic, 203.0.113.15, 443, token=secret-tuic-token`,
		`Demo-WG = wireguard, 203.0.113.16, 51820`,
		`Demo-SSH = ssh, 203.0.113.17, 22, username=root, password=secret-ssh-pass`,
		`this is garbage line with secret-garbage-pass`,
	}, "\n")
	res = ParseContentDetailed([]byte(mixed))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 5 || len(res.Bundle.Skipped) != 4 {
		t.Fatalf("mixed failed: status=%s err=%q nodes=%d skipped=%+v", res.Status, res.Error, len(res.Bundle.Nodes), res.Bundle.Skipped)
	}
	// 确认跳过项带行号和中文原因，且绝不回显密码或整行内容
	for _, sk := range res.Bundle.Skipped {
		if sk.Line <= 0 || !strings.Contains(sk.Reason, fmt.Sprintf("第 %d 行", sk.Line)) {
			t.Fatalf("skipped missing line number: %+v", sk)
		}
		for _, secret := range []string{"secret-tuic-token", "secret-ssh-pass", "secret-garbage-pass"} {
			if strings.Contains(sk.Reason, secret) || strings.Contains(sk.Name, secret) {
				t.Fatalf("skipped leaked secret %q: %+v", secret, sk)
			}
		}
	}
	if res.Bundle.Nodes[4].Protocol != wire.ProtoSocks5 || res.Bundle.Nodes[4].Security != "tls" || res.Bundle.Nodes[4].SNI != "s5.example.com" {
		t.Fatalf("unexpected socks5-tls node: %+v", res.Bundle.Nodes[4])
	}
}

func TestExtParse_ToleranceAndPasswordPreservation(t *testing.T) {
	// 全角逗号/等号、引号、行尾逗号、NBSP、零宽字符、CRLF、名称含 '='、省略名称、密码含全角字符不得被改动
	raw := strings.Join([]string{
		"\ufeff\u200b\"A=B -> C | 节点\" ＝ snell， 203.0.113.20， 50004， psk ＝ \"pw，＝keep\"， version ＝ 5，",
		"= snell, 203.0.113.21, 50005, psk=demo-psk-2, version=4",
		"snell,\u00a0203.0.113.22,\u00a050006,\u00a0psk=demo-psk-3",
	}, "\r\n")

	res := ParseContentDetailed([]byte(raw))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 3 || len(res.Bundle.Skipped) != 0 {
		t.Fatalf("tolerance failed: status=%s err=%q nodes=%d skipped=%+v", res.Status, res.Error, len(res.Bundle.Nodes), res.Bundle.Skipped)
	}
	n0 := res.Bundle.Nodes[0]
	if n0.Name != "A=B -> C | 节点" {
		t.Fatalf("name with '=' mismatch: %q", n0.Name)
	}
	if n0.SnellPSK != "pw，＝keep" {
		t.Fatalf("password must not be altered by fullwidth normalization, got %q", n0.SnellPSK)
	}
	if res.Bundle.Nodes[1].Name != "Snell 203.0.113.21:50005" {
		t.Fatalf("missing name (= snell) default mismatch: %q", res.Bundle.Nodes[1].Name)
	}
	if res.Bundle.Nodes[2].Name != "Snell 203.0.113.22:50006" || res.Bundle.Nodes[2].SnellVersion != 4 {
		t.Fatalf("missing name (bare snell) default mismatch: %+v", res.Bundle.Nodes[2])
	}
}

func TestExtParse_SnellFieldsVersionsAndRenderCompleteness(t *testing.T) {
	input := strings.Join([]string{
		`Snell-V6 = snell, 203.0.113.30, 50006, psk=psk-v6, version=6, mode=unshaped, reuse=false, udp-relay=false`,
		`Snell-V4-Obfs = snell, 203.0.113.31, 50004, psk=psk-v4, version=4, obfs=http, obfs-host=cdn.example.com, reuse=true`,
		`Snell-V5-STLS = snell, 203.0.113.32, 50005, psk=psk-v5, version=5, shadow-tls-password=stls-pw, shadow-tls-sni=tls.example.com, shadow-tls-version=3`,
		`Snell-V3-Old = snell, 203.0.113.33, 50003, psk=psk-v3, version=3`,
		`Snell-V1-Old = snell, 203.0.113.34, 50001, psk=psk-v1, version=1`,
	}, "\n")

	res := ParseContentDetailed([]byte(input))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 3 || len(res.Bundle.Skipped) != 2 {
		t.Fatalf("snell fields failed: status=%s nodes=%d skipped=%+v", res.Status, len(res.Bundle.Nodes), res.Bundle.Skipped)
	}

	v6 := res.Bundle.Nodes[0]
	if v6.SnellVersion != 6 || v6.SnellMode != "unshaped" || v6.SnellReuse == nil || *v6.SnellReuse != false || v6.UDP != false {
		t.Fatalf("unexpected snell v6: %+v", v6)
	}
	v4 := res.Bundle.Nodes[1]
	if v4.SnellVersion != 4 || v4.SnellObfs != "http" || v4.SnellObfsHost != "cdn.example.com" || v4.SnellReuse == nil || *v4.SnellReuse != true || !v4.UDP {
		t.Fatalf("unexpected snell v4: %+v", v4)
	}
	v5 := res.Bundle.Nodes[2]
	if v5.SnellVersion != 5 || !v5.UDP || v5.ShadowTLS == nil || v5.ShadowTLS.Password != "stls-pw" || v5.ShadowTLS.SNI != "tls.example.com" || v5.ShadowTLS.Version != 3 {
		t.Fatalf("unexpected snell v5 shadow-tls: %+v", v5)
	}
	if !strings.Contains(res.Bundle.Skipped[0].Reason, "第 4 行") || !strings.Contains(res.Bundle.Skipped[0].Reason, "不支持的 Snell 版本") {
		t.Fatalf("expected v3 skip reason, got %+v", res.Bundle.Skipped[0])
	}

	// 验证 Clash / sing-box / Surge 渲染输出字段完整
	clashRes := subscription.Render(subscription.TargetClash, res.Bundle.Nodes)
	var clashDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(clashRes.Content), &clashDoc); err != nil {
		t.Fatalf("unmarshal clash: %v", err)
	}
	if len(clashDoc.Proxies) != 3 {
		t.Fatalf("expected 3 clash proxies, got %d", len(clashDoc.Proxies))
	}
	if clashDoc.Proxies[0]["mode"] != "unshaped" || clashDoc.Proxies[0]["reuse"] != false || clashDoc.Proxies[0]["udp"] != false {
		t.Fatalf("clash snell v6 mismatch: %+v", clashDoc.Proxies[0])
	}
	obfsOpts, _ := clashDoc.Proxies[1]["obfs-opts"].(map[string]any)
	if obfsOpts["mode"] != "http" || obfsOpts["host"] != "cdn.example.com" || clashDoc.Proxies[1]["udp"] != true {
		t.Fatalf("clash snell v4 obfs-opts mismatch: %+v", clashDoc.Proxies[1])
	}
	stlsOpts, _ := clashDoc.Proxies[2]["obfs-opts"].(map[string]any)
	if stlsOpts["mode"] != "shadow-tls" || stlsOpts["host"] != "tls.example.com" || stlsOpts["password"] != "stls-pw" {
		t.Fatalf("clash snell v5 shadow-tls mismatch: %+v", clashDoc.Proxies[2])
	}

	sbRes := subscription.Render(subscription.TargetSingBox, res.Bundle.Nodes)
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(sbRes.Content), &sbDoc); err != nil {
		t.Fatalf("unmarshal singbox: %v", err)
	}
	sbText := sbRes.Content
	if !strings.Contains(sbText, `"mode": "unshaped"`) && !strings.Contains(sbText, `"mode":"unshaped"`) {
		t.Fatalf("singbox missing snell v6 mode=unshaped: %s", sbText)
	}
	if !strings.Contains(sbText, `"reuse": false`) && !strings.Contains(sbText, `"reuse":false`) {
		t.Fatalf("singbox missing snell v6 reuse=false: %s", sbText)
	}

	surgeRes := subscription.Render(subscription.TargetSurge, res.Bundle.Nodes)
	surgeText := surgeRes.Content
	for _, want := range []string{
		"mode=unshaped, reuse=false, udp-relay=false",
		"obfs=http, obfs-host=cdn.example.com, reuse=true",
		"shadow-tls-password=stls-pw, shadow-tls-sni=tls.example.com, shadow-tls-version=3",
	} {
		if !strings.Contains(surgeText, want) {
			t.Fatalf("surge output missing %q:\n%s", want, surgeText)
		}
	}
}

func TestExtParse_Base64SurgeAndFullProxySectionAndAllFailedReason(t *testing.T) {
	// 1. Base64 内嵌 Surge 行
	plainSurge := "B64-Snell = snell, 203.0.113.40, 50004, psk=b64-psk, version=5\nB64-AnyTLS = anytls, 203.0.113.41, 443, password=b64-at, sni=at.example.com"
	b64 := base64.StdEncoding.EncodeToString([]byte(plainSurge))
	res := ParseContentDetailed([]byte(b64))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 2 {
		t.Fatalf("base64 surge failed: status=%s err=%q nodes=%d", res.Status, res.Error, len(res.Bundle.Nodes))
	}

	// 2. 完整 Surge 配置含 [Proxy] 段：只取 [Proxy] 段，忽略 [General] / [Proxy Group] / [Rule]
	fullSurge := strings.Join([]string{
		`[General]`,
		`loglevel = notify`,
		`[Proxy]`,
		`// comment in proxy section`,
		`DIRECT = direct`,
		`Sec-Snell = snell, 203.0.113.42, 50004, psk=sec-psk, version=5`,
		`[Proxy Group]`,
		`Proxy = select, Sec-Snell, DIRECT`,
		`[Rule]`,
		`FINAL,Proxy`,
	}, "\n")
	res = ParseContentDetailed([]byte(fullSurge))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 1 || len(res.Bundle.Skipped) != 0 {
		t.Fatalf("full [Proxy] config failed: status=%s err=%q nodes=%d skipped=%+v", res.Status, res.Error, len(res.Bundle.Nodes), res.Bundle.Skipped)
	}

	// 3. 全部失败时给出第一条具体原因，而不是笼统的「无法识别」
	allBad := "Bad-Snell = snell, 203.0.113.43, 50004, version=5\nBad-TR = trojan, 203.0.113.44, 443"
	res = ParseContentDetailed([]byte(allBad))
	if res.Status != ParseMalformed || !strings.Contains(res.Error, "第 1 行") || !strings.Contains(res.Error, "psk") {
		t.Fatalf("expected specific first-line error, got status=%s err=%q", res.Status, res.Error)
	}
}

func TestExtParse_2MiBPerformance(t *testing.T) {
	line := "Demo-Snell = snell, 203.0.113.9, 50004, psk=0123456789abcdef0123456789abcdef, version=5\n"
	var sb strings.Builder
	sb.Grow(2*1024*1024 + 256)
	for sb.Len() < 2*1024*1024 {
		sb.WriteString(line)
	}
	raw := []byte(sb.String())

	start := time.Now()
	res := ParseContentDetailed(raw)
	elapsed := time.Since(start)
	if res.Status != ParseOK || len(res.Bundle.Nodes) != MaxRawParsedNodes {
		t.Fatalf("2 MiB parse unexpected: status=%s nodes=%d", res.Status, len(res.Bundle.Nodes))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("2 MiB parse too slow: %v", elapsed)
	}
	t.Logf("2 MiB mixed/surge parse: %v (nodes=%d)", elapsed, len(res.Bundle.Nodes))
}

func TestExtParse_IPv6BracketsAndClashSingBoxSnellUDPDefaults(t *testing.T) {
	// 1. [IPv6] 方括号去除（Surge、Clash YAML、sing-box JSON）
	surgeV6 := "V6-Snell = snell, [2001:db8::1], 50004, psk=v6-psk, version=5\nV6-Trojan = trojan, [2001:db8::1], 443, password=v6-tr"
	res := ParseContentDetailed([]byte(surgeV6))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 2 {
		t.Fatalf("surge ipv6 failed: status=%s nodes=%d skipped=%+v", res.Status, len(res.Bundle.Nodes), res.Bundle.Skipped)
	}
	if res.Bundle.Nodes[0].Server != "2001:db8::1" || res.Bundle.Nodes[1].Server != "2001:db8::1" {
		t.Fatalf("expected stripped IPv6 server 2001:db8::1, got %q and %q", res.Bundle.Nodes[0].Server, res.Bundle.Nodes[1].Server)
	}

	// 2. Clash YAML Snell: 未写 udp 默认 true，显式 udp: false 关闭且 SnellUDPOff=true，[IPv6] 去掉方括号
	clashYAML := `
proxies:
  - name: Clash-Snell-Default
    type: snell
    server: "[2001:db8::1]"
    port: 50004
    psk: psk-default
    version: 5
  - name: Clash-Snell-UDPOff
    type: snell
    server: 203.0.113.50
    port: 50005
    psk: psk-off
    version: 5
    udp: false
`
	res = ParseContentDetailed([]byte(clashYAML))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 2 {
		t.Fatalf("clash snell failed: status=%s nodes=%d", res.Status, len(res.Bundle.Nodes))
	}
	if res.Bundle.Nodes[0].Server != "2001:db8::1" || !res.Bundle.Nodes[0].UDP || res.Bundle.Nodes[0].SnellUDPOff {
		t.Fatalf("clash snell default mismatch: %+v", res.Bundle.Nodes[0])
	}
	if res.Bundle.Nodes[1].UDP || !res.Bundle.Nodes[1].SnellUDPOff {
		t.Fatalf("clash snell udp:false mismatch: %+v", res.Bundle.Nodes[1])
	}

	// 3. sing-box JSON Snell: 未写 udp 默认 true，显式 udp:false / network:"tcp" 关闭且 SnellUDPOff=true
	sbJSON := `{
  "outbounds": [
    {"type": "snell", "tag": "SB-Snell-Default", "server": "[2001:db8::1]", "server_port": 50004, "psk": "sb-psk-1", "version": 4},
    {"type": "snell", "tag": "SB-Snell-TCPOnly", "server": "203.0.113.51", "server_port": 50005, "psk": "sb-psk-2", "version": 4, "network": "tcp"},
    {"type": "snell", "tag": "SB-Snell-UDPOff", "server": "203.0.113.52", "server_port": 50006, "psk": "sb-psk-3", "version": 4, "udp": false}
  ]
}`
	res = ParseContentDetailed([]byte(sbJSON))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 3 {
		t.Fatalf("singbox snell failed: status=%s nodes=%d", res.Status, len(res.Bundle.Nodes))
	}
	if res.Bundle.Nodes[0].Server != "2001:db8::1" || !res.Bundle.Nodes[0].UDP || res.Bundle.Nodes[0].SnellUDPOff {
		t.Fatalf("singbox snell default mismatch: %+v", res.Bundle.Nodes[0])
	}
	if res.Bundle.Nodes[1].UDP || !res.Bundle.Nodes[1].SnellUDPOff {
		t.Fatalf("singbox snell network=tcp mismatch: %+v", res.Bundle.Nodes[1])
	}
	if res.Bundle.Nodes[2].UDP || !res.Bundle.Nodes[2].SnellUDPOff {
		t.Fatalf("singbox snell udp=false mismatch: %+v", res.Bundle.Nodes[2])
	}

	// 4. NodeFingerprint 对非 Snell 协议不受 SnellUDPOff 影响
	trA := subscription.Node{Protocol: wire.ProtoTrojan, Combo: subscription.ComboTrojanTCPTLS, Server: "203.0.113.60", Port: 443, Password: "pw", UDP: false}
	trB := trA
	trB.SnellUDPOff = true
	if NodeFingerprint(trA) != NodeFingerprint(trB) {
		t.Fatalf("NodeFingerprint changed for non-Snell protocol when SnellUDPOff toggled")
	}
}

func FuzzParseContentDetailed(f *testing.F) {
	f.Add([]byte(`🇲🇴 Demo GZ -> Demo MO | Snell = snell, 203.0.113.9, 50004, psk = 0123456789abcdef0123456789abcdef, version = 5`))
	f.Add([]byte("A=B ＝ snell，203.0.113.9，50004，psk＝\"abc＝def\"，version＝6，mode＝unshaped"))
	f.Add([]byte("// comment\ntrojan://pw@203.0.113.10:443#T\n= snell, 203.0.113.9, 50004, psk=abc"))
	f.Add([]byte("[Proxy]\nDIRECT = direct\nX = anytls, 203.0.113.10, 443, password=pw"))
	f.Add([]byte(`{"outbounds":[]}`))
	f.Add([]byte("proxies:\n  - name: a\n    type: ss\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			data = data[:64*1024]
		}
		_ = ParseContentDetailed(data)
	})
}
