package extsub

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/safehttp"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
	"zproxy/internal/wire"
)

func TestParseContent_TableDriven(t *testing.T) {
	ssLegacyPayload := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:secpass@198.51.100.1:8388"))
	ssSIP002Cred := base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:p2"))
	vmessJSON := `{"v":"2","ps":"VM-WS","add":"198.51.100.2","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"cdn.example.com"}`
	vmessURI := "vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))

	plainURIs := strings.Join([]string{
		"ss://" + ssLegacyPayload + "#SS-Legacy",
		"ss://" + ssSIP002Cred + "@198.51.100.3:8389?plugin=obfs-local%3Bobfs%3Dhttp#SS-SIP002",
		vmessURI,
		"vless://22222222-2222-2222-2222-222222222222@198.51.100.4:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.example.com&fp=chrome&pbk=pubk123&sid=abcd#VL-Reality",
		"vless://22222222-2222-2222-2222-222222222222@198.51.100.4:8443?type=xhttp&security=tls&path=/xh&host=xh.example.com&sni=xh.example.com#VL-XHTTP",
		"trojan://trpass@198.51.100.5:443?sni=tr.example.com#TR-TLS",
		"hysteria2://hypass@198.51.100.6:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw#HY2",
		"anytls://atpass@198.51.100.7:443?sni=at.example.com#AnyTLS",
		"socks5://u1:p1@198.51.100.8:1080#S5",
		"https://hu:hp@198.51.100.9:8443?sni=hp.example.com#HTTPS-Proxy",
		"tuic://uuid:pw@198.51.100.10:443#TUIC-Skip",
		"wireguard://priv@198.51.100.11:51820#WG-Skip",
	}, "\n")

	b64URIs := base64.StdEncoding.EncodeToString([]byte(plainURIs))

	clashYAML := `
proxies:
  - name: Clash-SS
    type: ss
    server: 198.51.100.20
    port: 8388
    cipher: aes-128-gcm
    password: pw
  - name: Clash-Snell
    type: snell
    server: 198.51.100.21
    port: 9001
    psk: psk123
    version: 4
  - name: Clash-HTTP
    type: http
    server: 198.51.100.22
    port: 8080
    username: u
    password: p
  - name: Clash-TUIC
    type: tuic
    server: 198.51.100.23
    port: 443
`

	singboxJSON := `{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "selector", "tag": "proxy", "outbounds": ["SB-VL", "SB-SS"]},
    {"type": "vless", "tag": "SB-VL", "server": "198.51.100.30", "server_port": 443, "uuid": "33333333-3333-3333-3333-333333333333", "tls": {"enabled": true, "server_name": "sb.example.com"}},
    {"type": "shadowsocks", "tag": "SB-SS", "server": "198.51.100.31", "server_port": 8388, "method": "aes-256-gcm", "password": "pw"},
    {"type": "wireguard", "tag": "SB-WG", "server": "198.51.100.32", "server_port": 51820}
  ]
}`

	surgeConf := `
[Proxy]
DIRECT = direct
SG-SS = ss, 198.51.100.40, 8388, encrypt-method=aes-256-gcm, password=pw, udp-relay=true
SG-Snell = snell, 198.51.100.41, 9002, psk=psk456, version=4
SG-HY2 = hysteria2, 198.51.100.42, 443, password=hypw, sni=hy.example.com
SG-HTTPS = https, 198.51.100.43, 8443, u1, p1, sni=hp.example.com
SG-TUIC = tuic, 198.51.100.44, 443, token=abc
`

	cases := []struct {
		name        string
		input       string
		wantNodes   int
		wantSkipped int
		check       func(t *testing.T, b ParsedBundle)
	}{
		{
			name:        "plaintext_uris",
			input:       plainURIs,
			wantNodes:   10,
			wantSkipped: 2,
			check: func(t *testing.T, b ParsedBundle) {
				if b.Nodes[0].Protocol != wire.ProtoShadowsocks || b.Nodes[0].Source != subscription.SourceExternal {
					t.Fatalf("unexpected first node: %+v", b.Nodes[0])
				}
				if b.Nodes[1].Plugin != "obfs-local" {
					t.Fatalf("expected ss plugin obfs-local, got %q", b.Nodes[1].Plugin)
				}
				if b.Nodes[3].Combo != subscription.ComboVLESSTCPRealityVis {
					t.Fatalf("expected vless reality vision, got %s", b.Nodes[3].Combo)
				}
				if b.Nodes[4].Combo != subscription.ComboVLESSXHTTPTLS {
					t.Fatalf("expected vless xhttp tls, got %s", b.Nodes[4].Combo)
				}
				if b.Nodes[9].Protocol != subscription.ProtoHTTP || b.Nodes[9].Combo != subscription.ComboHTTPS {
					t.Fatalf("expected https node, got %+v", b.Nodes[9])
				}
				if !strings.Contains(b.Skipped[0].Reason, "不支持") {
					t.Fatalf("expected unsupported reason, got %+v", b.Skipped[0])
				}
			},
		},
		{
			name:        "base64_uris",
			input:       b64URIs,
			wantNodes:   10,
			wantSkipped: 2,
		},
		{
			name:        "clash_yaml",
			input:       clashYAML,
			wantNodes:   3,
			wantSkipped: 1,
			check: func(t *testing.T, b ParsedBundle) {
				if b.Nodes[1].Protocol != wire.ProtoSnell || b.Nodes[1].Combo != subscription.ComboSnellV4 {
					t.Fatalf("expected snell v4, got %+v", b.Nodes[1])
				}
				if b.Nodes[2].Protocol != subscription.ProtoHTTP || b.Nodes[2].Combo != subscription.ComboHTTP {
					t.Fatalf("expected http proxy, got %+v", b.Nodes[2])
				}
			},
		},
		{
			name:        "singbox_json",
			input:       singboxJSON,
			wantNodes:   2,
			wantSkipped: 1,
		},
		{
			name:        "surge_proxy",
			input:       surgeConf,
			wantNodes:   4,
			wantSkipped: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := ParseContent([]byte(tc.input))
			if len(b.Nodes) != tc.wantNodes || len(b.Skipped) != tc.wantSkipped {
				t.Fatalf("got nodes=%d skipped=%d, want nodes=%d skipped=%d\nnodes=%+v\nskipped=%+v",
					len(b.Nodes), len(b.Skipped), tc.wantNodes, tc.wantSkipped, b.Nodes, b.Skipped)
			}
			if tc.check != nil {
				tc.check(t, b)
			}
		})
	}
}

func TestPipelineAndMerge(t *testing.T) {
	udpFalse := false
	nodes := []subscription.Node{
		{Name: "HK-01 流量", Protocol: wire.ProtoVLESS, Server: "198.51.100.1", Port: 443, UUID: "u1", UDP: true},
		{Name: "HK-01 重复", Protocol: wire.ProtoVLESS, Server: "198.51.100.1", Port: 443, UUID: "u1", UDP: true},
		{Name: "US-01 官网", Protocol: wire.ProtoVLESS, Server: "198.51.100.2", Port: 443, UUID: "u2", UDP: true},
		{Name: "JP-01", Protocol: wire.ProtoTrojan, Server: "198.51.100.3", Port: 443, Password: "p3", UDP: true},
	}
	opts := Options{
		IncludeRegex: "^(HK|JP)",
		ExcludeRegex: "官网",
		RenameRules:  []RenameRule{{Pattern: `\s+流量$`, Replace: ""}},
		Prefix:       "[外] ",
		Suffix:       " VIP",
		Dedupe:       true,
		UDPOverride:  &udpFalse,
	}
	got, err := ApplyPipeline(nodes, opts)
	if err != nil {
		t.Fatalf("ApplyPipeline: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 nodes after filter+dedupe, got %d: %+v", len(got), got)
	}
	if got[0].Name != "[外] HK-01 VIP" || got[0].UDP != false {
		t.Fatalf("unexpected node[0]: %+v", got[0])
	}
	if got[1].Name != "[外] JP-01 VIP" {
		t.Fatalf("unexpected node[1]: %+v", got[1])
	}

	// 测试 MergeExternalNodes（before/after 与重名自动加 " 2"、" 3"）
	zNodes := []subscription.Node{
		{Name: "NodeA", Protocol: wire.ProtoSocks5, Server: "198.51.100.50", Port: 1080},
		{Name: "剩余流量: 10 GB", InfoOnly: true},
	}
	extNodes := []subscription.Node{
		{Name: "NodeA", Protocol: wire.ProtoSocks5, Server: "198.51.100.60", Port: 1080},
		{Name: "NodeA", Protocol: wire.ProtoSocks5, Server: "198.51.100.61", Port: 1080},
	}
	mergedBefore := MergeExternalNodes(zNodes, extNodes, store.ExtMergePositionBefore, 500)
	if len(mergedBefore) != 4 {
		t.Fatalf("expected 4 merged nodes, got %d", len(mergedBefore))
	}
	if mergedBefore[0].Name != "NodeA 2" || mergedBefore[1].Name != "NodeA 3" || mergedBefore[2].Name != "NodeA" || !mergedBefore[3].InfoOnly {
		t.Fatalf("unexpected before merge order/names: %+v", mergedBefore)
	}

	mergedAfter := MergeExternalNodes(zNodes, extNodes, store.ExtMergePositionAfter, 1)
	if len(mergedAfter) != 3 || mergedAfter[0].Name != "NodeA" || mergedAfter[1].Name != "NodeA 2" || !mergedAfter[2].InfoOnly {
		t.Fatalf("unexpected after merge with maxExt=1: %+v", mergedAfter)
	}
}

func TestSSRFProtectionAndLimits(t *testing.T) {
	ctx := context.Background()
	f := NewFetcher()

	// 1. 私网、回环、CGNAT、云元数据、非 http/https 协议必须拒绝
	blockedURLs := []string{
		"http://127.0.0.1:8080/sub?token=secret123",
		"http://[::1]:8080/sub?token=secret123",
		"http://10.0.0.1/sub?token=secret123",
		"http://172.16.0.1/sub",
		"http://192.168.1.1/sub",
		"http://100.64.0.1/sub",
		"http://169.254.169.254/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"file:///etc/passwd",
		"ftp://example.com/sub",
	}
	for _, u := range blockedURLs {
		_, err := f.Fetch(ctx, u, FetchOptions{Timeout: 3 * time.Second})
		if err == nil {
			t.Fatalf("expected SSRF/scheme block for %s, got nil", u)
		}
		if strings.Contains(err.Error(), "secret123") {
			t.Fatalf("error leaked secret token for %s: %v", u, err)
		}
	}

	// 2. 重定向到元数据地址 & 重定向超过 3 次 & 超大响应 & gzip 炸弹
	redirToMeta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirToMeta.Close()

	_, err := f.Fetch(ctx, redirToMeta.URL+"/sub?token=tok_redir", FetchOptions{
		Timeout:       3 * time.Second,
		TestAllowCIDR: "127.0.0.1/32",
	})
	if err == nil || !errors.Is(err, safehttp.ErrBlockedAddress) {
		t.Fatalf("expected redirect to metadata blocked, got: %v", err)
	}
	if strings.Contains(err.Error(), "tok_redir") {
		t.Fatalf("redirect error leaked token: %v", err)
	}

	// 超过 3 次重定向
	redirLoop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path+"x", http.StatusFound)
	}))
	defer redirLoop.Close()
	_, err = f.Fetch(ctx, redirLoop.URL+"/a", FetchOptions{
		Timeout:       3 * time.Second,
		TestAllowCIDR: "127.0.0.1/32",
	})
	if err == nil || !errors.Is(err, safehttp.ErrTooManyRedirects) {
		t.Fatalf("expected too many redirects, got: %v", err)
	}

	// 超大纯文本响应
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("A"), 2048))
	}))
	defer bigSrv.Close()
	_, err = f.Fetch(ctx, bigSrv.URL+"/big", FetchOptions{
		MaxBytes:      1024,
		Timeout:       3 * time.Second,
		TestAllowCIDR: "127.0.0.1/32",
	})
	if err == nil || !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge for oversized body, got: %v", err)
	}

	// gzip 炸弹（压缩体仅 ~100 字节，解压后 64 KiB > MaxBytes 1024）
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(bytes.Repeat([]byte("Z"), 64*1024))
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()

	bombSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzBytes)
	}))
	defer bombSrv.Close()
	_, err = f.Fetch(ctx, bombSrv.URL+"/bomb", FetchOptions{
		MaxBytes:      1024,
		Timeout:       3 * time.Second,
		TestAllowCIDR: "127.0.0.1/32",
	})
	if err == nil || !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge for gzip bomb, got: %v", err)
	}

	// 3. 主控自身域名（SelfHosts）被拒绝
	_, err = f.Fetch(ctx, bigSrv.URL+"/self", FetchOptions{
		Timeout:       3 * time.Second,
		SelfHosts:     []string{bigSrv.URL},
		TestAllowCIDR: "127.0.0.1/32",
	})
	if err == nil {
		t.Fatalf("expected self panel host blocked, got nil")
	}
}

// TestEffectiveAllowed_AllSixCombinations 验证 CS05 权限矩阵：
// 全局开关作为默认权限，allow 覆盖全局关闭，deny 覆盖全局开启，inherit 跟随全局。
func TestEffectiveAllowed_AllSixCombinations(t *testing.T) {
	cases := []struct {
		global bool
		mode   string
		want   bool
	}{
		{false, store.ExtSourcesAllowedInherit, false},
		{false, store.ExtSourcesAllowedAllow, true},
		{false, store.ExtSourcesAllowedDeny, false},
		{true, store.ExtSourcesAllowedInherit, true},
		{true, store.ExtSourcesAllowedAllow, true},
		{true, store.ExtSourcesAllowedDeny, false},
	}
	for _, tc := range cases {
		if got := EffectiveAllowed(tc.global, tc.mode); got != tc.want {
			t.Errorf("EffectiveAllowed(%v, %q) = %v, want %v", tc.global, tc.mode, got, tc.want)
		}
	}
}

// TestParseContentDetailed_Statuses 验证 C07 区分维护页/损坏配置/空源/正常。
func TestParseContentDetailed_Statuses(t *testing.T) {
	if r := ParseContentDetailed([]byte("   \n\t  ")); r.Status != ParseEmptySource {
		t.Fatalf("empty input: got %s, want %s", r.Status, ParseEmptySource)
	}
	htmlMaint := `<!DOCTYPE html><html><head><title>503 Maintenance</title></head><body>Under maintenance</body></html>`
	if r := ParseContentDetailed([]byte(htmlMaint)); r.Status != ParseUnrecognized || r.Error == "" {
		t.Fatalf("HTML maintenance page: got status=%s err=%q, want ParseUnrecognized", r.Status, r.Error)
	}
	brokenYAML := "proxies:\n  - name: [unclosed\n    type: ss\n"
	if r := ParseContentDetailed([]byte(brokenYAML)); r.Status != ParseMalformed || r.Error == "" {
		t.Fatalf("broken YAML: got status=%s err=%q, want ParseMalformed", r.Status, r.Error)
	}
	brokenJSON := `{"outbounds": [{"type": "vless",`
	if r := ParseContentDetailed([]byte(brokenJSON)); r.Status != ParseMalformed || r.Error == "" {
		t.Fatalf("broken JSON: got status=%s err=%q, want ParseMalformed", r.Status, r.Error)
	}
	garbage := "this is just some random login expired text"
	if r := ParseContentDetailed([]byte(garbage)); r.Status != ParseUnrecognized {
		t.Fatalf("unrecognized text: got status=%s, want ParseUnrecognized", r.Status)
	}
	okURI := "socks5://u:p@198.51.100.1:1080#S5"
	if r := ParseContentDetailed([]byte(okURI)); r.Status != ParseOK || len(r.Bundle.Nodes) != 1 {
		t.Fatalf("valid URI: got status=%s nodes=%d", r.Status, len(r.Bundle.Nodes))
	}

	// D04: 格式可识别但全部节点均无效/缺少必要字段 -> ParseMalformed（不能当作成功覆盖旧缓存）
	allInvalidCases := []struct {
		name  string
		input string
	}{
		{"all_invalid_uris", "vless://broken\nss://notvalid\nvmess://notbase64\n"},
		{"all_invalid_clash", "proxies:\n  - name: BadSS\n    type: ss\n    server: 198.51.100.1\n    port: 8388\n"},
		{"all_invalid_singbox", `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"BadVL","server":"198.51.100.1","server_port":443}]}`},
		{"all_invalid_surge", "[Proxy]\nBadSS = ss, 198.51.100.1, 8388\n"},
	}
	for _, tc := range allInvalidCases {
		r := ParseContentDetailed([]byte(tc.input))
		if r.Status != ParseMalformed || r.Error == "" {
			t.Fatalf("D04 %s: got status=%s err=%q, want ParseMalformed", tc.name, r.Status, r.Error)
		}
	}
}

// TestSSPercentUnescapeAndSIP003AndVMessAndSurge 验证 C11、C12、C13、C14、C20、C21。
func TestSSPercentUnescapeAndSIP003AndVMessAndSurge(t *testing.T) {
	// C11: SS2022 URI 百分号转义（%2B / %2F / %3D）还原
	ss2022URI := "ss://2022-blake3-aes-256-gcm:abc%2Bdef%2F123%3D@198.51.100.1:8388#SS2022%2520Node"
	res := ParseContentDetailed([]byte(ss2022URI))
	if res.Status != ParseOK || len(res.Bundle.Nodes) != 1 {
		t.Fatalf("parse ss2022 failed: %+v", res)
	}
	n := res.Bundle.Nodes[0]
	if n.Method != "2022-blake3-aes-256-gcm" || n.Password != "abc+def/123=" {
		t.Fatalf("C11 failed: method=%q password=%q", n.Method, n.Password)
	}
	// C20: fragment 仅解码一次（%2520 -> %20，而不是空格）
	if n.Name != "SS2022%20Node" {
		t.Fatalf("C20 failed: expected single-decoded fragment 'SS2022%%20Node', got %q", n.Name)
	}

	// C12: SIP003 plugin 在 URI/Clash/sing-box 完整渲染，在 Surge/QX/Loon/Egern 带明确原因跳过
	ssPluginURI := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw1")) + "@198.51.100.2:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.com#SS-Obfs"
	pRes := ParseContentDetailed([]byte(ssPluginURI))
	if len(pRes.Bundle.Nodes) != 1 {
		t.Fatalf("parse ss plugin failed: %+v", pRes)
	}
	pn := pRes.Bundle.Nodes[0]
	if pn.Plugin != "obfs-local" || pn.PluginOpts != "obfs=http;obfs-host=cdn.example.com" {
		t.Fatalf("C12 parse plugin failed: plugin=%q opts=%q", pn.Plugin, pn.PluginOpts)
	}
	for _, target := range []subscription.Target{subscription.TargetURI, subscription.TargetClash, subscription.TargetSingBox} {
		out := subscription.Render(target, []subscription.Node{pn})
		if len(out.Nodes) != 1 || !out.Nodes[0].Included {
			t.Fatalf("C12 target=%s expected included, got %+v", target, out.Nodes)
		}
		renderedText := out.Content
		if target == subscription.TargetURI {
			if raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(out.Content)); derr == nil {
				renderedText = string(raw)
			}
		}
		wantPlugin := "obfs-local"
		if target == subscription.TargetClash {
			wantPlugin = "plugin: obfs"
		}
		if !strings.Contains(renderedText, wantPlugin) {
			t.Fatalf("C12 target=%s missing plugin (%s) in rendered output:\n%s", target, wantPlugin, renderedText)
		}
	}
	for _, target := range []subscription.Target{subscription.TargetSurge, subscription.TargetQX, subscription.TargetLoon, subscription.TargetEgern} {
		out := subscription.Render(target, []subscription.Node{pn})
		if len(out.Nodes) != 1 || out.Nodes[0].Included || !strings.Contains(out.Nodes[0].Reason, "SIP003") {
			t.Fatalf("C12 target=%s expected skipped with SIP003 reason, got %+v", target, out.Nodes)
		}
	}

	// D10: SS URI 带尾部斜杠 /?plugin= 兼容 + Clash 布尔插件选项往返无损 + 不支持插件按能力跳过
	ssSlashURI := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw1")) + "@198.51.100.2:8388/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Dtrue%3Bhost%3Dws.example.com#SS-V2"
	slashRes := ParseContentDetailed([]byte(ssSlashURI))
	if slashRes.Status != ParseOK || len(slashRes.Bundle.Nodes) != 1 || slashRes.Bundle.Nodes[0].Plugin != "v2ray-plugin" {
		t.Fatalf("D10 trailing slash SS URI failed: %+v", slashRes)
	}
	clashBoolPlugin := `proxies:
  - name: SS-V2Bool
    type: ss
    server: 198.51.100.2
    port: 8388
    cipher: aes-256-gcm
    password: pw1
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      tls: true
      host: ws.example.com
`
	cbRes := ParseContentDetailed([]byte(clashBoolPlugin))
	if cbRes.Status != ParseOK || len(cbRes.Bundle.Nodes) != 1 {
		t.Fatalf("D10 clash bool plugin parse failed: %+v", cbRes)
	}
	if !strings.Contains(cbRes.Bundle.Nodes[0].PluginOpts, "tls=true") {
		t.Fatalf("D10 clash bool plugin lost tls=true: %q", cbRes.Bundle.Nodes[0].PluginOpts)
	}
	reClash := subscription.Render(subscription.TargetClash, cbRes.Bundle.Nodes)
	if !strings.Contains(reClash.Content, "tls: true") {
		t.Fatalf("D10 clash bool plugin re-render lost boolean tls: true:\n%s", reClash.Content)
	}
	unknownPlugNode := cbRes.Bundle.Nodes[0]
	unknownPlugNode.Plugin = "custom-unknown-plugin"
	if out := subscription.Render(subscription.TargetClash, []subscription.Node{unknownPlugNode}); out.Nodes[0].Included {
		t.Fatalf("D10 unknown plugin should be skipped on Clash, got included")
	}

	// C13: VMess 不支持的传输（grpc/kcp/h2）跳过并记录原因，不再静默改写成 tcp
	vmessGRPC := `{"v":"2","ps":"VM-GRPC","add":"198.51.100.3","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"grpc","path":"svc","tls":"tls"}`
	vmRes := ParseContentDetailed([]byte("vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessGRPC))))
	if len(vmRes.Bundle.Nodes) != 0 || len(vmRes.Bundle.Skipped) != 1 || !strings.Contains(vmRes.Bundle.Skipped[0].Reason, "grpc") {
		t.Fatalf("C13 failed: expected grpc vmess skipped with reason, got nodes=%d skipped=%+v", len(vmRes.Bundle.Nodes), vmRes.Bundle.Skipped)
	}

	// C14: Surge/Loon 含 Base64 `=`/`==` 位置参数 + udp=true 与 udp-relay=true
	surgeLoon := `
[Proxy]
Loon-SS = Shadowsocks, 198.51.100.40, 8388, aes-256-gcm, "abc123==", udp=true
Surge-HTTP = https, 198.51.100.41, 8443, user1, pass==, sni=hp.example.com
Surge-SS = ss, 198.51.100.42, 8388, encrypt-method=aes-256-gcm, password=pw==, udp-relay=true
`
	slRes := ParseContentDetailed([]byte(surgeLoon))
	if slRes.Status != ParseOK || len(slRes.Bundle.Nodes) != 3 {
		t.Fatalf("C14 failed: status=%s nodes=%+v skipped=%+v", slRes.Status, slRes.Bundle.Nodes, slRes.Bundle.Skipped)
	}
	if slRes.Bundle.Nodes[0].Method != "aes-256-gcm" || slRes.Bundle.Nodes[0].Password != "abc123==" || !slRes.Bundle.Nodes[0].UDP {
		t.Fatalf("C14 Loon-SS unexpected: %+v", slRes.Bundle.Nodes[0])
	}
	if slRes.Bundle.Nodes[1].Password != "pass==" || slRes.Bundle.Nodes[1].SNI != "hp.example.com" {
		t.Fatalf("C14 Surge-HTTP unexpected: %+v", slRes.Bundle.Nodes[1])
	}
	if slRes.Bundle.Nodes[2].Password != "pw==" || !slRes.Bundle.Nodes[2].UDP {
		t.Fatalf("C14 Surge-SS unexpected: %+v", slRes.Bundle.Nodes[2])
	}

	// C21: 去重键包含完整连接字段（不同 SNI 不应合并）
	dedupeNodes := []subscription.Node{
		{Name: "A", Protocol: wire.ProtoVLESS, Server: "198.51.100.50", Port: 443, UUID: "u1", SNI: "a.example.com", Security: "tls"},
		{Name: "B", Protocol: wire.ProtoVLESS, Server: "198.51.100.50", Port: 443, UUID: "u1", SNI: "b.example.com", Security: "tls"},
		{Name: "C", Protocol: wire.ProtoVLESS, Server: "198.51.100.50", Port: 443, UUID: "u1", SNI: "a.example.com", Security: "tls"},
	}
	deduped, err := ApplyPipeline(dedupeNodes, Options{Dedupe: true})
	if err != nil {
		t.Fatalf("ApplyPipeline dedupe: %v", err)
	}
	if len(deduped) != 2 || deduped[0].SNI != "a.example.com" || deduped[1].SNI != "b.example.com" {
		t.Fatalf("C21 dedupe failed: %+v", deduped)
	}
}

// TestFetchDeflateZlibAndRaw 验证 C23：deflate 同时兼容 RFC 1950 (zlib) 与 RFC 1951 (raw deflate)。
func TestFetchDeflateZlibAndRaw(t *testing.T) {
	payload := []byte("socks5://u:p@198.51.100.1:1080#DeflateOK\n")

	var zlibBuf bytes.Buffer
	zw := zlib.NewWriter(&zlibBuf)
	_, _ = zw.Write(payload)
	_ = zw.Close()

	var rawBuf bytes.Buffer
	fw, _ := flate.NewWriter(&rawBuf, flate.DefaultCompression)
	_, _ = fw.Write(payload)
	_ = fw.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "deflate")
		if r.URL.Path == "/zlib" {
			_, _ = w.Write(zlibBuf.Bytes())
		} else {
			_, _ = w.Write(rawBuf.Bytes())
		}
	}))
	defer srv.Close()

	f := NewFetcher()
	for _, path := range []string{"/zlib", "/raw"} {
		res, err := f.Fetch(context.Background(), srv.URL+path, FetchOptions{
			Timeout:       3 * time.Second,
			TestAllowCIDR: "127.0.0.1/32",
		})
		if err != nil {
			t.Fatalf("C23 fetch %s failed: %v", path, err)
		}
		if string(res.Body) != string(payload) {
			t.Fatalf("C23 fetch %s body=%q, want %q", path, string(res.Body), string(payload))
		}
	}
}

// TestRenderAndReimportRoundTrip 验证 D11：ZProxy 导出的 URI/Clash/sing-box/Surge/Loon
// 覆盖 SS2022、VMess WS+TLS、Trojan、Hysteria2 重新导入后逐字段连接参数完全一致。
func TestRenderAndReimportRoundTrip(t *testing.T) {
	nodes := []subscription.Node{
		{
			Name: "RT-SS", Protocol: wire.ProtoSS2022, Combo: subscription.ComboSS2022AES,
			Server: "198.51.100.1", Port: 8388, Method: "2022-blake3-aes-256-gcm", Password: "pw+1/2==", UDP: true,
		},
		{
			Name: "RT-VMess-WS", Protocol: wire.ProtoVMess, Combo: subscription.ComboVMessWSTLS,
			Server: "198.51.100.4", Port: 443, UUID: "11111111-1111-1111-1111-111111111111",
			Transport: "ws", WSPath: "/ws-rt", WSHost: "cdn.example.com", Security: "tls", SNI: "cdn.example.com", UDP: true,
		},
		{
			Name: "RT-Trojan", Protocol: wire.ProtoTrojan, Combo: subscription.ComboTrojanTCPTLS,
			Server: "198.51.100.2", Port: 443, Password: "trpw", Security: "tls", SNI: "tr.example.com", UDP: true,
		},
		{
			Name: "RT-HY2", Protocol: wire.ProtoHysteria2, Combo: subscription.ComboHysteria2,
			Server: "198.51.100.3", Port: 8443, Password: "hypw", Security: "tls", SNI: "hy.example.com", UDP: true,
		},
	}

	targets := []subscription.Target{
		subscription.TargetURI,
		subscription.TargetClash,
		subscription.TargetSingBox,
		subscription.TargetSurge,
		subscription.TargetLoon,
	}
	for _, tgt := range targets {
		rendered := subscription.Render(tgt, nodes)
		reimported := ParseContentDetailed([]byte(rendered.Content))
		if reimported.Status != ParseOK {
			t.Fatalf("round-trip target=%s parse status=%s err=%s\ncontent:\n%s", tgt, reimported.Status, reimported.Error, rendered.Content)
		}
		if len(reimported.Bundle.Nodes) != len(nodes) {
			t.Fatalf("round-trip target=%s got %d nodes, want %d\ncontent:\n%s", tgt, len(reimported.Bundle.Nodes), len(nodes), rendered.Content)
		}
		for i, want := range nodes {
			got := reimported.Bundle.Nodes[i]
			if got.Protocol != want.Protocol || got.Server != want.Server || got.Port != want.Port {
				t.Fatalf("round-trip target=%s node[%d] addr/proto mismatch: got %+v, want %+v", tgt, i, got, want)
			}
			if want.Password != "" && got.Password != want.Password {
				t.Fatalf("round-trip target=%s node[%d] password mismatch: got %q, want %q", tgt, i, got.Password, want.Password)
			}
			if want.UUID != "" && got.UUID != want.UUID {
				t.Fatalf("round-trip target=%s node[%d] uuid mismatch: got %q, want %q", tgt, i, got.UUID, want.UUID)
			}
			if want.Method != "" && got.Method != want.Method {
				t.Fatalf("round-trip target=%s node[%d] method mismatch: got %q, want %q", tgt, i, got.Method, want.Method)
			}
			if want.Transport != "" && got.Transport != want.Transport {
				t.Fatalf("round-trip target=%s node[%d] transport mismatch: got %q, want %q", tgt, i, got.Transport, want.Transport)
			}
			if want.WSPath != "" && got.WSPath != want.WSPath {
				t.Fatalf("round-trip target=%s node[%d] ws_path mismatch: got %q, want %q", tgt, i, got.WSPath, want.WSPath)
			}
			if want.WSHost != "" && got.WSHost != want.WSHost {
				t.Fatalf("round-trip target=%s node[%d] ws_host mismatch: got %q, want %q", tgt, i, got.WSHost, want.WSHost)
			}
			if want.Security != "" && got.Security != want.Security {
				t.Fatalf("round-trip target=%s node[%d] security mismatch: got %q, want %q", tgt, i, got.Security, want.Security)
			}
			if want.SNI != "" && got.SNI != want.SNI {
				t.Fatalf("round-trip target=%s node[%d] sni mismatch: got %q, want %q", tgt, i, got.SNI, want.SNI)
			}
			if got.UDP != want.UDP {
				t.Fatalf("round-trip target=%s node[%d] udp mismatch: got %v, want %v", tgt, i, got.UDP, want.UDP)
			}
		}
	}
}
