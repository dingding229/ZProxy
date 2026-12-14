package extsub

import (
	"bytes"
	"compress/gzip"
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
