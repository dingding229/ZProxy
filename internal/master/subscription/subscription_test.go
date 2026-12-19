package subscription

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

var updateGolden = flag.Bool("update", false, "update golden files")

// fixedFixtureNodes 构造覆盖全部已落地协议组合的确定性节点样本，用于 golden 测试。
func fixedFixtureNodes() []Node {
	return []Node{
		{
			Name:       "JP-1 · Socks5",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoSocks5,
			ProtoLabel: "Socks5",
			Combo:      ComboSocks5,
			Server:     "jp1.example.com",
			Port:       1080,
			UDP:        true,
			Username:   "ualice",
			Password:   "socks-pass-01",
		},
		{
			Name:       "JP-1 · SS2022 AES",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoSS2022,
			ProtoLabel: "SS2022",
			Combo:      ComboSS2022AES,
			Server:     "jp1.example.com",
			Port:       8388,
			UDP:        true,
			Method:     "2022-blake3-aes-128-gcm",
			ServerKey:  "AAAAAAAAAAAAAAAAAAAAAA==",
			UserKey:    "BBBBBBBBBBBBBBBBBBBBBB==",
			Password:   "AAAAAAAAAAAAAAAAAAAAAA==:BBBBBBBBBBBBBBBBBBBBBB==",
		},
		{
			Name:       "JP-1 · SS2022 ChaCha20",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoSS2022,
			ProtoLabel: "SS2022",
			Combo:      ComboSS2022ChaCha20,
			Server:     "jp1.example.com",
			Port:       20001,
			UDP:        true,
			Method:     "2022-blake3-chacha20-poly1305",
			UserKey:    "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
			Password:   "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
		},
		{
			Name:       "JP-1 · SS AEAD",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoShadowsocks,
			ProtoLabel: "Shadowsocks",
			Combo:      ComboShadowsocksAEAD,
			Server:     "jp1.example.com",
			Port:       8389,
			UDP:        true,
			Method:     "aes-256-gcm",
			Password:   "ss-aead-pass",
		},
		{
			Name:       "JP-1 · VLESS Vision TLS",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoVLESS,
			ProtoLabel: "VLESS",
			Combo:      ComboVLESSTCPTLSVision,
			Server:     "jp1.example.com",
			Port:       443,
			UDP:        true,
			UUID:       "11111111-2222-3333-4444-555555555555",
			Transport:  "tcp",
			Security:   "tls",
			Flow:       "xtls-rprx-vision",
			SNI:        "jp1.example.com",
			ALPN:       []string{"h2", "http/1.1"},
		},
		{
			Name:        "JP-1 · VLESS Reality",
			Entry:       EntryDirect,
			Protocol:    wire.ProtoVLESS,
			ProtoLabel:  "VLESS",
			Combo:       ComboVLESSTCPRealityVis,
			Server:      "jp1.example.com",
			Port:        8443,
			UDP:         true,
			UUID:        "11111111-2222-3333-4444-555555555555",
			Transport:   "tcp",
			Security:    "reality",
			Flow:        "xtls-rprx-vision",
			SNI:         "www.microsoft.com",
			Fingerprint: "chrome",
			PublicKey:   "dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
			ShortID:     "0123abcd",
			SpiderX:     "/",
		},
		{
			Name:       "JP-1 · VLESS WS TLS",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoVLESS,
			ProtoLabel: "VLESS",
			Combo:      ComboVLESSWSTLS,
			Server:     "jp1.example.com",
			Port:       2053,
			UDP:        true,
			UUID:       "11111111-2222-3333-4444-555555555555",
			Transport:  "ws",
			WSPath:     "/vless-ws",
			WSHost:     "cdn.example.com",
			Security:   "tls",
			SNI:        "cdn.example.com",
		},
		{
			Name:            "JP-1 · VLESS gRPC Reality",
			Entry:           EntryDirect,
			Protocol:        wire.ProtoVLESS,
			ProtoLabel:      "VLESS",
			Combo:           ComboVLESSGRPCReality,
			Server:          "jp1.example.com",
			Port:            2083,
			UDP:             true,
			UUID:            "11111111-2222-3333-4444-555555555555",
			Transport:       "grpc",
			GRPCServiceName: "vlessgrpc",
			Security:        "reality",
			SNI:             "www.apple.com",
			Fingerprint:     "chrome",
			PublicKey:       "dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
			ShortID:         "abcd",
			SpiderX:         "/",
		},
		{
			Name:       "JP-1 · Trojan TLS",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoTrojan,
			ProtoLabel: "Trojan",
			Combo:      ComboTrojanTCPTLS,
			Server:     "jp1.example.com",
			Port:       2087,
			UDP:        true,
			Password:   "11111111-2222-3333-4444-555555555555",
			Transport:  "tcp",
			Security:   "tls",
			SNI:        "trojan.example.com",
			Insecure:     true,
			PinSHA256:    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
			PubKeySHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			CertPEM:      "-----BEGIN CERTIFICATE-----\nTESTCERT\n-----END CERTIFICATE-----",
		},
		{
			Name:            "JP-1 · Trojan gRPC Reality",
			Entry:           EntryDirect,
			Protocol:        wire.ProtoTrojan,
			ProtoLabel:      "Trojan",
			Combo:           ComboTrojanGRPCReality,
			Server:          "jp1.example.com",
			Port:            2096,
			UDP:             true,
			Password:        "11111111-2222-3333-4444-555555555555",
			Transport:       "grpc",
			GRPCServiceName: "trojangrpc",
			Security:        "reality",
			SNI:             "www.microsoft.com",
			Fingerprint:     "chrome",
			PublicKey:       "dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
			ShortID:         "1234",
			SpiderX:         "/",
		},
		{
			Name:       "JP-1 · VMess WS TLS",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoVMess,
			ProtoLabel: "VMess",
			Combo:      ComboVMessWSTLS,
			Server:     "jp1.example.com",
			Port:       8080,
			UDP:        true,
			UUID:       "11111111-2222-3333-4444-555555555555",
			Transport:  "ws",
			WSPath:     "/vmess",
			WSHost:     "vmess.example.com",
			Security:   "tls",
			SNI:        "vmess.example.com",
		},
		{
			Name:       "JP-1 · AnyTLS TLS",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoAnyTLS,
			ProtoLabel: "AnyTLS",
			Combo:      ComboAnyTLSTLS,
			Server:     "jp1.example.com",
			Port:       9443,
			UDP:        true,
			Password:   "anytls-pass-01",
			Security:   "tls",
			SNI:        "anytls.example.com",
			Insecure:   true,
			PinSHA256:  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		},
		{
			Name:        "JP-1 · AnyTLS Reality",
			Entry:       EntryDirect,
			Protocol:    wire.ProtoAnyTLS,
			ProtoLabel:  "AnyTLS",
			Combo:       ComboAnyTLSReality,
			Server:      "jp1.example.com",
			Port:        9444,
			UDP:         true,
			Password:    "anytls-pass-01",
			Security:    "reality",
			SNI:         "www.microsoft.com",
			Fingerprint: "chrome",
			PublicKey:   "dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
			ShortID:     "5678",
			SpiderX:     "/",
		},
		{
			Name:         "JP-1 · Hysteria2",
			Entry:        EntryDirect,
			Protocol:     wire.ProtoHysteria2,
			ProtoLabel:   "Hysteria2",
			Combo:        ComboHysteria2PortHopping,
			Server:       "jp1.example.com",
			Port:         1443,
			UDP:          true,
			Password:     "11111111-2222-3333-4444-555555555555",
			Security:     "tls",
			SNI:          "hy2.example.com",
			Insecure:     true,
			PinSHA256:    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			Obfs:         "salamander",
			ObfsPassword: "obfs-secret",
			PortHopping:  "20000-20050",
		},
		{
			Name:       "JP-1 · VLESS TCP ENC",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoVLESS,
			ProtoLabel: "VLESS",
			Combo:      ComboVLESSTCPENC,
			Server:     "jp1.example.com",
			Port:       10443,
			UDP:        true,
			UUID:       "11111111-2222-3333-4444-555555555555",
			Transport:  "tcp",
			Security:   "none",
			Encryption: "mlkem768x25519plus.native.0rtt.dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
		},
		{
			Name:        "JP-1 · VLESS XHTTP 分离",
			Entry:       EntryDirect,
			Protocol:    wire.ProtoVLESS,
			ProtoLabel:  "VLESS XHTTP 分离",
			Combo:       ComboVLESSXHTTPSplit,
			Server:      "cdn.example.com",
			Port:        443,
			UDP:         true,
			UUID:        "11111111-2222-3333-4444-555555555555",
			Transport:   "xhttp",
			XHTTPPath:   "/xh-split",
			XHTTPHost:   "cdn.example.com",
			XHTTPMode:   "packet-up",
			Security:    "tls",
			SNI:         "cdn.example.com",
			ALPN:        []string{"h2"},
			Fingerprint: "chrome",
			XHTTPSplit: &XHTTPSplitDownload{
				Address:     "jp1.example.com",
				Port:        8443,
				SNI:         "www.microsoft.com",
				PublicKey:   "dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
				ShortID:     "0123abcd",
				Fingerprint: "chrome",
				SpiderX:     "/",
				Path:        "/xh-split",
				Host:        "www.microsoft.com",
				Mode:        "packet-up",
			},
		},
		{
			Name:        "JP-1 · VLESS XHTTP Reality",
			Entry:       EntryDirect,
			Protocol:    wire.ProtoVLESS,
			ProtoLabel:  "VLESS",
			Combo:       ComboVLESSXHTTPReality,
			Server:      "jp1.example.com",
			Port:        10444,
			UDP:         true,
			UUID:        "11111111-2222-3333-4444-555555555555",
			Transport:   "xhttp",
			XHTTPPath:   "/xhttp-pkt",
			XHTTPHost:   "xhttp.example.com",
			XHTTPMode:   "packet-up",
			Security:    "reality",
			SNI:         "www.microsoft.com",
			Fingerprint: "chrome",
			PublicKey:   "dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
			ShortID:     "abcd1234",
			SpiderX:     "/",
		},
		{
			Name:       "JP-1 · VLESS XHTTP TLS",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoVLESS,
			ProtoLabel: "VLESS",
			Combo:      ComboVLESSXHTTPTLS,
			Server:     "jp1.example.com",
			Port:       10445,
			UDP:        true,
			UUID:       "11111111-2222-3333-4444-555555555555",
			Transport:  "xhttp",
			XHTTPPath:  "/xhttp-up",
			XHTTPMode:  "stream-up",
			XHTTPExtra: `{"xPaddingBytes":"100-500"}`,
			Security:   "tls",
			SNI:        "xhttp-tls.example.com",
			ALPN:       []string{"h2"},
		},
		{
			Name:       "JP-1 · VLESS XHTTP None",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoVLESS,
			ProtoLabel: "VLESS",
			Combo:      ComboVLESSXHTTPNone,
			Server:     "jp1.example.com",
			Port:       10446,
			UDP:        true,
			UUID:       "11111111-2222-3333-4444-555555555555",
			Transport:  "xhttp",
			XHTTPPath:  "/xhttp-one",
			XHTTPMode:  "stream-one",
			Security:   "none",
		},
		{
			Name:       "JP-1 · VLESS XHTTP ENC",
			Entry:      EntryDirect,
			Protocol:   wire.ProtoVLESS,
			ProtoLabel: "VLESS",
			Combo:      ComboVLESSXHTTPENC,
			Server:     "jp1.example.com",
			Port:       10447,
			UDP:        true,
			UUID:       "11111111-2222-3333-4444-555555555555",
			Transport:  "xhttp",
			XHTTPPath:  "/xhttp-enc",
			XHTTPMode:  "auto",
			Security:   "none",
			Encryption: "mlkem768x25519plus.native.0rtt.dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
		},
		{
			Name:        "JP-1 · VLESS XHTTP 分离",
			Entry:       EntryDirect,
			Protocol:    wire.ProtoVLESS,
			ProtoLabel:  "VLESS XHTTP 分离",
			Combo:       ComboVLESSXHTTPSplit,
			Server:      "cdn.example.com",
			Port:        443,
			UDP:         true,
			UUID:        "11111111-2222-3333-4444-555555555555",
			Transport:   "xhttp",
			XHTTPPath:   "/xh-split",
			XHTTPHost:   "cdn.example.com",
			XHTTPMode:   "packet-up",
			Security:    "tls",
			SNI:         "cdn.example.com",
			ALPN:        []string{"h2"},
			Fingerprint: "chrome",
			XHTTPSplit: &XHTTPSplitDownload{
				Address:     "jp1.example.com",
				Port:        8443,
				SNI:         "www.microsoft.com",
				PublicKey:   "dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
				ShortID:     "0123abcd",
				Fingerprint: "chrome",
				SpiderX:     "/",
				Path:        "/xh-split",
				Host:        "www.microsoft.com",
				Mode:        "packet-up",
			},
		},
		{
			Name:         "JP-1 · Snell v4",
			Entry:        EntryDirect,
			Protocol:     wire.ProtoSnell,
			ProtoLabel:   "Snell v4",
			Combo:        ComboSnellV4,
			Server:       "jp1.example.com",
			Port:         21004,
			UDP:          true,
			SnellVersion: 4,
			SnellObfs:    "http",
			SnellPSK:     "snell-psk-v4-test-key-01",
		},
		{
			Name:         "JP-1 · Snell v5",
			Entry:        EntryDirect,
			Protocol:     wire.ProtoSnell,
			ProtoLabel:   "Snell v5",
			Combo:        ComboSnellV5,
			Server:       "jp1.example.com",
			Port:         21005,
			UDP:          true,
			SnellVersion: 5,
			SnellObfs:    "off",
			SnellPSK:     "snell-psk-v5-test-key-01",
		},
		{
			Name:         "JP-1 · Snell v6",
			Entry:        EntryDirect,
			Protocol:     wire.ProtoSnell,
			ProtoLabel:   "Snell v6",
			Combo:        ComboSnellV6,
			Server:       "jp1.example.com",
			Port:         21006,
			UDP:          true,
			SnellVersion: 6,
			SnellObfs:    "off",
			SnellMode:    "default",
			SnellPSK:     "snell-psk-v6-test-key-01",
		},
	}
}

func TestGoldenRenderAllTargets(t *testing.T) {
	nodes := fixedFixtureNodes()
	targets := []Target{
		TargetURI,
		TargetShadowrocket,
		TargetClash,
		TargetStash,
		TargetSingBox,
		TargetSurge,
		TargetQX,
		TargetLoon,
		TargetEgern,
	}

	for _, tgt := range targets {
		t.Run(string(tgt), func(t *testing.T) {
			res := Render(tgt, nodes)
			actual := res.Content
			// URI 类 target 的 golden 存解码后的明文行，更易于人工 diff 与审查；同时验证 Base64 往返一致。
			if tgt == TargetURI || tgt == TargetShadowrocket {
				decoded, err := base64.StdEncoding.DecodeString(res.Content)
				if err != nil {
					t.Fatalf("decode base64 output: %v", err)
				}
				actual = string(decoded) + "\n"
			}

			goldenPath := filepath.Join("testdata", "golden", string(tgt), "all.txt")
			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
					t.Fatalf("mkdir golden dir: %v", err)
				}
				if err := os.WriteFile(goldenPath, []byte(actual), 0o644); err != nil {
					t.Fatalf("write golden: %v", err)
				}
				return
			}

			wantBytes, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("read golden %s (run with -update to generate): %v", goldenPath, err)
			}
			if actual != string(wantBytes) {
				t.Fatalf("golden mismatch for %s:\n--- got ---\n%s\n--- want ---\n%s", goldenPath, actual, string(wantBytes))
			}
		})
	}
}

func TestURIEncodingDetails(t *testing.T) {
	nodes := []Node{
		{
			Name:        "香港 #1 ?test&a=b 节点",
			Protocol:    wire.ProtoVLESS,
			Combo:       ComboVLESSTCPReality,
			Server:      "2001:db8::1",
			Port:        443,
			UUID:        "11111111-2222-3333-4444-555555555555",
			Transport:   "tcp",
			Security:    "reality",
			SNI:         "www.example.com",
			Fingerprint: "chrome",
			PublicKey:   "pub+key/123",
			ShortID:     "ab12",
			SpiderX:     "/path?x=1",
		},
		{
			Name:     "IPv6 Socks5",
			Protocol: wire.ProtoSocks5,
			Combo:    ComboSocks5,
			Server:   "::1",
			Port:     1080,
			Username: "u:name",
			Password: "p@ss#word",
		},
	}

	lines := RenderURILines(TargetURI, nodes)
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "@[2001:db8::1]:443?") {
		t.Fatalf("IPv6 host not bracketed in VLESS URI: %s", lines[0])
	}
	if !strings.HasSuffix(lines[0], "#%E9%A6%99%E6%B8%AF%20%231%20%3Ftest&a=b%20%E8%8A%82%E7%82%B9") {
		t.Fatalf("unexpected fragment encoding: %s", lines[0])
	}
	if !strings.Contains(lines[0], "spx=%2Fpath%3Fx%3D1") {
		t.Fatalf("expected query param escaped: %s", lines[0])
	}
	if !strings.Contains(lines[1], "socks5://u%3Aname:p%40ss%23word@[::1]:1080#IPv6%20Socks5") {
		t.Fatalf("unexpected socks5 IPv6/userinfo URI: %s", lines[1])
	}
}

func TestDetectTargetAndUA(t *testing.T) {
	cases := []struct {
		name   string
		target string
		flag   string
		ua     string
		want   Target
	}{
		// 显式参数优先
		{"target wins over flag and ua", "surge", "clash", "Loon/3.5.2", TargetSurge},
		{"flag wins over ua", "", "mihomo", "Surge/6.0", TargetMihomo},
		{"case insensitive target", "Sing-Box", "", "", TargetSingBox},
		{"qx alias", "quanx", "", "", TargetQX},
		{"legacy meowx target falls back to uri", "meowx", "", "Clash/1.19", TargetURI},
		{"legacy hiddify target falls back to uri", "hiddify", "", "Clash/1.19", TargetURI},
		{"legacy meowx flag falls back to uri", "", "meowx", "Clash/1.19", TargetURI},
		{"legacy hiddify flag falls back to uri", "", "hiddify", "Clash/1.19", TargetURI},
		// client-matrix §2.2 逐条顺序
		{"1 stash beats clash", "", "", "Stash/3.1.2 Clash/1.18", TargetStash},
		{"2 surge ios", "", "", "Surge%20iOS/2600", TargetSurge},
		{"2 surge mac", "", "", "SurgeMac/6.12.0", TargetSurge},
		{"3 quantumult x", "", "", "Quantumult%20X/1.9.1", TargetQX},
		{"3 quantumult x space", "", "", "Quantumult X/1.5.5", TargetQX},
		{"4 loon", "", "", "Loon/3.5.2 CFNetwork/1400", TargetLoon},
		{"5 egern", "", "", "Egern/2.3.1", TargetEgern},
		{"6 shadowrocket", "", "", "Shadowrocket/2.2.93 CFNetwork/1500", TargetShadowrocket},
		{"7 sfi", "", "", "SFI/1.14.0", TargetSingBox},
		{"7 sfa", "", "", "SFA/1.14.0", TargetSingBox},
		{"7 sfm", "", "", "SFM/1.14.0", TargetSingBox},
		{"7 sing-box", "", "", "sing-box 1.14.2", TargetSingBox},
		{"8 v2rayN", "", "", "v2rayN/7.10.2", TargetURI},
		{"8 v2rayNG", "", "", "v2rayNG/1.9.30", TargetURI},
		{"9 clash-verge", "", "", "clash-verge/v2.2.0", TargetClash},
		{"9 mihomo", "", "", "mihomo/1.19.34", TargetClash},
		{"9 flclash", "", "", "FlClash/v0.8.80", TargetClash},
		{"10 browser safari not sfa", "", "", "Mozilla/5.0 AppleWebKit/605.1.15 Safari/605.1.15", TargetURI},
		{"10 fallback empty", "", "", "", TargetURI},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectTarget(tc.target, tc.flag, tc.ua); got != tc.want {
				t.Fatalf("DetectTarget(%q, %q, %q) = %q, want %q", tc.target, tc.flag, tc.ua, got, tc.want)
			}
		})
	}

	// qx / loon / egern 已原生适配，不再回退 uri
	for _, native := range []Target{TargetQX, TargetLoon, TargetEgern} {
		eff, fb := ResolveEffectiveTarget(native)
		if eff != native || fb != "" {
			t.Fatalf("ResolveEffectiveTarget(%s) = (%s, %q), want (%s, \"\")", native, eff, fb, native)
		}
	}
}

func TestCapabilityMatrix(t *testing.T) {
	// 逐行核对 client-matrix.md §1 中有差异的组合
	checks := []struct {
		target Target
		combo  ProtoCombo
		want   bool
	}{
		// AnyTLS + REALITY：QX / Loon / Egern 支持，其余不支持
		{TargetQX, ComboAnyTLSReality, true},
		{TargetLoon, ComboAnyTLSReality, true},
		{TargetEgern, ComboAnyTLSReality, true},
		{TargetClash, ComboAnyTLSReality, false},
		{TargetMihomo, ComboAnyTLSReality, false},
		{TargetStash, ComboAnyTLSReality, false},
		{TargetSingBox, ComboAnyTLSReality, false},
		{TargetURI, ComboAnyTLSReality, false},
		{TargetShadowrocket, ComboAnyTLSReality, false},
		{TargetSurge, ComboAnyTLSReality, false},

		// AnyTLS + TLS：全部已实现客户端支持
		{TargetSingBox, ComboAnyTLSTLS, true},
		{TargetClash, ComboAnyTLSTLS, true},
		{TargetSurge, ComboAnyTLSTLS, true},
		{TargetQX, ComboAnyTLSTLS, true},
		{TargetLoon, ComboAnyTLSTLS, true},
		{TargetEgern, ComboAnyTLSTLS, true},

		// Trojan REALITY / gRPC：Surge 不支持 REALITY；Surge / QX / Egern 不支持 Trojan gRPC
		{TargetSurge, ComboTrojanTCPReality, false},
		{TargetQX, ComboTrojanTCPReality, true},
		{TargetLoon, ComboTrojanTCPReality, true},
		{TargetEgern, ComboTrojanTCPReality, true},
		{TargetSurge, ComboTrojanGRPCReality, false},
		{TargetQX, ComboTrojanGRPCReality, false},
		{TargetEgern, ComboTrojanGRPCReality, false},
		{TargetLoon, ComboTrojanGRPCReality, true},
		{TargetClash, ComboTrojanGRPCReality, true},
		{TargetSingBox, ComboTrojanGRPCReality, true},

		// SS2022 chacha20：Surge / QX / Loon 过滤，Egern 及其他支持
		{TargetSurge, ComboSS2022ChaCha20, false},
		{TargetQX, ComboSS2022ChaCha20, false},
		{TargetLoon, ComboSS2022ChaCha20, false},
		{TargetEgern, ComboSS2022ChaCha20, true},
		{TargetClash, ComboSS2022ChaCha20, true},
		{TargetSingBox, ComboSS2022ChaCha20, true},
		{TargetURI, ComboSS2022ChaCha20, true},

		// X2: VLESS Encryption (#5 / #11)
		{TargetClash, ComboVLESSTCPENC, true},
		{TargetMihomo, ComboVLESSTCPENC, true},
		{TargetURI, ComboVLESSTCPENC, true},
		{TargetShadowrocket, ComboVLESSTCPENC, true},
		{TargetSurge, ComboVLESSTCPENC, true},
		{TargetLoon, ComboVLESSTCPENC, true},
		{TargetSingBox, ComboVLESSTCPENC, false},
		{TargetStash, ComboVLESSTCPENC, false},
		{TargetQX, ComboVLESSTCPENC, false},
		{TargetEgern, ComboVLESSTCPENC, false},
		{TargetClash, ComboVLESSXHTTPENC, true},
		{TargetSurge, ComboVLESSXHTTPENC, true},
		{TargetLoon, ComboVLESSXHTTPENC, true},
		{TargetSingBox, ComboVLESSXHTTPENC, false},
		{TargetStash, ComboVLESSXHTTPENC, false},
		{TargetQX, ComboVLESSXHTTPENC, false},
		{TargetEgern, ComboVLESSXHTTPENC, false},

		// X2: VLESS XHTTP (#8 / #9 / #10)
		{TargetClash, ComboVLESSXHTTPReality, true},
		{TargetStash, ComboVLESSXHTTPReality, true},
		{TargetURI, ComboVLESSXHTTPReality, true},
		{TargetShadowrocket, ComboVLESSXHTTPReality, true},
		{TargetSurge, ComboVLESSXHTTPReality, true},
		{TargetLoon, ComboVLESSXHTTPReality, true},
		{TargetSingBox, ComboVLESSXHTTPReality, false},
		{TargetQX, ComboVLESSXHTTPReality, false},
		{TargetEgern, ComboVLESSXHTTPReality, false},
		{TargetClash, ComboVLESSXHTTPTLS, true},
		{TargetSingBox, ComboVLESSXHTTPTLS, false},
		{TargetClash, ComboVLESSXHTTPNone, true},
		{TargetSingBox, ComboVLESSXHTTPNone, false},

		// VLESS gRPC：QX 不支持，Loon / Egern 支持
		{TargetQX, ComboVLESSGRPCReality, false},
		{TargetLoon, ComboVLESSGRPCReality, true},
		{TargetEgern, ComboVLESSGRPCReality, true},

		// #12: VLESS XHTTP 上下行分离
		{TargetURI, ComboVLESSXHTTPSplit, true},
		{TargetV2Ray, ComboVLESSXHTTPSplit, true},
		{TargetClash, ComboVLESSXHTTPSplit, true},
		{TargetMihomo, ComboVLESSXHTTPSplit, true},
		{TargetStash, ComboVLESSXHTTPSplit, true},
		{TargetLoon, ComboVLESSXHTTPSplit, true},
		{TargetSingBox, ComboVLESSXHTTPSplit, false},
		{TargetShadowrocket, ComboVLESSXHTTPSplit, false},
		{TargetSurge, ComboVLESSXHTTPSplit, false},
		{TargetQX, ComboVLESSXHTTPSplit, false},
		{TargetEgern, ComboVLESSXHTTPSplit, false},

		// M6: Snell v4 / v5 / v6
		{TargetSurge, ComboSnellV4, true},
		{TargetClash, ComboSnellV4, true},
		{TargetStash, ComboSnellV4, true},
		{TargetSingBox, ComboSnellV4, true},
		{TargetLoon, ComboSnellV4, true},
		{TargetEgern, ComboSnellV4, true},
		{TargetQX, ComboSnellV4, false},
		{TargetURI, ComboSnellV4, false},
		{TargetShadowrocket, ComboSnellV4, false},

		{TargetSurge, ComboSnellV5, true},
		{TargetClash, ComboSnellV5, true},
		{TargetSingBox, ComboSnellV5, true},
		{TargetLoon, ComboSnellV5, true},
		{TargetEgern, ComboSnellV5, true},
		{TargetQX, ComboSnellV5, false},
		{TargetStash, ComboSnellV5, false},
		{TargetURI, ComboSnellV5, false},

		{TargetSurge, ComboSnellV6, true},
		{TargetClash, ComboSnellV6, true},
		{TargetSingBox, ComboSnellV6, true},
		{TargetStash, ComboSnellV6, false},
		{TargetURI, ComboSnellV6, false},
		{TargetQX, ComboSnellV6, false},
		{TargetLoon, ComboSnellV6, false},
		{TargetEgern, ComboSnellV6, false},
	}

	for _, c := range checks {
		ok, reason := CheckSupport(c.target, c.combo)
		if ok != c.want {
			t.Fatalf("CheckSupport(%s, %s) = (%v, %q), want %v", c.target, c.combo, ok, reason, c.want)
		}
		if !ok && reason == "" {
			t.Fatalf("CheckSupport(%s, %s) filtered without reason", c.target, c.combo)
		}
	}

	// Snell v4/v5 obfs=tls 节点级校验：sing-box 与 Surge 过滤，mihomo 允许
	snellV4TLS := Node{Protocol: wire.ProtoSnell, Combo: ComboSnellV4, SnellVersion: 4, SnellObfs: "tls"}
	if ok, _ := CheckNodeSupport(TargetSingBox, snellV4TLS); ok {
		t.Fatalf("sing-box should filter snell v4 with obfs=tls")
	}
	if ok, _ := CheckNodeSupport(TargetSurge, snellV4TLS); ok {
		t.Fatalf("surge should filter snell v4 with obfs=tls")
	}
	if ok, reason := CheckNodeSupport(TargetClash, snellV4TLS); !ok {
		t.Fatalf("clash/mihomo should support snell v4 with obfs=tls, got filtered: %s", reason)
	}
}

func makeSelfSignedPEM(t *testing.T, dnsName string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestExpandRules(t *testing.T) {
	ssKey32 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	certPEM := makeSelfSignedPEM(t, "hy2.test.local")

	user := store.User{
		ID:         1,
		Name:       "alice",
		Enabled:    true,
		SubEntries: store.SubEntriesBoth,
		UUID:       "11111111-2222-3333-4444-555555555555",
		SSKey:      ssKey32,
		AnyTLSPass: "anypass",
		SocksUser:  "ualice",
		SocksPass:  "spass",
	}

	nodes := map[int64]store.Node{
		10: {ID: 10, Name: "Tokyo", Address: "tokyo.example.com", Enabled: true, Sort: 2},
		20: {ID: 20, Name: "HongKong", Address: "hk.example.com", Enabled: true, Sort: 1},
		30: {ID: 30, Name: "DisabledNode", Address: "off.example.com", Enabled: false, Sort: 0},
	}

	inbounds := []store.Inbound{
		// 重名测试：Tokyo 节点有两个 Socks5 入站
		{ID: 101, NodeID: 10, Tag: "socks-a", Protocol: wire.ProtoSocks5, Port: 1080, SettingsJSON: `{"udp":true}`, Enabled: true},
		{ID: 102, NodeID: 10, Tag: "socks-b", Protocol: wire.ProtoSocks5, Port: 1081, SettingsJSON: `{"udp":true}`, Enabled: true},
		// SS2022 chacha20 每用户独立端口
		{ID: 103, NodeID: 20, Tag: "ss22-cc", Protocol: wire.ProtoSS2022, Port: 0, SettingsJSON: `{"method":"2022-blake3-chacha20-poly1305","udp":true,"port_range_start":20000,"port_range_end":20010}`, Enabled: true},
		// Hysteria2 带端口跳跃 + 自签证书
		{ID: 104, NodeID: 20, Tag: "hy2", Protocol: wire.ProtoHysteria2, Port: 443, SettingsJSON: `{"cert_pem":` + "`" + "" + "`" + `}`, Enabled: true},
		// 停用入站与停用节点
		{ID: 105, NodeID: 10, Tag: "off-inb", Protocol: wire.ProtoSocks5, Port: 1082, SettingsJSON: `{}`, Enabled: false},
		{ID: 106, NodeID: 30, Tag: "off-node", Protocol: wire.ProtoSocks5, Port: 1083, SettingsJSON: `{}`, Enabled: true},
	}
	inbounds[3].SettingsJSON = `{"cert_pem":` + jsonQuote(certPEM) + `,"obfs_password":"obfs123","port_hop_start":30000,"port_hop_end":30010,"udp":true}`

	relays := map[int64][]store.RelayEntry{
		104: {
			{ForwardID: 1, InboundID: 104, RelayNodeID: 10, RelayNodeName: "Tokyo", RelayNodeAddress: "tokyo.example.com", ListenPort: 1443, Network: "udp", EffectiveEnabled: true},
			{ForwardID: 2, InboundID: 104, RelayNodeID: 30, RelayNodeName: "DisabledNode", RelayNodeAddress: "off.example.com", ListenPort: 1444, Network: "udp", EffectiveEnabled: false},
		},
	}

	got := ExpandNodes(ExpandInput{
		User:      user,
		Nodes:     nodes,
		Inbounds:  inbounds,
		Relays:    relays,
		UserPorts: map[int64]int{103: 20005},
	})

	// 预期：HongKong(sort=1) 在前：直连 103(chacha20:20005)、直连 104(hy2 带 port_hopping)、中转 104(Tokyo → HongKong，去 port_hopping)；
	// Tokyo(sort=2) 在后：直连 101("Tokyo · Socks5")、直连 102("Tokyo · Socks5 #2")。
	if len(got) != 5 {
		t.Fatalf("expected 5 expanded nodes, got %d: %+v", len(got), got)
	}
	if got[0].Name != "HongKong | SS2022" || got[0].Port != 20005 {
		t.Fatalf("node[0] unexpected: %+v", got[0])
	}
	if got[1].Name != "HongKong | Hysteria2" || got[1].Entry != EntryDirect || got[1].PortHopping != "30000-30010" || got[1].PinSHA256 == "" {
		t.Fatalf("node[1] unexpected: %+v", got[1])
	}
	if got[2].Name != "Tokyo -> HongKong | Hysteria2" || got[2].Entry != EntryRelay || got[2].Port != 1443 || got[2].PortHopping != "" || got[2].Combo != ComboHysteria2Salamander {
		t.Fatalf("node[2] relay hy2 should strip port hopping: %+v", got[2])
	}
	if got[3].Name != "Tokyo | Socks5" || got[4].Name != "Tokyo | Socks5 #2" {
		t.Fatalf("duplicate naming failed: %q, %q", got[3].Name, got[4].Name)
	}

	// sub_entries=direct 时不含中转
	user.SubEntries = store.SubEntriesDirect
	gotDirect := ExpandNodes(ExpandInput{
		User:      user,
		Nodes:     nodes,
		Inbounds:  inbounds,
		Relays:    relays,
		UserPorts: map[int64]int{103: 20005},
	})
	for _, n := range gotDirect {
		if n.Entry == EntryRelay {
			t.Fatalf("expected no relay entries when sub_entries=direct, got %+v", n)
		}
	}

	// sub_entries=relay 时只含中转
	user.SubEntries = store.SubEntriesRelay
	gotRelay := ExpandNodes(ExpandInput{
		User:      user,
		Nodes:     nodes,
		Inbounds:  inbounds,
		Relays:    relays,
		UserPorts: map[int64]int{103: 20005},
	})
	if len(gotRelay) != 1 || gotRelay[0].Entry != EntryRelay {
		t.Fatalf("expected 1 relay entry when sub_entries=relay, got %+v", gotRelay)
	}
}

func TestRedactSubPath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/sub/secret-token-123", "/sub/***"},
		{"/sub/secret-token-123?target=clash", "/sub/***?target=clash"},
		{"/panel/sub/secret-token-123?flag=surge", "/panel/sub/***?flag=surge"},
		{"/api/users/1", "/api/users/1"},
	}
	for _, tc := range cases {
		if got := redactSubPath(tc.in); got != tc.want {
			t.Fatalf("redactSubPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSelfSignedCertPinning(t *testing.T) {
	certPEM := makeSelfSignedPEM(t, "pin.example.com")
	nodes := ExpandNodes(ExpandInput{
		User: store.User{ID: 1, Name: "u", Enabled: true, UUID: "11111111-2222-3333-4444-555555555555"},
		Nodes: map[int64]store.Node{
			1: {ID: 1, Name: "N1", Address: "n1.example.com", Enabled: true},
		},
		Inbounds: []store.Inbound{
			{
				ID: 1, NodeID: 1, Tag: "tr", Protocol: wire.ProtoTrojan, Port: 443, Enabled: true,
				SettingsJSON: `{"udp":true,"transport":{"type":"tcp"},"security":{"type":"tls","cert_pem":` + jsonQuote(certPEM) + `}}`,
			},
		},
	})
	if len(nodes) != 1 || !nodes[0].Insecure || len(nodes[0].PinSHA256) != 64 || !strings.Contains(nodes[0].CertPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("expected self-signed node with pin & pem, got %+v", nodes)
	}

	// URI (Xray 26.x / v2rayN): 输出 pcs=<sha256>，不输出 allowInsecure
	uriLines := RenderURILines(TargetURI, nodes)
	if !strings.Contains(uriLines[0], "pcs="+nodes[0].PinSHA256) || strings.Contains(uriLines[0], "allowInsecure") {
		t.Fatalf("URI should emit pcs without allowInsecure: %s", uriLines[0])
	}
	// Shadowrocket: 输出 allowInsecure=1
	srLines := RenderURILines(TargetShadowrocket, nodes)
	if !strings.Contains(srLines[0], "allowInsecure=1") {
		t.Fatalf("Shadowrocket should emit allowInsecure=1: %s", srLines[0])
	}
	// Clash / mihomo: 输出 fingerprint，不输出 skip-cert-verify
	clashOut := Render(TargetClash, nodes).Content
	if !strings.Contains(clashOut, "fingerprint: "+nodes[0].PinSHA256) || strings.Contains(clashOut, "skip-cert-verify") {
		t.Fatalf("Clash should emit fingerprint without skip-cert-verify:\n%s", clashOut)
	}
	// sing-box: 输出 certificate_public_key_sha256，不输出 insecure: true
	sbOut := Render(TargetSingBox, nodes).Content
	if !strings.Contains(sbOut, `"certificate_public_key_sha256":`) || !strings.Contains(sbOut, nodes[0].PubKeySHA256) || strings.Contains(sbOut, `"insecure": true`) {
		t.Fatalf("sing-box should emit certificate_public_key_sha256 without insecure:\n%s", sbOut)
	}
	// Surge: 输出 server-cert-fingerprint-sha256，不输出 skip-cert-verify
	surgeOut := Render(TargetSurge, nodes).Content
	if !strings.Contains(surgeOut, "server-cert-fingerprint-sha256="+nodes[0].PinSHA256) || strings.Contains(surgeOut, "skip-cert-verify") {
		t.Fatalf("Surge should emit server-cert-fingerprint-sha256 without skip-cert-verify:\n%s", surgeOut)
	}
}

func TestVLESSEncryptionAndXHTTPExpand(t *testing.T) {
	// 1. 生成 X25519 与 ML-KEM-768 两种 VLESS Encryption 密钥对，验证派生结果
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen x25519: %v", err)
	}
	xDec := "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(xPriv.Bytes())
	xWantEnc := "mlkem768x25519plus.native.0rtt." + base64.RawURLEncoding.EncodeToString(xPriv.PublicKey().Bytes())
	if gotEnc, err := DeriveVLESSEncryption(xDec); err != nil || gotEnc != xWantEnc {
		t.Fatalf("DeriveVLESSEncryption(x25519) = (%q, %v), want (%q, nil)", gotEnc, err, xWantEnc)
	}

	mlDK, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("gen mlkem768: %v", err)
	}
	mlDec := "mlkem768x25519plus.xorpub.300-600s." + base64.RawURLEncoding.EncodeToString(mlDK.Bytes())
	mlWantEnc := "mlkem768x25519plus.xorpub.0rtt." + base64.RawURLEncoding.EncodeToString(mlDK.EncapsulationKey().Bytes())
	if gotEnc, err := DeriveVLESSEncryption(mlDec); err != nil || gotEnc != mlWantEnc {
		t.Fatalf("DeriveVLESSEncryption(mlkem768) = (%q, %v), want (%q, nil)", gotEnc, err, mlWantEnc)
	}

	if _, err := DeriveVLESSEncryption("invalid.format"); err == nil {
		t.Fatalf("expected error for invalid decryption string")
	}

	// 2. 展开 XHTTP（含各模式与 extra 去 downloadSettings）及 VLESS Encryption 入站
	user := store.User{ID: 1, Name: "u", Enabled: true, UUID: "11111111-2222-3333-4444-555555555555"}
	nodes := map[int64]store.Node{
		1: {ID: 1, Name: "SG", Address: "sg.example.com", Enabled: true},
	}
	inbounds := []store.Inbound{
		{
			ID: 1, NodeID: 1, Tag: "vless-enc", Protocol: wire.ProtoVLESS, Port: 443, Enabled: true,
			SettingsJSON: `{"decryption":` + jsonQuote(xDec) + `,"udp":true,"transport":{"type":"tcp"},"security":{"type":"none"}}`,
		},
		{
			ID: 2, NodeID: 1, Tag: "vless-xhttp-pkt", Protocol: wire.ProtoVLESS, Port: 8443, Enabled: true,
			SettingsJSON: `{"decryption":"none","udp":true,"transport":{"type":"xhttp","path":"/pkt","host":"cdn.sg.example.com","mode":"packet-up","extra":{"xPaddingBytes":"100-500","downloadSettings":{"address":"ignored"}}},"security":{"type":"none"}}`,
		},
		{
			ID: 3, NodeID: 1, Tag: "vless-xhttp-enc", Protocol: wire.ProtoVLESS, Port: 8444, Enabled: true,
			SettingsJSON: `{"decryption":` + jsonQuote(mlDec) + `,"udp":true,"transport":{"type":"xhttp","path":"/enc","mode":"stream-one"},"security":{"type":"none"}}`,
		},
		{
			ID: 4, NodeID: 1, Tag: "vless-bad-enc", Protocol: wire.ProtoVLESS, Port: 8445, Enabled: true,
			SettingsJSON: `{"decryption":"broken-string","udp":true,"transport":{"type":"tcp"},"security":{"type":"none"}}`,
		},
	}

	got := ExpandNodes(ExpandInput{User: user, Nodes: nodes, Inbounds: inbounds})
	if len(got) != 3 {
		t.Fatalf("expected 3 valid nodes (bad decryption skipped), got %d: %+v", len(got), got)
	}
	if got[0].Combo != ComboVLESSTCPENC || got[0].Encryption != xWantEnc {
		t.Fatalf("node[0] unexpected: %+v", got[0])
	}
	if got[1].Combo != ComboVLESSXHTTPNone || got[1].XHTTPMode != "packet-up" || got[1].XHTTPHost != "cdn.sg.example.com" || strings.Contains(got[1].XHTTPExtra, "downloadSettings") || !strings.Contains(got[1].XHTTPExtra, "xPaddingBytes") {
		t.Fatalf("node[1] unexpected: %+v", got[1])
	}
	if got[2].Combo != ComboVLESSXHTTPENC || got[2].XHTTPMode != "stream-one" || got[2].Encryption != mlWantEnc {
		t.Fatalf("node[2] unexpected: %+v", got[2])
	}

	// sing-box 必须过滤全部 3 个节点；mihomo 必须包含全部 3 个节点
	sbRes := Render(TargetSingBox, got)
	for _, pn := range sbRes.Nodes {
		if pn.Included {
			t.Fatalf("sing-box should filter %s, but included=true", pn.Name)
		}
	}
	mhRes := Render(TargetMihomo, got)
	for _, pn := range mhRes.Nodes {
		if !pn.Included {
			t.Fatalf("mihomo should include %s, got reason=%q", pn.Name, pn.Reason)
		}
	}
	if !strings.Contains(mhRes.Content, "x-padding-bytes: 100-500") {
		t.Fatalf("mihomo output should map xPaddingBytes to x-padding-bytes:\n%s", mhRes.Content)
	}
}

func TestSnellExpandAndRender(t *testing.T) {
	user := store.User{ID: 1, Name: "alice", Enabled: true, SnellPSK: "my-snell-psk-12345678"}
	nodes := map[int64]store.Node{
		1: {ID: 1, Name: "HK", Address: "hk.example.com", Enabled: true},
	}
	inbounds := []store.Inbound{
		{ID: 11, NodeID: 1, Tag: "sn4", Protocol: wire.ProtoSnell, Port: 0, Enabled: true, SettingsJSON: `{"version":4,"obfs":"http","port_range_start":30000,"port_range_end":30010}`},
		{ID: 12, NodeID: 1, Tag: "sn5", Protocol: wire.ProtoSnell, Port: 0, Enabled: true, SettingsJSON: `{"version":5,"obfs":"off","port_range_start":30011,"port_range_end":30020}`},
		{ID: 13, NodeID: 1, Tag: "sn6", Protocol: wire.ProtoSnell, Port: 0, Enabled: true, SettingsJSON: `{"version":6,"mode":"unshaped","port_range_start":30021,"port_range_end":30030}`},
		{ID: 14, NodeID: 1, Tag: "sn-no-port", Protocol: wire.ProtoSnell, Port: 0, Enabled: true, SettingsJSON: `{"version":6,"mode":"default","port_range_start":30031,"port_range_end":30040}`},
	}

	got := ExpandNodes(ExpandInput{
		User:      user,
		Nodes:     nodes,
		Inbounds:  inbounds,
		UserPorts: map[int64]int{11: 30001, 12: 30012, 13: 30023},
	})
	if len(got) != 3 {
		t.Fatalf("expected 3 snell nodes (unassigned port skipped), got %d: %+v", len(got), got)
	}

	// Surge 应输出 v4(obfs=http)、v5、v6(mode=unshaped)
	surgeRes := Render(TargetSurge, got)
	for _, want := range []string{
		"HK | Snell = snell, hk.example.com, 30001, psk=my-snell-psk-12345678, version=4, obfs=http, reuse=true",
		"HK | Snell #2 = snell, hk.example.com, 30012, psk=my-snell-psk-12345678, version=5, reuse=true",
		"HK | Snell #3 = snell, hk.example.com, 30023, psk=my-snell-psk-12345678, version=6, mode=unshaped, reuse=true",
	} {
		if !strings.Contains(surgeRes.Content, want) {
			t.Fatalf("Surge output missing %q:\n%s", want, surgeRes.Content)
		}
	}

	// sing-box: v4/v5 映射 version: 4，v6 输出 version: 6 + mode: unshaped
	sbRes := Render(TargetSingBox, got)
	if !strings.Contains(sbRes.Content, `"obfs_mode": "http"`) || !strings.Contains(sbRes.Content, `"version": 6`) || !strings.Contains(sbRes.Content, `"mode": "unshaped"`) {
		t.Fatalf("sing-box snell output unexpected:\n%s", sbRes.Content)
	}

	// URI: 全部过滤
	uriRes := Render(TargetURI, got)
	for _, pn := range uriRes.Nodes {
		if pn.Included {
			t.Fatalf("URI target should filter snell node %s", pn.Name)
		}
	}
}

func TestBuildNodesForUserWithCertLibrary(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sub_build_certlib.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "JP-CertLib", Address: "jp-cert.example.com", TokenHash: "hash-jp-cert"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{
		Name:    "bob",
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	certPEM := makeSelfSignedPEM(t, "certlib.example.com")
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		t.Fatalf("failed to decode self-signed PEM")
	}
	sum := sha256.Sum256(blk.Bytes)
	wantFP := hex.EncodeToString(sum[:])

	cert, err := st.CreateCertificate(ctx, store.Certificate{
		Name:              "selfsigned-lib",
		Domains:           []string{"certlib.example.com"},
		Source:            "selfsigned",
		CertPEM:           certPEM,
		KeyPEMEnc:         "enc-dummy",
		NotBefore:         time.Now().Add(-time.Hour).Unix(),
		NotAfter:          time.Now().Add(24 * time.Hour).Unix(),
		Issuer:            "CN=certlib.example.com",
		FingerprintSHA256: strings.ToUpper(wantFP),
	})
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	settingsJSON := fmt.Sprintf(`{"udp":true,"transport":{"type":"tcp"},"security":{"type":"tls","cert_id":%d}}`, cert.ID)
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "vless-certlib",
		Protocol:     wire.ProtoVLESS,
		Listen:       "::",
		Port:         8443,
		SettingsJSON: settingsJSON,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	sns, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	plan, err := st.CreatePlan(ctx, store.Plan{Name: "p-certlib", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{sns[0].ID}})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("CreateUserPlan: %v", err)
	}

	nodes, err := BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser with cert_id failed: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	n := nodes[0]
	if n.SNI != "certlib.example.com" || !n.Insecure || n.PinSHA256 != wantFP || n.PubKeySHA256 == "" {
		t.Fatalf("unexpected certlib node metadata: %+v (want fp=%s)", n, wantFP)
	}

	clashOut := Render(TargetClash, nodes).Content
	if !strings.Contains(clashOut, "fingerprint: "+wantFP) || strings.Contains(clashOut, "skip-cert-verify") {
		t.Fatalf("clash output should pin certlib fingerprint:\n%s", clashOut)
	}
	sbOut := Render(TargetSingBox, nodes).Content
	if !strings.Contains(sbOut, n.PubKeySHA256) || strings.Contains(sbOut, `"insecure": true`) {
		t.Fatalf("sing-box output should pin certlib pubkey:\n%s", sbOut)
	}
	surgeOut := Render(TargetSurge, nodes).Content
	if !strings.Contains(surgeOut, "server-cert-fingerprint-sha256="+wantFP) {
		t.Fatalf("surge output should pin certlib fingerprint:\n%s", surgeOut)
	}
}

func TestBuildNodesForUserWithXHTTPSplit(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sub_xhttp_split.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "US-Split", Address: "us-split.example.com", TokenHash: "hash-us-split"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{Name: "charlie", Enabled: true})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen x25519: %v", err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())

	realitySettings := fmt.Sprintf(
		`{"decryption":"none","udp":true,"transport":{"type":"tcp"},"security":{"type":"reality","reality":{"dest":"www.microsoft.com:443","server_names":["www.microsoft.com"],"private_key":%s,"short_ids":["abcd1234"]}}}`,
		jsonQuote(privB64),
	)
	dlInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "reality-dl",
		Protocol:     wire.ProtoVLESS,
		Listen:       "::",
		Port:         8443,
		SettingsJSON: realitySettings,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound reality: %v", err)
	}

	if _, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "xhttp-up",
		Protocol:     wire.ProtoVLESS,
		Listen:       "127.0.0.1",
		Port:         18321,
		SettingsJSON: `{"decryption":"none","udp":true,"transport":{"type":"xhttp","path":"/xh-split","mode":"packet-up"},"security":{"type":"none"}}`,
		Enabled:      true,
	}, &store.XHTTPSplit{
		DownloadInboundID: dlInb.ID,
		CDNHost:           "cdn.us-split.example.com",
		CDNPort:           443,
		DownloadHost:      "", // 空则使用节点地址 us-split.example.com
	}); err != nil {
		t.Fatalf("CreateInboundWithSplit: %v", err)
	}
	allSNs, _ := st.ListSubNodes(ctx, store.SubNodeFilter{})
	var allSNIDs []int64
	for _, sn := range allSNs {
		allSNIDs = append(allSNIDs, sn.ID)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{Name: "p-split", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: allSNIDs})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: user.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("CreateUserPlan: %v", err)
	}

	nodes, err := BuildNodesForUser(ctx, st, user, nil)
	if err != nil {
		t.Fatalf("BuildNodesForUser: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes (reality + xhttp split), got %d: %+v", len(nodes), nodes)
	}

	var splitNode *Node
	for i := range nodes {
		if nodes[i].Combo == ComboVLESSXHTTPSplit {
			splitNode = &nodes[i]
			break
		}
	}
	if splitNode == nil {
		t.Fatalf("missing ComboVLESSXHTTPSplit node in %+v", nodes)
	}
	if !strings.Contains(splitNode.Name, "分离") || splitNode.Server != "cdn.us-split.example.com" || splitNode.Port != 443 {
		t.Fatalf("unexpected split uplink node: %+v", splitNode)
	}
	if splitNode.XHTTPSplit == nil || splitNode.XHTTPSplit.Address != "us-split.example.com" || splitNode.XHTTPSplit.Port != 8443 || splitNode.XHTTPSplit.PublicKey != pubB64 || splitNode.XHTTPSplit.ShortID != "abcd1234" {
		t.Fatalf("unexpected split download config: %+v", splitNode.XHTTPSplit)
	}

	// URI 应包含 downloadSettings 与 REALITY 公钥/端口
	uriLines := RenderURILines(TargetURI, []Node{*splitNode})
	if len(uriLines) != 1 || !strings.Contains(uriLines[0], "downloadSettings") || !strings.Contains(uriLines[0], pubB64) || !strings.Contains(uriLines[0], "cdn.us-split.example.com:443") {
		t.Fatalf("unexpected split URI: %v", uriLines)
	}

	// Clash / mihomo 应包含 xhttp-opts.download-settings
	clashOut := Render(TargetClash, []Node{*splitNode}).Content
	for _, want := range []string{"download-settings:", "server: us-split.example.com", "port: 8443", "public-key: " + pubB64, "short-id: abcd1234"} {
		if !strings.Contains(clashOut, want) {
			t.Fatalf("clash split output missing %q:\n%s", want, clashOut)
		}
	}

	// sing-box / Surge / Shadowrocket / QX / Egern 必须过滤 #12
	for _, tgt := range []Target{TargetSingBox, TargetSurge, TargetShadowrocket, TargetQX, TargetEgern} {
		res := Render(tgt, []Node{*splitNode})
		if len(res.Nodes) != 1 || res.Nodes[0].Included {
			t.Fatalf("target %s should filter #12 split node, got %+v", tgt, res.Nodes)
		}
	}
}

func TestRenderNodeNameXHTTPSplitSuffix(t *testing.T) {
	split := &XHTTPSplitDownload{Address: "dl.example.com", Port: 443}
	cases := []struct {
		name string
		tmpl string
		node Node
		want string
	}{
		{
			name: "default direct template uses protocol label for XHTTP split",
			tmpl: DefaultNameTemplateDirect,
			node: Node{
				LandingFlag: "🇸🇬",
				LandingNode: "Demo SG",
				InboundName: "🇸🇬 Demo SG | VLESS 4",
				InboundTag:  "m7-xhttp-split",
				ProtoLabel:  "VLESS XHTTP 分离",
				Combo:       ComboVLESSXHTTPSplit,
				XHTTPSplit:  split,
			},
			want: "🇸🇬 Demo SG | VLESS XHTTP 分离",
		},
		{
			name: "default relay template uses protocol label for XHTTP split",
			tmpl: DefaultNameTemplateRelay,
			node: Node{
				Entry:       EntryRelay,
				LandingFlag: "🇸🇬",
				EntryNode:   "Tencent SH",
				LandingNode: "Demo SG",
				RelayNode:   "Tencent SH",
				InboundName: "🇸🇬 Demo SG | VLESS 4",
				ProtoLabel:  "VLESS XHTTP 分离",
				Combo:       ComboVLESSXHTTPSplit,
				XHTTPSplit:  split,
			},
			want: "🇸🇬 Tencent SH -> Demo SG | VLESS XHTTP 分离",
		},
		{
			name: "custom {name} template appends split suffix once",
			tmpl: "{name}",
			node: Node{
				LandingNode: "Landing",
				InboundName: "Landing | VLESS 4",
				InboundTag:  "m7-xhttp-split",
				ProtoLabel:  "VLESS XHTTP 分离",
				Combo:       ComboVLESSXHTTPSplit,
				XHTTPSplit:  split,
			},
			want: "Landing | VLESS 4 · XHTTP 分离",
		},
		{
			name: "custom relay {name} template appends split suffix once",
			tmpl: "{relay} → {name}",
			node: Node{
				LandingNode: "Landing",
				RelayNode:   "Relay",
				InboundName: "Landing | VLESS 4",
				ProtoLabel:  "VLESS XHTTP 分离",
				Combo:       ComboVLESSXHTTPSplit,
				XHTTPSplit:  split,
			},
			want: "Relay → Landing | VLESS 4 · XHTTP 分离",
		},
		{
			name: "inbound name already containing 分离 does not duplicate",
			tmpl: "{name}",
			node: Node{
				LandingNode: "HK",
				InboundName: "HK · XHTTP 分离专线",
				ProtoLabel:  "VLESS XHTTP 分离",
				Combo:       ComboVLESSXHTTPSplit,
				XHTTPSplit:  split,
			},
			want: "HK · XHTTP 分离专线",
		},
		{
			name: "custom template using {protocol} does not duplicate",
			tmpl: "{node} · {protocol}",
			node: Node{
				LandingNode: "JP-1",
				InboundName: "JP-1 | VLESS 4",
				ProtoLabel:  "VLESS XHTTP 分离",
				Combo:       ComboVLESSXHTTPSplit,
				XHTTPSplit:  split,
			},
			want: "JP-1 · VLESS XHTTP 分离",
		},
		{
			name: "non-split VLESS node unchanged",
			tmpl: DefaultNameTemplateDirect,
			node: Node{
				LandingNode: "Landing",
				InboundName: "Landing | VLESS 4",
				ProtoLabel:  "VLESS",
				Combo:       ComboVLESSXHTTPNone,
			},
			want: "Landing | VLESS",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := renderNodeName(tc.tmpl, tc.node); got != tc.want {
				t.Errorf("renderNodeName(%q) = %q, want %q", tc.tmpl, got, tc.want)
			}
		})
	}
}

func TestExpandNodesNamingFormats(t *testing.T) {
	user := store.User{
		ID:         1,
		Name:       "alice",
		UUID:       "11111111-1111-4111-8111-111111111111",
		SnellPSK:   "snellpsk1234567890",
		Enabled:    true,
		SubEntries: store.SubEntriesBoth,
	}
	nodes := map[int64]store.Node{
		1: {ID: 1, Name: "Demo SG", Address: "sg.example.com", CountryCode: "SG", Enabled: true, Sort: 1},
		2: {ID: 2, Name: "Tencent SH", Address: "sh.example.com", CountryCode: "CN", Enabled: true, Sort: 2},
		3: {ID: 3, Name: "HK Mid", Address: "hk.example.com", CountryCode: "HK", Enabled: true, Sort: 3},
		4: {ID: 4, Name: "NoFlag Node", Address: "nf.example.com", CountryCode: "", Enabled: true, Sort: 4},
	}
	snellSettings := `{"version":5,"obfs":"off","ipv6":false,"port_range_start":30000,"port_range_end":30010}`
	inbounds := []store.Inbound{
		// 入站名已自带国旗，默认模板也不应重复出现两个国旗
		{ID: 101, NodeID: 1, Tag: "sg-snell-1", Name: "🇸🇬 Demo SG | Snell", Protocol: wire.ProtoSnell, Port: 0, SettingsJSON: snellSettings, Enabled: true},
		// 同节点同协议第二个入站，用于验证重名去重
		{ID: 102, NodeID: 1, Tag: "sg-snell-2", Name: "🇸🇬 Demo SG | Snell", Protocol: wire.ProtoSnell, Port: 0, SettingsJSON: snellSettings, Enabled: true},
		// 无国家码落地节点
		{ID: 103, NodeID: 4, Tag: "nf-snell", Name: "NoFlag Node | Snell", Protocol: wire.ProtoSnell, Port: 0, SettingsJSON: snellSettings, Enabled: true},
	}
	relays := map[int64][]store.RelayEntry{
		101: {
			// 单跳中转：Tencent SH -> Demo SG（仅用落地国旗 SG，不用入口国旗 CN）
			{
				ForwardID:        201,
				InboundID:        101,
				RelayNodeID:      2,
				EntryNodeName:    "Tencent SH",
				RelayNodeName:    "Tencent SH",
				RelayNodeAddress: "sh.example.com",
				ListenPort:       40000,
				PortSpan:         11,
				EffectiveEnabled: true,
			},
			// 多跳中转：Tencent SH → HK Mid → Demo SG，中间跳 HK Mid 不显示，且与上条同入口同落地同协议触发去重 #2
			{
				ForwardID:        202,
				InboundID:        101,
				RelayNodeID:      2,
				EntryNodeName:    "Tencent SH",
				RelayNodeName:    "Tencent SH → HK Mid",
				RelayNodeAddress: "sh.example.com",
				ListenPort:       40100,
				PortSpan:         11,
				EffectiveEnabled: true,
			},
		},
		103: {
			// 无国家码落地的单跳中转：无国旗且不留前导空格
			{
				ForwardID:        203,
				InboundID:        103,
				RelayNodeID:      2,
				EntryNodeName:    "Tencent SH",
				RelayNodeName:    "Tencent SH",
				RelayNodeAddress: "sh.example.com",
				ListenPort:       40200,
				PortSpan:         11,
				EffectiveEnabled: true,
			},
		},
	}
	userPorts := map[int64]int{101: 30001, 102: 30002, 103: 30003}

	got := ExpandNodes(ExpandInput{
		User:      user,
		Nodes:     nodes,
		Inbounds:  inbounds,
		Relays:    relays,
		UserPorts: userPorts,
	})

	wantNames := []string{
		"🇸🇬 Demo SG | Snell",
		"🇸🇬 Demo SG | Snell #2",
		"🇸🇬 Tencent SH -> Demo SG | Snell",
		"🇸🇬 Tencent SH -> Demo SG | Snell #2",
		"NoFlag Node | Snell",
		"Tencent SH -> NoFlag Node | Snell",
	}
	if len(got) != len(wantNames) {
		t.Fatalf("expected %d nodes, got %d: %+v", len(wantNames), len(got), got)
	}
	for i, want := range wantNames {
		if got[i].Name != want {
			t.Errorf("node[%d].Name = %q, want %q", i, got[i].Name, want)
		}
	}

	// 验证不依赖 EntryNodeName（仅传 RelayNodeName 多跳链路）时，{entry} 也能正确取第一跳，且 {relay} 仍保留完整链路
	gotFallback := ExpandNodes(ExpandInput{
		User: user,
		Nodes: map[int64]store.Node{
			1: {ID: 1, Name: "Demo SG", Address: "sg.example.com", CountryCode: "SG", Enabled: true, Sort: 1},
		},
		Inbounds: []store.Inbound{inbounds[0]},
		Relays: map[int64][]store.RelayEntry{
			101: {
				{
					ForwardID:        301,
					InboundID:        101,
					RelayNodeID:      999,
					RelayNodeName:    "Tencent SH → HK Mid",
					RelayNodeAddress: "sh.example.com",
					ListenPort:       40300,
					PortSpan:         11,
					EffectiveEnabled: true,
				},
			},
		},
		UserPorts: userPorts,
	})
	if len(gotFallback) != 2 || gotFallback[1].Name != "🇸🇬 Tencent SH -> Demo SG | Snell" {
		t.Fatalf("multi-hop fallback naming unexpected: %+v", gotFallback)
	}
	if gotFallback[1].RelayNode != "Tencent SH → HK Mid" {
		t.Fatalf("expected full chain preserved in RelayNode, got %q", gotFallback[1].RelayNode)
	}
}

func jsonQuote(s string) string {
	b := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
	return `"` + b + `"`
}
