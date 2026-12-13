package subscription

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"zproxy/internal/wire"
)

func TestRenderQuanXLoonEgernMetadataAndFormats(t *testing.T) {
	nodes := fixedFixtureNodes()

	// 1. Quantumult X
	qxRes := Render(TargetQX, nodes)
	if qxRes.EffectiveTarget != TargetQX || qxRes.Fallback != "" {
		t.Fatalf("qx unexpected effective/fallback: %s / %q", qxRes.EffectiveTarget, qxRes.Fallback)
	}
	if qxRes.ContentType != "text/plain; charset=utf-8" || qxRes.FileExt != ".txt" {
		t.Fatalf("qx unexpected content-type/ext: %s / %s", qxRes.ContentType, qxRes.FileExt)
	}
	for _, mustHave := range []string{
		"socks5=jp1.example.com:1080",
		"shadowsocks=jp1.example.com:8388, method=2022-blake3-aes-128-gcm",
		"shadowsocks=jp1.example.com:8389, method=aes-256-gcm",
		"vless=jp1.example.com:443, method=none",
		"reality-base64-pubkey=dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
		"vless-flow=xtls-rprx-vision",
		"trojan=jp1.example.com:",
		"vmess=jp1.example.com:",
		"hysteria2=jp1.example.com:",
		"anytls=jp1.example.com:",
		"tls-verification=true",
	} {
		if !strings.Contains(qxRes.Content, mustHave) {
			t.Errorf("qx output missing %q\n%s", mustHave, qxRes.Content)
		}
	}
	for _, mustNotHave := range []string{
		"2022-blake3-chacha20-poly1305",
		"snell",
		"xhttp",
		"mlkem768x25519plus",
	} {
		if strings.Contains(strings.ToLower(qxRes.Content), mustNotHave) {
			t.Errorf("qx output should not contain unsupported %q", mustNotHave)
		}
	}

	// 2. Loon
	loonRes := Render(TargetLoon, nodes)
	if loonRes.EffectiveTarget != TargetLoon || loonRes.Fallback != "" {
		t.Fatalf("loon unexpected effective/fallback: %s / %q", loonRes.EffectiveTarget, loonRes.Fallback)
	}
	if loonRes.ContentType != "text/plain; charset=utf-8" || loonRes.FileExt != ".conf" {
		t.Fatalf("loon unexpected content-type/ext: %s / %s", loonRes.ContentType, loonRes.FileExt)
	}
	if !strings.HasPrefix(loonRes.Content, "[Proxy]\n") {
		t.Fatalf("loon output must start with [Proxy], got:\n%s", loonRes.Content)
	}
	for _, mustHave := range []string{
		" = socks5,jp1.example.com,1080",
		" = Shadowsocks,jp1.example.com,8388,2022-blake3-aes-128-gcm",
		" = VLESS,jp1.example.com,443,",
		"transport=xhttp",
		"encryption-mode=native,encryption-rtt=0rtt,encryption-public-keys=dGVzdC1wdWJsaWMta2V5LXBsYWNlaG9sZGVyMTIzNDU",
		"xhttp-download-server=jp1.example.com,xhttp-download-port=8443",
		" = Trojan,jp1.example.com,",
		" = VMess,jp1.example.com,",
		" = Hysteria2,jp1.example.com,",
		" = AnyTLS,jp1.example.com,",
		" = Snell,jp1.example.com,21004,\"snell-psk-v4-test-key-01\",version=4,obfs=http",
	} {
		if !strings.Contains(loonRes.Content, mustHave) {
			t.Errorf("loon output missing %q\n%s", mustHave, loonRes.Content)
		}
	}
	for _, mustNotHave := range []string{
		"2022-blake3-chacha20-poly1305",
		"version=6",
	} {
		if strings.Contains(loonRes.Content, mustNotHave) {
			t.Errorf("loon output should not contain unsupported %q", mustNotHave)
		}
	}

	// 3. Egern — 必须是合法 YAML，且顶层为 proxies 列表
	egernRes := Render(TargetEgern, nodes)
	if egernRes.EffectiveTarget != TargetEgern || egernRes.Fallback != "" {
		t.Fatalf("egern unexpected effective/fallback: %s / %q", egernRes.EffectiveTarget, egernRes.Fallback)
	}
	if egernRes.ContentType != "text/yaml; charset=utf-8" || egernRes.FileExt != ".yaml" {
		t.Fatalf("egern unexpected content-type/ext: %s / %s", egernRes.ContentType, egernRes.FileExt)
	}
	var parsed struct {
		Proxies []map[string]map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(egernRes.Content), &parsed); err != nil {
		t.Fatalf("egern output is not valid yaml: %v\n%s", err, egernRes.Content)
	}
	if len(parsed.Proxies) == 0 {
		t.Fatalf("egern output has empty proxies list")
	}
	seenTypes := map[string]bool{}
	for _, entry := range parsed.Proxies {
		if len(entry) != 1 {
			t.Fatalf("egern proxy entry should have exactly 1 protocol key, got %+v", entry)
		}
		for k := range entry {
			seenTypes[k] = true
		}
	}
	for _, proto := range []string{"socks5", "shadowsocks", "vless", "trojan", "vmess", "hysteria2", "anytls", "snell"} {
		if !seenTypes[proto] {
			t.Errorf("egern output missing protocol %q", proto)
		}
	}
	if !strings.Contains(egernRes.Content, "2022-blake3-chacha20-poly1305") {
		t.Errorf("egern should support 2022-blake3-chacha20-poly1305")
	}
	for _, mustNotHave := range []string{
		"xhttp",
		"mlkem768x25519plus",
	} {
		if strings.Contains(strings.ToLower(egernRes.Content), mustNotHave) {
			t.Errorf("egern output should not contain unsupported %q", mustNotHave)
		}
	}
}

func TestSubFmtNodeLevelEdgeCases(t *testing.T) {
	// 1. 自签证书固定（PinSHA256）vs 无指纹跳过校验
	pin := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	pinnedAnyTLS := Node{
		Name:      "Pinned AnyTLS",
		Protocol:  wire.ProtoAnyTLS,
		Combo:     ComboAnyTLSTLS,
		Server:    "tls.example.com",
		Port:      443,
		UDP:       true,
		Password:  "secret",
		Security:  "tls",
		SNI:       "tls.example.com",
		Insecure:  true,
		PinSHA256: pin,
	}
	qxPin := Render(TargetQX, []Node{pinnedAnyTLS}).Content
	if !strings.Contains(qxPin, "tls-verification=true, tls-cert-sha256="+pin) {
		t.Fatalf("qx pinned cert mismatch: %s", qxPin)
	}
	loonPin := Render(TargetLoon, []Node{pinnedAnyTLS}).Content
	if !strings.Contains(loonPin, "skip-cert-verify=false,tls-cert-sha256="+pin) {
		t.Fatalf("loon pinned cert mismatch: %s", loonPin)
	}
	egernPin := Render(TargetEgern, []Node{pinnedAnyTLS}).Content
	if !strings.Contains(egernPin, "fingerprint_sha256: "+pin) || !strings.Contains(egernPin, "skip_tls_verify: false") {
		t.Fatalf("egern pinned cert mismatch:\n%s", egernPin)
	}

	// 2. Egern Shadowsocks chacha20-ietf-poly1305 -> chacha20-poly1305 映射 + ShadowTLS v3
	ssWithSTLS := Node{
		Name:     "SS ChaCha STLS",
		Protocol: wire.ProtoShadowsocks,
		Combo:    ComboShadowsocksAEAD,
		Server:   "ss.example.com",
		Port:     443,
		UDP:      true,
		Method:   "chacha20-ietf-poly1305",
		Password: "pw",
		ShadowTLS: &ShadowTLSNode{
			Version:  3,
			Password: "stls-pw",
			SNI:      "www.bing.com",
		},
	}
	if ok, _ := CheckNodeSupport(TargetQX, ssWithSTLS); ok {
		t.Fatalf("qx should filter ShadowTLS v3")
	}
	loonSTLS := Render(TargetLoon, []Node{ssWithSTLS}).Content
	if !strings.Contains(loonSTLS, `shadow-tls-password="stls-pw",shadow-tls-sni=www.bing.com,shadow-tls-version=3`) {
		t.Fatalf("loon shadow-tls mismatch:\n%s", loonSTLS)
	}
	egernSTLS := Render(TargetEgern, []Node{ssWithSTLS}).Content
	if !strings.Contains(egernSTLS, "method: chacha20-poly1305") || !strings.Contains(egernSTLS, "shadow_tls:") {
		t.Fatalf("egern chacha20/shadow_tls mismatch:\n%s", egernSTLS)
	}

	// 3. Snell obfs=tls：Loon 过滤，Egern 支持；Snell + ShadowTLS：Loon / Egern 均过滤
	snellTLS := Node{
		Name:         "Snell TLS",
		Protocol:     wire.ProtoSnell,
		Combo:        ComboSnellV4,
		Server:       "snell.example.com",
		Port:         9000,
		UDP:          true,
		SnellVersion: 4,
		SnellObfs:    "tls",
		SnellPSK:     "psk123",
	}
	if ok, _ := CheckNodeSupport(TargetLoon, snellTLS); ok {
		t.Fatalf("loon should filter snell obfs=tls")
	}
	if ok, reason := CheckNodeSupport(TargetEgern, snellTLS); !ok {
		t.Fatalf("egern should support snell obfs=tls, got: %s", reason)
	}
	snellSTLS := snellTLS
	snellSTLS.SnellObfs = "off"
	snellSTLS.ShadowTLS = &ShadowTLSNode{Version: 3, Password: "p", SNI: "www.bing.com"}
	if ok, _ := CheckNodeSupport(TargetLoon, snellSTLS); ok {
		t.Fatalf("loon should filter snell + shadow-tls")
	}
	if ok, _ := CheckNodeSupport(TargetEgern, snellSTLS); ok {
		t.Fatalf("egern should filter snell + shadow-tls")
	}

	// 4. Hysteria2 端口跳跃格式转换（Loon 使用冒号 20000:50000，QX / Egern 保持 20000-50000）
	hy2Hop := Node{
		Name:         "Hy2 Hop",
		Protocol:     wire.ProtoHysteria2,
		Combo:        ComboHysteria2PortHopping,
		Server:       "hy2.example.com",
		Port:         443,
		UDP:          true,
		Password:     "hy2-pw",
		SNI:          "hy2.example.com",
		Obfs:         "salamander",
		ObfsPassword: "obfs-pw",
		PortHopping:  "20000-50000",
		UpMbps:       50,
		DownMbps:     200,
	}
	if got := Render(TargetQX, []Node{hy2Hop}).Content; !strings.Contains(got, "port-hopping=20000-50000, port-hopping-interval=30, download-bandwidth=200") {
		t.Fatalf("qx hy2 hop mismatch:\n%s", got)
	}
	if got := Render(TargetLoon, []Node{hy2Hop}).Content; !strings.Contains(got, `server-ports="20000:50000",hop-interval=30,download-bandwidth=200`) {
		t.Fatalf("loon hy2 hop mismatch:\n%s", got)
	}
	if got := Render(TargetEgern, []Node{hy2Hop}).Content; !strings.Contains(got, "port_hopping: 20000-50000") || !strings.Contains(got, "bandwidth: 50") {
		t.Fatalf("egern hy2 hop mismatch:\n%s", got)
	}

	// 5. 信息节点在 QX / Loon / Egern 均正常渲染
	infoNode := newInfoNode("剩余流量：10.00 GB")
	for _, tgt := range []Target{TargetQX, TargetLoon, TargetEgern} {
		res := Render(tgt, []Node{infoNode})
		if len(res.Nodes) != 1 || !res.Nodes[0].Included || !strings.Contains(res.Content, "剩余流量：10.00 GB") {
			t.Fatalf("target %s failed to render info node: %+v\n%s", tgt, res.Nodes, res.Content)
		}
	}
}
