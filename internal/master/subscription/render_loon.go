package subscription

import (
	"fmt"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

type loonRenderer func(n Node) (string, bool)

var loonRenderers = map[string]loonRenderer{
	wire.ProtoSocks5:      renderSocks5Loon,
	ProtoHTTP:             renderHTTPLoon,
	wire.ProtoSS2022:      renderSS2022Loon,
	wire.ProtoShadowsocks: renderShadowsocksLoon,
	wire.ProtoVLESS:       renderVLESSLoon,
	wire.ProtoTrojan:      renderTrojanLoon,
	wire.ProtoVMess:       renderVMessLoon,
	wire.ProtoAnyTLS:      renderAnyTLSLoon,
	wire.ProtoHysteria2:   renderHysteria2Loon,
	wire.ProtoSnell:       renderSnellLoon,
}

var loonReservedNames = map[string]bool{
	"direct": true,
	"reject": true,
	"proxy":  true,
}

// renderLoon 按 Loon [Proxy] 节点列表格式渲染订阅。
// 参考官方文档：https://nsloon.app/docs/Node
func renderLoon(nodes []Node) string {
	content, _ := renderLoonWithLinks(nodes)
	return content
}

func renderLoonWithLinks(nodes []Node) (string, []string) {
	var proxyLines []string
	links := make([]string, len(nodes))
	usedNames := make(map[string]bool, len(nodes))
	uniqueName := func(raw string) string {
		base := sanitizeLoonName(raw)
		return allocateUniqueTag(base, "Node", " ", usedNames, loonReservedNames)
	}
	for i, n := range nodes {
		if n.InfoOnly {
			sName := uniqueName(n.Name)
			proxyLines = append(proxyLines, fmt.Sprintf(
				"%s = Shadowsocks,%s,%d,%s,%q",
				sName, infoNodeServer, infoNodePort, infoNodeMethod, infoNodePassword,
			))
			continue
		}
		fn, ok := loonRenderers[n.Protocol]
		if !ok {
			continue
		}
		if line, ok := fn(sanitizeNodeForLoon(n)); ok && line != "" {
			line = strings.NewReplacer("\r", "", "\n", "").Replace(line)
			sName := uniqueName(n.Name)
			fullLine := sName + " = " + line
			proxyLines = append(proxyLines, fullLine)
			links[i] = fullLine
		}
	}

	var b strings.Builder
	b.WriteString("[Proxy]\n")
	for _, line := range proxyLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String(), links
}

func renderShadowsocksLoon(n Node) (string, bool) {
	if n.Method == "2022-blake3-chacha20-poly1305" {
		return "", false
	}
	parts := []string{
		"Shadowsocks",
		n.Server,
		strconv.Itoa(n.Port),
		n.Method,
		quoteLoon(n.Password),
	}
	if n.ShadowTLS != nil {
		parts = append(parts,
			"shadow-tls-password="+quoteLoon(n.ShadowTLS.Password),
			"shadow-tls-sni="+n.ShadowTLS.SNI,
			"shadow-tls-version=3",
		)
	}
	if n.UDP {
		parts = append(parts, "udp=true")
	}
	return strings.Join(parts, ","), true
}

func renderSS2022Loon(n Node) (string, bool) {
	return renderShadowsocksLoon(n)
}

func renderVMessLoon(n Node) (string, bool) {
	transport := n.Transport
	if transport == "" {
		transport = "tcp"
	}
	parts := []string{
		"VMess",
		n.Server,
		strconv.Itoa(n.Port),
		"aes-128-gcm",
		quoteLoon(n.UUID),
		"transport=" + transport,
		"alterId=0",
	}
	if transport == "ws" {
		path := n.WSPath
		if path == "" {
			path = "/"
		}
		parts = append(parts, "path="+quoteLoon(path))
		if n.WSHost != "" {
			parts = append(parts, "host="+quoteLoon(n.WSHost))
		}
	}
	if n.Security == "tls" {
		parts = append(parts, "over-tls=true")
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		parts = appendLoonTLSVerify(parts, n)
	}
	if n.UDP {
		parts = append(parts, "udp=true")
	}
	return strings.Join(parts, ","), true
}

func renderVLESSLoon(n Node) (string, bool) {
	transport := n.Transport
	if transport == "" {
		transport = "tcp"
	}
	parts := []string{
		"VLESS",
		n.Server,
		strconv.Itoa(n.Port),
		quoteLoon(n.UUID),
		"transport=" + transport,
	}
	switch transport {
	case "ws":
		path := n.WSPath
		if path == "" {
			path = "/"
		}
		parts = append(parts, "path="+quoteLoon(path))
		if n.WSHost != "" {
			parts = append(parts, "host="+quoteLoon(n.WSHost))
		}
	case "grpc":
		if n.GRPCServiceName != "" {
			parts = append(parts, "grpc-service-name="+quoteLoon(n.GRPCServiceName))
		}
	case "xhttp":
		path := n.XHTTPPath
		if path == "" {
			path = "/"
		}
		mode := n.XHTTPMode
		if mode == "" {
			mode = "auto"
		}
		parts = append(parts, "path="+quoteLoon(path))
		if n.XHTTPHost != "" {
			parts = append(parts, "host="+quoteLoon(n.XHTTPHost))
		}
		parts = append(parts, "xhttp-mode="+mode)
	}

	if n.Flow != "" {
		parts = append(parts, "flow="+n.Flow)
	}

	switch n.Security {
	case "reality":
		parts = append(parts, "over-tls=true")
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		parts = append(parts, "public-key="+quoteLoon(n.PublicKey))
		if n.ShortID != "" {
			parts = append(parts, "short-id="+n.ShortID)
		}
		parts = append(parts, "tls-profile=chrome")
	case "tls":
		parts = append(parts, "over-tls=true")
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		parts = appendLoonTLSVerify(parts, n)
	}

	if n.Encryption != "" && n.Encryption != "none" {
		if mode, rtt, padding, pubKeys, ok := parseVLESSEncryptionForLoon(n.Encryption); ok {
			parts = append(parts,
				"encryption-mode="+mode,
				"encryption-rtt="+rtt,
				"encryption-public-keys="+pubKeys,
			)
			if padding != "" {
				parts = append(parts, "encryption-padding="+padding)
			}
		}
	}

	if n.XHTTPSplit != nil {
		dl := n.XHTTPSplit
		parts = append(parts,
			"xhttp-download-server="+sanitizeLoonValue(dl.Address),
			"xhttp-download-port="+strconv.Itoa(dl.Port),
			"xhttp-download-over-tls=true",
		)
		if dl.SNI != "" {
			parts = append(parts, "xhttp-download-sni="+sanitizeLoonValue(dl.SNI))
		}
		if dl.PublicKey != "" {
			parts = append(parts, "xhttp-download-public-key="+quoteLoon(dl.PublicKey))
		}
		if dl.ShortID != "" {
			parts = append(parts, "xhttp-download-short-id="+sanitizeLoonValue(dl.ShortID))
		}
		if dl.Path != "" {
			parts = append(parts, "xhttp-download-path="+quoteLoon(dl.Path))
		}
		if dl.Host != "" {
			parts = append(parts, "xhttp-download-host="+quoteLoon(dl.Host))
		}
	}

	if n.UDP {
		parts = append(parts, "udp=true")
	}
	return strings.Join(parts, ","), true
}

// parseVLESSEncryptionForLoon 将 Xray 客户端 encryption 参数串拆解为 Loon 的独立字段。
// 输入形如：mlkem768x25519plus.<mode>.<rtt>.[<padding>...].<pubkey1>[.<pubkey2>...]
func parseVLESSEncryptionForLoon(enc string) (mode, rtt, padding, pubKeys string, ok bool) {
	segs := strings.Split(strings.TrimSpace(enc), ".")
	if len(segs) < 4 || segs[0] != "mlkem768x25519plus" {
		return "", "", "", "", false
	}
	mode = segs[1]
	rtt = segs[2]
	var padParts, keyParts []string
	for _, seg := range segs[3:] {
		if len(seg) < 20 {
			padParts = append(padParts, seg)
		} else {
			keyParts = append(keyParts, seg)
		}
	}
	if len(keyParts) == 0 {
		return "", "", "", "", false
	}
	return mode, rtt, strings.Join(padParts, "."), strings.Join(keyParts, "."), true
}

func renderTrojanLoon(n Node) (string, bool) {
	transport := n.Transport
	if transport == "" {
		transport = "tcp"
	}
	parts := []string{
		"Trojan",
		n.Server,
		strconv.Itoa(n.Port),
		quoteLoon(n.Password),
		"transport=" + transport,
	}
	if transport == "grpc" && n.GRPCServiceName != "" {
		parts = append(parts, "grpc-service-name="+quoteLoon(n.GRPCServiceName))
	}
	if n.SNI != "" {
		parts = append(parts, "sni="+n.SNI)
	}
	if n.Security == "reality" {
		parts = append(parts, "public-key="+quoteLoon(n.PublicKey))
		if n.ShortID != "" {
			parts = append(parts, "short-id="+n.ShortID)
		}
		parts = append(parts, "tls-profile=chrome")
	} else {
		parts = appendLoonTLSVerify(parts, n)
	}
	if n.UDP {
		parts = append(parts, "udp=true")
	}
	return strings.Join(parts, ","), true
}

func renderHysteria2Loon(n Node) (string, bool) {
	parts := []string{
		"Hysteria2",
		n.Server,
		strconv.Itoa(n.Port),
		quoteLoon(n.Password),
	}
	if n.SNI != "" {
		parts = append(parts, "sni="+n.SNI)
	}
	parts = appendLoonTLSVerify(parts, n)
	if n.Obfs == "salamander" && n.ObfsPassword != "" {
		parts = append(parts, "salamander-password="+n.ObfsPassword)
	}
	if n.PortHopping != "" {
		// Loon server-ports 使用冒号表示端口范围，如 "20000:50000"
		loonPorts := strings.ReplaceAll(n.PortHopping, "-", ":")
		parts = append(parts, "server-ports="+quoteLoon(loonPorts), "hop-interval=30")
	}
	if n.DownMbps > 0 {
		parts = append(parts, "download-bandwidth="+strconv.Itoa(n.DownMbps))
	}
	parts = append(parts, "udp=true")
	return strings.Join(parts, ","), true
}

func renderAnyTLSLoon(n Node) (string, bool) {
	parts := []string{
		"AnyTLS",
		n.Server,
		strconv.Itoa(n.Port),
		quoteLoon(n.Password),
	}
	if n.SNI != "" {
		parts = append(parts, "sni="+n.SNI)
	}
	if n.Security == "reality" {
		parts = append(parts, "public-key="+quoteLoon(n.PublicKey))
		if n.ShortID != "" {
			parts = append(parts, "short-id="+n.ShortID)
		}
		parts = append(parts, "tls-profile=chrome")
	} else {
		parts = appendLoonTLSVerify(parts, n)
	}
	parts = append(parts, "udp=true")
	return strings.Join(parts, ","), true
}

func renderSnellLoon(n Node) (string, bool) {
	if (n.SnellVersion != 4 && n.SnellVersion != 5) || n.SnellObfs == "tls" || n.ShadowTLS != nil {
		return "", false
	}
	parts := []string{
		"Snell",
		n.Server,
		strconv.Itoa(n.Port),
		quoteLoon(n.SnellPSK),
		"version=" + strconv.Itoa(n.SnellVersion),
	}
	if n.SnellObfs == "http" {
		parts = append(parts, "obfs=http")
	}
	if n.UDP {
		parts = append(parts, "udp=true")
	}
	return strings.Join(parts, ","), true
}

func renderSocks5Loon(n Node) (string, bool) {
	parts := []string{
		"socks5",
		n.Server,
		strconv.Itoa(n.Port),
	}
	if n.Username != "" || n.Password != "" {
		parts = append(parts, quoteLoon(n.Username), quoteLoon(n.Password))
	}
	if n.UDP {
		parts = append(parts, "udp=true")
	}
	return strings.Join(parts, ","), true
}

func appendLoonTLSVerify(parts []string, n Node) []string {
	if n.Insecure {
		if n.PinSHA256 != "" {
			return append(parts, "skip-cert-verify=false", "tls-cert-sha256="+n.PinSHA256)
		}
		return append(parts, "skip-cert-verify=true")
	}
	return append(parts, "skip-cert-verify=false")
}

func sanitizeLoonName(name string) string {
	r := strings.NewReplacer(",", " ", "=", " ", "\r", "", "\n", "")
	s := strings.TrimSpace(r.Replace(name))
	s = strings.TrimLeft(s, "#;[] \t")
	return strings.TrimSpace(s)
}

func sanitizeLoonValue(v string) string {
	return strings.NewReplacer("\r", "", "\n", "", ",", "", "\"", "").Replace(v)
}

func quoteLoon(v string) string {
	return `"` + sanitizeLoonValue(v) + `"`
}

func sanitizeNodeForLoon(n Node) Node {
	n.Server = sanitizeLoonValue(n.Server)
	n.Method = sanitizeLoonValue(n.Method)
	n.Password = sanitizeLoonValue(n.Password)
	n.Username = sanitizeLoonValue(n.Username)
	n.UUID = sanitizeLoonValue(n.UUID)
	n.SNI = sanitizeLoonValue(n.SNI)
	n.WSPath = sanitizeLoonValue(n.WSPath)
	n.WSHost = sanitizeLoonValue(n.WSHost)
	n.GRPCServiceName = sanitizeLoonValue(n.GRPCServiceName)
	n.XHTTPPath = sanitizeLoonValue(n.XHTTPPath)
	n.XHTTPHost = sanitizeLoonValue(n.XHTTPHost)
	n.XHTTPMode = sanitizeLoonValue(n.XHTTPMode)
	n.ShortID = sanitizeLoonValue(n.ShortID)
	n.PublicKey = sanitizeLoonValue(n.PublicKey)
	n.Flow = sanitizeLoonValue(n.Flow)
	n.Encryption = sanitizeLoonValue(n.Encryption)
	n.PinSHA256 = sanitizeLoonValue(n.PinSHA256)
	n.Obfs = sanitizeLoonValue(n.Obfs)
	n.ObfsPassword = sanitizeLoonValue(n.ObfsPassword)
	n.PortHopping = sanitizeLoonValue(n.PortHopping)
	n.SnellPSK = sanitizeLoonValue(n.SnellPSK)
	n.SnellObfs = sanitizeLoonValue(n.SnellObfs)
	if n.ShadowTLS != nil {
		cp := *n.ShadowTLS
		cp.Password = sanitizeLoonValue(cp.Password)
		cp.SNI = sanitizeLoonValue(cp.SNI)
		n.ShadowTLS = &cp
	}
	return n
}
