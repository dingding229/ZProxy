package subscription

import (
	"fmt"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

type quanxRenderer func(n Node, tag string) (string, bool)

var quanxRenderers = map[string]quanxRenderer{
	wire.ProtoSocks5:      renderSocks5QuanX,
	ProtoHTTP:             renderHTTPQuanX,
	wire.ProtoSS2022:      renderSS2022QuanX,
	wire.ProtoShadowsocks: renderShadowsocksQuanX,
	wire.ProtoVLESS:       renderVLESSQuanX,
	wire.ProtoTrojan:      renderTrojanQuanX,
	wire.ProtoVMess:       renderVMessQuanX,
	wire.ProtoAnyTLS:      renderAnyTLSQuanX,
	wire.ProtoHysteria2:   renderHysteria2QuanX,
}

var quanxReservedNames = map[string]bool{
	"direct": true,
	"reject": true,
	"proxy":  true,
}

// renderQuanX 按 Quantumult X server_local 节点列表格式渲染订阅。
// 参考官方文档：https://github.com/crossutility/Quantumult-X/blob/master/sample.conf
// 与 https://github.com/crossutility/Quantumult-X/blob/master/server-complete.snippet
func renderQuanX(nodes []Node) string {
	content, _ := renderQuanXWithLinks(nodes)
	return content
}

func renderQuanXWithLinks(nodes []Node) (string, []string) {
	var lines []string
	links := make([]string, len(nodes))
	usedNames := make(map[string]bool, len(nodes))
	uniqueTag := func(raw string) string {
		base := sanitizeQXTag(raw)
		return allocateUniqueTag(base, "Node", " ", usedNames, quanxReservedNames)
	}
	for i, n := range nodes {
		if n.InfoOnly {
			tag := uniqueTag(n.Name)
			lines = append(lines, fmt.Sprintf(
				"shadowsocks=%s, method=%s, password=%s, fast-open=false, udp-relay=false, tag=%s",
				formatHostPort(infoNodeServer, infoNodePort),
				infoNodeMethod,
				infoNodePassword,
				tag,
			))
			continue
		}
		fn, ok := quanxRenderers[n.Protocol]
		if !ok {
			continue
		}
		sanitized := sanitizeNodeForQX(n)
		tag := uniqueTag(n.Name)
		if line, ok := fn(sanitized, tag); ok && line != "" {
			line = strings.NewReplacer("\r", "", "\n", "").Replace(line)
			lines = append(lines, line)
			links[i] = line
		}
	}
	if len(lines) == 0 {
		return "", links
	}
	return strings.Join(lines, "\n") + "\n", links
}

func renderShadowsocksQuanX(n Node, tag string) (string, bool) {
	if n.ShadowTLS != nil || n.Method == "2022-blake3-chacha20-poly1305" {
		return "", false
	}
	parts := []string{
		"shadowsocks=" + formatHostPort(n.Server, n.Port),
		"method=" + n.Method,
		"password=" + n.Password,
		"fast-open=false",
		"udp-relay=" + strconv.FormatBool(n.UDP),
		"tag=" + tag,
	}
	return strings.Join(parts, ", "), true
}

func renderSS2022QuanX(n Node, tag string) (string, bool) {
	return renderShadowsocksQuanX(n, tag)
}

func renderVMessQuanX(n Node, tag string) (string, bool) {
	parts := []string{
		"vmess=" + formatHostPort(n.Server, n.Port),
		"method=aes-128-gcm",
		"password=" + n.UUID,
	}
	switch n.Transport {
	case "ws":
		path := n.WSPath
		if path == "" {
			path = "/"
		}
		if n.Security == "tls" {
			parts = append(parts, "obfs=wss")
			host := n.WSHost
			if host == "" {
				host = n.SNI
			}
			if host != "" {
				parts = append(parts, "obfs-host="+host)
			}
			parts = append(parts, "obfs-uri="+path)
			parts = appendQXTLSVerify(parts, n)
		} else {
			parts = append(parts, "obfs=ws")
			if n.WSHost != "" {
				parts = append(parts, "obfs-host="+n.WSHost)
			}
			parts = append(parts, "obfs-uri="+path)
		}
	default: // tcp
		if n.Security == "tls" {
			parts = append(parts, "obfs=over-tls")
			if n.SNI != "" {
				parts = append(parts, "obfs-host="+n.SNI)
			}
			parts = appendQXTLSVerify(parts, n)
		}
	}
	parts = append(parts,
		"fast-open=false",
		"udp-relay="+strconv.FormatBool(n.UDP),
		"tag="+tag,
	)
	return strings.Join(parts, ", "), true
}

func renderVLESSQuanX(n Node, tag string) (string, bool) {
	if (n.Encryption != "" && n.Encryption != "none") ||
		n.Transport == "grpc" ||
		n.Transport == "xhttp" ||
		n.XHTTPSplit != nil {
		return "", false
	}
	parts := []string{
		"vless=" + formatHostPort(n.Server, n.Port),
		"method=none",
		"password=" + n.UUID,
	}
	switch n.Transport {
	case "ws":
		path := n.WSPath
		if path == "" {
			path = "/"
		}
		if n.Security == "tls" {
			parts = append(parts, "obfs=wss")
			host := n.WSHost
			if host == "" {
				host = n.SNI
			}
			if host != "" {
				parts = append(parts, "obfs-host="+host)
			}
			parts = append(parts, "obfs-uri="+path)
			parts = appendQXTLSVerify(parts, n)
		} else {
			parts = append(parts, "obfs=ws")
			if n.WSHost != "" {
				parts = append(parts, "obfs-host="+n.WSHost)
			}
			parts = append(parts, "obfs-uri="+path)
		}
	default: // tcp
		switch n.Security {
		case "reality":
			parts = append(parts, "obfs=over-tls")
			if n.SNI != "" {
				parts = append(parts, "obfs-host="+n.SNI)
			}
			parts = append(parts, "reality-base64-pubkey="+n.PublicKey)
			if n.ShortID != "" {
				parts = append(parts, "reality-hex-shortid="+n.ShortID)
			}
			if n.Flow != "" {
				parts = append(parts, "vless-flow="+n.Flow)
			}
		case "tls":
			parts = append(parts, "obfs=over-tls")
			if n.SNI != "" {
				parts = append(parts, "obfs-host="+n.SNI)
			}
			if n.Flow != "" {
				parts = append(parts, "vless-flow="+n.Flow)
			}
			parts = appendQXTLSVerify(parts, n)
		}
	}
	parts = append(parts,
		"fast-open=false",
		"udp-relay="+strconv.FormatBool(n.UDP),
		"tag="+tag,
	)
	return strings.Join(parts, ", "), true
}

func renderTrojanQuanX(n Node, tag string) (string, bool) {
	if n.Transport == "grpc" {
		return "", false
	}
	parts := []string{
		"trojan=" + formatHostPort(n.Server, n.Port),
		"password=" + n.Password,
		"over-tls=true",
	}
	if n.SNI != "" {
		parts = append(parts, "tls-host="+n.SNI)
	}
	if n.Security == "reality" {
		parts = append(parts, "reality-base64-pubkey="+n.PublicKey)
		if n.ShortID != "" {
			parts = append(parts, "reality-hex-shortid="+n.ShortID)
		}
	} else {
		parts = appendQXTLSVerify(parts, n)
	}
	parts = append(parts,
		"fast-open=false",
		"udp-relay="+strconv.FormatBool(n.UDP),
		"tag="+tag,
	)
	return strings.Join(parts, ", "), true
}

func renderHysteria2QuanX(n Node, tag string) (string, bool) {
	parts := []string{
		"hysteria2=" + formatHostPort(n.Server, n.Port),
		"password=" + n.Password,
	}
	if n.Obfs == "salamander" && n.ObfsPassword != "" {
		parts = append(parts, "salamander-password="+n.ObfsPassword)
	}
	if n.PortHopping != "" {
		parts = append(parts, "port-hopping="+n.PortHopping, "port-hopping-interval=30")
	}
	if n.DownMbps > 0 {
		parts = append(parts, "download-bandwidth="+strconv.Itoa(n.DownMbps))
	}
	if n.SNI != "" {
		parts = append(parts, "tls-host="+n.SNI)
	}
	parts = appendQXTLSVerify(parts, n)
	parts = append(parts,
		"udp-relay=true",
		"tag="+tag,
	)
	return strings.Join(parts, ", "), true
}

func renderAnyTLSQuanX(n Node, tag string) (string, bool) {
	parts := []string{
		"anytls=" + formatHostPort(n.Server, n.Port),
		"password=" + n.Password,
		"over-tls=true",
	}
	if n.SNI != "" {
		parts = append(parts, "tls-host="+n.SNI)
	}
	if n.Security == "reality" {
		parts = append(parts, "reality-base64-pubkey="+n.PublicKey)
		if n.ShortID != "" {
			parts = append(parts, "reality-hex-shortid="+n.ShortID)
		}
	} else {
		parts = appendQXTLSVerify(parts, n)
	}
	parts = append(parts,
		"udp-relay=true",
		"tag="+tag,
	)
	return strings.Join(parts, ", "), true
}

func renderSocks5QuanX(n Node, tag string) (string, bool) {
	parts := []string{
		"socks5=" + formatHostPort(n.Server, n.Port),
	}
	if n.Username != "" {
		parts = append(parts, "username="+n.Username)
	}
	if n.Password != "" {
		parts = append(parts, "password="+n.Password)
	}
	parts = append(parts,
		"fast-open=false",
		"udp-relay="+strconv.FormatBool(n.UDP),
		"tag="+tag,
	)
	return strings.Join(parts, ", "), true
}

// appendQXTLSVerify 按 Quantumult X 文档约定显式输出 tls-verification（QX 默认省略时为 false）。
// 自签证书有 SHA-256 指纹时使用 tls-cert-sha256 固定并开启 tls-verification=true；无指纹时回退 tls-verification=false。
func appendQXTLSVerify(parts []string, n Node) []string {
	if n.Insecure {
		if n.PinSHA256 != "" {
			return append(parts, "tls-verification=true", "tls-cert-sha256="+n.PinSHA256)
		}
		return append(parts, "tls-verification=false")
	}
	return append(parts, "tls-verification=true")
}

func sanitizeQXTag(name string) string {
	r := strings.NewReplacer(",", " ", "=", " ", "\r", "", "\n", "")
	s := strings.TrimSpace(r.Replace(name))
	s = strings.TrimLeft(s, "#;[] \t")
	return strings.TrimSpace(s)
}

func sanitizeQXValue(v string) string {
	return strings.NewReplacer("\r", "", "\n", "", ",", "").Replace(v)
}

func sanitizeNodeForQX(n Node) Node {
	n.Server = sanitizeQXValue(n.Server)
	n.Method = sanitizeQXValue(n.Method)
	n.Password = sanitizeQXValue(n.Password)
	n.Username = sanitizeQXValue(n.Username)
	n.UUID = sanitizeQXValue(n.UUID)
	n.SNI = sanitizeQXValue(n.SNI)
	n.WSPath = sanitizeQXValue(n.WSPath)
	n.WSHost = sanitizeQXValue(n.WSHost)
	n.ShortID = sanitizeQXValue(n.ShortID)
	n.PublicKey = sanitizeQXValue(n.PublicKey)
	n.Flow = sanitizeQXValue(n.Flow)
	n.PinSHA256 = sanitizeQXValue(n.PinSHA256)
	n.Obfs = sanitizeQXValue(n.Obfs)
	n.ObfsPassword = sanitizeQXValue(n.ObfsPassword)
	n.PortHopping = sanitizeQXValue(n.PortHopping)
	return n
}
