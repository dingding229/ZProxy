package subscription

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func parseHysteria2Node(inb store.Inbound, u store.User, landingNode store.Node, _ map[int64]int, certs map[int64]store.Certificate, _ *slog.Logger) (Node, bool) {
	var s wire.Hysteria2Settings
	if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
		return Node{}, false
	}

	meta := resolveTLSMeta(inb, s.CertPEM, landingNode.Address, certs)
	n := Node{
		ProtoLabel: ProtocolDisplayName(inb.Protocol, inb.SettingsJSON),
		Server:     landingNode.Address,
		Port:       inb.EffectivePublicPort(),
		UDP:        s.UDP,
		Password:   u.UUID, // 见 docs/design/protocol-contract.md §2
		Security:   "tls",
		SNI:        meta.SNI,
		UpMbps:     s.UpMbps,
		DownMbps:   s.DownMbps,
	}

	if meta.SelfSigned {
		n.Insecure = true
		n.PinSHA256 = meta.PinSHA256
		n.PubKeySHA256 = meta.PubKeySHA256
		n.CertPEM = meta.CertPEM
	}
	if s.ObfsPassword != "" {
		n.Obfs = "salamander"
		n.ObfsPassword = s.ObfsPassword
	}
	if s.PortHopStart > 0 && s.PortHopEnd >= s.PortHopStart {
		n.PortHopping = fmt.Sprintf("%d-%d", s.PortHopStart, s.PortHopEnd)
	}

	switch {
	case n.PortHopping != "":
		n.Combo = ComboHysteria2PortHopping
	case n.Obfs == "salamander":
		n.Combo = ComboHysteria2Salamander
	default:
		n.Combo = ComboHysteria2
	}
	return n, true
}

func renderHysteria2URI(_ Target, n Node) (string, bool) {
	params := []queryParam{
		{key: "sni", val: n.SNI},
	}
	if n.Obfs == "salamander" && n.ObfsPassword != "" {
		params = append(params,
			queryParam{key: "obfs", val: "salamander"},
			queryParam{key: "obfs-password", val: n.ObfsPassword},
		)
	}
	if n.PinSHA256 != "" {
		params = append(params, queryParam{key: "pinSHA256", val: n.PinSHA256})
	} else if n.Insecure {
		params = append(params, queryParam{key: "insecure", val: "1"})
	}
	if n.PortHopping != "" {
		params = append(params, queryParam{key: "mport", val: n.PortHopping})
	}
	q := encodeQuerySorted(params)
	return fmt.Sprintf("hysteria2://%s@%s?%s#%s", url.User(n.Password).String(), formatHostPort(n.Server, n.Port), q, encodeFragment(n.Name)), true
}

func renderHysteria2Clash(_ Target, n Node) (map[string]any, bool) {
	m := map[string]any{
		"name":     n.Name,
		"type":     "hysteria2",
		"server":   n.Server,
		"port":     n.Port,
		"password": n.Password,
	}
	if n.SNI != "" {
		m["sni"] = n.SNI
	}
	if n.Obfs == "salamander" && n.ObfsPassword != "" {
		m["obfs"] = "salamander"
		m["obfs-password"] = n.ObfsPassword
	}
	if n.PinSHA256 != "" {
		m["fingerprint"] = n.PinSHA256
	} else if n.Insecure {
		m["skip-cert-verify"] = true
	}
	if n.PortHopping != "" {
		m["ports"] = n.PortHopping
	}
	if n.UpMbps > 0 {
		m["up"] = fmt.Sprintf("%d Mbps", n.UpMbps)
	}
	if n.DownMbps > 0 {
		m["down"] = fmt.Sprintf("%d Mbps", n.DownMbps)
	}
	return m, true
}

func renderHysteria2SingBox(_ Target, n Node) (map[string]any, bool) {
	ob := map[string]any{
		"type":        "hysteria2",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
		"password":    n.Password,
		"tls":         buildSingBoxTLS(n),
	}
	if n.Obfs == "salamander" && n.ObfsPassword != "" {
		ob["obfs"] = map[string]any{
			"type":     "salamander",
			"password": n.ObfsPassword,
		}
	}
	if n.PortHopping != "" {
		// sing-box 1.12+ server_ports 使用 "start:end" 格式
		ob["server_ports"] = []string{strings.ReplaceAll(n.PortHopping, "-", ":")}
	}
	if n.UpMbps > 0 {
		ob["up_mbps"] = n.UpMbps
	}
	if n.DownMbps > 0 {
		ob["down_mbps"] = n.DownMbps
	}
	return ob, true
}

func renderHysteria2Surge(n Node) (string, bool) {
	parts := []string{
		"hysteria2",
		n.Server,
		fmt.Sprintf("%d", n.Port),
		"password=" + n.Password,
	}
	if n.SNI != "" {
		parts = append(parts, "sni="+n.SNI)
	}
	if n.Obfs == "salamander" && n.ObfsPassword != "" {
		parts = append(parts, "salamander-password="+n.ObfsPassword)
	}
	if n.PinSHA256 != "" {
		parts = append(parts, "server-cert-fingerprint-sha256="+n.PinSHA256)
	} else if n.Insecure {
		parts = append(parts, "skip-cert-verify=true")
	}
	if n.PortHopping != "" {
		parts = append(parts, "port-hopping="+n.PortHopping)
	}
	return strings.Join(parts, ", "), true
}
