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

func parseTrojanNode(inb store.Inbound, u store.User, landingNode store.Node, _ map[int64]int, certs map[int64]store.Certificate, log *slog.Logger) (Node, bool) {
	var s wire.TrojanSettings
	if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
		return Node{}, false
	}

	transport := s.Transport.Type
	if transport == "" {
		transport = "tcp"
	}
	secType := s.Security.Type
	if secType == "" {
		secType = "tls"
	}

	n := Node{
		ProtoLabel: ProtocolDisplayName(inb.Protocol, inb.SettingsJSON),
		Server:     landingNode.Address,
		Port:       inb.EffectivePublicPort(),
		UDP:        s.UDP,
		Password:   u.UUID, // 见 docs/design/protocol-contract.md §2
		Transport:  transport,
		Security:   secType,
	}

	if transport == "grpc" {
		n.GRPCServiceName = s.Transport.ServiceName
	}

	switch secType {
	case "reality":
		if !applyRealitySettings(&n, s.Security.Reality) {
			return Node{}, false
		}
	case "tls":
		meta := resolveTLSMeta(inb, s.Security.CertPEM, landingNode.Address, certs)
		n.SNI = meta.SNI
		n.ALPN = append([]string(nil), s.Security.ALPN...)
		if meta.SelfSigned {
			n.Insecure = true
			n.PinSHA256 = meta.PinSHA256
			n.PubKeySHA256 = meta.PubKeySHA256
			n.CertPEM = meta.CertPEM
			if log != nil {
				log.Debug("subscription: self-signed TLS certificate detected, emitting certificate pinning",
					"inbound_id", inb.ID, "protocol", inb.Protocol)
			}
		}
	default:
		return Node{}, false
	}

	switch {
	case transport == "grpc" && secType == "reality":
		n.Combo = ComboTrojanGRPCReality
	case transport == "grpc":
		n.Combo = ComboTrojanGRPCTLS
	case secType == "reality":
		n.Combo = ComboTrojanTCPReality
	default:
		n.Combo = ComboTrojanTCPTLS
	}
	return n, true
}

func renderTrojanURI(target Target, n Node) (string, bool) {
	params := []queryParam{
		{key: "security", val: n.Security},
		{key: "type", val: n.Transport},
		{key: "sni", val: n.SNI},
	}
	if len(n.ALPN) > 0 {
		params = append(params, queryParam{key: "alpn", val: strings.Join(n.ALPN, ",")})
	}
	if n.Security == "tls" && n.Insecure {
		if target != TargetShadowrocket && n.PinSHA256 != "" {
			params = append(params, queryParam{key: "pcs", val: n.PinSHA256})
		} else {
			params = append(params, queryParam{key: "allowInsecure", val: "1"})
		}
	}
	if n.Security == "reality" {
		params = append(params,
			queryParam{key: "fp", val: n.Fingerprint},
			queryParam{key: "pbk", val: n.PublicKey},
			queryParam{key: "sid", val: n.ShortID},
			queryParam{key: "spx", val: n.SpiderX},
		)
	}
	if n.Transport == "grpc" {
		params = append(params,
			queryParam{key: "serviceName", val: n.GRPCServiceName},
			queryParam{key: "mode", val: "gun"},
		)
	}
	q := encodeQuerySorted(params)
	return fmt.Sprintf("trojan://%s@%s?%s#%s", url.User(n.Password).String(), formatHostPort(n.Server, n.Port), q, encodeFragment(n.Name)), true
}

func renderTrojanClash(_ Target, n Node) (map[string]any, bool) {
	m := map[string]any{
		"name":     n.Name,
		"type":     "trojan",
		"server":   n.Server,
		"port":     n.Port,
		"password": n.Password,
		"udp":      n.UDP,
	}
	if n.SNI != "" {
		m["sni"] = n.SNI
	}
	if len(n.ALPN) > 0 {
		m["alpn"] = n.ALPN
	}
	if n.Security == "tls" && n.Insecure {
		if n.PinSHA256 != "" {
			m["fingerprint"] = n.PinSHA256
		} else {
			m["skip-cert-verify"] = true
		}
	}
	if n.Security == "reality" {
		m["client-fingerprint"] = n.Fingerprint
		ropts := map[string]any{
			"public-key": n.PublicKey,
		}
		if n.ShortID != "" {
			ropts["short-id"] = n.ShortID
		}
		m["reality-opts"] = ropts
	}
	if n.Transport == "grpc" {
		m["network"] = "grpc"
		m["grpc-opts"] = map[string]any{"grpc-service-name": n.GRPCServiceName}
	}
	return m, true
}

func renderTrojanSingBox(_ Target, n Node) (map[string]any, bool) {
	ob := map[string]any{
		"type":        "trojan",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
		"password":    n.Password,
		"tls":         buildSingBoxTLS(n),
	}
	if tr := buildSingBoxTransport(n); tr != nil {
		ob["transport"] = tr
	}
	return ob, true
}

func renderTrojanSurge(n Node) (string, bool) {
	parts := []string{
		"trojan",
		n.Server,
		fmt.Sprintf("%d", n.Port),
		"password=" + n.Password,
	}
	if n.SNI != "" {
		parts = append(parts, "sni="+n.SNI)
	}
	if n.Insecure {
		if n.PinSHA256 != "" {
			parts = append(parts, "server-cert-fingerprint-sha256="+n.PinSHA256)
		} else {
			parts = append(parts, "skip-cert-verify=true")
		}
	}
	if n.UDP {
		parts = append(parts, "udp-relay=true")
	}
	return strings.Join(parts, ", "), true
}
