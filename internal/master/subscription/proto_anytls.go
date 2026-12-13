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

func parseAnyTLSNode(inb store.Inbound, u store.User, landingNode store.Node, _ map[int64]int, certs map[int64]store.Certificate, log *slog.Logger) (Node, bool) {
	var s wire.AnyTLSSettings
	if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
		return Node{}, false
	}

	secType := s.Security
	if secType == "" {
		secType = "tls"
	}

	n := Node{
		ProtoLabel: ProtocolDisplayName(inb.Protocol, inb.SettingsJSON),
		Server:     landingNode.Address,
		Port:       inb.EffectivePublicPort(),
		UDP:        true,
		Password:   u.AnyTLSPass,
		Security:   secType,
	}

	switch secType {
	case "reality":
		if !applyRealitySettings(&n, s.Reality) {
			return Node{}, false
		}
		n.Combo = ComboAnyTLSReality
	case "tls":
		meta := resolveTLSMeta(inb, s.CertPEM, landingNode.Address, certs)
		n.SNI = meta.SNI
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
		n.Combo = ComboAnyTLSTLS
	default:
		return Node{}, false
	}

	return n, true
}

func renderAnyTLSURI(_ Target, n Node) (string, bool) {
	// AnyTLS + REALITY 不通过通用 URI 下发（已由 capability 过滤，此处再做防御检查）
	if n.Security == "reality" {
		return "", false
	}
	insecureVal := "0"
	if n.Insecure {
		insecureVal = "1"
	}
	params := []queryParam{
		{key: "sni", val: n.SNI},
		{key: "insecure", val: insecureVal},
	}
	q := encodeQuerySorted(params)
	return fmt.Sprintf("anytls://%s@%s/?%s#%s", url.User(n.Password).String(), formatHostPort(n.Server, n.Port), q, encodeFragment(n.Name)), true
}

func renderAnyTLSClash(target Target, n Node) (map[string]any, bool) {
	m := map[string]any{
		"name":     n.Name,
		"type":     "anytls",
		"server":   n.Server,
		"port":     n.Port,
		"password": n.Password,
		"udp":      true,
	}
	if n.SNI != "" {
		m["sni"] = n.SNI
	}
	if n.Security == "reality" {
		if target != TargetMeowX {
			return nil, false
		}
		m["client-fingerprint"] = n.Fingerprint
		ropts := map[string]any{
			"public-key": n.PublicKey,
		}
		if n.ShortID != "" {
			ropts["short-id"] = n.ShortID
		}
		m["reality-opts"] = ropts
	} else if n.Insecure {
		if n.PinSHA256 != "" {
			m["fingerprint"] = n.PinSHA256
		} else {
			m["skip-cert-verify"] = true
		}
	}
	return m, true
}

func renderAnyTLSSingBox(_ Target, n Node) (map[string]any, bool) {
	if n.Security == "reality" {
		return nil, false
	}
	return map[string]any{
		"type":        "anytls",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
		"password":    n.Password,
		"tls":         buildSingBoxTLS(n),
	}, true
}

func renderAnyTLSSurge(n Node) (string, bool) {
	if n.Security == "reality" {
		return "", false
	}
	parts := []string{
		"anytls",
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
	return strings.Join(parts, ", "), true
}
