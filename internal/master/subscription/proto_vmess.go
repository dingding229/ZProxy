package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func parseVMessNode(inb store.Inbound, u store.User, landingNode store.Node, _ map[int64]int, certs map[int64]store.Certificate, log *slog.Logger) (Node, bool) {
	var s wire.VMessSettings
	if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
		return Node{}, false
	}

	transport := s.Transport.Type
	if transport == "" {
		transport = "tcp"
	}
	secType := s.Security.Type
	if secType == "" {
		secType = "none"
	}

	n := Node{
		ProtoLabel: ProtocolDisplayName(inb.Protocol, inb.SettingsJSON),
		Server:     landingNode.Address,
		Port:       inb.EffectivePublicPort(),
		UDP:        s.UDP,
		UUID:       u.UUID,
		Transport:  transport,
		Security:   secType,
	}

	if transport == "ws" {
		n.WSPath = s.Transport.Path
		if n.WSPath == "" {
			n.WSPath = "/"
		}
		n.WSHost = s.Transport.Host
	}

	if secType == "tls" {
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
	}

	switch {
	case transport == "ws" && secType == "tls":
		n.Combo = ComboVMessWSTLS
	case transport == "ws":
		n.Combo = ComboVMessWSNone
	case secType == "tls":
		n.Combo = ComboVMessTCPTLS
	default:
		n.Combo = ComboVMessTCPNone
	}
	return n, true
}

func renderVMessURI(_ Target, n Node) (string, bool) {
	type vmessPayload struct {
		V             string `json:"v"`
		PS            string `json:"ps"`
		Add           string `json:"add"`
		Port          string `json:"port"`
		ID            string `json:"id"`
		Aid           string `json:"aid"`
		Scy           string `json:"scy"`
		Net           string `json:"net"`
		Type          string `json:"type"`
		Host          string `json:"host"`
		Path          string `json:"path"`
		TLS           string `json:"tls"`
		SNI           string `json:"sni"`
		ALPN          string `json:"alpn,omitempty"`
		AllowInsecure bool   `json:"allowInsecure,omitempty"`
	}
	p := vmessPayload{
		V:    "2",
		PS:   n.Name,
		Add:  n.Server,
		Port: strconv.Itoa(n.Port),
		ID:   n.UUID,
		Aid:  "0",
		Scy:  "auto",
		Net:  n.Transport,
		Type: "none",
		Host: n.WSHost,
		Path: n.WSPath,
	}
	if n.Security == "tls" {
		p.TLS = "tls"
		p.SNI = n.SNI
		if len(n.ALPN) > 0 {
			p.ALPN = strings.Join(n.ALPN, ",")
		}
		if n.Insecure {
			p.AllowInsecure = true
		}
	}
	b, _ := json.Marshal(p)
	return "vmess://" + base64.StdEncoding.EncodeToString(b), true
}

func renderVMessClash(_ Target, n Node) (map[string]any, bool) {
	m := map[string]any{
		"name":    n.Name,
		"type":    "vmess",
		"server":  n.Server,
		"port":    n.Port,
		"uuid":    n.UUID,
		"alterId": 0,
		"cipher":  "auto",
		"udp":     n.UDP,
		"network": n.Transport,
	}
	if n.Security == "tls" {
		m["tls"] = true
		if n.SNI != "" {
			m["servername"] = n.SNI
		}
		if len(n.ALPN) > 0 {
			m["alpn"] = n.ALPN
		}
		if n.Insecure {
			if n.PinSHA256 != "" {
				m["fingerprint"] = n.PinSHA256
			} else {
				m["skip-cert-verify"] = true
			}
		}
	}
	if n.Transport == "ws" {
		wopts := map[string]any{"path": n.WSPath}
		if n.WSHost != "" {
			wopts["headers"] = map[string]any{"Host": n.WSHost}
		}
		m["ws-opts"] = wopts
	}
	return m, true
}

func renderVMessSingBox(_ Target, n Node) (map[string]any, bool) {
	ob := map[string]any{
		"type":        "vmess",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
		"uuid":        n.UUID,
		"security":    "aes-128-gcm",
		"alter_id":    0,
	}
	if n.Security == "tls" {
		ob["tls"] = buildSingBoxTLS(n)
	}
	if tr := buildSingBoxTransport(n); tr != nil {
		ob["transport"] = tr
	}
	return ob, true
}

func renderVMessSurge(n Node) (string, bool) {
	parts := []string{
		"vmess",
		n.Server,
		fmt.Sprintf("%d", n.Port),
		"username=" + n.UUID,
		"vmess-aead=true",
	}
	if n.Security == "tls" {
		parts = append(parts, "tls=true")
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
	}
	if n.Transport == "ws" {
		parts = append(parts, "ws=true", "ws-path="+n.WSPath)
		if n.WSHost != "" {
			parts = append(parts, "ws-headers=Host:"+n.WSHost)
		}
	}
	if n.UDP {
		parts = append(parts, "udp-relay=true")
	}
	return strings.Join(parts, ", "), true
}
