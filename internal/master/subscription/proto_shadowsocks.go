package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func parseShadowsocksNode(inb store.Inbound, u store.User, landingNode store.Node, _ map[int64]int, _ map[int64]store.Certificate, _ *slog.Logger) (Node, bool) {
	var s wire.ShadowsocksSettings
	if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil || s.Method == "" {
		return Node{}, false
	}
	stls, ok := parseShadowTLSNode(s.ShadowTLS, u)
	if !ok {
		return Node{}, false
	}
	return Node{
		ProtoLabel: ProtocolDisplayName(inb.Protocol, inb.SettingsJSON),
		Combo:      ComboShadowsocksAEAD,
		Server:     landingNode.Address,
		Port:       inb.EffectivePublicPort(),
		UDP:        s.UDP,
		Method:     s.Method,
		Password:   u.SSKey,
		ShadowTLS:  stls,
	}, true
}

func renderShadowsocksURI(_ Target, n Node) (string, bool) {
	// SIP002: base64url_nopad(method:password)
	userInfo := base64.RawURLEncoding.EncodeToString([]byte(n.Method + ":" + n.Password))
	return fmt.Sprintf("ss://%s@%s#%s", userInfo, formatHostPort(n.Server, n.Port), encodeFragment(n.Name)), true
}

func renderShadowsocksClash(_ Target, n Node) (map[string]any, bool) {
	m := map[string]any{
		"name":     n.Name,
		"type":     "ss",
		"server":   n.Server,
		"port":     n.Port,
		"cipher":   n.Method,
		"password": n.Password,
		"udp":      n.UDP,
	}
	if n.ShadowTLS != nil {
		m["plugin"] = "shadow-tls"
		m["plugin-opts"] = map[string]any{
			"host":     n.ShadowTLS.SNI,
			"password": n.ShadowTLS.Password,
			"version":  n.ShadowTLS.Version,
		}
	}
	return m, true
}

func renderShadowsocksSingBox(_ Target, n Node) (map[string]any, bool) {
	return map[string]any{
		"type":        "shadowsocks",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
		"method":      n.Method,
		"password":    n.Password,
	}, true
}

func renderShadowsocksSurge(n Node) (string, bool) {
	parts := []string{
		"ss",
		n.Server,
		fmt.Sprintf("%d", n.Port),
		"encrypt-method=" + n.Method,
		"password=" + n.Password,
	}
	if n.UDP {
		parts = append(parts, "udp-relay=true")
	}
	parts = appendShadowTLSSurge(parts, n.ShadowTLS)
	return strings.Join(parts, ", "), true
}
