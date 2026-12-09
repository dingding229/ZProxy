package subscription

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func parseSS2022Node(inb store.Inbound, u store.User, landingNode store.Node, userPorts map[int64]int, _ map[int64]store.Certificate, _ *slog.Logger) (Node, bool) {
	var s wire.SS2022Settings
	if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil || s.Method == "" {
		return Node{}, false
	}
	userKey, err := configbuild.DeriveSS2022UserKey(u.SSKey, s.Method)
	if err != nil {
		return Node{}, false
	}

	stls, ok := parseShadowTLSNode(s.ShadowTLS, u)
	if !ok {
		return Node{}, false
	}
	n := Node{
		ProtoLabel: ProtocolDisplayName(inb.Protocol, inb.SettingsJSON),
		Server:     landingNode.Address,
		Port:       inb.Port,
		UDP:        s.UDP,
		Method:     s.Method,
		UserKey:    userKey,
		ShadowTLS:  stls,
	}

	if s.Method == "2022-blake3-chacha20-poly1305" {
		port := userPorts[inb.ID]
		if port <= 0 {
			return Node{}, false
		}
		n.Port = port
		n.Combo = ComboSS2022ChaCha20
		n.Password = userKey // chacha20 单用户，严禁拼冒号
	} else {
		if s.ServerKey == "" {
			return Node{}, false
		}
		n.Combo = ComboSS2022AES
		n.ServerKey = s.ServerKey
		n.Password = s.ServerKey + ":" + userKey
	}
	return n, true
}

func renderSS2022URI(_ Target, n Node) (string, bool) {
	// SIP022：method:password 百分比编码（含冒号 %3A 与 base64 字符 + / =）
	userInfo := url.QueryEscape(n.Method + ":" + n.Password)
	return fmt.Sprintf("ss://%s@%s#%s", userInfo, formatHostPort(n.Server, n.Port), encodeFragment(n.Name)), true
}

func renderSS2022Clash(_ Target, n Node) (map[string]any, bool) {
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

func renderSS2022SingBox(_ Target, n Node) (map[string]any, bool) {
	return map[string]any{
		"type":        "shadowsocks",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
		"method":      n.Method,
		"password":    n.Password,
	}, true
}

func renderSS2022Surge(n Node) (string, bool) {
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
