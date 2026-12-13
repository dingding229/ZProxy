package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func parseSocks5Node(inb store.Inbound, u store.User, landingNode store.Node, _ map[int64]int, _ map[int64]store.Certificate, _ *slog.Logger) (Node, bool) {
	var s wire.Socks5Settings
	_ = json.Unmarshal([]byte(inb.SettingsJSON), &s)
	return Node{
		ProtoLabel: ProtocolDisplayName(inb.Protocol, inb.SettingsJSON),
		Combo:      ComboSocks5,
		Server:     landingNode.Address,
		Port:       inb.EffectivePublicPort(),
		UDP:        s.UDP,
		Username:   u.SocksUser,
		Password:   u.SocksPass,
	}, true
}

func renderSocks5URI(target Target, n Node) (string, bool) {
	hostPort := formatHostPort(n.Server, n.Port)
	if target == TargetShadowrocket {
		cred := base64.StdEncoding.EncodeToString([]byte(n.Username + ":" + n.Password))
		return fmt.Sprintf("socks://%s@%s#%s", cred, hostPort, encodeFragment(n.Name)), true
	}
	userInfo := url.UserPassword(n.Username, n.Password).String()
	return fmt.Sprintf("socks5://%s@%s#%s", userInfo, hostPort, encodeFragment(n.Name)), true
}

func renderSocks5Clash(_ Target, n Node) (map[string]any, bool) {
	return map[string]any{
		"name":     n.Name,
		"type":     "socks5",
		"server":   n.Server,
		"port":     n.Port,
		"username": n.Username,
		"password": n.Password,
		"udp":      n.UDP,
	}, true
}

func renderSocks5SingBox(_ Target, n Node) (map[string]any, bool) {
	return map[string]any{
		"type":        "socks",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
		"version":     "5",
		"username":    n.Username,
		"password":    n.Password,
	}, true
}

func renderSocks5Surge(n Node) (string, bool) {
	parts := []string{
		"socks5",
		n.Server,
		fmt.Sprintf("%d", n.Port),
		"username=" + n.Username,
		"password=" + n.Password,
	}
	if n.UDP {
		parts = append(parts, "udp-relay=true")
	}
	return strings.Join(parts, ", "), true
}
