package subscription

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func parseSnellNode(inb store.Inbound, u store.User, landingNode store.Node, userPorts map[int64]int, _ map[int64]store.Certificate, log *slog.Logger) (Node, bool) {
	var s wire.SnellSettings
	if err := json.Unmarshal([]byte(inb.SettingsJSON), &s); err != nil {
		return Node{}, false
	}

	ver := s.Version
	if ver == 0 {
		ver = 6
	}
	var combo ProtoCombo
	switch ver {
	case 4:
		combo = ComboSnellV4
	case 5:
		combo = ComboSnellV5
	case 6:
		combo = ComboSnellV6
	default:
		warnSubInbound(log, inb.ID, "snell_version", "subscription: unsupported snell version, skipping inbound",
			"inbound_id", inb.ID, "version", ver)
		return Node{}, false
	}

	port := userPorts[inb.ID]
	if port <= 0 {
		if log != nil {
			log.Debug("subscription: snell user port not assigned, skipping inbound",
				"inbound_id", inb.ID, "user_id", u.ID)
		}
		return Node{}, false
	}
	if inb.PublicPort > 0 {
		if rangeStart, _, ok := store.InboundPortRange(inb.Protocol, inb.SettingsJSON); ok && port >= rangeStart {
			port = inb.PublicPort + (port - rangeStart)
		}
	}
	if u.SnellPSK == "" {
		return Node{}, false
	}

	obfs := strings.ToLower(strings.TrimSpace(s.Obfs))
	mode := strings.ToLower(strings.TrimSpace(s.Mode))
	if ver == 6 {
		obfs = "off"
		if mode == "" {
			mode = "default"
		}
	} else {
		mode = ""
		if obfs == "" {
			obfs = "off"
		}
	}

	stls, ok := parseShadowTLSNode(s.ShadowTLS, u)
	if !ok {
		return Node{}, false
	}

	return Node{
		ProtoLabel:   ProtocolDisplayName(inb.Protocol, inb.SettingsJSON),
		Combo:        combo,
		Server:       landingNode.Address,
		Port:         port,
		UDP:          true,
		SnellVersion: ver,
		SnellObfs:    obfs,
		SnellMode:    mode,
		SnellPSK:     u.SnellPSK,
		ShadowTLS:    stls,
	}, true
}

func snellReuseValue(n Node) bool {
	if n.SnellReuse != nil {
		return *n.SnellReuse
	}
	return true
}

func renderSnellClash(_ Target, n Node) (map[string]any, bool) {
	ver := n.SnellVersion
	if ver < 4 || ver > 6 {
		return nil, false
	}
	m := map[string]any{
		"name":    n.Name,
		"type":    "snell",
		"server":  n.Server,
		"port":    n.Port,
		"psk":     n.SnellPSK,
		"version": ver,
		"udp":     n.UDP,
		"reuse":   snellReuseValue(n),
	}
	if ver == 6 {
		mode := n.SnellMode
		if mode == "" {
			mode = "default"
		}
		m["mode"] = mode
	}
	if n.ShadowTLS != nil {
		m["obfs-opts"] = map[string]any{
			"mode":     "shadow-tls",
			"host":     n.ShadowTLS.SNI,
			"password": n.ShadowTLS.Password,
			"version":  n.ShadowTLS.Version,
		}
	} else if ver != 6 && n.SnellObfs != "" && n.SnellObfs != "off" {
		obfsOpts := map[string]any{
			"mode": n.SnellObfs,
		}
		if host := strings.TrimSpace(n.SnellObfsHost); host != "" {
			obfsOpts["host"] = host
		}
		m["obfs-opts"] = obfsOpts
	}
	return m, true
}

func renderSnellSingBox(_ Target, n Node) (map[string]any, bool) {
	ver := n.SnellVersion
	if ver < 4 || ver > 6 {
		return nil, false
	}
	ob := map[string]any{
		"type":        "snell",
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
		"psk":         n.SnellPSK,
		"reuse":       snellReuseValue(n),
	}
	if ver == 6 {
		ob["version"] = 6
		mode := n.SnellMode
		if mode == "" {
			mode = "default"
		}
		ob["mode"] = mode
	} else {
		// sing-box 1.14+ 官方文档说明 Snell 出站 version 仅取 4 或 6；
		// snell-server v5 向后兼容 v4 客户端（v5 QUIC 模式已移除/不实现），故 v5 输出 version: 4。
		ob["version"] = 4
		if n.SnellObfs == "http" {
			ob["obfs_mode"] = "http"
		}
	}
	return ob, true
}

func renderSnellSurge(n Node) (string, bool) {
	ver := n.SnellVersion
	if ver < 4 || ver > 6 {
		return "", false
	}
	parts := []string{
		"snell",
		n.Server,
		fmt.Sprintf("%d", n.Port),
		"psk=" + n.SnellPSK,
		fmt.Sprintf("version=%d", ver),
	}
	if ver == 6 {
		mode := n.SnellMode
		if mode == "" {
			mode = "default"
		}
		parts = append(parts, "mode="+mode)
	} else if n.SnellObfs != "" && n.SnellObfs != "off" {
		parts = append(parts, "obfs="+n.SnellObfs)
		if host := strings.TrimSpace(n.SnellObfsHost); host != "" {
			parts = append(parts, "obfs-host="+host)
		}
	}
	if snellReuseValue(n) {
		parts = append(parts, "reuse=true")
	} else {
		parts = append(parts, "reuse=false")
	}
	if !n.UDP {
		parts = append(parts, "udp-relay=false")
	}
	parts = appendShadowTLSSurge(parts, n.ShadowTLS)
	return strings.Join(parts, ", "), true
}
