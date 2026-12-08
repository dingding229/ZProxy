package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

// protocolShortSlug 返回入站标识自动生成使用的协议简写（与前端 web/src/lib/protocols.ts 保持一致）。
func protocolShortSlug(protocol string, rawSettings json.RawMessage) string {
	switch protocol {
	case wire.ProtoVLESS:
		if isRealitySettingsRaw(protocol, rawSettings) {
			return "reality"
		}
		return "vless"
	case wire.ProtoTrojan:
		return "trojan"
	case wire.ProtoVMess:
		return "vmess"
	case wire.ProtoShadowsocks:
		return "ss"
	case wire.ProtoSS2022:
		return "ss2022"
	case wire.ProtoHysteria2:
		return "hy2"
	case wire.ProtoAnyTLS:
		return "anytls"
	case wire.ProtoSnell:
		return "snell"
	case wire.ProtoSocks5:
		return "socks5"
	default:
		clean := sanitizeSlug(protocol, 8)
		if clean == "" {
			return "in"
		}
		return clean
	}
}

func isRealitySettingsRaw(protocol string, raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
		var m struct {
			Security struct {
				Type string `json:"type"`
			} `json:"security"`
		}
		return json.Unmarshal(raw, &m) == nil && strings.EqualFold(strings.TrimSpace(m.Security.Type), "reality")
	case wire.ProtoAnyTLS:
		var m struct {
			Security string `json:"security"`
		}
		return json.Unmarshal(raw, &m) == nil && strings.EqualFold(strings.TrimSpace(m.Security), "reality")
	}
	return false
}

func extractPortForTag(port int, raw json.RawMessage) int {
	if port > 0 {
		return port
	}
	if len(raw) == 0 {
		return 0
	}
	var m struct {
		PortRangeStart int `json:"port_range_start"`
	}
	if json.Unmarshal(raw, &m) == nil && m.PortRangeStart > 0 {
		return m.PortRangeStart
	}
	return 0
}

func sanitizeSlug(raw string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			if maxLen > 0 && b.Len() >= maxLen {
				break
			}
		}
	}
	return b.String()
}

// generateInboundBaseTag 按规则 `<节点简写>-<协议简写>-<端口>` 生成默认入站标识。
func generateInboundBaseTag(nodeName, protocol string, port int, rawSettings json.RawMessage) string {
	nodeSlug := sanitizeSlug(nodeName, 8)
	if nodeSlug == "" {
		nodeSlug = "node"
	}
	protoSlug := protocolShortSlug(protocol, rawSettings)
	p := extractPortForTag(port, rawSettings)

	var base string
	if p > 0 {
		base = fmt.Sprintf("%s-%s-%d", nodeSlug, protoSlug, p)
	} else {
		base = fmt.Sprintf("%s-%s", nodeSlug, protoSlug)
	}
	if len(base) > 32 {
		base = strings.TrimRight(base[:32], "-")
	}
	return base
}

func (s *Server) allocateAutoInboundTag(ctx context.Context, nodeID int64, nodeName, protocol string, port int, rawSettings json.RawMessage) string {
	base := generateInboundBaseTag(nodeName, protocol, port, rawSettings)
	existing, err := s.store.ListInboundsByNode(ctx, nodeID)
	if err != nil {
		return base
	}
	used := make(map[string]bool, len(existing))
	for _, inb := range existing {
		used[inb.Tag] = true
	}
	if !used[base] {
		return base
	}
	for n := 2; n <= 999; n++ {
		suffix := "-" + strconv.Itoa(n)
		prefix := base
		if len(prefix)+len(suffix) > 32 {
			prefix = strings.TrimRight(prefix[:32-len(suffix)], "-")
		}
		cand := prefix + suffix
		if !used[cand] {
			return cand
		}
	}
	return base
}
