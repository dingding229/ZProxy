package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const defaultShadowTLSHandshake = "www.microsoft.com:443"

// validateShadowTLSSettings 校验并规范化 SS2022 / Shadowsocks / Snell 的 ShadowTLS v3 外层封装配置。
// 未启用时归一化为 nil，确保关闭状态下生成的 settings_json 与旧数据完全一致。
func validateShadowTLSSettings(stls **wire.ShadowTLSSettings) (string, string) {
	if stls == nil || *stls == nil {
		return "", ""
	}
	cfg := *stls
	if !cfg.Enabled {
		*stls = nil
		return "", ""
	}

	if cfg.Version == 0 {
		cfg.Version = 3
	}
	if cfg.Version != 3 {
		return "bad_request", "shadowtls version must be 3"
	}

	hs := strings.TrimSpace(cfg.Handshake)
	if hs == "" {
		hs = defaultShadowTLSHandshake
	}
	if !strings.Contains(hs, ":") {
		hs = net.JoinHostPort(hs, "443")
	}
	host, portStr, err := net.SplitHostPort(hs)
	if err != nil {
		return "bad_request", fmt.Sprintf("invalid shadowtls handshake %q: must be host:port", cfg.Handshake)
	}
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n/") {
		return "bad_request", fmt.Sprintf("invalid shadowtls handshake host %q", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "bad_request", fmt.Sprintf("invalid shadowtls handshake port %q: must be 1-65535", portStr)
	}
	cfg.Handshake = net.JoinHostPort(host, strconv.Itoa(port))
	return "", ""
}

func inboundHasShadowTLS(protocol string, settings json.RawMessage) bool {
	switch protocol {
	case wire.ProtoSS2022:
		var s wire.SS2022Settings
		return json.Unmarshal(settings, &s) == nil && s.ShadowTLS != nil && s.ShadowTLS.Enabled
	case wire.ProtoShadowsocks:
		var s wire.ShadowsocksSettings
		return json.Unmarshal(settings, &s) == nil && s.ShadowTLS != nil && s.ShadowTLS.Enabled
	case wire.ProtoSnell:
		var s wire.SnellSettings
		return json.Unmarshal(settings, &s) == nil && s.ShadowTLS != nil && s.ShadowTLS.Enabled
	default:
		return false
	}
}

func (s *Server) appendShadowTLSCapabilityWarning(ctx context.Context, dto *inboundDTO, node *store.Node) {
	if !inboundHasShadowTLS(dto.Protocol, dto.Settings) {
		return
	}
	if node == nil {
		n, err := s.store.GetNode(ctx, dto.NodeID)
		if err != nil {
			return
		}
		node = &n
	}
	if s.hub != nil && s.hub.Online(node.ID) && !store.NodeHasCapability(node.CapabilitiesJSON, wire.CapShadowTLS) {
		dto.Warnings = append(dto.Warnings, "shadowtls_unavailable_on_node: 该节点当前在线 Agent 不支持 ShadowTLS v3（缺少 shadowtls.v1 能力），请升级 Agent")
	}
}
