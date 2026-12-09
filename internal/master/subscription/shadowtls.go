package subscription

import (
	"net"
	"strings"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// parseShadowTLSNode 从入站设置与用户凭据解析 ShadowTLS v3 订阅参数。
// 未启用时返回 (nil, true)；已启用但用户缺少 shadowtls_pass 时返回 (nil, false) 以跳过该节点。
func parseShadowTLSNode(cfg *wire.ShadowTLSSettings, u store.User) (*ShadowTLSNode, bool) {
	if cfg == nil || !cfg.Enabled {
		return nil, true
	}
	if strings.TrimSpace(u.ShadowTLSPass) == "" {
		return nil, false
	}
	ver := cfg.Version
	if ver == 0 {
		ver = 3
	}
	if ver != 3 {
		return nil, false
	}
	sni := shadowTLSSNI(cfg.Handshake)
	if sni == "" {
		sni = "www.microsoft.com"
	}
	return &ShadowTLSNode{
		Version:    ver,
		Password:   u.ShadowTLSPass,
		SNI:        sni,
		StrictMode: cfg.StrictMode,
	}, true
}

func shadowTLSSNI(handshake string) string {
	hs := strings.TrimSpace(handshake)
	if hs == "" {
		return "www.microsoft.com"
	}
	if host, _, err := net.SplitHostPort(hs); err == nil {
		return strings.TrimSpace(host)
	}
	return hs
}

func appendShadowTLSSurge(parts []string, stls *ShadowTLSNode) []string {
	if stls == nil {
		return parts
	}
	return append(parts,
		"shadow-tls-password="+stls.Password,
		"shadow-tls-sni="+stls.SNI,
		"shadow-tls-version=3",
	)
}
