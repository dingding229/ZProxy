package snell

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"zproxy/internal/wire"
)

const (
	ipLimitStateUnknown uint8 = iota
	ipLimitStateActive
	ipLimitStateClean
)

// ApplyOnlineIPPolicy 将主控下发的在线 IP 限制策略应用到当前所有 Snell 用户端口（含 ShadowTLS 外部端口，nftables inet zproxy_ip_limit）。
func (m *Manager) ApplyOnlineIPPolicy(ctx context.Context, pol wire.OnlineIPPolicy) error {
	byUser := make(map[int64]wire.OnlineIPUserPolicy, len(pol.Users))
	for _, u := range pol.Users {
		byUser[u.UserID] = u
	}

	m.mu.Lock()
	var rules []snellIPLimitRule
	seenPort := make(map[int]struct{}, len(m.procs))
	for _, p := range m.procs {
		ps := p.getSpec()
		if ps.port <= 0 {
			continue
		}
		if _, dup := seenPort[ps.port]; dup {
			continue
		}
		if up, ok := byUser[ps.key.userID]; ok {
			seenPort[ps.port] = struct{}{}
			rules = append(rules, snellIPLimitRule{
				Port:         ps.port,
				MaxOnlineIPs: up.MaxOnlineIPs,
				Action:       up.Action,
				AllowedIPs:   up.AllowedIPs,
				BlockedIPs:   up.BlockedIPs,
			})
		}
	}
	m.mu.Unlock()

	m.ipLimitMu.Lock()
	defer m.ipLimitMu.Unlock()

	if len(rules) == 0 && m.ipLimitNFTState == ipLimitStateClean {
		return nil
	}
	err := syncOnlineIPFilterNFT(ctx, rules)
	if err == nil {
		if len(rules) > 0 {
			m.ipLimitNFTState = ipLimitStateActive
		} else {
			m.ipLimitNFTState = ipLimitStateClean
		}
	}
	return err
}

// ClearOnlineIPPolicy 在主控断连或退出时清空 Snell 在线 IP 拦截表（fail-open）；
// 崩溃重启后状态为 unknown 时也至少执行一次幂等删表，防止残留 zproxy_ip_limit 永久拦截。
func (m *Manager) ClearOnlineIPPolicy(ctx context.Context) error {
	m.ipLimitMu.Lock()
	defer m.ipLimitMu.Unlock()

	if m.ipLimitNFTState == ipLimitStateClean {
		return nil
	}
	err := cleanupOnlineIPFilterNFT(ctx)
	if err == nil {
		m.ipLimitNFTState = ipLimitStateClean
	}
	return err
}

// KillUserIP 立即断开指定 Snell 用户来自某来源 IP 的活跃连接（复用 SOCK_DESTROY）。
func (m *Manager) KillUserIP(userID int64, ip string) int {
	wantAddr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return 0
	}
	wantIP := wantAddr.Unmap().String()

	conns := m.ListConnections(userID)
	var ids []string
	for _, c := range conns {
		host := c.Source
		if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = h
		}
		if a, perr := netip.ParseAddr(strings.TrimSpace(host)); perr == nil && a.Unmap().String() == wantIP {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) == 0 {
		return 0
	}
	m.KillConnections(ids)
	return len(ids)
}
