package snell

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"

	"zproxy/internal/wire"
)

var snellIPLimitNFTActive atomic.Bool

// ApplyOnlineIPPolicy 将主控下发的在线 IP 限制策略应用到当前所有 Snell 用户端口（nftables inet zproxy_ip_limit）。
func (m *Manager) ApplyOnlineIPPolicy(ctx context.Context, pol wire.OnlineIPPolicy) error {
	byUser := make(map[int64]wire.OnlineIPUserPolicy, len(pol.Users))
	for _, u := range pol.Users {
		byUser[u.UserID] = u
	}

	m.mu.Lock()
	var rules []snellIPLimitRule
	for port, owner := range m.portOwners {
		if up, ok := byUser[owner.userID]; ok {
			rules = append(rules, snellIPLimitRule{
				Port:         port,
				MaxOnlineIPs: up.MaxOnlineIPs,
				Action:       up.Action,
				AllowedIPs:   up.AllowedIPs,
				BlockedIPs:   up.BlockedIPs,
			})
		}
	}
	m.mu.Unlock()

	if len(rules) == 0 && !snellIPLimitNFTActive.Load() {
		return nil
	}
	err := syncOnlineIPFilterNFT(ctx, rules)
	if err == nil {
		snellIPLimitNFTActive.Store(len(rules) > 0)
	}
	return err
}

// ClearOnlineIPPolicy 在主控断连或退出时清空 Snell 在线 IP 拦截表（fail-open）。
func (m *Manager) ClearOnlineIPPolicy(ctx context.Context) error {
	if !snellIPLimitNFTActive.Load() {
		return nil
	}
	err := cleanupOnlineIPFilterNFT(ctx)
	if err == nil {
		snellIPLimitNFTActive.Store(false)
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
