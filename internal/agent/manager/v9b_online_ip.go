package manager

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"zproxy/internal/wire"
)

// ApplyOnlineIPPolicy 应用主控下发的在线 IP 限制策略到内核 Tracker 与 Snell nft 规则（V9B）。
// M09/R2-14：按单调递增 Revision 忽略乱序旧策略（Revision==0 兼容旧主控）；
// 仅当所有适用执行器（含 Snell nft）全部生效后才推进可上报的 onlineIPPolicyRev，
// 防止 Snell nft 失败时仍向主控回执已生效导致主控停止重发。
func (m *Manager) ApplyOnlineIPPolicy(ctx context.Context, pol wire.OnlineIPPolicy) {
	// FA-A-M10：全程持 onlineIPPolicyMu 串行化 Apply 与 Clear，防止并发 Clear 返回后被在途 Apply 覆盖残留旧策略。
	m.onlineIPPolicyMu.Lock()
	defer m.onlineIPPolicyMu.Unlock()

	curRev := m.onlineIPPolicyRev.Load()
	if pol.Revision > 0 && pol.Revision < curRev {
		return
	}
	applySnell := m.applySnellOnlineIPPolicy

	if m.tracker != nil && m.tracker.IPPolicy() != nil {
		m.tracker.IPPolicy().Apply(pol)
	}
	if applySnell != nil {
		if err := applySnell(ctx, pol); err != nil {
			m.log.Warn("apply snell online ip policy failed, keeping previous policy revision",
				"target_rev", pol.Revision, "err", err)
			return
		}
	} else if m.snellMgr != nil {
		if err := m.snellMgr.ApplyOnlineIPPolicy(ctx, pol); err != nil {
			m.log.Warn("apply snell online ip policy failed, keeping previous policy revision",
				"target_rev", pol.Revision, "err", err)
			return
		}
	}

	if pol.Revision > curRev {
		m.onlineIPPolicyRev.Store(pol.Revision)
	}
}

// KickUserIP 立即断开指定用户来自 IP 的现有连接（内核 + Snell），并临时加入拒绝列表。
func (m *Manager) KickUserIP(ctx context.Context, kick wire.OnlineIPKick) {
	dur := time.Duration(kick.DurationSec) * time.Second
	if dur <= 0 {
		dur = 10 * time.Minute
	}
	if m.tracker != nil {
		if pol := m.tracker.IPPolicy(); pol != nil {
			pol.Kick(kick.UserID, kick.IP, dur)
		}
		m.tracker.KillByUserIP(kick.UserID, kick.IP)
	}
	if m.snellMgr != nil {
		m.snellMgr.KillUserIP(kick.UserID, kick.IP)
	}
}

// ClearOnlineIPPolicy 在与主控断连时清空所有在线 IP 限制策略（fail-open），并重置策略版本号。
func (m *Manager) ClearOnlineIPPolicy(ctx context.Context) {
	m.onlineIPPolicyMu.Lock()
	defer m.onlineIPPolicyMu.Unlock()

	m.onlineIPPolicyRev.Store(0)
	m.onlineIPPolicyGen++

	if m.tracker != nil && m.tracker.IPPolicy() != nil {
		m.tracker.IPPolicy().Clear()
	}
	if m.snellMgr != nil {
		if err := m.snellMgr.ClearOnlineIPPolicy(ctx); err != nil {
			m.log.Warn("clear snell online ip policy failed", "err", err)
		}
	}
}

// CollectOnlineIPReport 汇总当前内核 Tracker 与 Snell 活跃连接中每个用户的来源 IP 集合（V9B）。
func (m *Manager) CollectOnlineIPReport() wire.OnlineIPReport {
	byUser := make(map[int64]map[string]struct{})
	add := func(uid int64, raw string) {
		if uid <= 0 || raw == "" {
			return
		}
		host := strings.TrimSpace(raw)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			return
		}
		ip := a.Unmap().String()
		set := byUser[uid]
		if set == nil {
			set = make(map[string]struct{})
			byUser[uid] = set
		}
		set[ip] = struct{}{}
	}

	if m.tracker != nil {
		for _, u := range m.tracker.Online() {
			for _, ip := range u.IPs {
				add(u.UserID, ip)
			}
		}
		for uid, ips := range m.tracker.DrainRecentUserIPs() {
			for _, ip := range ips {
				add(uid, ip)
			}
		}
	}
	if m.snellMgr != nil {
		for _, c := range m.snellMgr.ListConnections(0) {
			add(c.UserID, c.Source)
		}
	}

	users := make([]wire.OnlineIPUserReport, 0, len(byUser))
	for uid, set := range byUser {
		ips := make([]string, 0, len(set))
		for ip := range set {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		users = append(users, wire.OnlineIPUserReport{UserID: uid, IPs: ips})
	}
	sort.Slice(users, func(i, j int) bool { return users[i].UserID < users[j].UserID })
	polRev := m.onlineIPPolicyRev.Load()
	return wire.OnlineIPReport{
		Time:           time.Now().Unix(),
		Users:          users,
		PolicyRevision: polRev,
	}
}
