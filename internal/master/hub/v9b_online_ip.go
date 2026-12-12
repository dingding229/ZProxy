package hub

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	defaultKickDurationSec       = 600 // 10 分钟
	maxOnlineIPReportUsers       = 4096
	maxOnlineIPsPerUser          = 64
	knownClientIPWriteStep       = 3600 // 同一 (ip, user) 距上次落库超过 1 小时才更新
	maxKnownClientIPCacheCap     = 50000
	onlineIPPolicyResendInterval = 45 * time.Second // 空闲/旧版 Agent 未确认同版本策略时的重发退避间隔
)

type knownClientIPKey struct {
	ip     string
	userID int64
}

// UserOnlineIPEntry 描述某用户当前活跃的一个来源 IP（跨所有节点合并）。
type UserOnlineIPEntry struct {
	IP          string
	NodeIDs     []int64
	FirstSeen   int64
	LastSeen    int64
	KickedUntil int64 // >0 表示处于临时踢出封禁期
}

type trackedOnlineIP struct {
	firstSeen int64
	lastSeen  int64
	nodes     map[int64]int64 // nodeID -> lastSeen
}

// onlineIPManager 在主控侧跨节点合并每用户的活跃来源 IP，评估 V9B 限制、发告警并下发策略。
type onlineIPManager struct {
	mu             sync.Mutex
	broadcastMu    sync.Mutex // M09：串行化策略广播，保证旧版策略永不晚于新版发出
	byUser         map[int64]map[string]*trackedOnlineIP // userID -> ip -> state
	kicked         map[int64]map[string]int64            // userID -> ip -> expiresUnix
	lastKnownWrite map[knownClientIPKey]int64            // (ip, userID) -> 上次落库时间（限流 1 小时）
	policyRev      int64                                 // M09：单调递增策略版本号
	lastPolicy     wire.OnlineIPPolicy
	nodeAckedRev   map[int64]int64     // nodeID -> 节点通过 online_ip.report 确认的策略版本
	nodeSentRev    map[int64]int64     // nodeID -> 主控已成功送达的策略版本
	nodeSentAt     map[int64]time.Time // nodeID -> 上次送达该策略版本的时间（用于退避重发）
}

func newOnlineIPManager() *onlineIPManager {
	return &onlineIPManager{
		byUser:         make(map[int64]map[string]*trackedOnlineIP),
		kicked:         make(map[int64]map[string]int64),
		lastKnownWrite: make(map[knownClientIPKey]int64),
		nodeAckedRev:   make(map[int64]int64),
		nodeSentRev:    make(map[int64]int64),
		nodeSentAt:     make(map[int64]time.Time),
	}
}

// Reset 清空内存态在线 IP 与临时踢出状态（用于数据库恢复后重置）。
func (m *onlineIPManager) Reset() {
	m.mu.Lock()
	clear(m.byUser)
	clear(m.kicked)
	clear(m.lastKnownWrite)
	m.policyRev++
	m.lastPolicy = wire.OnlineIPPolicy{Revision: m.policyRev}
	clear(m.nodeAckedRev)
	clear(m.nodeSentRev)
	clear(m.nodeSentAt)
	m.mu.Unlock()
}

// HasOnlineSourceIP 检查某个来源 IP 当前是否在任意节点的活跃在线 IP 列表中（合并 online_ip.report 与心跳在线用户）。
func (h *Hub) HasOnlineSourceIP(ctx context.Context, rawIP string) bool {
	s := normalizeOnlineIP(rawIP)
	if s == "" {
		return false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return h.HasOnlineSourcePrefix(ctx, netip.PrefixFrom(a, a.BitLen()))
}

// SnapshotOnlineSourceAddrs 一次性快照全部活跃在线来源 IP（M5：单次 DB 读 + 单次加锁，避免循环内 N+1）。
func (h *Hub) SnapshotOnlineSourceAddrs(ctx context.Context) []netip.Addr {
	if h == nil {
		return nil
	}
	now := h.now()
	nowUnix := now.Unix()
	seen := make(map[netip.Addr]struct{})
	addRaw := func(raw string) {
		a, err := netip.ParseAddr(normalizeOnlineIP(raw))
		if err != nil {
			return
		}
		seen[a.Unmap()] = struct{}{}
	}

	if h.onlineIP != nil {
		var windowSec int64 = 300
		if h.store != nil {
			windowSec = int64(h.store.LoadOnlineIPWindowSec(ctx))
		}
		h.onlineIP.mu.Lock()
		h.onlineIP.pruneLocked(nowUnix, windowSec)
		for _, ipMap := range h.onlineIP.byUser {
			for ip, st := range ipMap {
				if len(st.nodes) > 0 {
					addRaw(ip)
				}
			}
		}
		h.onlineIP.mu.Unlock()
	}

	h.mu.RLock()
	for nid, entry := range h.onlineUsers {
		sess := h.sessions[nid]
		if sess == nil || !sess.isOnline(now, h.onlineTimeout) {
			continue
		}
		if now.Sub(entry.updatedAt) > h.onlineUserTimeout {
			continue
		}
		for _, u := range entry.users {
			for _, ip := range u.IPs {
				addRaw(ip)
			}
		}
	}
	h.mu.RUnlock()

	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	return out
}

// HasOnlineSourcePrefix 检查指定 IP/CIDR 前缀内是否有任意活跃在线来源 IP（用于 IPv4 /32 及 IPv6 /64 防误封）。
func (h *Hub) HasOnlineSourcePrefix(ctx context.Context, pfx netip.Prefix) bool {
	if h == nil || !pfx.IsValid() {
		return false
	}
	pfx = pfx.Masked()
	matchIP := func(raw string) bool {
		a, err := netip.ParseAddr(normalizeOnlineIP(raw))
		if err != nil {
			return false
		}
		return pfx.Contains(a.Unmap())
	}

	now := h.now()
	nowUnix := now.Unix()

	// 1. 检查 V9B online_ip.report 内存表
	if h.onlineIP != nil {
		var windowSec int64 = 300
		if h.store != nil {
			windowSec = int64(h.store.LoadOnlineIPWindowSec(ctx))
		}
		h.onlineIP.mu.Lock()
		h.onlineIP.pruneLocked(nowUnix, windowSec)
		for _, ipMap := range h.onlineIP.byUser {
			for ip, st := range ipMap {
				if len(st.nodes) > 0 && matchIP(ip) {
					h.onlineIP.mu.Unlock()
					return true
				}
			}
		}
		h.onlineIP.mu.Unlock()
	}

	// 2. 检查心跳上报的 onlineUsers
	h.mu.RLock()
	defer h.mu.RUnlock()
	for nid, entry := range h.onlineUsers {
		sess := h.sessions[nid]
		if sess == nil || !sess.isOnline(now, h.onlineTimeout) {
			continue
		}
		if now.Sub(entry.updatedAt) > h.onlineUserTimeout {
			continue
		}
		for _, u := range entry.users {
			for _, ip := range u.IPs {
				if matchIP(ip) {
					return true
				}
			}
		}
	}
	return false
}

func onlineIPPoliciesEqual(a, b wire.OnlineIPPolicy) bool {
	if len(a.Users) != len(b.Users) {
		return false
	}
	for i := range a.Users {
		ua, ub := a.Users[i], b.Users[i]
		if ua.UserID != ub.UserID || ua.MaxOnlineIPs != ub.MaxOnlineIPs || ua.Action != ub.Action {
			return false
		}
		if len(ua.AllowedIPs) != len(ub.AllowedIPs) || len(ua.BlockedIPs) != len(ub.BlockedIPs) {
			return false
		}
		for j := range ua.AllowedIPs {
			if ua.AllowedIPs[j] != ub.AllowedIPs[j] {
				return false
			}
		}
		for j := range ua.BlockedIPs {
			if ua.BlockedIPs[j] != ub.BlockedIPs[j] {
				return false
			}
		}
	}
	return true
}

func normalizeOnlineIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

func (m *onlineIPManager) pruneLocked(nowUnix, windowSec int64) {
	if windowSec <= 0 {
		windowSec = 300
	}
	cutoff := nowUnix - windowSec
	for uid, ipMap := range m.byUser {
		for ip, st := range ipMap {
			for nid, seen := range st.nodes {
				if seen < cutoff {
					delete(st.nodes, nid)
				}
			}
			if st.lastSeen < cutoff || len(st.nodes) == 0 {
				delete(ipMap, ip)
			}
		}
		if len(ipMap) == 0 {
			delete(m.byUser, uid)
		}
	}
	for uid, km := range m.kicked {
		for ip, exp := range km {
			if exp <= nowUnix {
				delete(km, ip)
			}
		}
		if len(km) == 0 {
			delete(m.kicked, uid)
		}
	}
}

// RecordOnlineIPReport 合并单个节点上报的每用户活跃来源 IP，并触发策略重算与下发。
func (h *Hub) RecordOnlineIPReport(ctx context.Context, nodeID int64, rep wire.OnlineIPReport) {
	if h.onlineIP == nil {
		return
	}
	if !h.filterOnlineIPReportForNode(ctx, nodeID, &rep) {
		return
	}
	users := rep.Users
	if len(users) > maxOnlineIPReportUsers {
		h.log.Warn("online_ip.report users truncated", "node_id", nodeID, "orig", len(users), "limit", maxOnlineIPReportUsers)
		users = users[:maxOnlineIPReportUsers]
	}
	now := h.now()
	nowUnix := now.Unix()
	windowSec := int64(h.store.LoadOnlineIPWindowSec(ctx))

	var knownBatch []store.KnownClientIPRecord

	h.onlineIP.mu.Lock()
	if rep.PolicyRevision > h.onlineIP.nodeAckedRev[nodeID] {
		h.onlineIP.nodeAckedRev[nodeID] = rep.PolicyRevision
	}
	h.onlineIP.pruneLocked(nowUnix, windowSec)
	for _, u := range users {
		if u.UserID <= 0 {
			continue
		}
		ips := u.IPs
		if len(ips) > maxOnlineIPsPerUser {
			ips = ips[:maxOnlineIPsPerUser]
		}
		ipMap := h.onlineIP.byUser[u.UserID]
		if ipMap == nil {
			ipMap = make(map[string]*trackedOnlineIP)
			h.onlineIP.byUser[u.UserID] = ipMap
		}
		for _, rawIP := range ips {
			ip := normalizeOnlineIP(rawIP)
			if ip == "" {
				continue
			}
			st := ipMap[ip]
			if st == nil {
				st = &trackedOnlineIP{
					firstSeen: nowUnix,
					lastSeen:  nowUnix,
					nodes:     map[int64]int64{nodeID: nowUnix},
				}
				ipMap[ip] = st
			} else {
				if nowUnix > st.lastSeen {
					st.lastSeen = nowUnix
				}
				st.nodes[nodeID] = nowUnix
			}
			// 记录已认证用户来源 IP（同一 (ip, user) 距上次落库超过 1 小时才更新）
			if a, err := netip.ParseAddr(ip); err == nil && a.Zone() == "" {
				kk := knownClientIPKey{ip: a.Unmap().String(), userID: u.UserID}
				if lastW, ok := h.onlineIP.lastKnownWrite[kk]; !ok || nowUnix-lastW >= knownClientIPWriteStep {
					if len(h.onlineIP.lastKnownWrite) >= maxKnownClientIPCacheCap {
						cutoffW := nowUnix - knownClientIPWriteStep
						for k, ts := range h.onlineIP.lastKnownWrite {
							if ts < cutoffW {
								delete(h.onlineIP.lastKnownWrite, k)
							}
						}
						if len(h.onlineIP.lastKnownWrite) >= maxKnownClientIPCacheCap {
							clear(h.onlineIP.lastKnownWrite)
						}
					}
					h.onlineIP.lastKnownWrite[kk] = nowUnix
					knownBatch = append(knownBatch, store.KnownClientIPRecord{
						IP:       kk.ip,
						UserID:   u.UserID,
						LastSeen: nowUnix,
					})
				}
			}
		}
	}
	h.onlineIP.mu.Unlock()

	if len(knownBatch) > 0 && h.store != nil {
		if err := h.store.UpsertKnownClientIPsBatch(ctx, knownBatch); err != nil && h.log != nil {
			h.log.Warn("upsert known_client_ips batch failed", "node_id", nodeID, "count", len(knownBatch), "err", err)
		}
	}

	h.reconcileOnlineIPPolicies(ctx, nowUnix, windowSec, false)
}

// ReconcileOnlineIPPolicies 重算全部用户的在线 IP 允许/封禁策略，触发超限告警，并下发给在线节点。
func (h *Hub) ReconcileOnlineIPPolicies(ctx context.Context) {
	if h.onlineIP == nil || h.store == nil {
		return
	}
	nowUnix := h.now().Unix()
	windowSec := int64(h.store.LoadOnlineIPWindowSec(ctx))
	h.reconcileOnlineIPPolicies(ctx, nowUnix, windowSec, true)
}

func (h *Hub) reconcileOnlineIPPolicies(ctx context.Context, nowUnix, windowSec int64, needPrune bool) {
	if h.onlineIP == nil || h.store == nil {
		return
	}
	limits, err := h.store.LoadEffectiveOnlineIPLimits(ctx)
	if err != nil {
		h.log.Warn("load effective online ip limits failed", "err", err)
		return
	}

	var pendingAlerts []alerts.Event
	var policy wire.OnlineIPPolicy

	h.onlineIP.mu.Lock()
	if needPrune {
		h.onlineIP.pruneLocked(nowUnix, windowSec)
	}

	// 收集涉及限制或踢出封禁的用户 ID
	uidSet := make(map[int64]bool)
	for uid, lim := range limits {
		if lim.MaxOnlineIPs > 0 {
			uidSet[uid] = true
		}
	}
	for uid := range h.onlineIP.kicked {
		uidSet[uid] = true
	}

	var uids []int64
	for uid := range uidSet {
		uids = append(uids, uid)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })

	for _, uid := range uids {
		lim := limits[uid]
		km := h.onlineIP.kicked[uid]

		// 收集当前活跃且未被踢出的 IP，按首次出现时间升序排列（保留前 N 个）
		type ipOrder struct {
			ip        string
			firstSeen int64
		}
		var active []ipOrder
		for ip, st := range h.onlineIP.byUser[uid] {
			if km != nil && km[ip] > nowUnix {
				continue
			}
			active = append(active, ipOrder{ip: ip, firstSeen: st.firstSeen})
		}
		sort.Slice(active, func(i, j int) bool {
			if active[i].firstSeen != active[j].firstSeen {
				return active[i].firstSeen < active[j].firstSeen
			}
			return active[i].ip < active[j].ip
		})

		var allowed []string
		if lim.MaxOnlineIPs > 0 {
			if len(active) > lim.MaxOnlineIPs {
				// 冷却由 alerts.Service 按 DedupKey 与规则 CooldownMinutes 统一控制，避免双重冷却漏发。
				allIPs := make([]string, 0, len(active))
				for _, a := range active {
					allIPs = append(allIPs, a.ip)
				}
				userName := lim.UserName
				if userName == "" {
					userName = fmt.Sprintf("#%d", uid)
				}
				pendingAlerts = append(pendingAlerts, alerts.Event{
					Type:     alerts.EventOnlineIPExceeded,
					Severity: alerts.SeverityWarning,
					Subject: alerts.Subject{
						Kind: "user",
						ID:   strconv.FormatInt(uid, 10),
						Name: userName,
					},
					Message: fmt.Sprintf("用户 %s（ID=%d）当前活跃来源 IP 数为 %d，超过上限 %d（动作：%s）", userName, uid, len(active), lim.MaxOnlineIPs, lim.Action),
					Fields: map[string]string{
						"user_id":        strconv.FormatInt(uid, 10),
						"user_name":      userName,
						"active_count":   strconv.Itoa(len(active)),
						"max_online_ips": strconv.Itoa(lim.MaxOnlineIPs),
						"action":         lim.Action,
						"ips":            strings.Join(allIPs, ", "),
					},
					DedupKey: fmt.Sprintf("online_ip_exceeded:user:%d", uid),
				})
				for i := 0; i < lim.MaxOnlineIPs; i++ {
					allowed = append(allowed, active[i].ip)
				}
			} else if len(active) == lim.MaxOnlineIPs {
				for _, a := range active {
					allowed = append(allowed, a.ip)
				}
			}
		}

		var blocked []string
		for ip, exp := range km {
			if exp > nowUnix {
				blocked = append(blocked, ip)
			}
		}
		sort.Strings(blocked)

		if (lim.Action == wire.OnlineIPActionReject && lim.MaxOnlineIPs > 0 && len(allowed) >= lim.MaxOnlineIPs) || len(blocked) > 0 {
			policy.Users = append(policy.Users, wire.OnlineIPUserPolicy{
				UserID:       uid,
				MaxOnlineIPs: lim.MaxOnlineIPs,
				Action:       lim.Action,
				AllowedIPs:   allowed,
				BlockedIPs:   blocked,
			})
		}
	}
	policyChanged := !onlineIPPoliciesEqual(h.onlineIP.lastPolicy, policy)
	if policyChanged {
		h.onlineIP.policyRev++
		policy.Revision = h.onlineIP.policyRev
		h.onlineIP.lastPolicy = policy
	}
	h.onlineIP.mu.Unlock()

	for _, ev := range pendingAlerts {
		alerts.Emit(ctx, ev)
	}

	// M09：串行化策略广播；总是读取最新 lastPolicy，并对尚未确认最新版本的在线节点重发。
	h.broadcastLatestOnlineIPPolicy(policyChanged)
}

func (h *Hub) broadcastLatestOnlineIPPolicy(forceAll bool) {
	if h.onlineIP == nil {
		return
	}
	h.onlineIP.broadcastMu.Lock()
	defer h.onlineIP.broadcastMu.Unlock()

	h.onlineIP.mu.Lock()
	pol := h.onlineIP.lastPolicy
	h.onlineIP.mu.Unlock()
	if pol.Revision == 0 && !forceAll {
		return
	}

	now := h.now()
	for _, nid := range h.OnlineNodeIDs() {
		h.onlineIP.mu.Lock()
		needSend := false
		if forceAll {
			needSend = true
		} else if pol.Revision > 0 && h.onlineIP.nodeAckedRev[nid] < pol.Revision {
			if h.onlineIP.nodeSentRev[nid] < pol.Revision || now.Sub(h.onlineIP.nodeSentAt[nid]) >= onlineIPPolicyResendInterval {
				needSend = true
			}
		}
		h.onlineIP.mu.Unlock()
		if !needSend {
			continue
		}
		if err := h.Send(nid, wire.TypeOnlineIPPolicy, pol); err == nil {
			h.onlineIP.mu.Lock()
			if pol.Revision >= h.onlineIP.nodeSentRev[nid] {
				h.onlineIP.nodeSentRev[nid] = pol.Revision
				h.onlineIP.nodeSentAt[nid] = now
			}
			h.onlineIP.mu.Unlock()
		} else if !errors.Is(err, ErrNodeOffline) {
			h.log.Warn("send online_ip.policy failed", "node_id", nid, "revision", pol.Revision, "err", err)
		}
	}
}

// PushOnlineIPPolicyToNode 在 Agent 上线时立即推送最新在线 IP 策略。
func (h *Hub) PushOnlineIPPolicyToNode(nodeID int64) {
	if h.onlineIP == nil {
		return
	}
	h.onlineIP.broadcastMu.Lock()
	defer h.onlineIP.broadcastMu.Unlock()

	h.onlineIP.mu.Lock()
	delete(h.onlineIP.nodeAckedRev, nodeID)
	delete(h.onlineIP.nodeSentRev, nodeID)
	delete(h.onlineIP.nodeSentAt, nodeID)
	pol := h.onlineIP.lastPolicy
	h.onlineIP.mu.Unlock()
	if len(pol.Users) > 0 || pol.Revision > 0 {
		now := h.now()
		if err := h.Send(nodeID, wire.TypeOnlineIPPolicy, pol); err == nil {
			h.onlineIP.mu.Lock()
			if pol.Revision >= h.onlineIP.nodeSentRev[nodeID] {
				h.onlineIP.nodeSentRev[nodeID] = pol.Revision
				h.onlineIP.nodeSentAt[nodeID] = now
			}
			h.onlineIP.mu.Unlock()
		} else if !errors.Is(err, ErrNodeOffline) {
			h.log.Warn("push online_ip.policy to node failed", "node_id", nodeID, "revision", pol.Revision, "err", err)
		}
	}
}

// KickUserIP 立即断开指定用户来自 IP 的连接，并将其加入 10 分钟临时拒绝列表。
func (h *Hub) KickUserIP(ctx context.Context, userID int64, rawIP string, durationSec int) {
	if h.onlineIP == nil {
		return
	}
	ip := normalizeOnlineIP(rawIP)
	if userID <= 0 || ip == "" {
		return
	}
	if durationSec <= 0 {
		durationSec = defaultKickDurationSec
	}
	exp := h.now().Unix() + int64(durationSec)

	h.onlineIP.mu.Lock()
	km := h.onlineIP.kicked[userID]
	if km == nil {
		km = make(map[string]int64)
		h.onlineIP.kicked[userID] = km
	}
	km[ip] = exp
	if ipMap := h.onlineIP.byUser[userID]; ipMap != nil {
		delete(ipMap, ip)
	}
	h.onlineIP.mu.Unlock()

	kick := wire.OnlineIPKick{
		UserID:      userID,
		IP:          ip,
		DurationSec: durationSec,
	}
	for _, nid := range h.OnlineNodeIDs() {
		if err := h.Send(nid, wire.TypeOnlineIPKick, kick); err != nil && !errors.Is(err, ErrNodeOffline) {
			h.log.Warn("send online_ip.kick failed", "node_id", nid, "user_id", userID, "ip", ip, "err", err)
		}
	}
	h.ReconcileOnlineIPPolicies(ctx)
}

// ListUserOnlineIPs 返回某用户当前窗口内的全部活跃来源 IP（及处于临时封禁期的 IP）。
func (h *Hub) ListUserOnlineIPs(ctx context.Context, userID int64) []UserOnlineIPEntry {
	if h.onlineIP == nil {
		return nil
	}
	nowUnix := h.now().Unix()
	windowSec := int64(h.store.LoadOnlineIPWindowSec(ctx))

	h.onlineIP.mu.Lock()
	h.onlineIP.pruneLocked(nowUnix, windowSec)
	ipMap := h.onlineIP.byUser[userID]
	km := h.onlineIP.kicked[userID]

	seen := make(map[string]bool)
	out := make([]UserOnlineIPEntry, 0, len(ipMap)+len(km))
	for ip, st := range ipMap {
		seen[ip] = true
		nids := make([]int64, 0, len(st.nodes))
		for nid := range st.nodes {
			nids = append(nids, nid)
		}
		sort.Slice(nids, func(i, j int) bool { return nids[i] < nids[j] })
		var ku int64
		if km != nil && km[ip] > nowUnix {
			ku = km[ip]
		}
		out = append(out, UserOnlineIPEntry{
			IP:          ip,
			NodeIDs:     nids,
			FirstSeen:   st.firstSeen,
			LastSeen:    st.lastSeen,
			KickedUntil: ku,
		})
	}
	for ip, exp := range km {
		if seen[ip] || exp <= nowUnix {
			continue
		}
		out = append(out, UserOnlineIPEntry{
			IP:          ip,
			NodeIDs:     []int64{},
			KickedUntil: exp,
		})
	}
	h.onlineIP.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// KickedIPEntry 表示 Hub 内存中尚未过期的用户踢出 IP 记录（IPLIST1 合并管理）。
type KickedIPEntry struct {
	UserID    int64  `json:"user_id"`
	IP        string `json:"ip"`
	ExpiresAt int64  `json:"expires_at"`
}

// ListKickedIPs 返回全局当前处于临时踢出期的 (user_id, ip, expires_at) 列表。
func (h *Hub) ListKickedIPs(ctx context.Context) []KickedIPEntry {
	if h == nil || h.onlineIP == nil {
		return []KickedIPEntry{}
	}
	nowUnix := h.now().Unix()
	var windowSec int64 = 300
	if h.store != nil {
		windowSec = int64(h.store.LoadOnlineIPWindowSec(ctx))
	}

	h.onlineIP.mu.Lock()
	h.onlineIP.pruneLocked(nowUnix, windowSec)
	out := make([]KickedIPEntry, 0)
	for uid, km := range h.onlineIP.kicked {
		for ip, exp := range km {
			if exp > nowUnix {
				out = append(out, KickedIPEntry{
					UserID:    uid,
					IP:        ip,
					ExpiresAt: exp,
				})
			}
		}
	}
	h.onlineIP.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].ExpiresAt != out[j].ExpiresAt {
			return out[i].ExpiresAt > out[j].ExpiresAt
		}
		if out[i].UserID != out[j].UserID {
			return out[i].UserID < out[j].UserID
		}
		return out[i].IP < out[j].IP
	})
	return out
}

// DeleteKickedIP 立即解除某用户某来源 IP 的临时踢出状态，并向所有在线节点重新下发策略。
func (h *Hub) DeleteKickedIP(ctx context.Context, userID int64, rawIP string) bool {
	if h == nil || h.onlineIP == nil || userID <= 0 {
		return false
	}
	ip := normalizeOnlineIP(rawIP)
	if ip == "" {
		return false
	}
	nowUnix := h.now().Unix()
	var windowSec int64 = 300
	if h.store != nil {
		windowSec = int64(h.store.LoadOnlineIPWindowSec(ctx))
	}

	removed := false
	h.onlineIP.mu.Lock()
	h.onlineIP.pruneLocked(nowUnix, windowSec)
	if km := h.onlineIP.kicked[userID]; km != nil {
		if _, ok := km[ip]; ok {
			delete(km, ip)
			removed = true
		}
		if len(km) == 0 {
			delete(h.onlineIP.kicked, userID)
		}
	}
	h.onlineIP.mu.Unlock()

	if removed {
		h.ReconcileOnlineIPPolicies(ctx)
	}
	return removed
}

// ListAllOnlineSourceIPs 返回当前活跃窗口内所有用户的去重来源 IP（供名单预览统计 online_ips）。
func (h *Hub) ListAllOnlineSourceIPs(ctx context.Context) []netip.Addr {
	if h == nil || h.onlineIP == nil {
		return nil
	}
	nowUnix := h.now().Unix()
	var windowSec int64 = 300
	if h.store != nil {
		windowSec = int64(h.store.LoadOnlineIPWindowSec(ctx))
	}

	seen := make(map[netip.Addr]struct{})
	h.onlineIP.mu.Lock()
	h.onlineIP.pruneLocked(nowUnix, windowSec)
	for _, ipMap := range h.onlineIP.byUser {
		for rawIP := range ipMap {
			if addr, err := netip.ParseAddr(rawIP); err == nil {
				seen[addr.Unmap()] = struct{}{}
			}
		}
	}
	h.onlineIP.mu.Unlock()

	out := make([]netip.Addr, 0, len(seen))
	for addr := range seen {
		out = append(out, addr)
	}
	return out
}

// HandleAccessRuleHits 处理 Agent 上报的 V9C 访问规则命中事件并触发告警。
func (h *Hub) HandleAccessRuleHits(ctx context.Context, nodeID int64, nodeName string, batch wire.AccessRuleHits) {
	if !h.filterAccessRuleHitsForNode(ctx, nodeID, &batch) {
		return
	}
	userNames := make(map[int64]string)
	for _, hit := range batch.Hits {
		subj := alerts.Subject{
			Kind: "node",
			ID:   strconv.FormatInt(nodeID, 10),
			Name: nodeName,
		}
		if hit.UserID > 0 {
			uName, cached := userNames[hit.UserID]
			if !cached {
				uName = fmt.Sprintf("#%d", hit.UserID)
				if h.store != nil {
					if u, err := h.store.GetUser(ctx, hit.UserID); err == nil && u.Name != "" {
						uName = u.Name
					}
				}
				userNames[hit.UserID] = uName
			}
			subj = alerts.Subject{
				Kind: "user",
				ID:   strconv.FormatInt(hit.UserID, 10),
				Name: uName,
			}
		}
		alerts.Emit(ctx, alerts.Event{
			Type:     alerts.EventAccessRuleHit,
			Severity: alerts.SeverityWarning,
			Subject:  subj,
			Message:  fmt.Sprintf("节点 %s 用户 %s 命中规则 #%d（%s，动作：%s），目标 %s", nodeName, subj.Name, hit.RuleID, hit.RuleName, hit.Action, hit.Destination),
			Fields: map[string]string{
				"node_id":     strconv.FormatInt(nodeID, 10),
				"node_name":   nodeName,
				"rule_id":     strconv.FormatInt(hit.RuleID, 10),
				"rule_name":   hit.RuleName,
				"user_id":     strconv.FormatInt(hit.UserID, 10),
				"inbound":     hit.Inbound,
				"destination": hit.Destination,
				"dest_ip":     hit.DestIP,
				"action":      hit.Action,
				"time":        strconv.FormatInt(hit.Time, 10),
			},
			DedupKey: fmt.Sprintf("access_rule_hit:rule:%d:user:%d", hit.RuleID, hit.UserID),
		})
	}
}
