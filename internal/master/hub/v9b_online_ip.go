package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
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
	defaultRelaySourceCacheTTL   = 15 * time.Second // 转发来源 IP 映射短时缓存（<=30s，避免每次上报全量查库）
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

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
	broadcastMu    sync.Mutex                            // M09：串行化策略广播，保证旧版策略永不晚于新版发出
	byUser         map[int64]map[string]*trackedOnlineIP // userID -> ip -> state
	kicked         map[int64]map[string]int64            // userID -> ip -> expiresUnix
	lastKnownWrite map[knownClientIPKey]int64            // (ip, userID) -> 上次落库时间（限流 1 小时）
	policyRev      int64                                 // M09：单调递增策略版本号
	lastPolicy     wire.OnlineIPPolicy
	lastRelayIPs   map[int64][]string  // targetNodeID -> sorted relay source IPs（按节点定制 reject 白名单）
	nodeAckedRev   map[int64]int64     // nodeID -> 节点通过 online_ip.report 确认的策略版本
	nodeSentRev    map[int64]int64     // nodeID -> 主控已成功送达的策略版本
	nodeSentAt     map[int64]time.Time // nodeID -> 上次送达该策略版本的时间（用于退避重发）

	relayDNS      func(context.Context, []store.Node, []store.ExtEntrySourceIPs) map[string][]netip.Addr
	relayCacheMu  sync.Mutex
	relayCacheTTL time.Duration
	relayCacheAt  time.Time
	relayCache    map[int64]map[string]struct{}
}

func newOnlineIPManager() *onlineIPManager {
	return &onlineIPManager{
		byUser:         make(map[int64]map[string]*trackedOnlineIP),
		kicked:         make(map[int64]map[string]int64),
		lastKnownWrite: make(map[knownClientIPKey]int64),
		lastRelayIPs:   make(map[int64][]string),
		nodeAckedRev:   make(map[int64]int64),
		nodeSentRev:    make(map[int64]int64),
		nodeSentAt:     make(map[int64]time.Time),
		relayCacheTTL:  defaultRelaySourceCacheTTL,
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
	m.lastRelayIPs = make(map[int64][]string)
	clear(m.nodeAckedRev)
	clear(m.nodeSentRev)
	clear(m.nodeSentAt)
	m.mu.Unlock()

	m.relayCacheMu.Lock()
	m.relayCacheAt = time.Time{}
	m.relayCache = nil
	m.relayCacheMu.Unlock()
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

// IsPrivateOrLinkLocalAddr 判断 IP 是否为私网、链路本地、回环、未指定或 CGNAT 地址。
func IsPrivateOrLinkLocalAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsLoopback() || a.IsUnspecified() || cgnatPrefix.Contains(a)
}

func isPrivateOrLinkLocalAddr(a netip.Addr) bool {
	return IsPrivateOrLinkLocalAddr(a)
}

// ParseIPHost 从 host 或 host:port 字符串中解析纯 IP 地址（去除 IPv6 括号并 Unmap）。
func ParseIPHost(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func parseIPHost(raw string) (netip.Addr, bool) {
	return ParseIPHost(raw)
}

// ForwardUsesPrivateTarget 判断转发规则是否经私网/链路本地地址连接目标节点。
func ForwardUsesPrivateTarget(f store.Forward, targetNode *store.Node) bool {
	if a, ok := parseIPHost(f.RelayTargetHost); ok && isPrivateOrLinkLocalAddr(a) {
		return true
	}
	if a, ok := parseIPHost(f.SendThrough); ok && isPrivateOrLinkLocalAddr(a) {
		return true
	}
	for _, t := range f.Targets {
		if a, ok := parseIPHost(t.Addr); ok && isPrivateOrLinkLocalAddr(a) {
			return true
		}
	}
	if strings.TrimSpace(f.RelayTargetHost) == "" && len(f.Targets) == 0 && targetNode != nil {
		host := strings.TrimSpace(targetNode.RelayAddress)
		if host == "" {
			host = strings.TrimSpace(targetNode.Address)
		}
		if a, ok := parseIPHost(host); ok && isPrivateOrLinkLocalAddr(a) {
			return true
		}
	}
	return false
}

func forwardUsesPrivateTarget(f store.Forward, targetNode *store.Node) bool {
	return ForwardUsesPrivateTarget(f, targetNode)
}

// SessionAddrSnapshot 描述在线 Agent 会话的地址快照（供中转来源 IP 判定与拓扑归属共用）。
type SessionAddrSnapshot struct {
	RemoteIP       string
	ReportedV4     string
	ReportedV6     string
	LocalAddrsJSON string
}

// SnapshotSessionAddrs 快照所有在线会话的 IP 与本机网卡地址信息。
func (h *Hub) SnapshotSessionAddrs() map[int64]SessionAddrSnapshot {
	if h == nil {
		return nil
	}
	type sessPair struct {
		id   int64
		sess *session
	}
	h.mu.RLock()
	pairs := make([]sessPair, 0, len(h.sessions))
	for id, sess := range h.sessions {
		pairs = append(pairs, sessPair{id: id, sess: sess})
	}
	h.mu.RUnlock()

	out := make(map[int64]SessionAddrSnapshot, len(pairs))
	for _, p := range pairs {
		p.sess.mu.Lock()
		out[p.id] = SessionAddrSnapshot{
			RemoteIP:       p.sess.remoteIP,
			ReportedV4:     p.sess.lastReportedV4,
			ReportedV6:     p.sess.lastReportedV6,
			LocalAddrsJSON: p.sess.lastLocalAddrsJSON,
		}
		p.sess.mu.Unlock()
	}
	return out
}

// CollectNodeSourceIPs 按主控统一规则收集某节点的可能出口来源 IP：
// 显式配置的 SendThrough、ReportedIPv4/6、Address、RelayAddress、EgressIPs 与在线会话 RemoteIP 均纳入；
// 本机网卡地址（LocalAddrsJSON，格式 []wire.LocalAddr）中的私网/CGNAT/链路本地地址仅在 allowPrivateLocal 为 true 时纳入。
func CollectNodeSourceIPs(
	node store.Node,
	sess *SessionAddrSnapshot,
	sendThroughs []string,
	allowPrivateLocal bool,
) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	out := make([]netip.Addr, 0, 8)
	addAddr := func(raw string, allowPrivate bool) {
		a, ok := parseIPHost(raw)
		if !ok || a.IsLoopback() || a.IsUnspecified() {
			return
		}
		if !allowPrivate && isPrivateOrLinkLocalAddr(a) {
			return
		}
		if _, dup := seen[a]; dup {
			return
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	addLocalAddrs := func(rawJSON string, allowPrivate bool) {
		if rawJSON == "" || rawJSON == "[]" {
			return
		}
		var list []wire.LocalAddr
		if json.Unmarshal([]byte(rawJSON), &list) == nil {
			for _, la := range list {
				addAddr(la.IP, allowPrivate)
			}
		}
	}

	for _, st := range sendThroughs {
		addAddr(st, true)
	}
	addAddr(node.ReportedIPv4, true)
	addAddr(node.ReportedIPv6, true)
	addAddr(node.Address, true)
	addAddr(node.RelayAddress, true)
	for _, ip := range store.ParseEgressIPs(node.EgressIPs) {
		addAddr(ip, true)
	}
	addLocalAddrs(node.LocalAddrsJSON, allowPrivateLocal)

	if sess != nil {
		addAddr(sess.RemoteIP, true)
		addAddr(sess.ReportedV4, true)
		addAddr(sess.ReportedV6, true)
		addLocalAddrs(sess.LocalAddrsJSON, allowPrivateLocal)
	}
	return out
}

// SetRelayDNS shares the topology resolver without widening per-server IP policies.
func (h *Hub) SetRelayDNS(fn func(context.Context, []store.Node, []store.ExtEntrySourceIPs) map[string][]netip.Addr) {
	if h == nil || h.onlineIP == nil {
		return
	}
	h.onlineIP.relayCacheMu.Lock()
	h.onlineIP.relayDNS = fn
	h.onlineIP.relayCacheAt = time.Time{}
	h.onlineIP.relayCacheMu.Unlock()
}

// InvalidateRelaySourceIPCache 清除转发来源 IP 映射缓存（供单测或转发/节点变更后主动刷新）。
func (h *Hub) InvalidateRelaySourceIPCache() {
	if h == nil || h.onlineIP == nil {
		return
	}
	h.onlineIP.relayCacheMu.Lock()
	h.onlineIP.relayCacheAt = time.Time{}
	h.onlineIP.relayCache = nil
	h.onlineIP.relayCacheMu.Unlock()
}

// relaySourceIPsByTarget 返回 targetNodeID -> {ip} 映射：
// 仅包含存在「启用中的直连落地转发（多跳仅取最后一跳）」指向 targetNodeID 的转发节点 IP。
// 本机地址（LocalAddrs）里的私网/CGNAT/链路本地地址不加入，除非该转发目标本身走私网地址连向 targetNodeID。
func (h *Hub) relaySourceIPsByTarget(ctx context.Context) map[int64]map[string]struct{} {
	if h == nil || h.onlineIP == nil {
		return nil
	}
	now := h.now()
	h.onlineIP.relayCacheMu.Lock()
	ttl := h.onlineIP.relayCacheTTL
	if ttl > 0 && !h.onlineIP.relayCacheAt.IsZero() && now.Sub(h.onlineIP.relayCacheAt) < ttl && h.onlineIP.relayCache != nil {
		cached := h.onlineIP.relayCache
		h.onlineIP.relayCacheMu.Unlock()
		return cached
	}
	h.onlineIP.relayCacheMu.Unlock()

	built := h.computeRelaySourceIPsByTarget(ctx)
	h.onlineIP.relayCacheMu.Lock()
	h.onlineIP.relayCache = built
	h.onlineIP.relayCacheAt = now
	h.onlineIP.relayCacheMu.Unlock()
	return built
}

func (h *Hub) computeRelaySourceIPsByTarget(ctx context.Context) map[int64]map[string]struct{} {
	out := make(map[int64]map[string]struct{})
	if h.store == nil {
		return out
	}
	forwards, err := h.store.ListForwardsByFilter(ctx, 0)
	if err != nil {
		return out
	}
	extEntries, _ := h.store.ListEnabledExtEntrySourceIPs(ctx)
	if len(forwards) == 0 && len(extEntries) == 0 {
		return out
	}
	nodes, err := h.store.ListNodes(ctx)
	if err != nil {
		return out
	}
	nodeByID := make(map[int64]*store.Node, len(nodes))
	for i := range nodes {
		nodeByID[nodes[i].ID] = &nodes[i]
	}

	h.onlineIP.relayCacheMu.Lock()
	resolve := h.onlineIP.relayDNS
	h.onlineIP.relayCacheMu.Unlock()
	var resolved map[string][]netip.Addr
	if resolve != nil {
		resolved = resolve(ctx, nodes, extEntries)
	}
	addResolved := func(dst map[string]struct{}, host string) {
		for _, ip := range resolved[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))] {
			if ip.IsValid() && !ip.IsLoopback() && !ip.IsUnspecified() {
				dst[ip.Unmap().String()] = struct{}{}
			}
		}
	}
	sessMap := h.SnapshotSessionAddrs()

	for _, f := range forwards {
		// 只取启用中的直连落地转发：多跳链中只有最后一跳的 RelayInboundID 非空且指向落地节点。
		if !f.Enabled || f.RelayInboundID == nil || *f.RelayInboundID <= 0 {
			continue
		}
		targetNodeID := f.RelayLandingNodeID
		if targetNodeID <= 0 || f.NodeID <= 0 || f.NodeID == targetNodeID {
			continue
		}
		relayNode := nodeByID[f.NodeID]
		if relayNode == nil {
			continue
		}
		targetNode := nodeByID[targetNodeID]
		allowPrivateLocal := forwardUsesPrivateTarget(f, targetNode)

		dst := out[targetNodeID]
		if dst == nil {
			dst = make(map[string]struct{})
			out[targetNodeID] = dst
		}

		var sessPtr *SessionAddrSnapshot
		if ss, ok := sessMap[f.NodeID]; ok {
			sessPtr = &ss
		}
		addResolved(dst, relayNode.Address)
		addResolved(dst, relayNode.RelayAddress)
		for _, a := range CollectNodeSourceIPs(*relayNode, sessPtr, []string{f.SendThrough}, allowPrivateLocal) {
			dst[a.String()] = struct{}{}
		}
	}

	// 外部入口（无 Agent 服务器做 SNAT/MASQUERADE）：仅对入口实际指向的那台服务器排除来源 IP
	addExtIP := func(dst map[string]struct{}, raw string) {
		if a, ok := parseIPHost(raw); ok && !a.IsLoopback() && !a.IsUnspecified() {
			dst[a.String()] = struct{}{}
		}
	}
	for _, ee := range extEntries {
		if ee.TargetNodeID <= 0 {
			continue
		}
		dst := out[ee.TargetNodeID]
		if dst == nil {
			dst = make(map[string]struct{})
			out[ee.TargetNodeID] = dst
		}
		addExtIP(dst, ee.Host)
		addResolved(dst, ee.Host)
		for _, ip := range ee.SourceIPs {
			addExtIP(dst, ip)
		}
	}
	return out
}

func isRelayIPForNode(relayByTarget map[int64]map[string]struct{}, nodeID int64, ip string) bool {
	if len(relayByTarget) == 0 {
		return false
	}
	if set := relayByTarget[nodeID]; len(set) > 0 {
		_, ok := set[ip]
		return ok
	}
	return false
}

func sortedRelayIPsByTarget(relayByTarget map[int64]map[string]struct{}) map[int64][]string {
	if len(relayByTarget) == 0 {
		return nil
	}
	out := make(map[int64][]string, len(relayByTarget))
	for nid, set := range relayByTarget {
		if len(set) == 0 {
			continue
		}
		ips := make([]string, 0, len(set))
		for ip := range set {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		out[nid] = ips
	}
	return out
}

func relayIPMapsEqual(a, b map[int64][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || len(va) != len(vb) {
			return false
		}
		for i := range va {
			if va[i] != vb[i] {
				return false
			}
		}
	}
	return true
}

func policyForNode(base wire.OnlineIPPolicy, relayIPs []string) wire.OnlineIPPolicy {
	if len(relayIPs) == 0 || len(base.Users) == 0 {
		return base
	}
	out := wire.OnlineIPPolicy{
		Revision: base.Revision,
		Users:    make([]wire.OnlineIPUserPolicy, len(base.Users)),
	}
	for i, u := range base.Users {
		if u.Action == wire.OnlineIPActionReject && u.MaxOnlineIPs > 0 && len(u.AllowedIPs) >= u.MaxOnlineIPs {
			allowedSet := make(map[string]struct{}, len(u.AllowedIPs)+len(relayIPs))
			merged := make([]string, 0, len(u.AllowedIPs)+len(relayIPs))
			for _, ip := range u.AllowedIPs {
				allowedSet[ip] = struct{}{}
				merged = append(merged, ip)
			}
			for _, nip := range relayIPs {
				if _, dup := allowedSet[nip]; !dup {
					allowedSet[nip] = struct{}{}
					merged = append(merged, nip)
				}
			}
			sort.Strings(merged)
			u.AllowedIPs = merged
		}
		out.Users[i] = u
	}
	return out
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
	relayByTarget := h.relaySourceIPsByTarget(ctx)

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
			// 经直接指向本上报节点的 ZProxy 启用转发进入的连接，来源 IP 为转发节点而非用户设备，不计入在线设备数。
			if isRelayIPForNode(relayByTarget, nodeID, ip) {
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
	relayByTarget := h.relaySourceIPsByTarget(ctx)
	curRelaySorted := sortedRelayIPsByTarget(relayByTarget)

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
			// 按上报节点分别判断：仅当该 IP 在至少一个上报节点上不是转发节点 IP 时，才计为用户设备。
			hasUserNode := false
			for nid := range st.nodes {
				if !isRelayIPForNode(relayByTarget, nid, ip) {
					hasUserNode = true
					break
				}
			}
			if !hasUserNode {
				continue
			}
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
	policyChanged := !onlineIPPoliciesEqual(h.onlineIP.lastPolicy, policy) || !relayIPMapsEqual(h.onlineIP.lastRelayIPs, curRelaySorted)
	if policyChanged {
		h.onlineIP.policyRev++
		policy.Revision = h.onlineIP.policyRev
		h.onlineIP.lastPolicy = policy
		h.onlineIP.lastRelayIPs = curRelaySorted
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
	relayByNode := h.onlineIP.lastRelayIPs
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
		nodePol := policyForNode(pol, relayByNode[nid])
		if err := h.Send(nid, wire.TypeOnlineIPPolicy, nodePol); err == nil {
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
	relayIPs := h.onlineIP.lastRelayIPs[nodeID]
	h.onlineIP.mu.Unlock()
	if len(pol.Users) > 0 || pol.Revision > 0 {
		now := h.now()
		nodePol := policyForNode(pol, relayIPs)
		if err := h.Send(nodeID, wire.TypeOnlineIPPolicy, nodePol); err == nil {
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
	relayByTarget := h.relaySourceIPsByTarget(ctx)

	h.onlineIP.mu.Lock()
	h.onlineIP.pruneLocked(nowUnix, windowSec)
	ipMap := h.onlineIP.byUser[userID]
	km := h.onlineIP.kicked[userID]

	seen := make(map[string]bool)
	out := make([]UserOnlineIPEntry, 0, len(ipMap)+len(km))
	for ip, st := range ipMap {
		nids := make([]int64, 0, len(st.nodes))
		for nid := range st.nodes {
			if !isRelayIPForNode(relayByTarget, nid, ip) {
				nids = append(nids, nid)
			}
		}
		if len(nids) == 0 {
			continue
		}
		seen[ip] = true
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
			Message:  fmt.Sprintf("服务器 %s 用户 %s 命中规则 #%d（%s，动作：%s），目标 %s", nodeName, subj.Name, hit.RuleID, hit.RuleName, hit.Action, hit.Destination),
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
