package nft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"zproxy/internal/core/ipblock"
	"zproxy/internal/wire"
)

// IPBlockTableName 是来源 IP 屏蔽专用的独立 nftables 表名，与 inet zproxy 及 V9B/NF3 表互不干扰。
const IPBlockTableName = "zproxy_ipblock"

// DefaultIPBlockLease 是 nft 集合元素的默认租约时长（15 分钟）；Agent 不再续租时内核最迟在该时长后自动失效。
const DefaultIPBlockLease = 15 * time.Minute

type ipBlockTableState uint8

const (
	// tableStateUnknown 表示刚启动或 Detach 后重新接管，内核中可能残留旧表；
	// 即使当前屏蔽名单为空，也必须执行一次幂等删表。
	tableStateUnknown ipBlockTableState = iota
	// tableStateActive 表示本进程已下发有效的 inet zproxy_ipblock 表。
	tableStateActive
	// tableStateClean 表示已确认内核中无 inet zproxy_ipblock 表（或无 nft 权限且名单为空）。
	tableStateClean
	// tableStateDetached 表示零停机升级切换期间已移交新进程，本进程不得删除或修改内核表。
	tableStateDetached
)

// IPBlockManager 管理独立表 inet zproxy_ipblock 的原子更新、租约、端口集合与命中计数采集（IPBLOCK1/IPBLOCK2）。
type IPBlockManager struct {
	runner Runner
	log    *slog.Logger
	nowFn  func() time.Time

	mu            sync.Mutex
	state         ipBlockTableState
	available     bool
	checked       bool
	lastErr       string
	leaseSec      int64
	leaseDisabled bool
	prefixToID    map[netip.Prefix]int64
	prevPackets   map[netip.Prefix]uint64
	prevConns     map[netip.Prefix]uint64
	hasV4         bool
	hasV6         bool
}

// NewIPBlockManager 使用系统 nft 构造 IPBlockManager。
func NewIPBlockManager(log *slog.Logger) *IPBlockManager {
	return NewIPBlockManagerWithRunner(&execRunner{}, log)
}

// NewIPBlockManagerWithRunner 使用自定义 Runner 构造 IPBlockManager（供单测使用）。
func NewIPBlockManagerWithRunner(runner Runner, log *slog.Logger) *IPBlockManager {
	if log == nil {
		log = slog.Default()
	}
	return &IPBlockManager{
		runner:      runner,
		log:         log.With("component", "nft-ipblock"),
		nowFn:       time.Now,
		state:       tableStateUnknown,
		leaseSec:    int64(DefaultIPBlockLease / time.Second),
		prefixToID:  make(map[netip.Prefix]int64),
		prevPackets: make(map[netip.Prefix]uint64),
		prevConns:   make(map[netip.Prefix]uint64),
	}
}

// SetLeaseDuration 设置 nft 集合元素租约时长（最小 1 秒；用于测试缩短租约）。
func (m *IPBlockManager) SetLeaseDuration(d time.Duration) {
	if m == nil {
		return
	}
	sec := int64(d / time.Second)
	if sec < 1 {
		sec = 1
	}
	m.mu.Lock()
	m.leaseSec = sec
	m.mu.Unlock()
}

// LeaseEnabled 返回当前是否启用了 nft 元素租约（内核不支持 interval+timeout+counter 退回无租约时为 false）。
func (m *IPBlockManager) LeaseEnabled() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.leaseDisabled && m.leaseSec > 0
}

// DeleteIPBlockTable 幂等删除内核中的 inet zproxy_ipblock 表（供 -check-rollback 等独立入口在回退旧版时调用）。
func DeleteIPBlockTable(ctx context.Context) error {
	r := &execRunner{}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", IPBlockTableName, IPBlockTableName)
	_, err := r.Run(ctx, script, "-f", "-")
	return err
}

// Status 返回 nftables 来源 IP 屏蔽层的可用性与最近错误（供 DIAG1 自检使用）。
func (m *IPBlockManager) Status() (checked, available bool, lastErr string) {
	if m == nil {
		return false, false, "uninitialized"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.checked, m.available, m.lastErr
}

// Sync 原子同步 inet zproxy_ipblock 表的监听端口集合、放行白名单集合与屏蔽前缀集合。
// 在重建表前会先读取一次当前 nft element counter 增量并返回，避免切换丢失命中计数。
func (m *IPBlockManager) Sync(
	ctx context.Context,
	tcpPorts, udpPorts []int,
	v4, v6 []ipblock.ActivePrefix,
	allowV4, allowV6 []netip.Prefix,
) ([]wire.IPBlockHit, error) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	// 零停机升级切换后已移交新进程，旧进程排空期间不得触碰内核表。
	if m.state == tableStateDetached {
		return nil, nil
	}

	// 先采集表重建前的计数增量
	var drained []wire.IPBlockHit
	if m.state == tableStateActive {
		drained = m.readHitsLocked(ctx)
	}

	tcpClean := dedupSortedPorts(tcpPorts)
	udpClean := dedupSortedPorts(udpPorts)
	v4Clean := disjointActivePrefixes(v4)
	v6Clean := disjointActivePrefixes(v6)

	if (len(v4Clean) == 0 && len(v6Clean) == 0) || (len(tcpClean) == 0 && len(udpClean) == 0) {
		if m.state == tableStateActive || m.state == tableStateUnknown {
			wasUnknown := m.state == tableStateUnknown
			script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", IPBlockTableName, IPBlockTableName)
			if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
				m.checked = true
				m.available = false
				m.lastErr = err.Error()
				// 无 nft 或无 CAP_NET_ADMIN 的节点在启动/空名单幂等清理时视为无需反复清理，避免刷告警。
				if wasUnknown && (errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNoPermission)) {
					m.state = tableStateClean
				}
				return drained, err
			}
			m.checked = true
			m.available = true
			m.lastErr = ""
			m.state = tableStateClean
		}
		m.prefixToID = make(map[netip.Prefix]int64)
		m.prevPackets = make(map[netip.Prefix]uint64)
		m.prevConns = make(map[netip.Prefix]uint64)
		m.hasV4 = false
		m.hasV6 = false
		return drained, nil
	}

	nowUnix := m.nowFn().Unix()
	useLease := !m.leaseDisabled && m.leaseSec > 0
	script := buildIPBlockScript(tcpClean, udpClean, v4Clean, v6Clean, allowV4, allowV6, useLease, nowUnix, m.leaseSec)
	if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
		// 若内核/nft 版本不支持 interval+timeout+counter 组合，探测并退回无租约方式。
		if useLease && !errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrNoPermission) &&
			!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			fallbackScript := buildIPBlockScript(tcpClean, udpClean, v4Clean, v6Clean, allowV4, allowV6, false, nowUnix, 0)
			if _, fbErr := m.runner.Run(ctx, fallbackScript, "-f", "-"); fbErr == nil {
				m.leaseDisabled = true
				m.log.Warn("nftables does not support interval+timeout+counter; falling back to non-lease mode", "err", err)
			} else {
				m.checked = true
				if m.state != tableStateActive || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNoPermission) {
					m.available = false
				}
				m.lastErr = err.Error()
				return drained, err
			}
		} else {
			m.checked = true
			if m.state != tableStateActive || errors.Is(err, ErrUnavailable) || errors.Is(err, ErrNoPermission) {
				m.available = false
			}
			m.lastErr = err.Error()
			return drained, err
		}
	}

	m.checked = true
	m.available = true
	m.lastErr = ""
	m.state = tableStateActive
	m.hasV4 = len(v4Clean) > 0
	m.hasV6 = len(v6Clean) > 0
	m.prefixToID = make(map[netip.Prefix]int64, len(v4Clean)+len(v6Clean))
	for _, ap := range v4Clean {
		m.prefixToID[ap.Prefix] = ap.EntryID
	}
	for _, ap := range v6Clean {
		m.prefixToID[ap.Prefix] = ap.EntryID
	}
	// 新表计数器从 0 重新开始
	m.prevPackets = make(map[netip.Prefix]uint64, len(m.prefixToID))
	m.prevConns = make(map[netip.Prefix]uint64, len(m.prefixToID))
	return drained, nil
}

// ReadHits 读取 inet zproxy_ipblock 中 blocked_v4 / blocked_v6 的 element counter 增量。
func (m *IPBlockManager) ReadHits(ctx context.Context) []wire.IPBlockHit {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != tableStateActive || !m.available {
		return nil
	}
	return m.readHitsLocked(ctx)
}

func (m *IPBlockManager) readHitsLocked(ctx context.Context) []wire.IPBlockHit {
	now := m.nowFn().Unix()
	type acc struct {
		conns   uint64
		packets uint64
	}
	byID := make(map[int64]*acc)
	readDelta := func(setName string, prevMap map[netip.Prefix]uint64, isConn bool) {
		out, err := m.runner.Run(ctx, "", "-j", "list", "set", "inet", IPBlockTableName, setName)
		if err != nil {
			return
		}
		counts := parseIPBlockSetCounters(out)
		for p, pkts := range counts {
			id, ok := m.prefixToID[p]
			if !ok || id <= 0 {
				continue
			}
			prev := prevMap[p]
			var delta uint64
			if pkts >= prev {
				delta = pkts - prev
			} else {
				delta = pkts
			}
			prevMap[p] = pkts
			if delta == 0 {
				continue
			}
			a := byID[id]
			if a == nil {
				a = &acc{}
				byID[id] = a
			}
			if isConn {
				a.conns += delta
			} else {
				a.packets += delta
			}
		}
	}
	if m.hasV4 {
		readDelta("blocked_v4", m.prevPackets, false)
		readDelta("blocked_v4_conn", m.prevConns, true)
	}
	if m.hasV6 {
		readDelta("blocked_v6", m.prevPackets, false)
		readDelta("blocked_v6_conn", m.prevConns, true)
	}
	hits := make([]wire.IPBlockHit, 0, len(byID))
	for id, a := range byID {
		if a.conns > 0 || a.packets > 0 {
			hits = append(hits, wire.IPBlockHit{
				EntryID:  id,
				Count:    int64(a.conns),
				Packets:  int64(a.packets),
				LastSeen: now,
			})
		}
	}
	return hits
}

// Detach 在零停机升级切换时调用：保留内核表由新进程接管，不删除表，且后续 Sync/Close 均不再触碰内核表。
func (m *IPBlockManager) Detach() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.state = tableStateDetached
	m.mu.Unlock()
}

// Reattach 在零停机升级切换失败恢复时调用：将状态重置为未知，使下一次 Sync 重新接管或幂等清理内核表。
func (m *IPBlockManager) Reattach() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.state == tableStateDetached {
		m.state = tableStateUnknown
	}
	m.mu.Unlock()
}

// ForceDelete 在明确回退/降级到旧版本时直接幂等删表（即使当前状态为 unknown），防止旧版本不认识该表导致永久残留。
func (m *IPBlockManager) ForceDelete(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == tableStateClean || m.state == tableStateDetached {
		return nil
	}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", IPBlockTableName, IPBlockTableName)
	if _, err := m.runner.Run(ctx, script, "-f", "-"); err != nil {
		return err
	}
	m.state = tableStateClean
	m.hasV4 = false
	m.hasV6 = false
	m.prefixToID = make(map[netip.Prefix]int64)
	m.prevPackets = make(map[netip.Prefix]uint64)
	m.prevConns = make(map[netip.Prefix]uint64)
	return nil
}

// Close 在 Agent 正常停止/卸载时删除 inet zproxy_ipblock 表并标记终态，防止晚到的异步 Sync 重建表。
func (m *IPBlockManager) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != tableStateActive {
		m.state = tableStateDetached
		return nil
	}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", IPBlockTableName, IPBlockTableName)
	var err error
	if _, rerr := m.runner.Run(ctx, script, "-f", "-"); rerr != nil {
		err = rerr
	}
	m.state = tableStateDetached
	m.hasV4 = false
	m.hasV6 = false
	m.prefixToID = make(map[netip.Prefix]int64)
	m.prevPackets = make(map[netip.Prefix]uint64)
	m.prevConns = make(map[netip.Prefix]uint64)
	return err
}

func buildIPBlockScript(
	tcpPorts, udpPorts []int,
	v4, v6 []ipblock.ActivePrefix,
	allowV4, allowV6 []netip.Prefix,
	useLease bool,
	nowUnix, leaseSec int64,
) string {
	var b strings.Builder
	t := IPBlockTableName
	fmt.Fprintf(&b, "add table inet %s\n", t)
	fmt.Fprintf(&b, "delete table inet %s\n", t)
	fmt.Fprintf(&b, "add table inet %s\n", t)
	fmt.Fprintf(&b, "add chain inet %s input { type filter hook input priority filter; policy accept; }\n", t)

	if len(allowV4) > 0 {
		fmt.Fprintf(&b, "add set inet %s allow_v4 { type ipv4_addr; flags interval; auto-merge; }\n", t)
		fmt.Fprintf(&b, "add element inet %s allow_v4 { %s }\n", t, joinPrefixes(allowV4))
		fmt.Fprintf(&b, "add rule inet %s input ip saddr @allow_v4 return\n", t)
	}
	if len(allowV6) > 0 {
		fmt.Fprintf(&b, "add set inet %s allow_v6 { type ipv6_addr; flags interval; auto-merge; }\n", t)
		fmt.Fprintf(&b, "add element inet %s allow_v6 { %s }\n", t, joinPrefixes(allowV6))
		fmt.Fprintf(&b, "add rule inet %s input ip6 saddr @allow_v6 return\n", t)
	}
	if len(tcpPorts) > 0 {
		fmt.Fprintf(&b, "add set inet %s ports_tcp { type inet_service; flags interval; auto-merge; }\n", t)
		fmt.Fprintf(&b, "add element inet %s ports_tcp { %s }\n", t, joinPorts(tcpPorts))
	}
	if len(udpPorts) > 0 {
		fmt.Fprintf(&b, "add set inet %s ports_udp { type inet_service; flags interval; auto-merge; }\n", t)
		fmt.Fprintf(&b, "add element inet %s ports_udp { %s }\n", t, joinPorts(udpPorts))
	}

	setFlags := "flags interval"
	if useLease {
		setFlags = "flags interval,timeout"
	}

	if len(v4) > 0 {
		elems := joinActivePrefixes(v4, useLease, nowUnix, leaseSec)
		fmt.Fprintf(&b, "add set inet %s blocked_v4 { type ipv4_addr; %s; counter; }\n", t, setFlags)
		fmt.Fprintf(&b, "add element inet %s blocked_v4 { %s }\n", t, elems)
		fmt.Fprintf(&b, "add set inet %s blocked_v4_conn { type ipv4_addr; %s; counter; }\n", t, setFlags)
		fmt.Fprintf(&b, "add element inet %s blocked_v4_conn { %s }\n", t, elems)
		if len(tcpPorts) > 0 {
			fmt.Fprintf(&b, "add rule inet %s input tcp dport @ports_tcp tcp flags & (fin|syn|rst|ack) == syn ip saddr @blocked_v4_conn\n", t)
			fmt.Fprintf(&b, "add rule inet %s input tcp dport @ports_tcp ip saddr @blocked_v4 drop\n", t)
		}
		if len(udpPorts) > 0 {
			fmt.Fprintf(&b, "add rule inet %s input udp dport @ports_udp ct state new ip saddr @blocked_v4_conn\n", t)
			fmt.Fprintf(&b, "add rule inet %s input udp dport @ports_udp ip saddr @blocked_v4 drop\n", t)
		}
	}
	if len(v6) > 0 {
		elems := joinActivePrefixes(v6, useLease, nowUnix, leaseSec)
		fmt.Fprintf(&b, "add set inet %s blocked_v6 { type ipv6_addr; %s; counter; }\n", t, setFlags)
		fmt.Fprintf(&b, "add element inet %s blocked_v6 { %s }\n", t, elems)
		fmt.Fprintf(&b, "add set inet %s blocked_v6_conn { type ipv6_addr; %s; counter; }\n", t, setFlags)
		fmt.Fprintf(&b, "add element inet %s blocked_v6_conn { %s }\n", t, elems)
		if len(tcpPorts) > 0 {
			fmt.Fprintf(&b, "add rule inet %s input tcp dport @ports_tcp tcp flags & (fin|syn|rst|ack) == syn ip6 saddr @blocked_v6_conn\n", t)
			fmt.Fprintf(&b, "add rule inet %s input tcp dport @ports_tcp ip6 saddr @blocked_v6 drop\n", t)
		}
		if len(udpPorts) > 0 {
			fmt.Fprintf(&b, "add rule inet %s input udp dport @ports_udp ct state new ip6 saddr @blocked_v6_conn\n", t)
			fmt.Fprintf(&b, "add rule inet %s input udp dport @ports_udp ip6 saddr @blocked_v6 drop\n", t)
		}
	}
	return b.String()
}

// disjointActivePrefixes 去除被更宽前缀覆盖的重叠子网，避免 nft interval set 报 overlap 错误。
func disjointActivePrefixes(in []ipblock.ActivePrefix) []ipblock.ActivePrefix {
	if len(in) == 0 {
		return nil
	}
	cp := append([]ipblock.ActivePrefix(nil), in...)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Prefix.Bits() != cp[j].Prefix.Bits() {
			return cp[i].Prefix.Bits() < cp[j].Prefix.Bits()
		}
		return cp[i].Prefix.String() < cp[j].Prefix.String()
	})
	out := make([]ipblock.ActivePrefix, 0, len(cp))
	for _, cand := range cp {
		covered := false
		for _, kept := range out {
			if kept.Prefix.Contains(cand.Prefix.Addr()) && kept.Prefix.Bits() <= cand.Prefix.Bits() {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, cand)
		}
	}
	return out
}

func dedupSortedPorts(ports []int) []int {
	if len(ports) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

func joinPorts(ports []int) string {
	// 合并连续端口为 start-end 区间，减小 nft 脚本与集合规模（如 Hysteria2 端口跳跃大段）。
	if len(ports) == 0 {
		return ""
	}
	var parts []string
	start, prev := ports[0], ports[0]
	for i := 1; i < len(ports); i++ {
		if ports[i] == prev+1 {
			prev = ports[i]
			continue
		}
		if start == prev {
			parts = append(parts, fmt.Sprintf("%d", start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
		}
		start, prev = ports[i], ports[i]
	}
	if start == prev {
		parts = append(parts, fmt.Sprintf("%d", start))
	} else {
		parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
	}
	return strings.Join(parts, ", ")
}

func joinPrefixes(ps []netip.Prefix) string {
	seen := make(map[netip.Prefix]struct{}, len(ps))
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		p = p.Masked()
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p.String())
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func joinActivePrefixes(ps []ipblock.ActivePrefix, useLease bool, nowUnix, leaseSec int64) string {
	out := make([]string, 0, len(ps))
	for _, ap := range ps {
		s := ap.Prefix.Masked().String()
		if useLease {
			s = fmt.Sprintf("%s timeout %ds", s, elementTimeoutSec(ap.ExpiresAt, nowUnix, leaseSec))
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func elementTimeoutSec(expiresAt, nowUnix, leaseSec int64) int64 {
	if leaseSec <= 0 {
		leaseSec = int64(DefaultIPBlockLease / time.Second)
	}
	if expiresAt <= 0 {
		return leaseSec
	}
	rem := expiresAt - nowUnix
	if rem <= 0 {
		return 1
	}
	if rem < leaseSec {
		return rem
	}
	return leaseSec
}

// parseIPBlockSetCounters 解析 `nft -j list set inet zproxy_ipblock <set>` 输出中每个元素的 packet 计数。
func parseIPBlockSetCounters(raw []byte) map[netip.Prefix]uint64 {
	var doc struct {
		NFTables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	out := make(map[netip.Prefix]uint64)
	for _, item := range doc.NFTables {
		if item.Set == nil {
			continue
		}
		for _, elemRaw := range item.Set.Elem {
			var wrapper struct {
				Elem *struct {
					Val     json.RawMessage `json:"val"`
					Counter *struct {
						Packets uint64 `json:"packets"`
					} `json:"counter"`
				} `json:"elem"`
			}
			if err := json.Unmarshal(elemRaw, &wrapper); err != nil || wrapper.Elem == nil || wrapper.Elem.Counter == nil {
				continue
			}
			p, ok := parseNFTSetValPrefix(wrapper.Elem.Val)
			if !ok {
				continue
			}
			out[p] = wrapper.Elem.Counter.Packets
		}
	}
	return out
}

func parseNFTSetValPrefix(val json.RawMessage) (netip.Prefix, bool) {
	var s string
	if err := json.Unmarshal(val, &s); err == nil {
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			return netip.PrefixFrom(addr, addr.BitLen()), true
		}
	}
	var pref struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
	}
	if err := json.Unmarshal(val, &pref); err == nil && pref.Prefix != nil {
		if addr, err := netip.ParseAddr(pref.Prefix.Addr); err == nil {
			addr = addr.Unmap()
			return netip.PrefixFrom(addr, pref.Prefix.Len).Masked(), true
		}
	}
	return netip.Prefix{}, false
}
