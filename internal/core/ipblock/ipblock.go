// Package ipblock 提供节点来源 IP/CIDR 屏蔽名单的高性能并发查找、到期判定、白名单保护、
// 命中计数、持久化落盘与认证失败统计（IPBLOCK1）。
package ipblock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/wire"
)

const (
	minIPv4PrefixBits = 8
	minIPv6PrefixBits = 16
)

type ctxKey struct{}

// WithBlocker 将 *Blocker 注入 context，供各协议入站 Start(ctx) 读取。
func WithBlocker(ctx context.Context, b *Blocker) context.Context {
	if b == nil {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, b)
}

// FromContext 从 context 提取 *Blocker；未注入时返回 nil。
func FromContext(ctx context.Context) *Blocker {
	if ctx == nil {
		return nil
	}
	b, _ := ctx.Value(ctxKey{}).(*Blocker)
	return b
}

// ParsePrefix 解析并归一化待屏蔽的 IP 或 CIDR（Unmap + Masked），拒绝过宽前缀（v4 < /8、v6 < /16、全零网段）。
func ParsePrefix(raw string) (netip.Prefix, error) {
	p, err := parseNormalizedPrefix(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	if p.Addr().Is4() {
		if p.Bits() < minIPv4PrefixBits {
			return netip.Prefix{}, fmt.Errorf("ipblock: ipv4 prefix /%d too broad (min /%d)", p.Bits(), minIPv4PrefixBits)
		}
	} else {
		if p.Bits() < minIPv6PrefixBits {
			return netip.Prefix{}, fmt.Errorf("ipblock: ipv6 prefix /%d too broad (min /%d)", p.Bits(), minIPv6PrefixBits)
		}
	}
	return p, nil
}

// ParseAllowPrefix 解析并归一化白名单/保护地址 IP 或 CIDR。
func ParseAllowPrefix(raw string) (netip.Prefix, error) {
	return parseNormalizedPrefix(raw)
}

func parseNormalizedPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, errors.New("ipblock: empty ip/cidr")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("ipblock: invalid cidr %q: %w", raw, err)
		}
		addr := p.Addr()
		if addr.Is4In6() {
			// 将 ::ffff:a.b.c.d/N 转换为 IPv4 前缀
			bits := p.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			p = netip.PrefixFrom(addr.Unmap(), bits)
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("ipblock: invalid ip %q: %w", raw, err)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// ExtractAddr 从 net.Addr 提取归一化后的 netip.Addr（Unmap）。
func ExtractAddr(a net.Addr) (netip.Addr, bool) {
	if a == nil {
		return netip.Addr{}, false
	}
	switch v := a.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap(), true
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap(), true
		}
	}
	s := strings.TrimSpace(a.String())
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return ip.Unmap(), true
	}
	return netip.Addr{}, false
}

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// IsPublicIP 判断地址是否为可自动封禁的公网单播 IP（排除回环、私网、保留、链路本地、组播与 CGNAT）。
func IsPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	if addr.Is4() {
		if cgnatPrefix.Contains(addr) || benchPrefix.Contains(addr) {
			return false
		}
	}
	return true
}

// ActivePrefix 表示一条当前有效（未过期）的屏蔽前缀及其 EntryID，供 nftables 同步使用。
type ActivePrefix struct {
	EntryID   int64
	Prefix    netip.Prefix
	ExpiresAt int64
}

type blockEntry struct {
	id        int64
	prefix    netip.Prefix
	expiresAt int64 // 0 = 永久
	hits      atomic.Int64
	lastSeen  atomic.Int64
}

type prefixTable struct {
	v4ByBits map[int]map[netip.Prefix]*blockEntry
	v4Lens   []int
	v6ByBits map[int]map[netip.Prefix]*blockEntry
	v6Lens   []int
	all      []*blockEntry
}

func buildPrefixTable(entries []wire.IPBlockEntry) *prefixTable {
	t := &prefixTable{
		v4ByBits: make(map[int]map[netip.Prefix]*blockEntry),
		v6ByBits: make(map[int]map[netip.Prefix]*blockEntry),
		all:      make([]*blockEntry, 0, len(entries)),
	}
	for _, e := range entries {
		p, err := ParsePrefix(e.Prefix)
		if err != nil {
			continue
		}
		be := &blockEntry{
			id:        e.ID,
			prefix:    p,
			expiresAt: e.ExpiresAt,
		}
		bits := p.Bits()
		if p.Addr().Is4() {
			m := t.v4ByBits[bits]
			if m == nil {
				m = make(map[netip.Prefix]*blockEntry)
				t.v4ByBits[bits] = m
			}
			m[p] = be
		} else {
			m := t.v6ByBits[bits]
			if m == nil {
				m = make(map[netip.Prefix]*blockEntry)
				t.v6ByBits[bits] = m
			}
			m[p] = be
		}
		t.all = append(t.all, be)
	}
	t.v4Lens = sortedDescKeys(t.v4ByBits)
	t.v6Lens = sortedDescKeys(t.v6ByBits)
	return t
}

func (t *prefixTable) match(addr netip.Addr, nowUnix int64) *blockEntry {
	if t == nil || len(t.all) == 0 {
		return nil
	}
	if addr.Is4() {
		for _, bits := range t.v4Lens {
			p, err := addr.Prefix(bits)
			if err != nil {
				continue
			}
			if be, ok := t.v4ByBits[bits][p]; ok {
				if be.expiresAt == 0 || nowUnix < be.expiresAt {
					return be
				}
			}
		}
		return nil
	}
	for _, bits := range t.v6Lens {
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if be, ok := t.v6ByBits[bits][p]; ok {
			if be.expiresAt == 0 || nowUnix < be.expiresAt {
				return be
			}
		}
	}
	return nil
}

type allowTable struct {
	v4ByBits map[int]map[netip.Prefix]struct{}
	v4Lens   []int
	v6ByBits map[int]map[netip.Prefix]struct{}
	v6Lens   []int
	v4List   []netip.Prefix
	v6List   []netip.Prefix
}

func buildAllowTable(raws []string) *allowTable {
	t := &allowTable{
		v4ByBits: make(map[int]map[netip.Prefix]struct{}),
		v6ByBits: make(map[int]map[netip.Prefix]struct{}),
	}
	seen := make(map[netip.Prefix]struct{}, len(raws))
	for _, r := range raws {
		p, err := ParseAllowPrefix(r)
		if err != nil {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		bits := p.Bits()
		if p.Addr().Is4() {
			m := t.v4ByBits[bits]
			if m == nil {
				m = make(map[netip.Prefix]struct{})
				t.v4ByBits[bits] = m
			}
			m[p] = struct{}{}
			t.v4List = append(t.v4List, p)
		} else {
			m := t.v6ByBits[bits]
			if m == nil {
				m = make(map[netip.Prefix]struct{})
				t.v6ByBits[bits] = m
			}
			m[p] = struct{}{}
			t.v6List = append(t.v6List, p)
		}
	}
	t.v4Lens = sortedDescKeysSet(t.v4ByBits)
	t.v6Lens = sortedDescKeysSet(t.v6ByBits)
	return t
}

func (t *allowTable) contains(addr netip.Addr) bool {
	if t == nil {
		return false
	}
	if addr.Is4() {
		for _, bits := range t.v4Lens {
			p, err := addr.Prefix(bits)
			if err != nil {
				continue
			}
			if _, ok := t.v4ByBits[bits][p]; ok {
				return true
			}
		}
		return false
	}
	for _, bits := range t.v6Lens {
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if _, ok := t.v6ByBits[bits][p]; ok {
			return true
		}
	}
	return false
}

func sortedDescKeys[V any](m map[int]map[netip.Prefix]V) []int {
	if len(m) == 0 {
		return nil
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] > keys[j] })
	return keys
}

func sortedDescKeysSet(m map[int]map[netip.Prefix]struct{}) []int {
	return sortedDescKeys(m)
}

type snapshot struct {
	revision  int64
	autoWatch bool
	blocks    *prefixTable
	allow     *allowTable
}

// Blocker 是 Agent 侧来源 IP 屏蔽核心状态机。
// 热路径查找通过 atomic.Pointer[snapshot] 无锁完成；Apply / 持久化由 applyMu 串行化。
type Blocker struct {
	storePath string
	nowFn     func() time.Time

	masterPeer atomic.Pointer[netip.Addr]
	snap       atomic.Pointer[snapshot]

	listSnap      atomic.Pointer[ipListSnapshot]
	listNFTActive atomic.Bool
	listApplyMu   sync.Mutex
	listPendingMu sync.Mutex
	listPending   map[int64]wire.IPListHit

	applyMu     sync.Mutex
	pendingMu   sync.Mutex
	pendingHits map[int64]wire.IPBlockHit

	auth *authFailTracker
}

// New 构造 Blocker。storePath 为空时禁用磁盘持久化（用于单测）。
func New(storePath string) *Blocker {
	return NewWithNow(storePath, time.Now)
}

// NewWithNow 构造可注入时钟的 Blocker（用于单测）。
func NewWithNow(storePath string, nowFn func() time.Time) *Blocker {
	if nowFn == nil {
		nowFn = time.Now
	}
	b := &Blocker{
		storePath:   storePath,
		nowFn:       nowFn,
		pendingHits: make(map[int64]wire.IPBlockHit),
		listPending: make(map[int64]wire.IPListHit),
		auth:        newAuthFailTracker(maxTrackedAuthIPs),
	}
	b.snap.Store(&snapshot{
		blocks: buildPrefixTable(nil),
		allow:  buildAllowTable(nil),
	})
	return b
}

// Load 启动监听前从磁盘加载持久化的屏蔽名单；文件不存在返回 nil。
func (b *Blocker) Load() error {
	if b == nil || b.storePath == "" {
		return nil
	}
	raw, err := os.ReadFile(b.storePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("ipblock: read %s: %w", b.storePath, err)
	}
	var apply wire.IPBlockApply
	if err := json.Unmarshal(raw, &apply); err != nil {
		return fmt.Errorf("ipblock: decode %s: %w", b.storePath, err)
	}
	b.applyMu.Lock()
	defer b.applyMu.Unlock()
	b.swapSnapshotLocked(apply)
	return nil
}

// Apply 整体替换当前生效名单并落盘（0600）。若 Revision 落后于当前已生效版本，忽略并返回 applied=false。
func (b *Blocker) Apply(apply wire.IPBlockApply) (applied bool, err error) {
	if b == nil {
		return false, nil
	}
	b.applyMu.Lock()
	defer b.applyMu.Unlock()

	cur := b.snap.Load()
	if cur != nil && apply.Revision > 0 && apply.Revision < cur.revision {
		return false, nil
	}

	b.swapSnapshotLocked(apply)
	if b.storePath != "" {
		if perr := b.saveLocked(apply); perr != nil {
			return true, perr
		}
	}
	return true, nil
}

func (b *Blocker) swapSnapshotLocked(apply wire.IPBlockApply) {
	old := b.snap.Load()
	if old != nil && old.blocks != nil {
		// 保留尚未上报的命中计数，避免 Apply 替换表时丢失增量
		b.stashSnapshotHits(old.blocks)
	}
	next := &snapshot{
		revision:  apply.Revision,
		autoWatch: apply.AutoWatch,
		blocks:    buildPrefixTable(apply.Entries),
		allow:     buildAllowTable(apply.Allow),
	}
	b.snap.Store(next)
}

func (b *Blocker) saveLocked(apply wire.IPBlockApply) error {
	dir := filepath.Dir(b.storePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("ipblock: mkdir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(apply, "", "  ")
	if err != nil {
		return fmt.Errorf("ipblock: marshal: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ip-blocks-*.tmp")
	if err != nil {
		return fmt.Errorf("ipblock: create temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, b.storePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// SetMasterPeerIP 记录当前主控控制连接的对端 IP，确保永不拦截主控地址。
func (b *Blocker) SetMasterPeerIP(addr netip.Addr) {
	if b == nil || !addr.IsValid() {
		return
	}
	u := addr.Unmap()
	b.masterPeer.Store(&u)
}

// MasterPeerIP 返回当前记录的主控对端 IP。
func (b *Blocker) MasterPeerIP() (netip.Addr, bool) {
	if b == nil {
		return netip.Addr{}, false
	}
	p := b.masterPeer.Load()
	if p == nil || !p.IsValid() {
		return netip.Addr{}, false
	}
	return *p, true
}

func (b *Blocker) isProtected(addr netip.Addr, s *snapshot) bool {
	if addr.IsLoopback() {
		return true
	}
	if mp := b.masterPeer.Load(); mp != nil && mp.IsValid() && *mp == addr {
		return true
	}
	if s != nil && s.allow != nil && s.allow.contains(addr) {
		return true
	}
	return false
}

// IsBlocked 仅判断来源 IP 是否处于屏蔽状态（不增加命中计数），用于断开已有连接。
// 覆盖 IPBLOCK1 单条屏蔽与 IPLIST1 拦截名单（observe 名单不触发断开）。
func (b *Blocker) IsBlocked(addr netip.Addr) bool {
	if b == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	s := b.snap.Load()
	if s == nil || b.isProtected(addr, s) {
		return false
	}
	if s.blocks.match(addr, b.nowFn().Unix()) != nil {
		return true
	}
	if IsPublicIP(addr) {
		if ls := b.listSnap.Load(); ls != nil && ls.matchBlock(addr) != nil {
			return true
		}
	}
	return false
}

// CheckAndHit 检查来源 IP 是否被屏蔽；命中时原子累加该条目的命中计数与最近命中时间。
// 优先级：Allow（回环/主控/白名单）> IPBLOCK1 单条 > IPLIST1 首个 block 名单 > IPLIST1 首个 observe 名单。
func (b *Blocker) CheckAndHit(addr netip.Addr) bool {
	if b == nil || !addr.IsValid() {
		return false
	}
	s := b.snap.Load()
	ls := b.listSnap.Load()
	hasBlocks := s != nil && len(s.blocks.all) > 0
	hasLists := ls != nil && (len(ls.blockLists) > 0 || (!b.listNFTActive.Load() && len(ls.observeLists) > 0))
	if !hasBlocks && !hasLists {
		return false
	}
	addr = addr.Unmap()
	if s != nil && b.isProtected(addr, s) {
		return false
	}
	now := b.nowFn().Unix()
	if hasBlocks {
		if be := s.blocks.match(addr, now); be != nil {
			be.hits.Add(1)
			updateMaxInt64(&be.lastSeen, now)
			return true
		}
	}
	if !hasLists || !IsPublicIP(addr) {
		return false
	}
	if bl := ls.matchBlock(addr); bl != nil {
		bl.hits.Add(1)
		updateMaxInt64(&bl.lastSeen, now)
		return true
	}
	// 当 inet zproxy_iplist nftables 已生效时，observe 名单的 SYN/UDP 新流已由内核计数器统计，
	// 用户态不再重复计数，避免同一次连接被重复统计。
	if !b.listNFTActive.Load() {
		if ol := ls.matchObserve(addr); ol != nil {
			ol.hits.Add(1)
			updateMaxInt64(&ol.lastSeen, now)
		}
	}
	return false
}

// CheckAddr 是 CheckAndHit 对 net.Addr 的便捷封装。
func (b *Blocker) CheckAddr(a net.Addr) bool {
	if b == nil {
		return false
	}
	s := b.snap.Load()
	ls := b.listSnap.Load()
	if (s == nil || len(s.blocks.all) == 0) &&
		(ls == nil || (len(ls.blockLists) == 0 && (b.listNFTActive.Load() || len(ls.observeLists) == 0))) {
		return false
	}
	ip, ok := ExtractAddr(a)
	if !ok {
		return false
	}
	return b.CheckAndHit(ip)
}

// AutoWatch 返回当前是否开启了认证失败统计上报。
func (b *Blocker) AutoWatch() bool {
	if b == nil {
		return false
	}
	s := b.snap.Load()
	return s != nil && s.autoWatch
}

// ActiveCount 返回当前未过期的屏蔽条目数。
func (b *Blocker) ActiveCount() int {
	if b == nil {
		return 0
	}
	s := b.snap.Load()
	if s == nil || s.blocks == nil {
		return 0
	}
	now := b.nowFn().Unix()
	n := 0
	for _, be := range s.blocks.all {
		if be.expiresAt == 0 || now < be.expiresAt {
			n++
		}
	}
	return n
}

// ActiveSnapshot 返回当前未过期的 v4/v6 屏蔽前缀、保护/白名单前缀及最早到期时间，供 nftables 同步使用。
func (b *Blocker) ActiveSnapshot() (v4 []ActivePrefix, v6 []ActivePrefix, allowV4 []netip.Prefix, allowV6 []netip.Prefix, earliestExpiry int64) {
	if b == nil {
		return nil, nil, nil, nil, 0
	}
	s := b.snap.Load()
	if s == nil {
		return nil, nil, nil, nil, 0
	}
	now := b.nowFn().Unix()
	if s.blocks != nil {
		for _, be := range s.blocks.all {
			if be.expiresAt > 0 && now >= be.expiresAt {
				continue
			}
			if be.expiresAt > 0 && (earliestExpiry == 0 || be.expiresAt < earliestExpiry) {
				earliestExpiry = be.expiresAt
			}
			ap := ActivePrefix{EntryID: be.id, Prefix: be.prefix, ExpiresAt: be.expiresAt}
			if be.prefix.Addr().Is4() {
				v4 = append(v4, ap)
			} else {
				v6 = append(v6, ap)
			}
		}
	}
	if s.allow != nil {
		allowV4 = append(allowV4, s.allow.v4List...)
		allowV6 = append(allowV6, s.allow.v6List...)
	}
	// 始终包含回环和主控对端 IP
	allowV4 = append(allowV4, netip.MustParsePrefix("127.0.0.0/8"))
	allowV6 = append(allowV6, netip.MustParsePrefix("::1/128"))
	if mp := b.masterPeer.Load(); mp != nil && mp.IsValid() {
		p := netip.PrefixFrom(*mp, mp.BitLen())
		if mp.Is4() {
			allowV4 = append(allowV4, p)
		} else {
			allowV6 = append(allowV6, p)
		}
	}
	return v4, v6, allowV4, allowV6, earliestExpiry
}

// AddExternalHits 合并来自 nftables 计数器的增量命中（连接尝试数 Count 与丢弃包数 Packets）。
func (b *Blocker) AddExternalHits(hits []wire.IPBlockHit) {
	if b == nil || len(hits) == 0 {
		return
	}
	b.pendingMu.Lock()
	for _, h := range hits {
		if h.EntryID <= 0 || (h.Count <= 0 && h.Packets <= 0) {
			continue
		}
		cur := b.pendingHits[h.EntryID]
		cur.EntryID = h.EntryID
		cur.Count += h.Count
		cur.Packets += h.Packets
		if h.LastSeen > cur.LastSeen {
			cur.LastSeen = h.LastSeen
		}
		b.pendingHits[h.EntryID] = cur
	}
	b.pendingMu.Unlock()
}

// RecordAuthOK 记录某来源 IP 最近一次成功认证的时间。
func (b *Blocker) RecordAuthOK(addr netip.Addr) {
	if b == nil || !addr.IsValid() {
		return
	}
	addr = addr.Unmap()
	if !IsPublicIP(addr) {
		return
	}
	b.auth.recordOK(addr, b.nowFn().Unix())
}

// RecordAuthFail 在 auto_watch 开启时记录可信的认证失败（自动跳过私网/回环/保护地址/已屏蔽 IP）。
func (b *Blocker) RecordAuthFail(addr netip.Addr, port int) {
	if b == nil || !addr.IsValid() {
		return
	}
	s := b.snap.Load()
	if s == nil || !s.autoWatch {
		return
	}
	addr = addr.Unmap()
	if !IsPublicIP(addr) || b.isProtected(addr, s) {
		return
	}
	if s.blocks.match(addr, b.nowFn().Unix()) != nil {
		return
	}
	b.auth.recordFail(addr, port)
}

// RecordAuthFailAddr 是 RecordAuthFail 对 net.Addr 的便捷封装。
func (b *Blocker) RecordAuthFailAddr(a net.Addr, port int) {
	if b == nil {
		return
	}
	if ip, ok := ExtractAddr(a); ok {
		b.RecordAuthFail(ip, port)
	}
}

// DrainReport 汇总并清空自上次上报以来的拦截命中增量与认证失败统计；无数据时返回 (_, false)。
func (b *Blocker) DrainReport() (wire.IPBlockReport, bool) {
	if b == nil {
		return wire.IPBlockReport{}, false
	}
	now := b.nowFn().Unix()
	s := b.snap.Load()
	if s != nil && s.blocks != nil {
		b.stashSnapshotHits(s.blocks)
	}

	b.pendingMu.Lock()
	hits := make([]wire.IPBlockHit, 0, len(b.pendingHits))
	for _, h := range b.pendingHits {
		if h.Count > 0 || h.Packets > 0 {
			hits = append(hits, h)
		}
	}
	clear(b.pendingHits)
	b.pendingMu.Unlock()

	sort.Slice(hits, func(i, j int) bool { return hits[i].EntryID < hits[j].EntryID })

	var failures []wire.IPBlockAuthFails
	if s != nil && s.autoWatch {
		failures = b.auth.drainFailures()
	}

	if len(hits) == 0 && len(failures) == 0 {
		return wire.IPBlockReport{}, false
	}
	return wire.IPBlockReport{
		Time:     now,
		Hits:     hits,
		Failures: failures,
	}, true
}

func (b *Blocker) stashSnapshotHits(t *prefixTable) {
	if t == nil {
		return
	}
	var drained []wire.IPBlockHit
	for _, be := range t.all {
		cnt := be.hits.Swap(0)
		if cnt <= 0 {
			continue
		}
		ls := be.lastSeen.Load()
		drained = append(drained, wire.IPBlockHit{
			EntryID:  be.id,
			Count:    cnt,
			LastSeen: ls,
		})
	}
	if len(drained) > 0 {
		b.AddExternalHits(drained)
	}
}

func updateMaxInt64(dst *atomic.Int64, v int64) {
	for {
		cur := dst.Load()
		if v <= cur {
			return
		}
		if dst.CompareAndSwap(cur, v) {
			return
		}
	}
}
