package ipblock

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"sync/atomic"

	"zproxy/internal/wire"
)

// IPListInput 描述单个待编译的 IP 名单及其归一化前缀列表。
type IPListInput struct {
	ID      int64
	SHA256  string
	Observe bool
	V4      []netip.Prefix
	V6      []netip.Prefix
}

type v4Range struct {
	start uint32
	end   uint32
}

type v6Range struct {
	startHi uint64
	startLo uint64
	endHi   uint64
	endLo   uint64
}

type compiledIPList struct {
	id       int64
	sha256   string
	observe  bool
	v4       []v4Range
	v6       []v6Range
	hits     atomic.Int64
	lastSeen atomic.Int64
}

type ipListSnapshot struct {
	blockLists   []*compiledIPList
	observeLists []*compiledIPList
}

func (s *ipListSnapshot) matchBlock(addr netip.Addr) *compiledIPList {
	if s == nil || len(s.blockLists) == 0 {
		return nil
	}
	if addr.Is4() {
		x := addrToUint32(addr)
		for _, l := range s.blockLists {
			if matchV4Ranges(l.v4, x) {
				return l
			}
		}
		return nil
	}
	hi, lo := addrToUint128(addr)
	for _, l := range s.blockLists {
		if matchV6Ranges(l.v6, hi, lo) {
			return l
		}
	}
	return nil
}

func (s *ipListSnapshot) matchObserve(addr netip.Addr) *compiledIPList {
	if s == nil || len(s.observeLists) == 0 {
		return nil
	}
	if addr.Is4() {
		x := addrToUint32(addr)
		for _, l := range s.observeLists {
			if matchV4Ranges(l.v4, x) {
				return l
			}
		}
		return nil
	}
	hi, lo := addrToUint128(addr)
	for _, l := range s.observeLists {
		if matchV6Ranges(l.v6, hi, lo) {
			return l
		}
	}
	return nil
}

// SetIPLists 将编译后的名单列表以不可变快照原子替换进 Blocker（切换前先保留未上报的用户态命中增量）。
func (b *Blocker) SetIPLists(lists []IPListInput) {
	if b == nil {
		return
	}
	next := &ipListSnapshot{}
	for _, in := range lists {
		cl := &compiledIPList{
			id:      in.ID,
			sha256:  in.SHA256,
			observe: in.Observe,
			v4:      compileV4Ranges(in.V4),
			v6:      compileV6Ranges(in.V6),
		}
		if in.Observe {
			next.observeLists = append(next.observeLists, cl)
		} else {
			next.blockLists = append(next.blockLists, cl)
		}
	}

	b.listApplyMu.Lock()
	old := b.listSnap.Load()
	if old != nil {
		b.stashListHits(old)
	}
	b.listSnap.Store(next)
	b.listApplyMu.Unlock()
}

// SetIPListNFTActive 告知 Blocker 当前 inet zproxy_iplist 是否已在内核生效。
// 生效时 observe 名单由 nftables 计数，用户态不再重复累加；退回 userspace_only 时由用户态计数。
func (b *Blocker) SetIPListNFTActive(active bool) {
	if b == nil {
		return
	}
	b.listNFTActive.Store(active)
}

// AddExternalListHits 合并来自 nftables inet zproxy_iplist 命名计数器的增量命中。
func (b *Blocker) AddExternalListHits(hits []wire.IPListHit) {
	if b == nil || len(hits) == 0 {
		return
	}
	b.listPendingMu.Lock()
	for _, h := range hits {
		if h.ListID <= 0 || (h.Count <= 0 && h.Packets <= 0) {
			continue
		}
		cur := b.listPending[h.ListID]
		cur.ListID = h.ListID
		cur.Count += h.Count
		cur.Packets += h.Packets
		if h.LastSeen > cur.LastSeen {
			cur.LastSeen = h.LastSeen
		}
		b.listPending[h.ListID] = cur
	}
	b.listPendingMu.Unlock()
}

// DrainListHits 汇总并清空自上次上报以来的 IP 名单命中增量（用户态 + nftables）。
func (b *Blocker) DrainListHits() []wire.IPListHit {
	if b == nil {
		return nil
	}
	if ls := b.listSnap.Load(); ls != nil {
		b.stashListHits(ls)
	}
	b.listPendingMu.Lock()
	if len(b.listPending) == 0 {
		b.listPendingMu.Unlock()
		return nil
	}
	out := make([]wire.IPListHit, 0, len(b.listPending))
	for _, h := range b.listPending {
		if h.Count > 0 || h.Packets > 0 {
			out = append(out, h)
		}
	}
	clear(b.listPending)
	b.listPendingMu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ListID < out[j].ListID })
	return out
}

// AllowPrefixesForIPList 返回 IPLIST1 专用的永久放行集合：IPBLOCK1 白名单 + 主控对端 + 回环与私网/保留段。
func (b *Blocker) AllowPrefixesForIPList() (allowV4, allowV6 []netip.Prefix) {
	allowV4 = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
	}
	allowV6 = []netip.Prefix{
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}
	if b == nil {
		return allowV4, allowV6
	}
	if s := b.snap.Load(); s != nil && s.allow != nil {
		allowV4 = append(allowV4, s.allow.v4List...)
		allowV6 = append(allowV6, s.allow.v6List...)
	}
	if mp := b.masterPeer.Load(); mp != nil && mp.IsValid() {
		p := netip.PrefixFrom(*mp, mp.BitLen())
		if mp.Is4() {
			allowV4 = append(allowV4, p)
		} else {
			allowV6 = append(allowV6, p)
		}
	}
	return allowV4, allowV6
}

func (b *Blocker) stashListHits(ls *ipListSnapshot) {
	if ls == nil {
		return
	}
	var drained []wire.IPListHit
	collect := func(arr []*compiledIPList) {
		for _, l := range arr {
			cnt := l.hits.Swap(0)
			if cnt <= 0 {
				continue
			}
			drained = append(drained, wire.IPListHit{
				ListID:   l.id,
				Count:    cnt,
				LastSeen: l.lastSeen.Load(),
			})
		}
	}
	collect(ls.blockLists)
	collect(ls.observeLists)
	if len(drained) > 0 {
		b.AddExternalListHits(drained)
	}
}

func compileV4Ranges(prefixes []netip.Prefix) []v4Range {
	if len(prefixes) == 0 {
		return nil
	}
	raw := make([]v4Range, 0, len(prefixes))
	for _, p := range prefixes {
		p = p.Masked()
		if !p.IsValid() || !p.Addr().Is4() {
			continue
		}
		start := addrToUint32(p.Addr())
		bits := p.Bits()
		var end uint32
		if bits == 0 {
			end = ^uint32(0)
		} else {
			end = start | (^uint32(0) >> uint(bits))
		}
		raw = append(raw, v4Range{start: start, end: end})
	}
	if len(raw) == 0 {
		return nil
	}
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].start != raw[j].start {
			return raw[i].start < raw[j].start
		}
		return raw[i].end < raw[j].end
	})
	merged := raw[:0]
	for _, r := range raw {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if r.start <= last.end || (last.end != ^uint32(0) && r.start == last.end+1) {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

func compileV6Ranges(prefixes []netip.Prefix) []v6Range {
	if len(prefixes) == 0 {
		return nil
	}
	raw := make([]v6Range, 0, len(prefixes))
	for _, p := range prefixes {
		p = p.Masked()
		if !p.IsValid() || !p.Addr().Is6() {
			continue
		}
		sh, sl := addrToUint128(p.Addr())
		bits := p.Bits()
		var eh, el uint64
		switch {
		case bits == 0:
			eh, el = ^uint64(0), ^uint64(0)
		case bits < 64:
			eh = sh | (^uint64(0) >> uint(bits))
			el = ^uint64(0)
		case bits == 64:
			eh = sh
			el = ^uint64(0)
		default:
			eh = sh
			el = sl | (^uint64(0) >> uint(bits-64))
		}
		raw = append(raw, v6Range{startHi: sh, startLo: sl, endHi: eh, endLo: el})
	}
	if len(raw) == 0 {
		return nil
	}
	sort.Slice(raw, func(i, j int) bool {
		if c := cmp128(raw[i].startHi, raw[i].startLo, raw[j].startHi, raw[j].startLo); c != 0 {
			return c < 0
		}
		return cmp128(raw[i].endHi, raw[i].endLo, raw[j].endHi, raw[j].endLo) < 0
	})
	merged := raw[:0]
	for _, r := range raw {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		nextHi, nextLo, overflow := inc128(last.endHi, last.endLo)
		if cmp128(r.startHi, r.startLo, last.endHi, last.endLo) <= 0 ||
			(!overflow && cmp128(r.startHi, r.startLo, nextHi, nextLo) == 0) {
			if cmp128(r.endHi, r.endLo, last.endHi, last.endLo) > 0 {
				last.endHi, last.endLo = r.endHi, r.endLo
			}
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

func matchV4Ranges(ranges []v4Range, x uint32) bool {
	lo, hi := 0, len(ranges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if ranges[mid].end < x {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(ranges) && ranges[lo].start <= x
}

func matchV6Ranges(ranges []v6Range, hiVal, loVal uint64) bool {
	lo, hi := 0, len(ranges)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if cmp128(ranges[mid].endHi, ranges[mid].endLo, hiVal, loVal) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(ranges) && cmp128(ranges[lo].startHi, ranges[lo].startLo, hiVal, loVal) <= 0
}

func addrToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func addrToUint128(a netip.Addr) (uint64, uint64) {
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
}

func cmp128(aHi, aLo, bHi, bLo uint64) int {
	if aHi < bHi {
		return -1
	}
	if aHi > bHi {
		return 1
	}
	if aLo < bLo {
		return -1
	}
	if aLo > bLo {
		return 1
	}
	return 0
}

func inc128(hi, lo uint64) (uint64, uint64, bool) {
	lo++
	if lo != 0 {
		return hi, lo, false
	}
	hi++
	if hi != 0 {
		return hi, 0, false
	}
	return 0, 0, true
}
