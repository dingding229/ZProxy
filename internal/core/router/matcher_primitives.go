package router

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// ---------- 自研排序合并区间二分 CIDR 匹配器（IPv4 + IPv6） ----------

type ip4Range struct{ start, end uint32 }

type ip6Val struct{ hi, lo uint64 }

func (a ip6Val) less(b ip6Val) bool {
	if a.hi != b.hi {
		return a.hi < b.hi
	}
	return a.lo < b.lo
}

func (a ip6Val) inc() (ip6Val, bool) {
	if a.lo < ^uint64(0) {
		return ip6Val{hi: a.hi, lo: a.lo + 1}, true
	}
	if a.hi < ^uint64(0) {
		return ip6Val{hi: a.hi + 1, lo: 0}, true
	}
	return a, false
}

type ip6Range struct{ start, end ip6Val }

type CIDRMatcher struct {
	v4 []ip4Range
	v6 []ip6Range
}

func NewCIDRMatcher(prefixes []netip.Prefix) *CIDRMatcher {
	var r4 []ip4Range
	var r6 []ip6Range
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		p = p.Masked()
		origAddr := p.Addr()
		bits := p.Bits()
		if origAddr.Is4In6() {
			if bits >= 96 {
				bits -= 96
			} else {
				bits = 0
			}
		}
		a := origAddr.Unmap()
		if a.Is4() {
			b := a.As4()
			start := binary.BigEndian.Uint32(b[:])
			var mask uint32
			if bits > 0 {
				mask = ^uint32(0) << (32 - bits)
			}
			r4 = append(r4, ip4Range{start: start, end: start | ^mask})
		} else {
			b := a.As16()
			hi := binary.BigEndian.Uint64(b[0:8])
			lo := binary.BigEndian.Uint64(b[8:16])
			var maskHi, maskLo uint64
			if bits >= 64 {
				maskHi = ^uint64(0)
				if bits > 64 {
					maskLo = ^uint64(0) << (128 - bits)
				}
			} else if bits > 0 {
				maskHi = ^uint64(0) << (64 - bits)
			}
			start := ip6Val{hi: hi & maskHi, lo: lo & maskLo}
			end := ip6Val{hi: start.hi | ^maskHi, lo: start.lo | ^maskLo}
			r6 = append(r6, ip6Range{start: start, end: end})
		}
	}

	m := &CIDRMatcher{}
	if len(r4) > 0 {
		sort.Slice(r4, func(i, j int) bool {
			if r4[i].start != r4[j].start {
				return r4[i].start < r4[j].start
			}
			return r4[i].end < r4[j].end
		})
		merged := make([]ip4Range, 0, len(r4))
		for _, r := range r4 {
			if len(merged) == 0 {
				merged = append(merged, r)
				continue
			}
			last := &merged[len(merged)-1]
			if r.start <= last.end || (last.end < ^uint32(0) && r.start == last.end+1) {
				if r.end > last.end {
					last.end = r.end
				}
			} else {
				merged = append(merged, r)
			}
		}
		m.v4 = merged
	}

	if len(r6) > 0 {
		sort.Slice(r6, func(i, j int) bool {
			if r6[i].start != r6[j].start {
				return r6[i].start.less(r6[j].start)
			}
			return r6[i].end.less(r6[j].end)
		})
		merged := make([]ip6Range, 0, len(r6))
		for _, r := range r6 {
			if len(merged) == 0 {
				merged = append(merged, r)
				continue
			}
			last := &merged[len(merged)-1]
			next, ok := last.end.inc()
			if !last.end.less(r.start) || (ok && r.start == next) {
				if last.end.less(r.end) {
					last.end = r.end
				}
			} else {
				merged = append(merged, r)
			}
		}
		m.v6 = merged
	}
	return m
}

func (m *CIDRMatcher) Match(addr netip.Addr) bool {
	if m == nil || !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	if a.Is4() {
		b := a.As4()
		v := binary.BigEndian.Uint32(b[:])
		lo, hi := 0, len(m.v4)-1
		for lo <= hi {
			mid := int(uint(lo+hi) >> 1)
			r := m.v4[mid]
			if v < r.start {
				hi = mid - 1
			} else if v > r.end {
				lo = mid + 1
			} else {
				return true
			}
		}
		return false
	}
	b := a.As16()
	v := ip6Val{hi: binary.BigEndian.Uint64(b[0:8]), lo: binary.BigEndian.Uint64(b[8:16])}
	lo, hi := 0, len(m.v6)-1
	for lo <= hi {
		mid := int(uint(lo+hi) >> 1)
		r := m.v6[mid]
		if v.less(r.start) {
			hi = mid - 1
		} else if r.end.less(v) {
			lo = mid + 1
		} else {
			return true
		}
	}
	return false
}

// ---------- 端口范围匹配器 ----------

type portRange struct{ lo, hi uint16 }

type portMatcher struct {
	ranges []portRange
}

func parsePortRangeList(expr string) ([]portRange, error) {
	var ranges []portRange
	for _, part := range strings.Split(expr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(a))
			hi, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			ranges = append(ranges, portRange{lo: uint16(lo), hi: uint16(hi)})
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			ranges = append(ranges, portRange{lo: uint16(p), hi: uint16(p)})
		}
	}
	return ranges, nil
}

func ParsePorts(expr string) (*portMatcher, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	ranges, err := parsePortRangeList(expr)
	if err != nil {
		return nil, err
	}
	if len(ranges) == 0 {
		return nil, nil
	}
	return &portMatcher{ranges: ranges}, nil
}

func (pm *portMatcher) Match(port uint16) bool {
	if pm == nil {
		return true
	}
	for _, r := range pm.ranges {
		if port >= r.lo && port <= r.hi {
			return true
		}
	}
	return false
}
