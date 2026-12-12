// Package iplist 实现 IP 名单的区间合并、CIDR 拆分、URL 抓取（防 SSRF）与内容寻址文件存储。
package iplist

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"sort"
	"strings"

	"zproxy/internal/master/ipgeo"
)

const (
	MaxPrefixesPerList = 100000
	MaxPrefixesPerNode = 100000
	MaxFetchBytes      = 10 << 20 // 10 MiB
	MinV4PrefixBits    = 8        // 丢弃宽于 /8 的 IPv4 段
	MinV6PrefixBits    = 16       // 丢弃宽于 /16 的 IPv6 段
)

var (
	ErrTooManyPrefixes = errors.New("iplist: prefix count exceeds 100000 limit")
	ErrEmptyList       = errors.New("iplist: no valid public IP ranges found")
)

// V4Range 表示闭区间 [First, Last] 的 IPv4 地址段。
type V4Range struct {
	First uint32
	Last  uint32
}

// V6Range 表示闭区间 [First, Last] 的 IPv6 地址段（大端 16 字节）。
type V6Range struct {
	First [16]byte
	Last  [16]byte
}

type u128 struct {
	hi uint64
	lo uint64
}

func u128FromBytes(b [16]byte) u128 {
	return u128{
		hi: binary.BigEndian.Uint64(b[0:8]),
		lo: binary.BigEndian.Uint64(b[8:16]),
	}
}

func (u u128) toBytes() [16]byte {
	var b [16]byte
	binary.BigEndian.PutUint64(b[0:8], u.hi)
	binary.BigEndian.PutUint64(b[8:16], u.lo)
	return b
}

func (u u128) cmp(o u128) int {
	if u.hi < o.hi {
		return -1
	}
	if u.hi > o.hi {
		return 1
	}
	if u.lo < o.lo {
		return -1
	}
	if u.lo > o.lo {
		return 1
	}
	return 0
}

func (u u128) add1() (u128, bool) {
	lo, carry := bits.Add64(u.lo, 1, 0)
	hi, overflow := bits.Add64(u.hi, 0, carry)
	return u128{hi: hi, lo: lo}, overflow != 0
}

func (u u128) sub1() (u128, bool) {
	lo, borrow := bits.Sub64(u.lo, 1, 0)
	hi, underflow := bits.Sub64(u.hi, 0, borrow)
	return u128{hi: hi, lo: lo}, underflow != 0
}

func (u u128) sub(o u128) u128 {
	lo, borrow := bits.Sub64(u.lo, o.lo, 0)
	hi, _ := bits.Sub64(u.hi, o.hi, borrow)
	return u128{hi: hi, lo: lo}
}

func (u u128) trailingZeros() int {
	if u.lo != 0 {
		return bits.TrailingZeros64(u.lo)
	}
	if u.hi != 0 {
		return 64 + bits.TrailingZeros64(u.hi)
	}
	return 128
}

// blockMask 返回 (2^k - 1)，要求 0 <= k <= 128。
func u128BlockMask(k int) u128 {
	switch {
	case k <= 0:
		return u128{}
	case k < 64:
		return u128{lo: (uint64(1) << k) - 1}
	case k == 64:
		return u128{lo: ^uint64(0)}
	case k < 128:
		return u128{hi: (uint64(1) << (k - 64)) - 1, lo: ^uint64(0)}
	default:
		return u128{hi: ^uint64(0), lo: ^uint64(0)}
	}
}

func (u u128) addPow2(k int) (u128, bool) {
	if k >= 128 {
		return u128{}, true
	}
	if k < 64 {
		lo, carry := bits.Add64(u.lo, uint64(1)<<k, 0)
		hi, ov := bits.Add64(u.hi, 0, carry)
		return u128{hi: hi, lo: lo}, ov != 0
	}
	hi, ov := bits.Add64(u.hi, uint64(1)<<(k-64), 0)
	return u128{hi: hi, lo: u.lo}, ov != 0
}

type u128Range struct {
	first u128
	last  u128
}

// 预计算的私网/保留区间表（用于高效区间扣减，与 ipgeo.IsPrivateIP 对齐）。
var (
	reservedV4Ranges []V4Range
	reservedV6Ranges []u128Range
)

func init() {
	v4CIDRs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
	}
	for _, s := range v4CIDRs {
		p := netip.MustParsePrefix(s)
		f, l := prefixToV4Range(p)
		reservedV4Ranges = append(reservedV4Ranges, V4Range{First: f, Last: l})
	}
	reservedV4Ranges = mergeV4Ranges(reservedV4Ranges)

	v6CIDRs := []string{
		"::/128",
		"::1/128",
		"::ffff:0:0/96",
		"100::/64",
		"2001:2::/48",
		"2001:db8::/32",
		"3fff::/20",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	}
	for _, s := range v6CIDRs {
		p := netip.MustParsePrefix(s)
		f, l := prefixToV6Range(p)
		reservedV6Ranges = append(reservedV6Ranges, u128Range{first: u128FromBytes(f), last: u128FromBytes(l)})
	}
	reservedV6Ranges = mergeU128Ranges(reservedV6Ranges)
}

func ip4ToUint32(ip netip.Addr) uint32 {
	a := ip.As4()
	return binary.BigEndian.Uint32(a[:])
}

func uint32ToIP4(v uint32) netip.Addr {
	var a [4]byte
	binary.BigEndian.PutUint32(a[:], v)
	return netip.AddrFrom4(a)
}

func prefixToV4Range(p netip.Prefix) (uint32, uint32) {
	p = p.Masked()
	first := ip4ToUint32(p.Addr())
	hostBits := 32 - p.Bits()
	var mask uint32
	if hostBits == 32 {
		mask = ^uint32(0)
	} else {
		mask = (uint32(1) << hostBits) - 1
	}
	return first, first | mask
}

func prefixToV6Range(p netip.Prefix) ([16]byte, [16]byte) {
	p = p.Masked()
	first := u128FromBytes(p.Addr().As16())
	mask := u128BlockMask(128 - p.Bits())
	last := u128{hi: first.hi | mask.hi, lo: first.lo | mask.lo}
	return first.toBytes(), last.toBytes()
}

func mergeV4Ranges(in []V4Range) []V4Range {
	if len(in) == 0 {
		return nil
	}
	rs := make([]V4Range, 0, len(in))
	for _, r := range in {
		if r.First <= r.Last {
			rs = append(rs, r)
		}
	}
	if len(rs) == 0 {
		return nil
	}
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].First != rs[j].First {
			return rs[i].First < rs[j].First
		}
		return rs[i].Last < rs[j].Last
	})
	out := rs[:1]
	for i := 1; i < len(rs); i++ {
		cur := rs[i]
		prev := &out[len(out)-1]
		if cur.First <= prev.Last || (prev.Last < ^uint32(0) && cur.First == prev.Last+1) {
			if cur.Last > prev.Last {
				prev.Last = cur.Last
			}
		} else {
			out = append(out, cur)
		}
	}
	return out
}

func subtractV4Ranges(in, sub []V4Range) []V4Range {
	if len(in) == 0 || len(sub) == 0 {
		return in
	}
	out := make([]V4Range, 0, len(in))
	j := 0
	for _, r := range in {
		curFirst := r.First
		curLast := r.Last
		for j < len(sub) && sub[j].Last < curFirst {
			j++
		}
		k := j
		for k < len(sub) && sub[k].First <= curLast {
			if sub[k].First > curFirst {
				out = append(out, V4Range{First: curFirst, Last: sub[k].First - 1})
			}
			if sub[k].Last >= curLast {
				curFirst = 1
				curLast = 0 // 标记剩余为空
				break
			}
			curFirst = sub[k].Last + 1
			k++
		}
		if curFirst <= curLast {
			out = append(out, V4Range{First: curFirst, Last: curLast})
		}
	}
	return out
}

func mergeU128Ranges(in []u128Range) []u128Range {
	if len(in) == 0 {
		return nil
	}
	rs := make([]u128Range, 0, len(in))
	for _, r := range in {
		if r.first.cmp(r.last) <= 0 {
			rs = append(rs, r)
		}
	}
	if len(rs) == 0 {
		return nil
	}
	sort.Slice(rs, func(i, j int) bool {
		if c := rs[i].first.cmp(rs[j].first); c != 0 {
			return c < 0
		}
		return rs[i].last.cmp(rs[j].last) < 0
	})
	out := rs[:1]
	for i := 1; i < len(rs); i++ {
		cur := rs[i]
		prev := &out[len(out)-1]
		adjacent := false
		if next, ov := prev.last.add1(); !ov && cur.first.cmp(next) == 0 {
			adjacent = true
		}
		if cur.first.cmp(prev.last) <= 0 || adjacent {
			if cur.last.cmp(prev.last) > 0 {
				prev.last = cur.last
			}
		} else {
			out = append(out, cur)
		}
	}
	return out
}

func subtractU128Ranges(in, sub []u128Range) []u128Range {
	if len(in) == 0 || len(sub) == 0 {
		return in
	}
	out := make([]u128Range, 0, len(in))
	j := 0
	for _, r := range in {
		curFirst := r.first
		curLast := r.last
		empty := false
		for j < len(sub) && sub[j].last.cmp(curFirst) < 0 {
			j++
		}
		k := j
		for k < len(sub) && sub[k].first.cmp(curLast) <= 0 {
			if sub[k].first.cmp(curFirst) > 0 {
				end, _ := sub[k].first.sub1()
				out = append(out, u128Range{first: curFirst, last: end})
			}
			if sub[k].last.cmp(curLast) >= 0 {
				empty = true
				break
			}
			next, ov := sub[k].last.add1()
			if ov {
				empty = true
				break
			}
			curFirst = next
			k++
		}
		if !empty && curFirst.cmp(curLast) <= 0 {
			out = append(out, u128Range{first: curFirst, last: curLast})
		}
	}
	return out
}

func decomposeV4ToCIDRs(rs []V4Range) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(rs))
	for _, r := range rs {
		cur := r.First
		for {
			k := 32
			if cur != 0 {
				k = bits.TrailingZeros32(cur)
			}
			rem := uint64(r.Last) - uint64(cur)
			for k > 0 && ((uint64(1)<<k)-1) > rem {
				k--
			}
			out = append(out, netip.PrefixFrom(uint32ToIP4(cur), 32-k))
			blockEnd := uint64(cur) + (uint64(1) << k) - 1
			if blockEnd >= uint64(r.Last) {
				break
			}
			cur = uint32(blockEnd + 1)
		}
	}
	return out
}

func decomposeU128ToCIDRs(rs []u128Range) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(rs))
	for _, r := range rs {
		cur := r.first
		for {
			k := cur.trailingZeros()
			rem := r.last.sub(cur)
			for k > 0 && u128BlockMask(k).cmp(rem) > 0 {
				k--
			}
			out = append(out, netip.PrefixFrom(netip.AddrFrom16(cur.toBytes()), 128-k))
			mask := u128BlockMask(k)
			end := u128{hi: cur.hi | mask.hi, lo: cur.lo | mask.lo}
			if end.cmp(r.last) >= 0 {
				break
			}
			next, ov := cur.addPow2(k)
			if ov {
				break
			}
			cur = next
		}
	}
	return out
}

// BuiltList 是生成后的规范化名单结果。
type BuiltList struct {
	V4Prefixes []netip.Prefix
	V6Prefixes []netip.Prefix
	Body       []byte
	SHA256     string
}

// BuildFromRanges 将原始 v4/v6 区间扣减私网保留段、合并相邻/重叠区间并拆分为最小规范化 CIDR 文本。
func BuildFromRanges(rawV4 [][2]uint32, rawV6 [][2][16]byte, maxPrefixes int) (*BuiltList, error) {
	v4 := make([]V4Range, 0, len(rawV4))
	for _, r := range rawV4 {
		if r[0] <= r[1] {
			v4 = append(v4, V4Range{First: r[0], Last: r[1]})
		}
	}
	v4 = mergeV4Ranges(v4)
	v4 = subtractV4Ranges(v4, reservedV4Ranges)
	v4CIDRs := decomposeV4ToCIDRs(v4)

	u6 := make([]u128Range, 0, len(rawV6))
	for _, r := range rawV6 {
		f, l := u128FromBytes(r[0]), u128FromBytes(r[1])
		if f.cmp(l) <= 0 {
			u6 = append(u6, u128Range{first: f, last: l})
		}
	}
	u6 = mergeU128Ranges(u6)
	u6 = subtractU128Ranges(u6, reservedV6Ranges)
	v6CIDRs := decomposeU128ToCIDRs(u6)

	total := len(v4CIDRs) + len(v6CIDRs)
	if total == 0 {
		return nil, ErrEmptyList
	}
	if maxPrefixes > 0 && total > maxPrefixes {
		return nil, fmt.Errorf("%w (%d > %d)", ErrTooManyPrefixes, total, maxPrefixes)
	}

	body, sha := FormatCIDRText(v4CIDRs, v6CIDRs)
	return &BuiltList{
		V4Prefixes: v4CIDRs,
		V6Prefixes: v6CIDRs,
		Body:       body,
		SHA256:     sha,
	}, nil
}

// FormatCIDRText 按契约格式化：先 v4 后 v6，每行一个规范化 CIDR，\n 结尾。
func FormatCIDRText(v4, v6 []netip.Prefix) ([]byte, string) {
	var buf bytes.Buffer
	buf.Grow((len(v4) + len(v6)) * 20)
	for _, p := range v4 {
		buf.WriteString(p.String())
		buf.WriteByte('\n')
	}
	for _, p := range v6 {
		buf.WriteString(p.String())
		buf.WriteByte('\n')
	}
	body := buf.Bytes()
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:])
}

// ParseTextList 解析外部订阅文本：支持单 IP、CIDR、a-b 区间，支持 # / ; 注释与行尾说明；
// 自动丢弃私网/保留段及宽于 IPv4 /8、IPv6 /16 的条目。
func ParseTextList(r io.Reader, maxBytes int64) (rawV4 [][2]uint32, rawV6 [][2][16]byte, err error) {
	if maxBytes <= 0 {
		maxBytes = MaxFetchBytes
	}
	lr := &io.LimitedReader{R: r, N: maxBytes + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)

	// IPv4 /8 宽度 = 2^24 - 1；IPv6 /16 宽度 = 2^112 - 1
	const maxV4Span = uint64(1<<24) - 1
	maxV6Span := u128BlockMask(128 - MinV6PrefixBits)

	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// 兼容行尾空白后的附加说明（例如 "1.2.3.0/24 some-comment"），但保留 "a - b" 区间写法
		token := line
		if strings.Contains(line, "-") {
			parts := strings.SplitN(line, "-", 2)
			aStr := strings.TrimSpace(parts[0])
			bStr := strings.Fields(strings.TrimSpace(parts[1]))
			if len(bStr) > 0 {
				lo, e1 := netip.ParseAddr(aStr)
				hi, e2 := netip.ParseAddr(bStr[0])
				if e1 == nil && e2 == nil && lo.Zone() == "" && hi.Zone() == "" {
					lo, hi = lo.Unmap(), hi.Unmap()
					if lo.Is4() && hi.Is4() {
						f, l := ip4ToUint32(lo), ip4ToUint32(hi)
						if f <= l && uint64(l)-uint64(f) <= maxV4Span {
							rawV4 = append(rawV4, [2]uint32{f, l})
						}
					} else if lo.Is6() && hi.Is6() {
						f, l := u128FromBytes(lo.As16()), u128FromBytes(hi.As16())
						if f.cmp(l) <= 0 && l.sub(f).cmp(maxV6Span) <= 0 {
							rawV6 = append(rawV6, [2][16]byte{lo.As16(), hi.As16()})
						}
					}
					continue
				}
			}
		}
		if fields := strings.Fields(token); len(fields) > 0 {
			token = fields[0]
		}
		if strings.Contains(token, "/") {
			p, perr := netip.ParsePrefix(token)
			if perr != nil || p.Addr().Zone() != "" {
				continue
			}
			addr := p.Addr().Unmap()
			bitsLen := p.Bits()
			if p.Addr().Is4In6() {
				bitsLen -= 96
				if bitsLen < 0 {
					continue
				}
			}
			p = netip.PrefixFrom(addr, bitsLen).Masked()
			if addr.Is4() {
				if p.Bits() < MinV4PrefixBits {
					continue
				}
				f, l := prefixToV4Range(p)
				rawV4 = append(rawV4, [2]uint32{f, l})
			} else {
				if p.Bits() < MinV6PrefixBits {
					continue
				}
				f, l := prefixToV6Range(p)
				rawV6 = append(rawV6, [2][16]byte{f, l})
			}
			continue
		}
		if addr, aerr := netip.ParseAddr(token); aerr == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			if ipgeo.IsPrivateIP(addr) {
				continue
			}
			if addr.Is4() {
				v := ip4ToUint32(addr)
				rawV4 = append(rawV4, [2]uint32{v, v})
			} else {
				b := addr.As16()
				rawV6 = append(rawV6, [2][16]byte{b, b})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("iplist: scan text: %w", err)
	}
	if lr.N == 0 {
		return nil, nil, fmt.Errorf("iplist: body exceeds max size %d bytes", maxBytes)
	}
	return rawV4, rawV6, nil
}

// CompiledList 是已排序的无重叠区间快照，支持 O(log N) 查询单 IP 是否命中。
type CompiledList struct {
	v4 []V4Range
	v6 []u128Range
}

// normalizePrefix 规范化前缀：无效前缀返回 false；bits>=96 的 IPv4-mapped IPv6 前缀解映射为 IPv4 前缀。
func normalizePrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	addr := p.Addr()
	if addr.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(addr.Unmap(), p.Bits()-96).Masked(), true
	}
	return p.Masked(), true
}

// CompileFromPrefixes 从规范化 CIDR 列表构建只读查询快照。
func CompileFromPrefixes(v4, v6 []netip.Prefix) *CompiledList {
	r4 := make([]V4Range, 0, len(v4))
	for _, p := range v4 {
		np, ok := normalizePrefix(p)
		if ok && np.Addr().Is4() {
			f, l := prefixToV4Range(np)
			r4 = append(r4, V4Range{First: f, Last: l})
		}
	}
	r6 := make([]u128Range, 0, len(v6))
	for _, p := range v6 {
		np, ok := normalizePrefix(p)
		if !ok {
			continue
		}
		if np.Addr().Is4() {
			f, l := prefixToV4Range(np)
			r4 = append(r4, V4Range{First: f, Last: l})
		} else {
			f, l := prefixToV6Range(np)
			r6 = append(r6, u128Range{first: u128FromBytes(f), last: u128FromBytes(l)})
		}
	}
	return &CompiledList{
		v4: mergeV4Ranges(r4),
		v6: mergeU128Ranges(r6),
	}
}

// ParseCompiledList 从规范化 CIDR 文本构建只读查询快照。
func ParseCompiledList(body []byte) *CompiledList {
	var r4 []V4Range
	var r6 []u128Range
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			continue
		}
		np, ok := normalizePrefix(p)
		if !ok {
			continue
		}
		if np.Addr().Is4() {
			f, l := prefixToV4Range(np)
			r4 = append(r4, V4Range{First: f, Last: l})
		} else {
			f, l := prefixToV6Range(np)
			r6 = append(r6, u128Range{first: u128FromBytes(f), last: u128FromBytes(l)})
		}
	}
	return &CompiledList{
		v4: mergeV4Ranges(r4),
		v6: mergeU128Ranges(r6),
	}
}

// Contains 判断指定 IP 是否落在名单内。
func (c *CompiledList) Contains(ip netip.Addr) bool {
	if c == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		if len(c.v4) == 0 {
			return false
		}
		v := ip4ToUint32(ip)
		idx := sort.Search(len(c.v4), func(i int) bool { return c.v4[i].Last >= v })
		return idx < len(c.v4) && c.v4[idx].First <= v
	}
	if len(c.v6) == 0 {
		return false
	}
	u := u128FromBytes(ip.As16())
	idx := sort.Search(len(c.v6), func(i int) bool { return c.v6[i].last.cmp(u) >= 0 })
	return idx < len(c.v6) && c.v6[idx].first.cmp(u) <= 0
}
