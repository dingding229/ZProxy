package ipgeo

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"math"
	"net/netip"
	"sort"
	"strings"
)

var maxIPv6Bytes = [16]byte{
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
}

type rawCountryV4 struct {
	first uint32
	last  uint32
	code  uint16
}

type rawCountryV6 struct {
	first [16]byte
	last  [16]byte
	code  uint16
}

// countryTable 使用紧凑的平行起始点数组保存 DB-IP Country Lite 区间表：
//   - codes[0] 保留为空串（表示未覆盖空洞），codes[1..] 为两位大写 ISO 国家码；
//   - v4First/v4Code 每段仅 6 字节，v6First/v6Code 每段仅 18 字节，无指针（零 GC 扫描）；
//   - finalize 时合并所有相邻同国区间并紧缩底层容量，使 v4+v6 总常驻内存控制在 ~9 MiB 以内。
type countryTable struct {
	codes   []string
	v4First []uint32
	v4Code  []uint16
	v6First [][16]byte
	v6Code  []uint16

	// 仅在加载解析期使用，finalize 后置 nil 释放。
	rawV4   []rawCountryV4
	rawV6   []rawCountryV6
	codeIdx map[string]uint16
}

func newCountryTable() *countryTable {
	return &countryTable{
		codes:   []string{""},
		codeIdx: make(map[string]uint16, 256),
	}
}

func (t *countryTable) internCode(cc string) uint16 {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if !isCountryCode(cc) || cc == "ZZ" {
		return 0
	}
	if idx, ok := t.codeIdx[cc]; ok {
		return idx
	}
	if len(t.codes) >= math.MaxUint16 {
		return 0
	}
	idx := uint16(len(t.codes))
	t.codes = append(t.codes, strings.Clone(cc))
	t.codeIdx[t.codes[idx]] = idx
	return idx
}

// appendCSV 流式解析 DB-IP Country Lite CSV（3 列：start_ip,end_ip,CC）。
func (t *countryTable) appendCSV(r io.Reader) error {
	cr := csv.NewReader(bufio.NewReaderSize(r, 64<<10))
	cr.FieldsPerRecord = 3
	cr.ReuseRecord = true

	for {
		rec, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		lo, e1 := netip.ParseAddr(strings.TrimSpace(rec[0]))
		hi, e2 := netip.ParseAddr(strings.TrimSpace(rec[1]))
		if e1 != nil || e2 != nil {
			return errors.New("ipgeo: invalid country CSV record")
		}
		lo = lo.Unmap()
		hi = hi.Unmap()
		if lo.Is4() != hi.Is4() || lo.Compare(hi) > 0 {
			return errors.New("ipgeo: invalid country IP range")
		}
		cIdx := t.internCode(rec[2])
		if cIdx == 0 {
			continue
		}
		if lo.Is4() {
			t.rawV4 = append(t.rawV4, rawCountryV4{
				first: ip4ToUint32(lo),
				last:  ip4ToUint32(hi),
				code:  cIdx,
			})
		} else {
			t.rawV6 = append(t.rawV6, rawCountryV6{
				first: lo.As16(),
				last:  hi.As16(),
				code:  cIdx,
			})
		}
	}
}

func (t *countryTable) finalize() {
	t.finalizeV4()
	t.finalizeV6()
	t.rawV4 = nil
	t.rawV6 = nil
	t.codeIdx = nil
	if cap(t.codes) > len(t.codes) {
		tight := make([]string, len(t.codes))
		copy(tight, t.codes)
		t.codes = tight
	}
}

func (t *countryTable) finalizeV4() {
	if len(t.rawV4) == 0 {
		return
	}
	sorted := true
	for i := 1; i < len(t.rawV4); i++ {
		if t.rawV4[i-1].first > t.rawV4[i].first {
			sorted = false
			break
		}
	}
	if !sorted {
		sort.Slice(t.rawV4, func(i, j int) bool {
			if t.rawV4[i].first != t.rawV4[j].first {
				return t.rawV4[i].first < t.rawV4[j].first
			}
			return t.rawV4[i].last < t.rawV4[j].last
		})
	}

	// 先原地合并重叠或相邻且同国的区间
	merged := t.rawV4[:0]
	for _, r := range t.rawV4 {
		if len(merged) > 0 {
			prev := &merged[len(merged)-1]
			if r.first <= prev.last {
				if r.code == prev.code {
					if r.last > prev.last {
						prev.last = r.last
					}
					continue
				}
				// 不同国家重叠时，截断前一段（保留后一段起点）
				if r.first > prev.first {
					prev.last = r.first - 1
				} else {
					*prev = r
					continue
				}
			} else if prev.code == r.code && prev.last < math.MaxUint32 && prev.last+1 == r.first {
				prev.last = r.last
				continue
			}
		}
		merged = append(merged, r)
	}

	firsts := make([]uint32, 0, len(merged)+len(merged)/16+1)
	codes := make([]uint16, 0, len(merged)+len(merged)/16+1)
	for i, r := range merged {
		if len(codes) > 0 && codes[len(codes)-1] == r.code {
			// 与前一段无缝衔接且同国
		} else {
			firsts = append(firsts, r.first)
			codes = append(codes, r.code)
		}
		if r.last < math.MaxUint32 {
			nextStart := r.last + 1
			if i+1 >= len(merged) || merged[i+1].first > nextStart {
				firsts = append(firsts, nextStart)
				codes = append(codes, 0)
			}
		}
	}

	t.v4First = make([]uint32, len(firsts))
	copy(t.v4First, firsts)
	t.v4Code = make([]uint16, len(codes))
	copy(t.v4Code, codes)
}

func (t *countryTable) finalizeV6() {
	if len(t.rawV6) == 0 {
		return
	}
	sorted := true
	for i := 1; i < len(t.rawV6); i++ {
		if bytes.Compare(t.rawV6[i-1].first[:], t.rawV6[i].first[:]) > 0 {
			sorted = false
			break
		}
	}
	if !sorted {
		sort.Slice(t.rawV6, func(i, j int) bool {
			if c := bytes.Compare(t.rawV6[i].first[:], t.rawV6[j].first[:]); c != 0 {
				return c < 0
			}
			return bytes.Compare(t.rawV6[i].last[:], t.rawV6[j].last[:]) < 0
		})
	}

	merged := t.rawV6[:0]
	for _, r := range t.rawV6 {
		if len(merged) > 0 {
			prev := &merged[len(merged)-1]
			if bytes.Compare(r.first[:], prev.last[:]) <= 0 {
				if r.code == prev.code {
					if bytes.Compare(r.last[:], prev.last[:]) > 0 {
						prev.last = r.last
					}
					continue
				}
				if bytes.Compare(r.first[:], prev.first[:]) > 0 {
					prev.last = dec16(r.first)
				} else {
					*prev = r
					continue
				}
			} else if prev.code == r.code && prev.last != maxIPv6Bytes && inc16(prev.last) == r.first {
				prev.last = r.last
				continue
			}
		}
		merged = append(merged, r)
	}

	firsts := make([][16]byte, 0, len(merged)+len(merged)/16+1)
	codes := make([]uint16, 0, len(merged)+len(merged)/16+1)
	for i, r := range merged {
		if len(codes) > 0 && codes[len(codes)-1] == r.code {
			// 与前一段无缝衔接且同国
		} else {
			firsts = append(firsts, r.first)
			codes = append(codes, r.code)
		}
		if r.last != maxIPv6Bytes {
			nextStart := inc16(r.last)
			if i+1 >= len(merged) || bytes.Compare(merged[i+1].first[:], nextStart[:]) > 0 {
				firsts = append(firsts, nextStart)
				codes = append(codes, 0)
			}
		}
	}

	t.v6First = make([][16]byte, len(firsts))
	copy(t.v6First, firsts)
	t.v6Code = make([]uint16, len(codes))
	copy(t.v6Code, codes)
}

func (t *countryTable) HasData() bool {
	return t != nil && (len(t.v4First) > 0 || len(t.v6First) > 0)
}

func (t *countryTable) Codes() []string {
	if t == nil || len(t.codes) <= 1 {
		return nil
	}
	out := make([]string, len(t.codes)-1)
	copy(out, t.codes[1:])
	return out
}

func (t *countryTable) Search(ip netip.Addr) (string, bool) {
	if t == nil {
		return "", false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		if len(t.v4First) == 0 {
			return "", false
		}
		v := ip4ToUint32(ip)
		idx := sort.Search(len(t.v4First), func(i int) bool { return t.v4First[i] > v }) - 1
		if idx < 0 || t.v4Code[idx] == 0 {
			return "", false
		}
		return t.codes[t.v4Code[idx]], true
	}
	if len(t.v6First) == 0 {
		return "", false
	}
	a16 := ip.As16()
	idx := sort.Search(len(t.v6First), func(i int) bool { return bytes.Compare(t.v6First[i][:], a16[:]) > 0 }) - 1
	if idx < 0 || t.v6Code[idx] == 0 {
		return "", false
	}
	return t.codes[t.v6Code[idx]], true
}

func (t *countryTable) ExtractRanges(want map[string]struct{}) (v4 [][2]uint32, v6 [][2][16]byte) {
	if t == nil || len(want) == 0 {
		return nil, nil
	}
	wantIdx := make([]bool, len(t.codes))
	anyWant := false
	for i := 1; i < len(t.codes); i++ {
		if _, ok := want[t.codes[i]]; ok {
			wantIdx[i] = true
			anyWant = true
		}
	}
	if !anyWant {
		return nil, nil
	}

	for i, c := range t.v4Code {
		if c == 0 || !wantIdx[c] {
			continue
		}
		hi := uint32(math.MaxUint32)
		if i+1 < len(t.v4First) {
			hi = t.v4First[i+1] - 1
		}
		v4 = append(v4, [2]uint32{t.v4First[i], hi})
	}
	for i, c := range t.v6Code {
		if c == 0 || !wantIdx[c] {
			continue
		}
		hi := maxIPv6Bytes
		if i+1 < len(t.v6First) {
			hi = dec16(t.v6First[i+1])
		}
		v6 = append(v6, [2][16]byte{t.v6First[i], hi})
	}
	return v4, v6
}

// ClipUncoveredV4 对区间 [lo, hi] 扣除 DB-IP 已覆盖部分，仅对 DB-IP 未覆盖的空洞回调 emit。
func (t *countryTable) ClipUncoveredV4(lo, hi uint32, emit func(a, b uint32)) {
	if lo > hi {
		return
	}
	if t == nil || len(t.v4First) == 0 {
		emit(lo, hi)
		return
	}
	if lo < t.v4First[0] {
		if hi < t.v4First[0] {
			emit(lo, hi)
			return
		}
		emit(lo, t.v4First[0]-1)
		lo = t.v4First[0]
	}
	idx := sort.Search(len(t.v4First), func(i int) bool { return t.v4First[i] > lo }) - 1
	if idx < 0 {
		idx = 0
	}
	for idx < len(t.v4First) {
		segLo := t.v4First[idx]
		if segLo > hi {
			break
		}
		segHi := uint32(math.MaxUint32)
		if idx+1 < len(t.v4First) {
			segHi = t.v4First[idx+1] - 1
		}
		if t.v4Code[idx] == 0 {
			a := lo
			if segLo > a {
				a = segLo
			}
			b := hi
			if segHi < b {
				b = segHi
			}
			if a <= b {
				emit(a, b)
			}
		}
		if segHi >= hi {
			break
		}
		idx++
	}
}

// ClipUncoveredV6 对区间 [lo, hi] 扣除 DB-IP 已覆盖部分，仅对 DB-IP 未覆盖的空洞回调 emit。
func (t *countryTable) ClipUncoveredV6(lo, hi [16]byte, emit func(a, b [16]byte)) {
	if bytes.Compare(lo[:], hi[:]) > 0 {
		return
	}
	if t == nil || len(t.v6First) == 0 {
		emit(lo, hi)
		return
	}
	if bytes.Compare(lo[:], t.v6First[0][:]) < 0 {
		if bytes.Compare(hi[:], t.v6First[0][:]) < 0 {
			emit(lo, hi)
			return
		}
		emit(lo, dec16(t.v6First[0]))
		lo = t.v6First[0]
	}
	idx := sort.Search(len(t.v6First), func(i int) bool { return bytes.Compare(t.v6First[i][:], lo[:]) > 0 }) - 1
	if idx < 0 {
		idx = 0
	}
	for idx < len(t.v6First) {
		segLo := t.v6First[idx]
		if bytes.Compare(segLo[:], hi[:]) > 0 {
			break
		}
		segHi := maxIPv6Bytes
		if idx+1 < len(t.v6First) {
			segHi = dec16(t.v6First[idx+1])
		}
		if t.v6Code[idx] == 0 {
			a := lo
			if bytes.Compare(segLo[:], a[:]) > 0 {
				a = segLo
			}
			b := hi
			if bytes.Compare(segHi[:], b[:]) < 0 {
				b = segHi
			}
			if bytes.Compare(a[:], b[:]) <= 0 {
				emit(a, b)
			}
		}
		if bytes.Compare(segHi[:], hi[:]) >= 0 {
			break
		}
		idx++
	}
}

func inc16(a [16]byte) [16]byte {
	for i := 15; i >= 0; i-- {
		a[i]++
		if a[i] != 0 {
			break
		}
	}
	return a
}

func dec16(a [16]byte) [16]byte {
	for i := 15; i >= 0; i-- {
		if a[i] != 0 {
			a[i]--
			break
		}
		a[i] = 0xff
	}
	return a
}
