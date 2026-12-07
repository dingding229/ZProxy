package ipgeo

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// asnRangeV4 紧凑结构：16 字节、无指针（GC 无需扫描），组织名通过 orgIdx 指向驻留表。
type asnRangeV4 struct {
	first  uint32
	last   uint32
	asn    uint32
	orgIdx uint32
}

// asnRangeV6 紧凑结构：40 字节、无指针（GC 无需扫描），组织名通过 orgIdx 指向驻留表。
type asnRangeV6 struct {
	first  [16]byte
	last   [16]byte
	asn    uint32
	orgIdx uint32
}

type asnTable struct {
	v4   []asnRangeV4
	v6   []asnRangeV6
	orgs []string
}

func ip4ToUint32(ip netip.Addr) uint32 {
	a := ip.As4()
	return uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
}

// parseASNCSV 流式解析 DB-IP IP to ASN Lite CSV（4 列：start_ip,end_ip,asn,as_org）。
func parseASNCSV(r io.Reader) (*asnTable, error) {
	tbl := &asnTable{}
	intern := make(map[string]uint32, 16384)
	if err := tbl.appendCSV(r, intern); err != nil {
		return nil, err
	}
	tbl.finalize()
	return tbl, nil
}

func (t *asnTable) appendCSV(r io.Reader, intern map[string]uint32) error {
	cr := csv.NewReader(bufio.NewReaderSize(r, 64<<10))
	cr.FieldsPerRecord = 4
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
		asn, e3 := strconv.ParseUint(strings.TrimSpace(rec[2]), 10, 32)
		if e1 != nil || e2 != nil || e3 != nil {
			return errors.New("ipgeo: invalid ASN CSV record")
		}
		lo = lo.Unmap()
		hi = hi.Unmap()
		if lo.Is4() != hi.Is4() || lo.Compare(hi) > 0 {
			return errors.New("ipgeo: invalid ASN IP range")
		}
		if asn == 0 {
			continue
		}

		orgRaw := strings.TrimSpace(rec[3])
		idx, ok := intern[orgRaw]
		if !ok {
			org := strings.Clone(orgRaw)
			idx = uint32(len(t.orgs))
			t.orgs = append(t.orgs, org)
			intern[org] = idx
		}

		if lo.Is4() {
			t.v4 = append(t.v4, asnRangeV4{
				first:  ip4ToUint32(lo),
				last:   ip4ToUint32(hi),
				asn:    uint32(asn),
				orgIdx: idx,
			})
		} else {
			t.v6 = append(t.v6, asnRangeV6{
				first:  lo.As16(),
				last:   hi.As16(),
				asn:    uint32(asn),
				orgIdx: idx,
			})
		}
	}
}

// finalize 确保区间有序并收缩切片多余容量以降低常驻内存。
func (t *asnTable) finalize() {
	if len(t.v4) > 1 {
		sorted := true
		for i := 1; i < len(t.v4); i++ {
			if t.v4[i-1].first > t.v4[i].first {
				sorted = false
				break
			}
		}
		if !sorted {
			sort.Slice(t.v4, func(i, j int) bool { return t.v4[i].first < t.v4[j].first })
		}
		if cap(t.v4) > len(t.v4) {
			tight := make([]asnRangeV4, len(t.v4))
			copy(tight, t.v4)
			t.v4 = tight
		}
	}
	if len(t.v6) > 1 {
		sorted := true
		for i := 1; i < len(t.v6); i++ {
			if bytes.Compare(t.v6[i-1].first[:], t.v6[i].first[:]) > 0 {
				sorted = false
				break
			}
		}
		if !sorted {
			sort.Slice(t.v6, func(i, j int) bool { return bytes.Compare(t.v6[i].first[:], t.v6[j].first[:]) < 0 })
		}
		if cap(t.v6) > len(t.v6) {
			tight := make([]asnRangeV6, len(t.v6))
			copy(tight, t.v6)
			t.v6 = tight
		}
	}
	if cap(t.orgs) > len(t.orgs) {
		tight := make([]string, len(t.orgs))
		copy(tight, t.orgs)
		t.orgs = tight
	}
}

func (t *asnTable) Search(ip netip.Addr) (uint32, string, bool) {
	if t == nil {
		return 0, "", false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		if len(t.v4) == 0 {
			return 0, "", false
		}
		v := ip4ToUint32(ip)
		idx := sort.Search(len(t.v4), func(i int) bool { return t.v4[i].last >= v })
		if idx < len(t.v4) && t.v4[idx].first <= v {
			r := t.v4[idx]
			return r.asn, t.orgs[r.orgIdx], true
		}
		return 0, "", false
	}
	if len(t.v6) == 0 {
		return 0, "", false
	}
	a16 := ip.As16()
	idx := sort.Search(len(t.v6), func(i int) bool { return bytes.Compare(t.v6[i].last[:], a16[:]) >= 0 })
	if idx < len(t.v6) && bytes.Compare(t.v6[idx].first[:], a16[:]) <= 0 {
		r := t.v6[idx]
		return r.asn, t.orgs[r.orgIdx], true
	}
	return 0, "", false
}
