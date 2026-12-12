package router

import (
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"

	xraygeo "github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/encoding/protowire"
)

// GeoDataSet 保存按需加载后的 geosite 与 geoip 分类数据（仅包含当前规则引用的分类）。
type GeoDataSet struct {
	Sites map[string][]*xraygeo.Domain // key 为小写规范名，如 "cn" 或 "cn@ads"
	IPs   map[string][]netip.Prefix       // key 为小写分类名，如 "cn"、"private"
}

// ParseGeoSiteSpec 解析 "cn" 或 "cn@ads" 为 (category, attr)。
func ParseGeoSiteSpec(spec string) (category, attr string) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if c, a, ok := strings.Cut(s, "@"); ok {
		return strings.TrimSpace(c), strings.TrimSpace(a)
	}
	return s, ""
}

// LoadGeoSiteSelective 使用 protowire 流式扫描 geosite.dat，仅解析 wantedSpecs 中引用到的分类。
// 未被引用的分类直接跳过字节切片，不解包任何 Domain 对象。
func LoadGeoSiteSelective(path string, wantedSpecs []string) (map[string][]*xraygeo.Domain, error) {
	if len(wantedSpecs) == 0 || path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("geodata: read geosite %s: %w", path, err)
	}
	return ParseGeoSiteBytesSelective(raw, wantedSpecs)
}

// ParseGeoSiteBytesSelective 流式扫描 geosite.dat 字节流，仅解包 wantedSpecs 对应的分类。
func ParseGeoSiteBytesSelective(raw []byte, wantedSpecs []string) (map[string][]*xraygeo.Domain, error) {
	byCat := make(map[string][]geoSiteReqSpec)
	for _, s := range wantedSpecs {
		cat, attr := ParseGeoSiteSpec(s)
		if cat == "" {
			continue
		}
		key := cat
		if attr != "" {
			key = cat + "@" + attr
		}
		byCat[cat] = append(byCat[cat], geoSiteReqSpec{fullKey: key, attr: attr})
	}
	if len(byCat) == 0 {
		return nil, nil
	}

	result := make(map[string][]*xraygeo.Domain, len(wantedSpecs))
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, fmt.Errorf("geodata: invalid geosite tag: %w", protowire.ParseError(n))
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			entryBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, fmt.Errorf("geodata: invalid geosite entry: %w", protowire.ParseError(m))
			}
			b = b[m:]
			cc, err := peekCountryCode(entryBytes)
			if err != nil {
				return nil, err
			}
			reqs, wanted := byCat[cc]
			if !wanted {
				continue // 未引用的分类直接跳过，零解析开销
			}
			if err := parseGeoSiteEntry(entryBytes, reqs, result); err != nil {
				return nil, err
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, fmt.Errorf("geodata: skip geosite field: %w", protowire.ParseError(m))
			}
			b = b[m:]
		}
	}
	return result, nil
}

type geoSiteReqSpec = struct {
	fullKey string
	attr    string
}

func parseGeoSiteEntry(entry []byte, reqs []geoSiteReqSpec, out map[string][]*xraygeo.Domain) error {
	b := entry
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return fmt.Errorf("geodata: invalid geosite entry tag: %w", protowire.ParseError(n))
		}
		b = b[n:]
		if num == 2 && typ == protowire.BytesType {
			domBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return fmt.Errorf("geodata: invalid domain bytes: %w", protowire.ParseError(m))
			}
			b = b[m:]
			dom, attrs, err := parseDomainMsg(domBytes)
			if err != nil {
				return err
			}
			for _, r := range reqs {
				if r.attr == "" || attrs[r.attr] {
					out[r.fullKey] = append(out[r.fullKey], dom)
				}
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return fmt.Errorf("geodata: skip geosite entry field: %w", protowire.ParseError(m))
			}
			b = b[m:]
		}
	}
	return nil
}

func parseDomainMsg(raw []byte) (*xraygeo.Domain, map[string]bool, error) {
	var (
		domType xraygeo.Domain_Type
		val     string
		attrs   map[string]bool
	)
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, nil, fmt.Errorf("geodata: domain tag: %w", protowire.ParseError(n))
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return nil, nil, protowire.ParseError(m)
			}
			b = b[m:]
			domType = xraygeo.Domain_Type(v)
		case num == 2 && typ == protowire.BytesType:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return nil, nil, protowire.ParseError(m)
			}
			b = b[m:]
			val = s
		case num == 3 && typ == protowire.BytesType:
			ab, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, nil, protowire.ParseError(m)
			}
			b = b[m:]
			if k := parseAttrKey(ab); k != "" {
				if attrs == nil {
					attrs = make(map[string]bool, 2)
				}
				attrs[strings.ToLower(k)] = true
			}
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return &xraygeo.Domain{Type: domType, Value: val}, attrs, nil
}

func parseAttrKey(raw []byte) string {
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return ""
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return ""
			}
			return s
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return ""
		}
		b = b[m:]
	}
	return ""
}

// LoadGeoIPSelective 使用 protowire 流式扫描 geoip.dat，仅解析 wanted 中引用到的国家/分类。
func LoadGeoIPSelective(path string, wanted []string) (map[string][]netip.Prefix, error) {
	if len(wanted) == 0 || path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("geodata: read geoip %s: %w", path, err)
	}
	return ParseGeoIPBytesSelective(raw, wanted)
}

// ParseGeoIPBytesSelective 流式扫描 geoip.dat 字节流，仅解包 wanted 分类的 CIDR。
func ParseGeoIPBytesSelective(raw []byte, wanted []string) (map[string][]netip.Prefix, error) {
	wantSet := make(map[string]bool, len(wanted))
	for _, w := range wanted {
		w = strings.ToLower(strings.TrimSpace(w))
		if w != "" {
			wantSet[w] = true
		}
	}
	if len(wantSet) == 0 {
		return nil, nil
	}

	result := make(map[string][]netip.Prefix, len(wantSet))
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, fmt.Errorf("geodata: invalid geoip tag: %w", protowire.ParseError(n))
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			entryBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, fmt.Errorf("geodata: invalid geoip entry: %w", protowire.ParseError(m))
			}
			b = b[m:]
			cc, err := peekCountryCode(entryBytes)
			if err != nil {
				return nil, err
			}
			if !wantSet[cc] {
				continue // 跳过未引用的国家/分类
			}
			prefixes, err := parseGeoIPEntry(entryBytes)
			if err != nil {
				return nil, err
			}
			result[cc] = append(result[cc], prefixes...)
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, fmt.Errorf("geodata: skip geoip field: %w", protowire.ParseError(m))
			}
			b = b[m:]
		}
	}
	return result, nil
}

func parseGeoIPEntry(entry []byte) ([]netip.Prefix, error) {
	var out []netip.Prefix
	b := entry
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 2 && typ == protowire.BytesType {
			cb, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			if p, ok := parseCIDRMsg(cb); ok {
				out = append(out, p)
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return out, nil
}

func parseCIDRMsg(raw []byte) (netip.Prefix, bool) {
	var (
		ipBytes []byte
		bits    uint64
	)
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return netip.Prefix{}, false
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return netip.Prefix{}, false
			}
			b = b[m:]
			ipBytes = v
		case num == 2 && typ == protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return netip.Prefix{}, false
			}
			b = b[m:]
			bits = v
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return netip.Prefix{}, false
			}
			b = b[m:]
		}
	}
	addr, ok := netip.AddrFromSlice(ipBytes)
	if !ok {
		return netip.Prefix{}, false
	}
	prefixBits := int(bits)
	if addr.Is4In6() {
		if prefixBits >= 96 {
			prefixBits -= 96
		} else {
			prefixBits = 0
		}
	}
	addr = addr.Unmap()
	if prefixBits < 0 || prefixBits > addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, prefixBits).Masked(), true
}

func peekCountryCode(entry []byte) (string, error) {
	b := entry
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", fmt.Errorf("geodata: peek country_code tag: %w", protowire.ParseError(n))
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return "", fmt.Errorf("geodata: peek country_code str: %w", protowire.ParseError(m))
			}
			return strings.ToLower(strings.TrimSpace(s)), nil
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return "", fmt.Errorf("geodata: peek skip field: %w", protowire.ParseError(m))
		}
		b = b[m:]
	}
	return "", nil
}

// ListGeoDatCategories 流式扫描 geosite.dat 或 geoip.dat 中的全部小写分类名（供主控自动补全）。
func ListGeoDatCategories(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("geodata: read %s: %w", path, err)
	}
	seen := make(map[string]bool)
	b := raw
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			entryBytes, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			cc, err := peekCountryCode(entryBytes)
			if err != nil {
				return nil, err
			}
			if cc != "" {
				seen[cc] = true
			}
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

// EncodeGeoSiteDat 构造合法的 geosite.dat 字节流（供单元测试与 e2e 生成小测试文件）。
func EncodeGeoSiteDat(entries map[string][]*xraygeo.Domain) []byte {
	var out []byte
	cats := make([]string, 0, len(entries))
	for c := range entries {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		var entry []byte
		entry = protowire.AppendTag(entry, 1, protowire.BytesType)
		entry = protowire.AppendString(entry, strings.ToUpper(cat))
		for _, d := range entries[cat] {
			var dm []byte
			if d.Type != 0 {
				dm = protowire.AppendTag(dm, 1, protowire.VarintType)
				dm = protowire.AppendVarint(dm, uint64(d.Type))
			}
			dm = protowire.AppendTag(dm, 2, protowire.BytesType)
			dm = protowire.AppendString(dm, d.Value)
			for _, attr := range d.Attribute {
				var am []byte
				am = protowire.AppendTag(am, 1, protowire.BytesType)
				am = protowire.AppendString(am, attr.Key)
				dm = protowire.AppendTag(dm, 3, protowire.BytesType)
				dm = protowire.AppendBytes(dm, am)
			}
			entry = protowire.AppendTag(entry, 2, protowire.BytesType)
			entry = protowire.AppendBytes(entry, dm)
		}
		out = protowire.AppendTag(out, 1, protowire.BytesType)
		out = protowire.AppendBytes(out, entry)
	}
	return out
}

// EncodeGeoIPDat 构造合法的 geoip.dat 字节流（供单元测试与 e2e 生成小测试文件）。
func EncodeGeoIPDat(entries map[string][]netip.Prefix) []byte {
	var out []byte
	cats := make([]string, 0, len(entries))
	for c := range entries {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		var entry []byte
		entry = protowire.AppendTag(entry, 1, protowire.BytesType)
		entry = protowire.AppendString(entry, strings.ToUpper(cat))
		for _, p := range entries[cat] {
			p = p.Masked()
			var cm []byte
			cm = protowire.AppendTag(cm, 1, protowire.BytesType)
			cm = protowire.AppendBytes(cm, p.Addr().Unmap().AsSlice())
			cm = protowire.AppendTag(cm, 2, protowire.VarintType)
			cm = protowire.AppendVarint(cm, uint64(p.Bits()))
			entry = protowire.AppendTag(entry, 2, protowire.BytesType)
			entry = protowire.AppendBytes(entry, cm)
		}
		out = protowire.AppendTag(out, 1, protowire.BytesType)
		out = protowire.AppendBytes(out, entry)
	}
	return out
}
