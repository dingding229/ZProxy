package router

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	xraygeo "github.com/xtls/xray-core/common/geodata"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

const routeDNSCacheTTL = 60 * time.Second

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
		a := p.Addr().Unmap()
		bits := p.Bits()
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

// ---------- 路由规则编译器与匹配器 ----------

type compiledRule struct {
	id          int64
	outboundTag string

	inbounds  map[string]struct{}
	users     map[int64]struct{}
	network   string
	ports     *portMatcher
	protocols map[string]struct{}

	hasDomainCond bool
	domainMatcher xraygeo.DomainMatcher

	hasIPCond bool
	ipMatcher *CIDRMatcher
}

type dnsEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

// CompiledRouter 是编译后的不可变路由匹配器，通过 atomic.Pointer 热替换。
type CompiledRouter struct {
	defaultOutbound  string
	domainStrategy   string
	sniffing         wire.SniffingSpec
	rules            []compiledRule
	hasDomainRules   bool
	hasProtocolRules bool
	hasIPRules       bool
	referencedTags   map[string]bool

	resolver *net.Resolver
	lookupFn func(ctx context.Context, host string) ([]netip.Addr, error)
	cacheMu  sync.Mutex
	dnsCache map[string]dnsEntry
}

// CompileRouting 把 wire.RoutingSpec + 按需加载的 GeoDataSet 编译为高效匹配器。
func CompileRouting(spec *wire.RoutingSpec, geo *GeoDataSet, dnsServers []string) (*CompiledRouter, error) {
	if spec == nil {
		return nil, nil
	}
	defOut := spec.DefaultOutbound
	if defOut == "" {
		defOut = wire.OutboundTagDirect
	}

	cr := &CompiledRouter{
		defaultOutbound: defOut,
		domainStrategy:  spec.DomainStrategy,
		sniffing:        spec.Sniffing,
		referencedTags:  map[string]bool{defOut: true},
		resolver:        buildRouteResolver(dnsServers),
		dnsCache:        make(map[string]dnsEntry),
	}

	for _, r := range spec.Rules {
		outTag := r.OutboundTag
		if outTag == "" {
			outTag = wire.OutboundTagDirect
		}
		cr.referencedTags[outTag] = true

		c := compiledRule{
			id:          r.ID,
			outboundTag: outTag,
			network:     strings.ToLower(strings.TrimSpace(r.Network)),
		}
		if len(r.InboundTags) > 0 {
			c.inbounds = make(map[string]struct{}, len(r.InboundTags))
			for _, t := range r.InboundTags {
				c.inbounds[t] = struct{}{}
			}
		}
		if len(r.UserIDs) > 0 {
			c.users = make(map[int64]struct{}, len(r.UserIDs))
			for _, u := range r.UserIDs {
				c.users[u] = struct{}{}
			}
		}
		if r.Ports != "" {
			pm, err := ParsePorts(r.Ports)
			if err != nil {
				return nil, fmt.Errorf("route rule %d: %w", r.ID, err)
			}
			c.ports = pm
		}
		if len(r.Protocols) > 0 {
			c.protocols = make(map[string]struct{}, len(r.Protocols))
			for _, p := range r.Protocols {
				c.protocols[strings.ToLower(strings.TrimSpace(p))] = struct{}{}
			}
			cr.hasProtocolRules = true
		}

		// 域名条件（Full / Suffix / Keyword / Regexp / GeoSite）
		if len(r.DomainFull) > 0 || len(r.DomainSuffix) > 0 || len(r.DomainKeyword) > 0 || len(r.DomainRegexp) > 0 || len(r.GeoSite) > 0 {
			c.hasDomainCond = true
			cr.hasDomainRules = true
			var domRules []*xraygeo.DomainRule
			addDom := func(t xraygeo.Domain_Type, v string) {
				domRules = append(domRules, &xraygeo.DomainRule{
					Value: &xraygeo.DomainRule_Custom{
						Custom: &xraygeo.Domain{Type: t, Value: v},
					},
				})
			}
			for _, v := range r.DomainFull {
				addDom(xraygeo.Domain_Full, strings.ToLower(strings.TrimSpace(v)))
			}
			for _, v := range r.DomainSuffix {
				addDom(xraygeo.Domain_Domain, strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), ".")))
			}
			for _, v := range r.DomainKeyword {
				addDom(xraygeo.Domain_Substr, strings.ToLower(strings.TrimSpace(v)))
			}
			for _, v := range r.DomainRegexp {
				addDom(xraygeo.Domain_Regex, strings.TrimSpace(v))
			}
			if geo != nil {
				for _, gs := range r.GeoSite {
					cat, attr := ParseGeoSiteSpec(gs)
					key := cat
					if attr != "" {
						key = cat + "@" + attr
					}
					for _, gd := range geo.Sites[key] {
						addDom(gd.Type, gd.Value)
					}
				}
			}
			if len(domRules) > 0 {
				var factory xraygeo.MphDomainMatcherFactory
				dm, err := factory.BuildMatcher(domRules)
				if err != nil {
					return nil, fmt.Errorf("route rule %d domain matcher: %w", r.ID, err)
				}
				c.domainMatcher = dm
			}
		}

		// IP 条件（IPCIDR / GeoIP）
		if len(r.IPCIDR) > 0 || len(r.GeoIP) > 0 {
			c.hasIPCond = true
			cr.hasIPRules = true
			var prefixes []netip.Prefix
			for _, raw := range r.IPCIDR {
				raw = strings.TrimSpace(raw)
				p, err := netip.ParsePrefix(raw)
				if err != nil {
					a, aerr := netip.ParseAddr(raw)
					if aerr != nil {
						return nil, fmt.Errorf("route rule %d invalid ip_cidr %q", r.ID, raw)
					}
					a = a.Unmap()
					p = netip.PrefixFrom(a, a.BitLen())
				}
				prefixes = append(prefixes, p)
			}
			if geo != nil {
				for _, gi := range r.GeoIP {
					key := strings.ToLower(strings.TrimSpace(gi))
					prefixes = append(prefixes, geo.IPs[key]...)
				}
			}
			if len(prefixes) > 0 {
				c.ipMatcher = NewCIDRMatcher(prefixes)
			}
		}

		cr.rules = append(cr.rules, c)
	}

	return cr, nil
}

// CollectRequiredGeo 提取 RoutingSpec 中引用到的全部 geosite 与 geoip 分类名。
func CollectRequiredGeo(spec *wire.RoutingSpec) (sites []string, ips []string) {
	if spec == nil {
		return nil, nil
	}
	siteSeen := make(map[string]bool)
	ipSeen := make(map[string]bool)
	for _, r := range spec.Rules {
		for _, gs := range r.GeoSite {
			cat, attr := ParseGeoSiteSpec(gs)
			if cat == "" {
				continue
			}
			key := cat
			if attr != "" {
				key = cat + "@" + attr
			}
			if !siteSeen[key] {
				siteSeen[key] = true
				sites = append(sites, key)
			}
		}
		for _, gi := range r.GeoIP {
			key := strings.ToLower(strings.TrimSpace(gi))
			if key != "" && !ipSeen[key] {
				ipSeen[key] = true
				ips = append(ips, key)
			}
		}
	}
	return sites, ips
}

func (cr *CompiledRouter) ReferencedOutbounds() map[string]bool {
	if cr == nil {
		return nil
	}
	return cr.referencedTags
}

func (cr *CompiledRouter) Sniffing() wire.SniffingSpec {
	if cr == nil {
		return wire.SniffingSpec{}
	}
	return cr.sniffing
}

// NeedsSniff 判断当前连接是否需要执行首包嗅探（契约：仅在启用且满足必要条件时嗅探）。
func (cr *CompiledRouter) NeedsSniff(dst core.Destination) bool {
	if cr == nil || !cr.sniffing.Enabled {
		return false
	}
	if cr.hasProtocolRules {
		return true
	}
	isDomain := dst.IsDomain()
	if isDomain {
		if _, err := netip.ParseAddr(dst.Host); err == nil {
			isDomain = false
		}
	}
	return !isDomain && cr.hasDomainRules
}

type MatchInput struct {
	Inbound       string
	UserID        int64
	Network       string // "tcp" | "udp"
	Destination   core.Destination
	SniffedProto  string
	SniffedDomain string
}

// Match 按规则顺序执行匹配，返回命中的 (outboundTag, ruleID)；均未命中返回 (DefaultOutbound, 0)。
func (cr *CompiledRouter) Match(ctx context.Context, in MatchInput) (string, int64) {
	if cr == nil {
		return wire.OutboundTagDirect, 0
	}

	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Destination.Host), "."))
	if domain == "" && in.SniffedDomain != "" {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.SniffedDomain), "."))
	}
	var ip netip.Addr
	if !in.Destination.IsDomain() && in.Destination.Addr.IsValid() {
		ip = in.Destination.Addr.Unmap()
	} else if domain != "" {
		// 域名字段可能是字面 IP
		if a, err := netip.ParseAddr(domain); err == nil {
			ip = a.Unmap()
			domain = ""
		}
	}

	var ips []netip.Addr
	if ip.IsValid() {
		ips = []netip.Addr{ip}
	}

	// 第一轮：按已有域名 / IP 匹配
	for i := range cr.rules {
		if cr.rules[i].matches(in, domain, ips) {
			return cr.rules[i].outboundTag, cr.rules[i].id
		}
	}

	// 第二轮：domain_strategy = ip_if_non_match 时解析域名再匹配 IP 规则
	if cr.domainStrategy == wire.RouteDomainIPIfNonMatch && domain != "" && len(ips) == 0 && cr.hasIPRules {
		resolved := cr.resolveDomainCached(ctx, domain)
		if len(resolved) > 0 {
			for i := range cr.rules {
				if cr.rules[i].hasIPCond && cr.rules[i].matches(in, domain, resolved) {
					return cr.rules[i].outboundTag, cr.rules[i].id
				}
			}
		}
	}

	return cr.defaultOutbound, 0
}

func (r *compiledRule) matches(in MatchInput, domain string, ips []netip.Addr) bool {
	if len(r.inbounds) > 0 {
		if _, ok := r.inbounds[in.Inbound]; !ok {
			return false
		}
	}
	if len(r.users) > 0 {
		if _, ok := r.users[in.UserID]; !ok {
			return false
		}
	}
	if r.network != "" && r.network != in.Network {
		return false
	}
	if r.ports != nil && !r.ports.Match(in.Destination.Port) {
		return false
	}
	if len(r.protocols) > 0 {
		if _, ok := r.protocols[in.SniffedProto]; !ok {
			return false
		}
	}
	if r.hasDomainCond {
		if domain == "" || r.domainMatcher == nil || !r.domainMatcher.MatchAny(domain) {
			return false
		}
	}
	if r.hasIPCond {
		if len(ips) == 0 || r.ipMatcher == nil {
			return false
		}
		hit := false
		for _, a := range ips {
			if r.ipMatcher.Match(a) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func (cr *CompiledRouter) resolveDomainCached(ctx context.Context, host string) []netip.Addr {
	now := time.Now()
	cr.cacheMu.Lock()
	if ent, ok := cr.dnsCache[host]; ok && now.Before(ent.expiresAt) {
		addrs := ent.addrs
		cr.cacheMu.Unlock()
		return addrs
	}
	cr.cacheMu.Unlock()

	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var (
		addrs []netip.Addr
		err   error
	)
	if cr.lookupFn != nil {
		addrs, err = cr.lookupFn(rctx, host)
	} else {
		addrs, err = cr.resolver.LookupNetIP(rctx, "ip", host)
	}
	if err != nil || len(addrs) == 0 {
		return nil
	}

	cr.cacheMu.Lock()
	if len(cr.dnsCache) > 4096 {
		clear(cr.dnsCache)
	}
	cr.dnsCache[host] = dnsEntry{
		addrs:     addrs,
		expiresAt: now.Add(routeDNSCacheTTL),
	}
	cr.cacheMu.Unlock()
	return addrs
}

func buildRouteResolver(servers []string) *net.Resolver {
	if len(servers) == 0 {
		return net.DefaultResolver
	}
	addrs := make([]string, 0, len(servers))
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		addrs = append(addrs, s)
	}
	if len(addrs) == 0 {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			var lastErr error
			for _, a := range addrs {
				c, err := d.DialContext(ctx, network, a)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}
