package router

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	xraygeo "github.com/xtls/xray-core/common/geodata"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

const routeDNSCacheTTL = 60 * time.Second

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
		c, err := compileSingleRule(r, geo, cr)
		if err != nil {
			return nil, err
		}
		cr.rules = append(cr.rules, c)
	}

	return cr, nil
}

func compileSingleRule(r wire.RoutingRule, geo *GeoDataSet, cr *CompiledRouter) (compiledRule, error) {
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
			return compiledRule{}, fmt.Errorf("route rule %d: %w", r.ID, err)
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
		dm, err := buildRuleDomainMatcher(r, geo)
		if err != nil {
			return compiledRule{}, err
		}
		c.domainMatcher = dm
	}

	// IP 条件（IPCIDR / GeoIP）
	if len(r.IPCIDR) > 0 || len(r.GeoIP) > 0 {
		c.hasIPCond = true
		cr.hasIPRules = true
		im, err := buildRuleIPMatcher(r, geo)
		if err != nil {
			return compiledRule{}, err
		}
		c.ipMatcher = im
	}

	return c, nil
}

func buildRuleDomainMatcher(r wire.RoutingRule, geo *GeoDataSet) (xraygeo.DomainMatcher, error) {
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
	if len(domRules) == 0 {
		return nil, nil
	}
	var factory xraygeo.MphDomainMatcherFactory
	dm, err := factory.BuildMatcher(domRules)
	if err != nil {
		return nil, fmt.Errorf("route rule %d domain matcher: %w", r.ID, err)
	}
	return dm, nil
}

func buildRuleIPMatcher(r wire.RoutingRule, geo *GeoDataSet) (*CIDRMatcher, error) {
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
	if len(prefixes) == 0 {
		return nil, nil
	}
	return NewCIDRMatcher(prefixes), nil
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

// HasProtocolRules 返回路由规则中是否存在显式协议匹配规则（R2-11）。
func (cr *CompiledRouter) HasProtocolRules() bool {
	return cr != nil && cr.hasProtocolRules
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
	if domain == "" && in.SniffedDomain != "" {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.SniffedDomain), "."))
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
	var rr atomic.Uint64
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			start := int((rr.Add(1) - 1) % uint64(len(addrs)))
			var lastErr error
			for i := 0; i < len(addrs); i++ {
				a := addrs[(start+i)%len(addrs)]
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
