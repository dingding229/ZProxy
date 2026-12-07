// Package forward 实现 ZProxy Agent 的纯 Go TCP/UDP 端口转发内核。
package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"zproxy/internal/wire"
)

const (
	defaultMinDNSTTL = 30 * time.Second
	defaultMaxDNSTTL = 5 * time.Minute
	defaultDNSTTL    = 60 * time.Second
	maxDNSCacheItems = 2048
)

var (
	ErrIPv6Disabled = errors.New("forward: IPv6 disabled")
	ErrNoResolvedIP = errors.New("forward: no IP resolved")
)

type dnsKey struct {
	host     string
	ipv4Only bool
}

type dnsEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

// DNSCache 为转发目标提供带 TTL 的 DNS 缓存（最短 30 秒、最长 5 分钟），
// 解析失败时沿用上一次缓存结果，遵守 OutboundSpec.DisableIPv6，不拦截内网地址。
type DNSCache struct {
	minTTL     time.Duration
	maxTTL     time.Duration
	defaultTTL time.Duration
	now        func() time.Time
	lookupFn   func(ctx context.Context, network, host string) ([]netip.Addr, error)

	cfgMu       sync.RWMutex
	disableIPv6 bool
	dnsServers  []string
	resolver    *net.Resolver

	mu    sync.Mutex
	cache map[dnsKey]dnsEntry
}

type DNSCacheOption func(*DNSCache)

func WithDNSNow(fn func() time.Time) DNSCacheOption {
	return func(c *DNSCache) {
		if fn != nil {
			c.now = fn
		}
	}
}

func WithDNSLookup(fn func(ctx context.Context, network, host string) ([]netip.Addr, error)) DNSCacheOption {
	return func(c *DNSCache) {
		if fn != nil {
			c.lookupFn = fn
		}
	}
}

func WithDNSTTL(minTTL, defaultTTL, maxTTL time.Duration) DNSCacheOption {
	return func(c *DNSCache) {
		if minTTL > 0 {
			c.minTTL = minTTL
		}
		if maxTTL > 0 {
			c.maxTTL = maxTTL
		}
		if defaultTTL > 0 {
			c.defaultTTL = defaultTTL
		}
	}
}

func NewDNSCache(opts ...DNSCacheOption) *DNSCache {
	c := &DNSCache{
		minTTL:     defaultMinDNSTTL,
		maxTTL:     defaultMaxDNSTTL,
		defaultTTL: defaultDNSTTL,
		now:        time.Now,
		resolver:   net.DefaultResolver,
		cache:      make(map[dnsKey]dnsEntry),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

func (c *DNSCache) UpdateOutbound(spec wire.OutboundSpec) {
	c.cfgMu.Lock()
	changed := c.disableIPv6 != spec.DisableIPv6 || !sameStrings(c.dnsServers, spec.DNS)
	c.disableIPv6 = spec.DisableIPv6
	c.dnsServers = append([]string(nil), spec.DNS...)
	c.resolver = buildForwardResolver(spec.DNS)
	c.cfgMu.Unlock()

	if changed {
		c.mu.Lock()
		clear(c.cache)
		c.mu.Unlock()
	}
}

func (c *DNSCache) DisableIPv6() bool {
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.disableIPv6
}

func (c *DNSCache) clampTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		ttl = c.defaultTTL
	}
	if ttl < c.minTTL {
		return c.minTTL
	}
	if ttl > c.maxTTL {
		return c.maxTTL
	}
	return ttl
}

// ResolveAddrPort 解析 host:port（字面 IP 直接返回，域名走 TTL 缓存并在失败时回退旧值）。
func (c *DNSCache) ResolveAddrPort(ctx context.Context, hostPort string) (netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("forward: invalid target %q: %w", hostPort, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return netip.AddrPort{}, fmt.Errorf("forward: invalid target port %q", hostPort)
	}
	addrs, err := c.ResolveHost(ctx, host, true)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addrs[0], uint16(portNum)), nil
}

// ResolveHost 解析主机名或字面 IP。allowStale=true 时在解析失败时返回上次缓存的结果。
func (c *DNSCache) ResolveHost(ctx context.Context, host string, allowStale bool) ([]netip.Addr, error) {
	c.cfgMu.RLock()
	ipv4Only := c.disableIPv6
	resolver := c.resolver
	c.cfgMu.RUnlock()

	if ip, err := netip.ParseAddr(host); err == nil {
		u := ip.Unmap()
		if ipv4Only && u.Is6() {
			return nil, ErrIPv6Disabled
		}
		return []netip.Addr{u}, nil
	}

	key := dnsKey{host: host, ipv4Only: ipv4Only}
	now := c.now()

	c.mu.Lock()
	ent, hasCached := c.cache[key]
	if hasCached && allowStale && now.Before(ent.expiresAt) {
		addrs := ent.addrs
		c.mu.Unlock()
		return addrs, nil
	}
	c.mu.Unlock()

	network := "ip"
	if ipv4Only {
		network = "ip4"
	}

	var (
		addrs []netip.Addr
		err   error
	)
	if c.lookupFn != nil {
		addrs, err = c.lookupFn(ctx, network, host)
	} else {
		addrs, err = resolver.LookupNetIP(ctx, network, host)
	}
	if err != nil {
		if allowStale && hasCached && len(ent.addrs) > 0 {
			return ent.addrs, nil
		}
		return nil, err
	}

	filtered := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		u := a.Unmap()
		if ipv4Only && u.Is6() {
			continue
		}
		filtered = append(filtered, u)
	}
	if len(filtered) == 0 {
		if allowStale && hasCached && len(ent.addrs) > 0 {
			return ent.addrs, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrNoResolvedIP, host)
	}

	ttl := c.clampTTL(c.defaultTTL)
	c.mu.Lock()
	if len(c.cache) >= maxDNSCacheItems {
		for k, v := range c.cache {
			if !now.Before(v.expiresAt) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= maxDNSCacheItems {
			for k := range c.cache {
				delete(c.cache, k)
				if len(c.cache) < maxDNSCacheItems {
					break
				}
			}
		}
	}
	c.cache[key] = dnsEntry{
		addrs:     filtered,
		expiresAt: now.Add(ttl),
	}
	c.mu.Unlock()

	return filtered, nil
}

func buildForwardResolver(servers []string) *net.Resolver {
	if len(servers) == 0 {
		return net.DefaultResolver
	}
	addrs := make([]string, 0, len(servers))
	for _, s := range servers {
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		addrs = append(addrs, s)
	}
	var d net.Dialer
	d.Timeout = 5 * time.Second
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, addr := range addrs {
				conn, err := d.DialContext(ctx, network, addr)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
