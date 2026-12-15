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
	"sync/atomic"
	"time"

	"zproxy/internal/wire"
)

const (
	defaultMinDNSTTL  = 30 * time.Second
	defaultMaxDNSTTL  = 5 * time.Minute
	defaultDNSTTL     = 60 * time.Second
	staleRetryBackoff = 15 * time.Second
	dnsLookupTimeout  = 5 * time.Second
	maxDNSCacheItems  = 2048
)

var (
	ErrIPv6Disabled          = errors.New("forward: IPv6 disabled")
	ErrNoResolvedIP          = errors.New("forward: no IP resolved")
	ErrAddressFamilyMismatch = errors.New("forward: target address family mismatches send_through")
)

type dnsKey struct {
	host     string
	ipv4Only bool
}

type dnsEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

type dnsCall struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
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
	configGen   uint64

	mu       sync.Mutex
	cacheGen uint64
	cache    map[dnsKey]dnsEntry
	inflight map[dnsKey]*dnsCall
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
	var gen uint64
	if changed {
		c.configGen++
		gen = c.configGen
	}
	c.cfgMu.Unlock()

	if changed {
		c.mu.Lock()
		c.cacheGen = gen
		clear(c.cache)
		clear(c.inflight)
		c.mu.Unlock()
	}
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
	aps, err := c.ResolveAddrPorts(ctx, hostPort)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return aps[0], nil
}

// ResolveAddrPorts 解析 host:port 并返回全部候选 AddrPort（去重且保持解析顺序）。
func (c *DNSCache) ResolveAddrPorts(ctx context.Context, hostPort string) ([]netip.AddrPort, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, fmt.Errorf("forward: invalid target %q: %w", hostPort, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("forward: invalid target port %q", hostPort)
	}
	addrs, err := c.ResolveHost(ctx, host, true)
	if err != nil {
		return nil, err
	}
	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.AddrPort, 0, len(addrs))
	for _, a := range addrs {
		u := a.Unmap()
		if !u.IsValid() {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, netip.AddrPortFrom(u, uint16(portNum)))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoResolvedIP, host)
	}
	return out, nil
}

// ResolveHost 解析主机名或字面 IP。allowStale=true 时在解析失败时返回上次缓存的结果。
func (c *DNSCache) ResolveHost(ctx context.Context, host string, allowStale bool) ([]netip.Addr, error) {
	c.cfgMu.RLock()
	ipv4Only := c.disableIPv6
	resolver := c.resolver
	gen := c.configGen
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
	if c.inflight == nil {
		c.inflight = make(map[dnsKey]*dnsCall)
	}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		return waitDNSCall(ctx, call, allowStale, hasCached, ent.addrs)
	}
	call := &dnsCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	// 领航查询使用独立超时的无取消上下文，避免首个调用方提前取消连带打断其他并发等待者（R-06）。
	lookupBase := context.WithoutCancel(ctx)
	go c.runSingleflightLookup(lookupBase, key, host, ipv4Only, resolver, gen, call, hasCached)

	return waitDNSCall(ctx, call, allowStale, hasCached, ent.addrs)
}

func waitDNSCall(ctx context.Context, call *dnsCall, allowStale, hasCached bool, staleAddrs []netip.Addr) ([]netip.Addr, error) {
	select {
	case <-call.done:
		if call.err != nil {
			if allowStale && hasCached && len(staleAddrs) > 0 {
				return staleAddrs, nil
			}
			return nil, call.err
		}
		return call.addrs, nil
	case <-ctx.Done():
		if allowStale && hasCached && len(staleAddrs) > 0 {
			return staleAddrs, nil
		}
		return nil, ctx.Err()
	}
}

func (c *DNSCache) runSingleflightLookup(
	baseCtx context.Context,
	key dnsKey,
	host string,
	ipv4Only bool,
	resolver *net.Resolver,
	gen uint64,
	call *dnsCall,
	hasCached bool,
) {
	lookupCtx, cancel := context.WithTimeout(baseCtx, dnsLookupTimeout)
	defer cancel()

	var (
		resolved []netip.Addr
		resErr   error
	)
	defer func() {
		call.addrs = resolved
		call.err = resErr
		c.mu.Lock()
		if c.inflight[key] == call {
			delete(c.inflight, key)
		}
		c.mu.Unlock()
		close(call.done)
	}()

	network := "ip"
	if ipv4Only {
		network = "ip4"
	}

	var (
		addrs []netip.Addr
		err   error
	)
	if c.lookupFn != nil {
		addrs, err = c.lookupFn(lookupCtx, network, host)
	} else {
		addrs, err = resolver.LookupNetIP(lookupCtx, network, host)
	}
	now := c.now()
	if err != nil {
		resErr = err
		if hasCached {
			// 解析失败触发 stale 兜底时延长短暂退避窗口，避免后续每条连接重复阻塞 5 秒并引发查询风暴。
			c.mu.Lock()
			if cur, ok := c.cache[key]; ok && !now.Before(cur.expiresAt) {
				cur.expiresAt = now.Add(staleRetryBackoff)
				c.cache[key] = cur
			}
			c.mu.Unlock()
		}
		return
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
		resErr = fmt.Errorf("%w: %s", ErrNoResolvedIP, host)
		if hasCached {
			c.mu.Lock()
			if cur, ok := c.cache[key]; ok && !now.Before(cur.expiresAt) {
				cur.expiresAt = now.Add(staleRetryBackoff)
				c.cache[key] = cur
			}
			c.mu.Unlock()
		}
		return
	}
	resolved = filtered

	ttl := c.clampTTL(c.defaultTTL)
	c.mu.Lock()
	// FA-G-10：仅在配置代次未变化时回填缓存，防止 UpdateOutbound 前发出的在途查询污染新配置缓存。
	if c.cacheGen == gen {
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
	}
	c.mu.Unlock()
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
	var rr atomic.Uint64
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			start := int((rr.Add(1) - 1) % uint64(len(addrs)))
			var lastErr error
			for i := 0; i < len(addrs); i++ {
				addr := addrs[(start+i)%len(addrs)]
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
