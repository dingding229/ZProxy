// Package direct 实现直连出站：带 DNS 缓存、IPv6 开关与内网/SSRF 防护。
package direct

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/bindlog"
)

const (
	defaultDialTimeout = 10 * time.Second
	defaultDNSTTL      = 60 * time.Second
	maxDNSCacheSize    = 4096
)

var (
	ErrPrivateIPBlocked = errors.New("direct: private/local IP blocked")
	ErrIPv6Disabled     = errors.New("direct: IPv6 disabled")
	ErrIPv4Disabled     = errors.New("direct: IPv4 disabled by ipv6_only strategy")
	ErrNoResolvedIP     = errors.New("direct: no IP resolved")
)

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixThisNet    = netip.MustParsePrefix("0.0.0.0/8")
	prefixIETFProto  = netip.MustParsePrefix("192.0.0.0/24")
	prefixBenchmark  = netip.MustParsePrefix("198.18.0.0/15")
	prefixReservedV4 = netip.MustParsePrefix("240.0.0.0/4")
	prefixDiscardV6  = netip.MustParsePrefix("100::/64")
	prefixNAT64Well  = netip.MustParsePrefix("64:ff9b::/96")   // RFC 6052
	prefixNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48") // RFC 8215
)

// IsPrivateIP 判断地址是否属于回环、内网、链路本地、CGNAT、组播或保留网段。
func IsPrivateIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	if a.Is4() {
		if prefixCGNAT.Contains(a) || prefixThisNet.Contains(a) || prefixIETFProto.Contains(a) ||
			prefixBenchmark.Contains(a) || prefixReservedV4.Contains(a) {
			return true
		}
	} else {
		if prefixDiscardV6.Contains(a) || prefixNAT64Well.Contains(a) || prefixNAT64Local.Contains(a) {
			return true
		}
	}
	return false
}

type Config struct {
	DisableIPv6    bool
	BlockPrivateIP bool
	DNS            []string
	SendThrough    string // 本机出口 IP（旧单字段兼容）
	SendThroughV4  string // 本机 IPv4 出口源地址（可选，EGRESSIP）
	SendThroughV6  string // 本机 IPv6 出口源地址（可选，EGRESSIP）
	DomainStrategy string // "" | ipv4_only | ipv6_only | prefer_v4 | prefer_v6
}

type Option func(*Outbound)

func WithLookup(fn func(ctx context.Context, network, host string) ([]netip.Addr, error)) Option {
	return func(o *Outbound) {
		if fn != nil {
			o.lookupFn = fn
		}
	}
}

func WithNow(fn func() time.Time) Option {
	return func(o *Outbound) {
		if fn != nil {
			o.now = fn
		}
	}
}

type dnsCacheKey struct {
	host     string
	ipv4Only bool
}

type dnsCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

type Outbound struct {
	mu        sync.RWMutex
	cfg       Config
	configGen uint64
	resolver  *net.Resolver
	dialer    net.Dialer
	dialerV4  net.Dialer
	dialerV6  net.Dialer
	sendV4    netip.Addr
	sendV6    netip.Addr

	cacheMu  sync.Mutex
	cacheGen uint64
	cache    map[dnsCacheKey]dnsCacheEntry

	lookupFn func(ctx context.Context, network, host string) ([]netip.Addr, error)
	now      func() time.Time
}

func New(cfg Config, opts ...Option) *Outbound {
	o := &Outbound{
		dialer: net.Dialer{Timeout: defaultDialTimeout},
		cache:  make(map[dnsCacheKey]dnsCacheEntry),
		now:    time.Now,
	}
	o.UpdateConfig(cfg)
	for _, opt := range opts {
		opt(o)
	}
	return o
}

func resolveConfigSendThrough(cfg Config) (v4, v6 netip.Addr) {
	if s := strings.TrimSpace(cfg.SendThrough); s != "" {
		if a, err := netip.ParseAddr(s); err == nil && a.IsValid() && a.Zone() == "" {
			a = a.Unmap()
			if a.Is4() {
				v4 = a
			} else {
				v6 = a
			}
		}
	}
	if s := strings.TrimSpace(cfg.SendThroughV4); s != "" {
		if a, err := netip.ParseAddr(s); err == nil && a.IsValid() && a.Zone() == "" {
			a = a.Unmap()
			if a.Is4() {
				v4 = a
			}
		}
	}
	if s := strings.TrimSpace(cfg.SendThroughV6); s != "" {
		if a, err := netip.ParseAddr(s); err == nil && a.IsValid() && a.Zone() == "" {
			a = a.Unmap()
			if a.Is6() {
				v6 = a
			}
		}
	}
	return v4, v6
}

func (o *Outbound) UpdateConfig(cfg Config) {
	sendV4, sendV6 := resolveConfigSendThrough(cfg)
	o.mu.Lock()
	o.cfg = Config{
		DisableIPv6:    cfg.DisableIPv6,
		BlockPrivateIP: cfg.BlockPrivateIP,
		DNS:            append([]string(nil), cfg.DNS...),
		SendThrough:    cfg.SendThrough,
		SendThroughV4:  cfg.SendThroughV4,
		SendThroughV6:  cfg.SendThroughV6,
		DomainStrategy: cfg.DomainStrategy,
	}
	o.resolver = buildResolver(cfg.DNS)
	baseDialer := net.Dialer{Timeout: defaultDialTimeout}
	d4 := baseDialer
	if sendV4.IsValid() {
		d4.LocalAddr = &net.TCPAddr{IP: net.IP(sendV4.AsSlice())}
	}
	d6 := baseDialer
	if sendV6.IsValid() {
		d6.LocalAddr = &net.TCPAddr{IP: net.IP(sendV6.AsSlice())}
	}
	o.configGen++
	gen := o.configGen
	o.dialer = baseDialer
	o.dialerV4 = d4
	o.dialerV6 = d6
	o.sendV4 = sendV4
	o.sendV6 = sendV6
	o.mu.Unlock()

	// L01：按配置代次隔离 DNS 缓存，防止热更新前发出的在途查询回填污染新配置缓存。
	o.cacheMu.Lock()
	o.cacheGen = gen
	clear(o.cache)
	o.cacheMu.Unlock()
}

func buildResolver(servers []string) *net.Resolver {
	addrs := make([]string, 0, len(servers))
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			host := strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
			s = net.JoinHostPort(host, "53")
		}
		addrs = append(addrs, s)
	}
	if len(addrs) == 0 {
		return net.DefaultResolver
	}
	var dialer net.Dialer
	dialer.Timeout = 5 * time.Second
	var rr atomic.Uint64
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			start := int((rr.Add(1) - 1) % uint64(len(addrs)))
			var lastErr error
			for i := 0; i < len(addrs); i++ {
				addr := addrs[(start+i)%len(addrs)]
				c, err := dialer.DialContext(ctx, network, addr)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

// ResolveAddr 解析目标地址并执行 IPv6/内网拦截检查。
func (o *Outbound) ResolveAddr(ctx context.Context, dst core.Destination) (netip.Addr, error) {
	return o.resolveAddrInternal(ctx, dst, true)
}

// ResolveProxyAddr 供代理出站解析 UDP 目标域名：复用自定义 DNS 与 DisableIPv6/DomainStrategy，不施加直连私网拦截（M18）。
func (o *Outbound) ResolveProxyAddr(ctx context.Context, host string) (netip.Addr, error) {
	return o.resolveAddrInternal(ctx, core.Destination{Host: host}, false)
}

func (o *Outbound) resolveAddrInternal(ctx context.Context, dst core.Destination, checkPrivate bool) (netip.Addr, error) {
	o.mu.RLock()
	cfg := o.cfg
	gen := o.configGen
	resolver := o.resolver
	o.mu.RUnlock()

	blockPrivate := checkPrivate && cfg.BlockPrivateIP
	ipv4Only := cfg.DisableIPv6 || cfg.DomainStrategy == "ipv4_only"
	ipv6Only := cfg.DomainStrategy == "ipv6_only"
	if !dst.IsDomain() {
		a := dst.Addr.Unmap()
		if ipv4Only && a.Is6() {
			return netip.Addr{}, ErrIPv6Disabled
		}
		if ipv6Only && a.Is4() {
			return netip.Addr{}, ErrIPv4Disabled
		}
		if blockPrivate && IsPrivateIP(a) {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrPrivateIPBlocked, a)
		}
		return a, nil
	}

	// 域名字符串本身可能是字面 IP
	if a, err := netip.ParseAddr(dst.Host); err == nil {
		a = a.Unmap()
		if ipv4Only && a.Is6() {
			return netip.Addr{}, ErrIPv6Disabled
		}
		if ipv6Only && a.Is4() {
			return netip.Addr{}, ErrIPv4Disabled
		}
		if blockPrivate && IsPrivateIP(a) {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrPrivateIPBlocked, a)
		}
		return a, nil
	}

	addrs, err := o.lookupCached(ctx, resolver, gen, dst.Host, ipv4Only)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("direct: resolve %s: %w", dst.Host, err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: %s", ErrNoResolvedIP, dst.Host)
	}

	// 域名解析后再次检查所有结果，防止 DNS rebinding 绕过内网拦截。
	if blockPrivate {
		for _, a := range addrs {
			if IsPrivateIP(a) {
				return netip.Addr{}, fmt.Errorf("%w: %s -> %s", ErrPrivateIPBlocked, dst.Host, a)
			}
		}
	}
	if ipv6Only {
		for _, a := range addrs {
			if a.Is6() {
				return a.Unmap(), nil
			}
		}
		return netip.Addr{}, fmt.Errorf("%w: %s (ipv6_only)", ErrNoResolvedIP, dst.Host)
	}
	switch cfg.DomainStrategy {
	case "prefer_v4":
		for _, a := range addrs {
			if a.Is4() {
				return a.Unmap(), nil
			}
		}
	case "prefer_v6":
		for _, a := range addrs {
			if a.Is6() {
				return a.Unmap(), nil
			}
		}
	}
	return addrs[0].Unmap(), nil
}

func (o *Outbound) lookupCached(ctx context.Context, resolver *net.Resolver, gen uint64, host string, ipv4Only bool) ([]netip.Addr, error) {
	normHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	key := dnsCacheKey{host: normHost, ipv4Only: ipv4Only}
	now := o.now()

	o.cacheMu.Lock()
	if o.cacheGen == gen {
		if ent, ok := o.cache[key]; ok && now.Before(ent.expiresAt) {
			addrs := ent.addrs
			o.cacheMu.Unlock()
			return addrs, nil
		}
	}
	o.cacheMu.Unlock()

	network := "ip"
	if ipv4Only {
		network = "ip4"
	}

	var (
		addrs []netip.Addr
		err   error
	)
	if o.lookupFn != nil {
		addrs, err = o.lookupFn(ctx, network, host)
	} else {
		ips, lerr := resolver.LookupNetIP(ctx, network, host)
		addrs, err = ips, lerr
	}
	if err != nil {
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

	if len(filtered) > 0 {
		o.cacheMu.Lock()
		// L01：仅当配置代次未变化时回填缓存；满载时批量淘汰 1/8（512 条），避免每次未命中全表扫描。
		if o.cacheGen == gen {
			if len(o.cache) >= maxDNSCacheSize {
				evictBatch := maxDNSCacheSize / 8
				if evictBatch < 1 {
					evictBatch = 1
				}
				targetSize := maxDNSCacheSize - evictBatch
				scanned := 0
				maxScan := evictBatch * 4
				for k, v := range o.cache {
					if !now.Before(v.expiresAt) {
						delete(o.cache, k)
						if len(o.cache) <= targetSize {
							break
						}
					}
					scanned++
					if scanned >= maxScan {
						break
					}
				}
				if len(o.cache) > targetSize {
					for k := range o.cache {
						delete(o.cache, k)
						if len(o.cache) <= targetSize {
							break
						}
					}
				}
			}
			o.cache[key] = dnsCacheEntry{
				addrs:     filtered,
				expiresAt: now.Add(defaultDNSTTL),
			}
		}
		o.cacheMu.Unlock()
	}
	return filtered, nil
}

func (o *Outbound) DialTCP(ctx context.Context, dst core.Destination) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	defer cancel()

	ip, err := o.ResolveAddr(dialCtx, dst)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(dst.Port)))
	o.mu.RLock()
	var (
		dialer  net.Dialer
		network string
		boundIP netip.Addr
	)
	if ip.Is4() {
		network = "tcp4"
		dialer = o.dialerV4
		boundIP = o.sendV4
	} else {
		network = "tcp6"
		dialer = o.dialerV6
		boundIP = o.sendV6
	}
	o.mu.RUnlock()
	conn, err := dialer.DialContext(dialCtx, network, addr)
	if err != nil {
		if boundIP.IsValid() {
			bindlog.WarnIfLocalBindError("direct: bind local source failed", boundIP.String(), err, "dst", dst.String())
			return nil, fmt.Errorf("direct: dial tcp %s via local %s: %w", dst.String(), boundIP.String(), err)
		}
		return nil, fmt.Errorf("direct: dial tcp %s: %w", dst.String(), err)
	}
	return conn, nil
}

func (o *Outbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	o.mu.RLock()
	disableV6 := o.cfg.DisableIPv6 || o.cfg.DomainStrategy == "ipv4_only"
	ipv6Only := o.cfg.DomainStrategy == "ipv6_only"
	sendV4 := o.sendV4
	sendV6 := o.sendV6
	o.mu.RUnlock()

	if sendV4.IsValid() || sendV6.IsValid() {
		return newDualPacketConn(ctx, sendV4, sendV6, disableV6, ipv6Only)
	}
	network := "udp"
	listenAddr := ":0"
	if disableV6 {
		network = "udp4"
		listenAddr = "0.0.0.0:0"
	} else if ipv6Only {
		network = "udp6"
		listenAddr = "[::]:0"
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, network, listenAddr)
	if err != nil {
		return nil, fmt.Errorf("direct: listen packet: %w", err)
	}
	return pc, nil
}
