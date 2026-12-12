package snell

import (
	"bufio"
	"container/list"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"zproxy/internal/wire"
)

const (
	defaultMaxDNSCacheEntries = 50000
	minDNSCacheTTL            = 60 * time.Second
	maxDNSCacheTTL            = 1 * time.Hour
	dnsForwardTimeout         = 3 * time.Second
)

type dnsCacheKey struct {
	slot uint32
	ip   string
}

type dnsCacheEntry struct {
	key       dnsCacheKey
	domain    string
	expiresAt time.Time
	updatedAt time.Time
	elem      *list.Element
}

// DNSCache 按用户槽位维护「IP -> 最近解析域名」映射，带 TTL 与容量上限防内存膨胀。
type DNSCache struct {
	maxEntries int
	nowFn      func() time.Time

	mu      sync.RWMutex
	entries map[dnsCacheKey]*dnsCacheEntry
	lru     *list.List // Front 最新，Back 最旧，O(1) 淘汰
}

func NewDNSCache(maxEntries int) *DNSCache {
	if maxEntries <= 0 {
		maxEntries = defaultMaxDNSCacheEntries
	}
	return &DNSCache{
		maxEntries: maxEntries,
		nowFn:      time.Now,
		entries:    make(map[dnsCacheKey]*dnsCacheEntry),
		lru:        list.New(),
	}
}

func (c *DNSCache) Set(slot uint32, ip, domain string, ttl time.Duration) {
	if c == nil || ip == "" || domain == "" {
		return
	}
	if addr, err := netip.ParseAddr(ip); err == nil {
		ip = addr.Unmap().String()
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return
	}
	if ttl < minDNSCacheTTL {
		ttl = minDNSCacheTTL
	}
	if ttl > maxDNSCacheTTL {
		ttl = maxDNSCacheTTL
	}
	now := c.nowFn()
	c.mu.Lock()
	defer c.mu.Unlock()

	key := dnsCacheKey{slot: slot, ip: ip}
	if existing, exists := c.entries[key]; exists {
		existing.domain = domain
		existing.expiresAt = now.Add(ttl)
		existing.updatedAt = now
		c.lru.MoveToFront(existing.elem)
		return
	}
	if len(c.entries) >= c.maxEntries {
		c.evictLocked(now)
	}
	ent := &dnsCacheEntry{
		key:       key,
		domain:    domain,
		expiresAt: now.Add(ttl),
		updatedAt: now,
	}
	ent.elem = c.lru.PushFront(ent)
	c.entries[key] = ent
}

func (c *DNSCache) Lookup(slot uint32, ip string) string {
	if c == nil || ip == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(ip); err == nil {
		ip = addr.Unmap().String()
	}
	now := c.nowFn()
	c.mu.RLock()
	defer c.mu.RUnlock()
	ent, ok := c.entries[dnsCacheKey{slot: slot, ip: ip}]
	if !ok || now.After(ent.expiresAt) {
		return ""
	}
	return ent.domain
}

func (c *DNSCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

func (c *DNSCache) evictLocked(now time.Time) {
	// 1. 先清理全部过期项
	for el := c.lru.Back(); el != nil; {
		prev := el.Prev()
		ent := el.Value.(*dnsCacheEntry)
		if now.After(ent.expiresAt) {
			c.lru.Remove(el)
			delete(c.entries, ent.key)
		}
		el = prev
	}
	if len(c.entries) < c.maxEntries {
		return
	}
	// 2. 仍满则从链表尾部 O(1) 淘汰最旧的 10%（至少 1 条）
	targetDrop := max(c.maxEntries/10, 1)
	for i := 0; i < targetDrop; i++ {
		back := c.lru.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*dnsCacheEntry)
		c.lru.Remove(back)
		delete(c.entries, ent.key)
	}
}

// DiscoverUpstreamDNS 读取节点上游 DNS：
// 优先 /etc/resolv.conf（跳过 127.0.0.53 与 127.18.0.0/16），若无则读 /run/systemd/resolve/resolv.conf，
// 都不可用时回退 1.1.1.1:53 与 8.8.8.8:53。
func DiscoverUpstreamDNS() []string {
	if list := parseResolvConf("/etc/resolv.conf"); len(list) > 0 {
		return list
	}
	if list := parseResolvConf("/run/systemd/resolve/resolv.conf"); len(list) > 0 {
		return list
	}
	return []string{"1.1.1.1:53", "8.8.8.8:53"}
}

func parseResolvConf(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []string
	seen := make(map[string]bool)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		rawIP := strings.TrimSpace(fields[1])
		// 去掉 IPv6 scope id（如 fe80::1%eth0）
		if idx := strings.IndexByte(rawIP, '%'); idx >= 0 {
			rawIP = rawIP[:idx]
		}
		addr, err := netip.ParseAddr(rawIP)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if addr.String() == "127.0.0.53" || IsAuditDNSIP(addr) {
			continue
		}
		hp := net.JoinHostPort(addr.String(), "53")
		if !seen[hp] {
			seen[hp] = true
			out = append(out, hp)
		}
	}
	return out
}

// UserDNSProxy 为单个 Snell 用户槽位提供本地 DNS 转发代理（优先绑定 127.18.x.y:53，失败回退高端口供 nft DNAT）。
type UserDNSProxy struct {
	slot         uint32
	dnsIP        string
	fallbackPort int // 0 表示直接监听 dnsIP:53；>0 表示监听 127.0.0.1:fallbackPort 需 nft DNAT
	upstreams    []string
	cache        *DNSCache
	domainCheck  func(qname string) (wire.AccessRuleSpec, bool)
	onBlock      func(qname string, rule wire.AccessRuleSpec)
	onLogHit     func(qname string, rule wire.AccessRuleSpec)
	log          *slog.Logger

	udpSrv    *dns.Server
	tcpSrv    *dns.Server
	udpPC     net.PacketConn
	tcpLN     net.Listener
	udpClient *dns.Client
	tcpClient *dns.Client
}

func startDNSServer(srv *dns.Server) {
	started := make(chan struct{})
	done := make(chan struct{})
	srv.NotifyStartedFunc = func() {
		close(started)
	}
	go func() {
		defer close(done)
		_ = srv.ActivateAndServe()
	}()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-started:
	case <-done:
	case <-timer.C:
	}
}

// userDNSHooks 在启动 DNS 代理 goroutine 前一次性注入，避免启动后无锁写入产生数据竞态。
type userDNSHooks struct {
	domainCheck func(qname string) (wire.AccessRuleSpec, bool)
	onBlock     func(qname string, rule wire.AccessRuleSpec)
	onLogHit    func(qname string, rule wire.AccessRuleSpec)
}

func StartUserDNSProxy(slot uint32, dnsIP string, upstreams []string, cache *DNSCache, log *slog.Logger, hooks ...userDNSHooks) (*UserDNSProxy, error) {
	if len(upstreams) == 0 {
		upstreams = DiscoverUpstreamDNS()
	}
	if log == nil {
		log = slog.Default()
	}
	p := &UserDNSProxy{
		slot:      slot,
		dnsIP:     dnsIP,
		upstreams: upstreams,
		cache:     cache,
		log:       log,
		udpClient: &dns.Client{Net: "udp", Timeout: dnsForwardTimeout},
		tcpClient: &dns.Client{Net: "tcp", Timeout: dnsForwardTimeout},
	}
	if len(hooks) > 0 {
		p.domainCheck = hooks[0].domainCheck
		p.onBlock = hooks[0].onBlock
		p.onLogHit = hooks[0].onLogHit
	}
	handler := dns.HandlerFunc(p.serveDNS)

	// 1. 优先尝试绑定 dnsIP:53（UDP + TCP）
	addr53 := net.JoinHostPort(dnsIP, "53")
	pc, err := net.ListenPacket("udp4", addr53)
	if err == nil {
		ln, tcpErr := net.Listen("tcp4", addr53)
		if tcpErr == nil {
			p.udpPC = pc
			p.tcpLN = ln
			p.udpSrv = &dns.Server{PacketConn: pc, Handler: handler}
			p.tcpSrv = &dns.Server{Listener: ln, Handler: handler}
			startDNSServer(p.udpSrv)
			startDNSServer(p.tcpSrv)
			return p, nil
		}
		_ = pc.Close()
	}

	// 2. 绑定 :53 失败，回退 127.0.0.1 高端口（UDP + TCP 共享同端口，供 nft nat output DNAT）
	pc2, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("snell audit dns: bind fallback udp failed: %w", err)
	}
	port := pc2.LocalAddr().(*net.UDPAddr).Port
	ln2, tcpErr := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if tcpErr != nil {
		// 极少数情况同端口 TCP 被占，仅启用 UDP 转发（snell-server 默认走 UDP）
		ln2 = nil
	}
	p.fallbackPort = port
	p.udpPC = pc2
	p.udpSrv = &dns.Server{PacketConn: pc2, Handler: handler}
	startDNSServer(p.udpSrv)
	if ln2 != nil {
		p.tcpLN = ln2
		p.tcpSrv = &dns.Server{Listener: ln2, Handler: handler}
		startDNSServer(p.tcpSrv)
	}
	p.log.Warn("snell audit dns: bind :53 failed, using high-port fallback with nft DNAT",
		"slot", slot, "dns_ip", dnsIP, "fallback_port", port)
	return p, nil
}

func (p *UserDNSProxy) FallbackPort() int {
	return p.fallbackPort
}

func (p *UserDNSProxy) Close() {
	if p == nil {
		return
	}
	if p.udpSrv != nil {
		if err := p.udpSrv.Shutdown(); err != nil && p.udpPC != nil {
			_ = p.udpPC.Close()
		}
	}
	if p.tcpSrv != nil {
		if err := p.tcpSrv.Shutdown(); err != nil && p.tcpLN != nil {
			_ = p.tcpLN.Close()
		}
	}
}

func (p *UserDNSProxy) serveDNS(w dns.ResponseWriter, r *dns.Msg) {
	if r == nil {
		return
	}
	if len(r.Question) == 0 {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeFormatError)
		_ = w.WriteMsg(m)
		return
	}

	qname := strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
	if qname != "" && p.domainCheck != nil {
		if rule, hit := p.domainCheck(qname); hit {
			if rule.Action == wire.AccessRuleActionBlock {
				if p.onBlock != nil {
					p.onBlock(qname, rule)
				}
				m := new(dns.Msg)
				m.SetRcode(r, dns.RcodeNameError) // NXDOMAIN
				_ = w.WriteMsg(m)
				return
			}
			if p.onLogHit != nil {
				p.onLogHit(qname, rule)
			}
		}
	}

	resp, err := p.forward(r)
	if err != nil || resp == nil {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
		return
	}

	if qname != "" && p.cache != nil {
		for _, ans := range resp.Answer {
			switch rr := ans.(type) {
			case *dns.A:
				if rr.A != nil {
					p.cache.Set(p.slot, rr.A.String(), qname, time.Duration(rr.Hdr.Ttl)*time.Second)
				}
			case *dns.AAAA:
				if rr.AAAA != nil {
					p.cache.Set(p.slot, rr.AAAA.String(), qname, time.Duration(rr.Hdr.Ttl)*time.Second)
				}
			}
		}
	}

	resp.Id = r.Id
	_ = w.WriteMsg(resp)
}

func (p *UserDNSProxy) forward(req *dns.Msg) (*dns.Msg, error) {
	udpClient := p.udpClient
	if udpClient == nil {
		udpClient = &dns.Client{Net: "udp", Timeout: dnsForwardTimeout}
	}
	tcpClient := p.tcpClient
	if tcpClient == nil {
		tcpClient = &dns.Client{Net: "tcp", Timeout: dnsForwardTimeout}
	}
	var lastErr error
	for _, up := range p.upstreams {
		resp, _, err := udpClient.Exchange(req, up)
		if err == nil && resp != nil && !resp.Truncated {
			return resp, nil
		}
		if err != nil {
			lastErr = err
		}
		// UDP 失败或被截断（TC=1）时自动回退 TCP
		resp, _, err = tcpClient.Exchange(req, up)
		if err == nil && resp != nil {
			return resp, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream DNS servers")
	}
	return nil, lastErr
}
