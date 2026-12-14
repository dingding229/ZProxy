// Package manager 管理 Agent 的全部出站实例（内置 direct/block + 自定义 direct/socks5/http/node/wireguard），
// 支持无中断热更新（旧连接走旧出站直至结束）、60 秒健康探测与 outbound.test 一次性检测。
package manager

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/outbound/httpproxy"
	"zproxy/internal/core/outbound/socks5"
	"zproxy/internal/core/outbound/xout"
	"zproxy/internal/wire"
)

const (
	defaultTestURL      = "https://www.gstatic.com/generate_204"
	defaultTraceURL     = "https://cloudflare.com/cdn-cgi/trace"
	defaultTestTimeout  = 10 * time.Second
	healthCheckInterval = 60 * time.Second
	healthCheckTimeout  = 5 * time.Second
)

type managedOutbound struct {
	tag       string
	typ       string
	specKey   string // type + normalized settings
	probeIPv6 bool
	ob        core.Outbound
	closeFn   func() error

	active    atomic.Int64
	retired   atomic.Bool
	closeOnce sync.Once
	lastUsed  atomic.Int64
}

func (m *managedOutbound) acquire() func() {
	m.active.Add(1)
	m.lastUsed.Store(time.Now().Unix())
	return func() {
		if m.active.Add(-1) == 0 && m.retired.Load() {
			m.closeNow()
		}
	}
}

func (m *managedOutbound) retire() {
	m.retired.Store(true)
	if m.active.Load() == 0 {
		m.closeNow()
	}
}

func (m *managedOutbound) closeNow() {
	m.closeOnce.Do(func() {
		if m.closeFn != nil {
			_ = m.closeFn()
		}
	})
}

// Manager 维护所有出站并向 Router 提供 Acquire(tag) 查询接口。
type Manager struct {
	defaultDirect *direct.Outbound
	log           *slog.Logger

	poolMu     sync.Mutex
	pool       *xout.Pool
	poolErr    error
	poolInited bool
	poolClosed bool

	mu       sync.RWMutex
	entries  map[string]*managedOutbound
	health   map[string]wire.OutboundStatus
	probing  map[string]uint64
	probeSeq uint64
	refTags  map[string]bool
}

func New(defaultDirect *direct.Outbound, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		defaultDirect: defaultDirect,
		log:           log,
		entries:       make(map[string]*managedOutbound),
		health:        make(map[string]wire.OutboundStatus),
		probing:       make(map[string]uint64),
		refTags:       make(map[string]bool),
	}
}

func (m *Manager) getXrayPool() (*xout.Pool, error) {
	m.poolMu.Lock()
	defer m.poolMu.Unlock()
	if m.poolClosed {
		return nil, errors.New("outbound manager: closed")
	}
	if !m.poolInited {
		m.pool, m.poolErr = xout.NewPool()
		m.poolInited = true
	}
	return m.pool, m.poolErr
}

// Acquire 按 tag 获取出站；返回的 release 必须在连接/会话结束后调用。
// 内置 tag "direct" 返回默认直连出站；"block" 不在此返回（由 Router 直接拦截）。
func (m *Manager) Acquire(tag string) (core.Outbound, func(), bool) {
	if tag == "" || tag == wire.OutboundTagDirect {
		return m.defaultDirect, func() {}, true
	}
	m.mu.RLock()
	ent := m.entries[tag]
	if ent == nil {
		m.mu.RUnlock()
		return nil, nil, false
	}
	rel := ent.acquire()
	m.mu.RUnlock()
	return ent.ob, rel, true
}

// SetReferencedTags 记录当前路由方案引用到的非内置出站 tag，供周期健康检查过滤。
func (m *Manager) SetReferencedTags(tags map[string]bool) {
	m.mu.Lock()
	m.refTags = make(map[string]bool, len(tags))
	for k, v := range tags {
		if v && k != "" && k != wire.OutboundTagDirect && k != wire.OutboundTagBlock {
			m.refTags[k] = true
		}
	}
	m.mu.Unlock()
}

func outboundSpecKey(it wire.OutboundItem, base wire.OutboundSpec) string {
	specKey := it.Type + ":" + string(bytes.TrimSpace(it.Settings))
	if it.Type == wire.OutboundTypeDirect {
		specKey += ":dns=" + strings.Join(base.DNS, ",") +
			":bpi=" + strconv.FormatBool(base.BlockPrivateIP) +
			":v6=" + strconv.FormatBool(base.DisableIPv6)
	}
	return specKey
}

// Apply 按 ConfigApply.Outbounds 增量更新出站：未变化的不重建，被替换/删除的等活跃连接结束后关闭。
func (m *Manager) Apply(items []wire.OutboundItem, baseOutbound wire.OutboundSpec) []wire.InboundError {
	var errs []wire.InboundError
	desired := make(map[string]wire.OutboundItem, len(items))
	var order []string
	for _, it := range items {
		if it.Tag == "" || it.Tag == wire.OutboundTagDirect || it.Tag == wire.OutboundTagBlock {
			errs = append(errs, wire.InboundError{Tag: it.Tag, Error: "invalid or reserved outbound tag"})
			continue
		}
		if _, seen := desired[it.Tag]; !seen {
			order = append(order, it.Tag)
		}
		desired[it.Tag] = it
	}

	// 1. 在读锁下快照现有 specKey，避免持有 m.mu 期间执行耗时的 buildOutbound。
	m.mu.RLock()
	curKeys := make(map[string]string, len(m.entries))
	for tag, ent := range m.entries {
		curKeys[tag] = ent.specKey
	}
	m.mu.RUnlock()

	type builtEntry struct {
		tag     string
		managed *managedOutbound
	}
	var built []builtEntry
	for _, tag := range order {
		it := desired[tag]
		specKey := outboundSpecKey(it, baseOutbound)
		if curKeys[tag] == specKey {
			continue
		}
		ob, closeFn, probeIPv6, err := m.buildOutbound(it, baseOutbound)
		if err != nil {
			errs = append(errs, wire.InboundError{Tag: it.Tag, Error: err.Error()})
			continue
		}
		built = append(built, builtEntry{
			tag: tag,
			managed: &managedOutbound{
				tag:       it.Tag,
				typ:       it.Type,
				specKey:   specKey,
				probeIPv6: probeIPv6,
				ob:        ob,
				closeFn:   closeFn,
			},
		})
	}

	var toRetire []*managedOutbound

	m.mu.Lock()
	// 2. 删除已移除的出站
	for tag, ent := range m.entries {
		if _, ok := desired[tag]; !ok {
			delete(m.entries, tag)
			delete(m.health, tag)
			toRetire = append(toRetire, ent)
		}
	}
	// 3. 原子替换新增或发生变化的出站
	for _, b := range built {
		if old, ok := m.entries[b.tag]; ok {
			toRetire = append(toRetire, old)
		}
		m.entries[b.tag] = b.managed
		delete(m.health, b.tag)
	}
	m.mu.Unlock()

	for _, ent := range toRetire {
		ent.retire()
	}
	return errs
}

func (m *Manager) buildOutbound(it wire.OutboundItem, base wire.OutboundSpec) (core.Outbound, func() error, bool, error) {
	switch it.Type {
	case wire.OutboundTypeDirect:
		var cfg wire.DirectOutboundSettings
		if len(it.Settings) > 0 {
			if err := json.Unmarshal(it.Settings, &cfg); err != nil {
				return nil, nil, false, fmt.Errorf("decode direct outbound %s: %w", it.Tag, err)
			}
		}
		var sendV4, sendV6 netip.Addr
		if st := strings.TrimSpace(cfg.SendThrough); st != "" {
			parsed, perr := netip.ParseAddr(st)
			if perr != nil || parsed.Zone() != "" {
				return nil, nil, false, fmt.Errorf("direct outbound %s: invalid send_through %q: %w", it.Tag, cfg.SendThrough, perr)
			}
			u := parsed.Unmap()
			cfg.SendThrough = u.String()
			if u.Is4() {
				sendV4 = u
			} else {
				sendV6 = u
			}
		}
		if st := strings.TrimSpace(cfg.SendThroughV4); st != "" {
			parsed, perr := netip.ParseAddr(st)
			if perr != nil || parsed.Zone() != "" || !parsed.Unmap().Is4() {
				return nil, nil, false, fmt.Errorf("direct outbound %s: invalid send_through_v4 %q", it.Tag, cfg.SendThroughV4)
			}
			sendV4 = parsed.Unmap()
			cfg.SendThroughV4 = sendV4.String()
		}
		if st := strings.TrimSpace(cfg.SendThroughV6); st != "" {
			parsed, perr := netip.ParseAddr(st)
			if perr != nil || parsed.Zone() != "" || !parsed.Unmap().Is6() {
				return nil, nil, false, fmt.Errorf("direct outbound %s: invalid send_through_v6 %q", it.Tag, cfg.SendThroughV6)
			}
			sendV6 = parsed.Unmap()
			cfg.SendThroughV6 = sendV6.String()
		}
		ob := direct.New(direct.Config{
			DisableIPv6:    base.DisableIPv6,
			BlockPrivateIP: base.BlockPrivateIP,
			DNS:            base.DNS,
			SendThrough:    cfg.SendThrough,
			SendThroughV4:  cfg.SendThroughV4,
			SendThroughV6:  cfg.SendThroughV6,
			DomainStrategy: cfg.DomainStrategy,
		})
		probeIPv6 := cfg.DomainStrategy == wire.DomainStrategyIPv6Only || (sendV6.IsValid() && !sendV4.IsValid())
		return ob, nil, probeIPv6, nil

	case wire.OutboundTypeSocks5:
		var cfg wire.Socks5OutboundSettings
		if err := json.Unmarshal(it.Settings, &cfg); err != nil {
			return nil, nil, false, fmt.Errorf("decode socks5 outbound %s: %w", it.Tag, err)
		}
		ob, err := socks5.New(socks5.Config{
			Server:        cfg.Server,
			Port:          cfg.Port,
			Username:      cfg.Username,
			Password:      cfg.Password,
			UDP:           cfg.UDP,
			SendThroughV4: cfg.SendThroughV4,
			SendThroughV6: cfg.SendThroughV6,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return ob, ob.Close, false, nil

	case wire.OutboundTypeHTTP:
		var cfg wire.HTTPOutboundSettings
		if err := json.Unmarshal(it.Settings, &cfg); err != nil {
			return nil, nil, false, fmt.Errorf("decode http outbound %s: %w", it.Tag, err)
		}
		ob, err := httpproxy.New(httpproxy.Config{
			Server:        cfg.Server,
			Port:          cfg.Port,
			Username:      cfg.Username,
			Password:      cfg.Password,
			TLS:           cfg.TLS,
			ServerName:    cfg.ServerName,
			SendThroughV4: cfg.SendThroughV4,
			SendThroughV6: cfg.SendThroughV6,
		})
		if err != nil {
			return nil, nil, false, err
		}
		return ob, ob.Close, false, nil

	case wire.OutboundTypeNode:
		var cfg wire.NodeOutboundSettings
		if err := json.Unmarshal(it.Settings, &cfg); err != nil {
			return nil, nil, false, fmt.Errorf("decode node outbound %s: %w", it.Tag, err)
		}
		pool, err := m.getXrayPool()
		if err != nil {
			return nil, nil, false, err
		}
		ob, err := pool.AddNode(it.Tag, cfg)
		if err != nil {
			return nil, nil, false, err
		}
		return ob, ob.Close, false, nil

	case wire.OutboundTypeWireGuard:
		var cfg wire.WireGuardOutboundSettings
		if err := json.Unmarshal(it.Settings, &cfg); err != nil {
			return nil, nil, false, fmt.Errorf("decode wireguard outbound %s: %w", it.Tag, err)
		}
		pool, err := m.getXrayPool()
		if err != nil {
			return nil, nil, false, err
		}
		ob, err := pool.AddWireGuard(it.Tag, cfg)
		if err != nil {
			return nil, nil, false, err
		}
		return ob, ob.Close, cfg.DomainStrategy == wire.DomainStrategyIPv6Only, nil

	default:
		return nil, nil, false, fmt.Errorf("unsupported outbound type %q", it.Type)
	}
}

type probeItem struct {
	ent *managedOutbound
	rel func()
}

// HealthSnapshot 返回最近一次出站健康检查结果（供 Heartbeat.Outbounds），并对到期出站按需异步刷新。
func (m *Manager) HealthSnapshot(ctx context.Context) []wire.OutboundStatus {
	now := time.Now().Unix()

	m.mu.Lock()
	m.probeSeq++
	batchID := m.probeSeq
	var due []probeItem
	for tag, ent := range m.entries {
		if !m.refTags[tag] && now-ent.lastUsed.Load() > 300 {
			continue
		}
		if m.probing[tag] != 0 {
			continue
		}
		st, ok := m.health[tag]
		if !ok || now-st.CheckedAt >= int64(healthCheckInterval/time.Second) {
			m.probing[tag] = batchID
			due = append(due, probeItem{ent: ent, rel: ent.acquire()})
		}
	}
	out := make([]wire.OutboundStatus, 0, len(m.health))
	for tag, st := range m.health {
		if _, exists := m.entries[tag]; exists {
			out = append(out, st)
		}
	}
	m.mu.Unlock()

	if len(due) > 0 {
		go m.probeHealthBatch(ctx, batchID, due)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	return out
}

func (m *Manager) probeHealthBatch(ctx context.Context, batchID uint64, list []probeItem) {
	defer func() {
		m.mu.Lock()
		for _, item := range list {
			if m.probing[item.ent.tag] == batchID {
				delete(m.probing, item.ent.tag)
			}
		}
		m.mu.Unlock()
		for _, item := range list {
			item.rel()
		}
	}()
	for _, item := range list {
		if ctx.Err() != nil {
			return
		}
		st := m.checkOneHealth(ctx, item.ent)
		m.mu.Lock()
		if cur := m.entries[item.ent.tag]; cur == item.ent {
			m.health[item.ent.tag] = st
		}
		if m.probing[item.ent.tag] == batchID {
			delete(m.probing, item.ent.tag)
		}
		m.mu.Unlock()
	}
}

func (m *Manager) checkOneHealth(ctx context.Context, ent *managedOutbound) wire.OutboundStatus {
	pctx, cancel := context.WithTimeout(ctx, healthCheckTimeout)
	defer cancel()

	start := time.Now()
	probeHost := "1.1.1.1"
	if ent.probeIPv6 {
		probeHost = "2606:4700:4700::1111"
	}
	dst := core.Destination{Addr: netip.MustParseAddr(probeHost), Port: 443}
	conn, err := ent.ob.DialTCP(pctx, dst)
	if err == nil {
		if ent.typ == wire.OutboundTypeNode || ent.typ == wire.OutboundTypeWireGuard {
			// xout.DialTCP 异步建连会立即返回，需执行真实 TLS 握手验证端到端连通性。
			tc := tls.Client(conn, &tls.Config{ServerName: probeHost})
			err = tc.HandshakeContext(pctx)
			_ = tc.Close()
		} else {
			_ = conn.Close()
		}
	}
	if err != nil {
		m.log.Debug("outbound health check failed",
			"outbound", ent.tag,
			"type", ent.typ,
			"probe", dst.String(),
			"err", err,
		)
	}
	lat := int(time.Since(start).Milliseconds())
	if lat < 0 {
		lat = 0
	}
	return wire.OutboundStatus{
		Tag:       ent.tag,
		OK:        err == nil,
		LatencyMs: lat,
		Error:     classifyOutboundErr(err),
		CheckedAt: time.Now().Unix(),
	}
}

// Test 执行一次性 outbound.test：经指定出站请求 URL 并顺带获取出口 IP/地区。
func (m *Manager) Test(ctx context.Context, req wire.OutboundTest) wire.OutboundTestResp {
	tag := req.Tag
	if tag == "" {
		tag = wire.OutboundTagDirect
	}
	if tag == wire.OutboundTagBlock {
		return wire.OutboundTestResp{Tag: tag, OK: false, Error: "cannot test block outbound"}
	}
	ob, rel, ok := m.Acquire(tag)
	if !ok {
		return wire.OutboundTestResp{Tag: tag, OK: false, Error: "outbound not found"}
	}
	defer rel()

	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = defaultTestTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	testURL := strings.TrimSpace(req.URL)
	if testURL == "" {
		testURL = defaultTestURL
	}

	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			p, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
			var dst core.Destination
			dst.Port = uint16(p)
			if ip, err := netip.ParseAddr(host); err == nil {
				dst.Addr = ip.Unmap()
			} else {
				dst.Host = host
			}
			return ob.DialTCP(dctx, dst)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr}

	start := time.Now()
	httpReq, err := http.NewRequestWithContext(tctx, http.MethodGet, testURL, nil)
	if err != nil {
		return wire.OutboundTestResp{Tag: tag, OK: false, Error: err.Error()}
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		m.log.Debug("outbound test failed", "outbound", tag, "url", testURL, "err", err)
		return wire.OutboundTestResp{Tag: tag, OK: false, Error: classifyOutboundErr(err)}
	}
	lat := int(time.Since(start).Milliseconds())
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	out := wire.OutboundTestResp{
		Tag:       tag,
		OK:        resp.StatusCode >= 200 && resp.StatusCode < 400,
		Status:    resp.StatusCode,
		LatencyMs: lat,
	}

	// 若主测试响应本身带有 trace 格式（ip=... / loc=...），先尝试解析
	parseTraceBody(bodyBytes, &out.ExitIP, &out.ExitLoc)

	// 顺带请求 cloudflare trace 获取出口 IP 与地区（不阻塞失败）
	if out.ExitIP == "" && tctx.Err() == nil {
		traceCtx, traceCancel := context.WithTimeout(tctx, 4*time.Second)
		if treq, err := http.NewRequestWithContext(traceCtx, http.MethodGet, defaultTraceURL, nil); err == nil {
			if tresp, err := client.Do(treq); err == nil {
				tb, _ := io.ReadAll(io.LimitReader(tresp.Body, 4096))
				_ = tresp.Body.Close()
				parseTraceBody(tb, &out.ExitIP, &out.ExitLoc)
			}
		}
		traceCancel()
	}

	return out
}

func parseTraceBody(b []byte, exitIP, exitLoc *string) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if k, v, ok := strings.Cut(line, "="); ok {
			switch k {
			case "ip":
				if *exitIP == "" {
					*exitIP = strings.TrimSpace(v)
				}
			case "loc":
				if *exitLoc == "" {
					*exitLoc = strings.TrimSpace(v)
				}
			}
		}
	}
}

func classifyOutboundErr(err error) string {
	if err == nil {
		return ""
	}
	var dnsErr *net.DNSError
	var netErr net.Error
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "timeout"
	case errors.As(err, &dnsErr):
		return "dns"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case strings.Contains(msg, "auth") || strings.Contains(msg, "407") || strings.Contains(msg, "password"):
		return "auth"
	case strings.Contains(msg, "tls") || strings.Contains(msg, "handshake") || strings.Contains(msg, "reality"):
		return "handshake"
	default:
		return "connect"
	}
}

func (m *Manager) Close() {
	m.mu.Lock()
	list := make([]*managedOutbound, 0, len(m.entries))
	for k, ent := range m.entries {
		list = append(list, ent)
		delete(m.entries, k)
	}
	clear(m.health)
	m.mu.Unlock()

	for _, ent := range list {
		ent.closeNow()
	}
	m.poolMu.Lock()
	m.poolClosed = true
	pool := m.pool
	m.pool = nil
	m.poolMu.Unlock()
	if pool != nil {
		_ = pool.Close()
	}
}
