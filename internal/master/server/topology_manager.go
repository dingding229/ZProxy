package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	topologyConnCacheTTL        = 4 * time.Second
	topologyProbeCooldown       = 5 * time.Second
	topologyManualProbeTTL      = 5 * time.Minute
	topologyMaxManualProbes     = 512
	topologyExtDNSCacheTTL      = 10 * time.Minute
	topologyExtDNSFailTTL       = 1 * time.Minute
	topologyExtDNSMaxEntries    = 512
	topologyExtDNSMaxConcurrent = 4
	topologyExtDNSLookupTimeout = 3 * time.Second
	topologyExtDNSFirstWait     = 500 * time.Millisecond
)

type topologyConnKey struct {
	NodeID int64
	ConnID string
}

type topologyConnRate struct {
	UpBps   int64
	DownBps int64
}

type topologyConnSample struct {
	NodeID int64
	Conn   wire.ConnInfo
	Rate   *topologyConnRate // nil 表示首次快照或无法可靠计算差值（重启/负差值/新建连接）
}

type topologyConnSnapshot struct {
	CollectedAt      time.Time
	Stale            bool
	HasPrevDelta     bool
	NodeHasPrevDelta map[int64]bool
	ConnsByNode      map[int64][]topologyConnSample
	PartialNodes     []topologyPartialNodeDTO
	PartialSet       map[int64]bool
}

type fetchedNodeConns struct {
	Conns       []wire.ConnInfo
	CollectedAt time.Time
}

type topologyManualProbe struct {
	LinkID      string
	CheckedAt   int64
	Status      string
	Reason      *string
	ReasonText  *string
	LatencyMs   *float64
	LossPercent *float64
	JitterMs    *float64
	Targets     []topologyLinkTargetDTO
	TargetAddrs []string // 规范化后的检测目标列表（用于检测目标变更后自动失效）
	SendThrough string   // 检测时使用的出口源 IP（变更后自动失效）
}

type topologyInFlight struct {
	done chan struct{}
	snap *topologyConnSnapshot
}

type topologyDNSCacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

type topologyManager struct {
	mu           sync.Mutex
	now          func() time.Time
	cacheTTL     time.Duration
	probeCool    time.Duration
	curSnap      *topologyConnSnapshot
	prevConns    map[topologyConnKey]prevConnCounter
	prevNodeAt   map[int64]time.Time
	inFlight     *topologyInFlight
	probeLastAt  map[string]time.Time
	manualProbes map[string]topologyManualProbe

	dnsMu        sync.Mutex
	dnsCache     map[string]topologyDNSCacheEntry
	dnsInFlight  map[string]chan struct{}
	dnsSem       chan struct{}
	dnsFirstWait time.Duration
	dnsLookup    func(ctx context.Context, host string) ([]netip.Addr, error)
}

type prevConnCounter struct {
	Start     int64
	Up        uint64
	Down      uint64
	SampledAt time.Time
}

func newTopologyManager() *topologyManager {
	return &topologyManager{
		now:          time.Now,
		cacheTTL:     topologyConnCacheTTL,
		probeCool:    topologyProbeCooldown,
		prevNodeAt:   make(map[int64]time.Time),
		probeLastAt:  make(map[string]time.Time),
		manualProbes: make(map[string]topologyManualProbe),
		dnsCache:     make(map[string]topologyDNSCacheEntry),
		dnsInFlight:  make(map[string]chan struct{}),
		dnsSem:       make(chan struct{}, topologyExtDNSMaxConcurrent),
		dnsFirstWait: topologyExtDNSFirstWait,
		dnsLookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

func (m *topologyManager) nowTime() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// acquireConnSnapshot 返回 3~5s 缓存内的实时连接快照；过期时通过 singleflight 合并并发拉取，
// 防止多名管理员同时打开拓扑页对 Agent 造成成倍 RPC 请求。
func (m *topologyManager) acquireConnSnapshot(
	ctx context.Context,
	s *Server,
	nodeNameByID map[int64]string,
) *topologyConnSnapshot {
	now := m.nowTime()

	m.mu.Lock()
	if m.curSnap != nil && now.Sub(m.curSnap.CollectedAt) < m.cacheTTL {
		snap := m.curSnap
		m.mu.Unlock()
		return snap
	}
	if m.inFlight != nil {
		wait := m.inFlight
		m.mu.Unlock()
		select {
		case <-wait.done:
			if wait.snap != nil {
				return wait.snap
			}
			// 罕见：单飞被取消，返回最近一次缓存（标记 stale）或空快照
			m.mu.Lock()
			cached := m.curSnap
			m.mu.Unlock()
			if cached != nil {
				cp := *cached
				cp.Stale = true
				return &cp
			}
			return emptyConnSnapshot(now)
		case <-ctx.Done():
			m.mu.Lock()
			cached := m.curSnap
			m.mu.Unlock()
			if cached != nil {
				cp := *cached
				cp.Stale = true
				return &cp
			}
			return emptyConnSnapshot(now)
		}
	}

	flight := &topologyInFlight{done: make(chan struct{})}
	m.inFlight = flight
	m.mu.Unlock()

	var snap *topologyConnSnapshot
	// 使用 defer 确保即便拉取过程发生 panic，也会唤醒等待者并清理 inFlight，不会永久卡死。
	defer func() {
		m.mu.Lock()
		flight.snap = snap
		close(flight.done)
		if m.inFlight == flight {
			m.inFlight = nil
		}
		m.mu.Unlock()
	}()

	// 使用脱离单个 HTTP 请求取消的后台上下文执行拉取，避免第一个请求断开导致其他共享等待者一起失败。
	perNodeTimeout, totalTimeout := s.connListTimeouts(true)
	baseCtx := s.baseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	fetchCtx, cancel := context.WithTimeout(baseCtx, totalTimeout)
	rawByNode, partials := s.fetchAllNodeConnsForTopology(fetchCtx, perNodeTimeout, nodeNameByID, m.nowTime)
	cancel()

	collectedAt := m.nowTime()
	snap = m.buildAndStoreSnapshot(collectedAt, rawByNode, partials)
	return snap
}

func emptyConnSnapshot(at time.Time) *topologyConnSnapshot {
	return &topologyConnSnapshot{
		CollectedAt:      at,
		NodeHasPrevDelta: make(map[int64]bool),
		ConnsByNode:      make(map[int64][]topologyConnSample),
		PartialNodes:     []topologyPartialNodeDTO{},
		PartialSet:       make(map[int64]bool),
	}
}

func (m *topologyManager) buildAndStoreSnapshot(
	collectedAt time.Time,
	rawByNode map[int64]fetchedNodeConns,
	partials []topologyPartialNodeDTO,
) *topologyConnSnapshot {
	partialSet := make(map[int64]bool, len(partials))
	for _, p := range partials {
		partialSet[p.NodeID] = true
	}

	m.mu.Lock()
	prevConns := m.prevConns
	prevNodeAt := m.prevNodeAt

	nextCounters := make(map[topologyConnKey]prevConnCounter, len(prevConns))
	nextNodeAt := make(map[int64]time.Time, len(rawByNode)+len(partialSet))
	connsByNode := make(map[int64][]topologyConnSample, len(rawByNode))
	nodeHasPrevDelta := make(map[int64]bool, len(rawByNode))
	hasAnyDelta := false

	for nid, fetched := range rawByNode {
		nodeAt := fetched.CollectedAt
		if nodeAt.IsZero() {
			nodeAt = collectedAt
		}
		if prevAt, ok := prevNodeAt[nid]; ok && !prevAt.IsZero() {
			if dt := nodeAt.Sub(prevAt).Seconds(); dt >= 0.5 && dt <= 60.0 {
				nodeHasPrevDelta[nid] = true
				hasAnyDelta = true
			}
		}
		nextNodeAt[nid] = nodeAt

		samples := make([]topologyConnSample, 0, len(fetched.Conns))
		for _, c := range fetched.Conns {
			key := topologyConnKey{NodeID: nid, ConnID: c.ID}
			var rate *topologyConnRate
			if prev, ok := prevConns[key]; ok && !prev.SampledAt.IsZero() && prev.Start == c.Start && c.Up >= prev.Up && c.Down >= prev.Down {
				dtSec := nodeAt.Sub(prev.SampledAt).Seconds()
				if dtSec >= 0.5 && dtSec <= 60.0 {
					upBps := int64(math.Round(float64(c.Up-prev.Up) / dtSec))
					downBps := int64(math.Round(float64(c.Down-prev.Down) / dtSec))
					rate = &topologyConnRate{UpBps: upBps, DownBps: downBps}
					hasAnyDelta = true
				}
			}
			nextCounters[key] = prevConnCounter{
				Start:     c.Start,
				Up:        c.Up,
				Down:      c.Down,
				SampledAt: nodeAt,
			}
			samples = append(samples, topologyConnSample{
				NodeID: nid,
				Conn:   c,
				Rate:   rate,
			})
		}
		connsByNode[nid] = samples
	}

	// 若某台在线节点本次超时（partial），保留其上次计数器及各自的 SampledAt，
	// 下次恢复时按该连接自己的真实间隔计算差值，绝不因跨周期而虚高速率。
	if len(partialSet) > 0 && len(prevConns) > 0 {
		for k, v := range prevConns {
			if partialSet[k.NodeID] && !v.SampledAt.IsZero() && collectedAt.Sub(v.SampledAt) <= 60*time.Second {
				nextCounters[k] = v
			}
		}
		for nid := range partialSet {
			if prevAt, ok := prevNodeAt[nid]; ok && !prevAt.IsZero() && collectedAt.Sub(prevAt) <= 60*time.Second {
				nextNodeAt[nid] = prevAt
			}
		}
	}

	snap := &topologyConnSnapshot{
		CollectedAt:      collectedAt,
		Stale:            false,
		HasPrevDelta:     hasAnyDelta,
		NodeHasPrevDelta: nodeHasPrevDelta,
		ConnsByNode:      connsByNode,
		PartialNodes:     partials,
		PartialSet:       partialSet,
	}
	m.curSnap = snap
	m.prevConns = nextCounters
	m.prevNodeAt = nextNodeAt
	m.mu.Unlock()
	return snap
}

func (s *Server) fetchAllNodeConnsForTopology(
	totalCtx context.Context,
	perNodeTimeout time.Duration,
	nodeNameByID map[int64]string,
	nowFn func() time.Time,
) (map[int64]fetchedNodeConns, []topologyPartialNodeDTO) {
	if nowFn == nil {
		nowFn = time.Now
	}
	onlineIDs := s.hub.OnlineNodeIDs()
	if len(onlineIDs) == 0 {
		return map[int64]fetchedNodeConns{}, []topologyPartialNodeDTO{}
	}

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		sem      = make(chan struct{}, 16)
		byNode   = make(map[int64]fetchedNodeConns, len(onlineIDs))
		partials = make([]topologyPartialNodeDTO, 0)
	)
	for _, nid := range onlineIDs {
		wg.Add(1)
		sem <- struct{}{}
		go func(nodeID int64) {
			defer wg.Done()
			defer func() { <-sem }()

			reqCtx, cancel := context.WithTimeout(totalCtx, perNodeTimeout)
			defer cancel()
			env, err := s.hub.Request(reqCtx, nodeID, wire.TypeConnList, wire.ConnList{UserID: 0})
			if err != nil {
				reason := "agent_error"
				switch {
				case errors.Is(err, hub.ErrNodeOffline):
					reason = "offline"
				case errors.Is(err, context.DeadlineExceeded):
					reason = "timeout"
				case errors.Is(err, context.Canceled):
					reason = "canceled"
				}
				mu.Lock()
				partials = append(partials, topologyPartialNodeDTO{
					NodeID: nodeID,
					Name:   nodeNameByID[nodeID],
					Reason: reason,
				})
				mu.Unlock()
				return
			}
			resp, err := wire.DecodeData[wire.ConnListResp](env)
			if err != nil {
				mu.Lock()
				partials = append(partials, topologyPartialNodeDTO{
					NodeID: nodeID,
					Name:   nodeNameByID[nodeID],
					Reason: "decode_error",
				})
				mu.Unlock()
				return
			}
			nodeAt := nowFn()
			mu.Lock()
			byNode[nodeID] = fetchedNodeConns{
				Conns:       resp.Conns,
				CollectedAt: nodeAt,
			}
			mu.Unlock()
		}(nid)
	}
	wg.Wait()

	sort.Slice(partials, func(i, j int) bool { return partials[i].NodeID < partials[j].NodeID })
	return byNode, partials
}

// checkAndRecordProbeCooldown 检查同一链路 5 秒限频；允许则返回 (true, 0)，否则返回剩余等待秒数。
func (m *topologyManager) checkAndRecordProbeCooldown(linkID string) (bool, time.Duration) {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()

	if last, ok := m.probeLastAt[linkID]; ok {
		if elapsed := now.Sub(last); elapsed < m.probeCool {
			return false, m.probeCool - elapsed
		}
	}
	m.probeLastAt[linkID] = now
	// 清理过期记录防止无界增长
	if len(m.probeLastAt) > topologyMaxManualProbes {
		for k, t := range m.probeLastAt {
			if now.Sub(t) > m.probeCool*4 {
				delete(m.probeLastAt, k)
			}
		}
	}
	return true, 0
}

func (m *topologyManager) setManualProbe(res topologyManualProbe) {
	now := m.nowTime()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.manualProbes[res.LinkID] = res
	if len(m.manualProbes) > topologyMaxManualProbes {
		cutoff := now.Add(-topologyManualProbeTTL).Unix()
		for k, v := range m.manualProbes {
			if v.CheckedAt < cutoff {
				delete(m.manualProbes, k)
			}
		}
	}
}

func (m *topologyManager) getManualProbe(linkID string, nowUnix int64) (topologyManualProbe, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res, ok := m.manualProbes[linkID]
	if !ok {
		return topologyManualProbe{}, false
	}
	if nowUnix-res.CheckedAt > int64(topologyManualProbeTTL.Seconds()) {
		delete(m.manualProbes, linkID)
		return topologyManualProbe{}, false
	}
	return res, true
}

// resetForRestore 在数据库恢复后清空拓扑内存缓存、手动检测记录与外部入口域名解析缓存，避免旧库状态残留。
func (m *topologyManager) resetForRestore() {
	m.mu.Lock()
	m.curSnap = nil
	m.prevConns = nil
	clear(m.prevNodeAt)
	clear(m.probeLastAt)
	clear(m.manualProbes)
	m.mu.Unlock()

	m.dnsMu.Lock()
	clear(m.dnsCache)
	m.dnsMu.Unlock()
}

// getCachedExtHostIPs 读取缓存中已保存的地址（含刚刷新完成的地址），不触发新解析。
func (m *topologyManager) getCachedExtHostIPs(host string) []netip.Addr {
	m.dnsMu.Lock()
	defer m.dnsMu.Unlock()
	if ent, ok := m.dnsCache[host]; ok && len(ent.addrs) > 0 {
		return ent.addrs
	}
	return nil
}

// lookupExtHostAsync 非阻塞查询外部入口域名的缓存 IP：
// - 命中未过期缓存直接返回 (addrs, true, nil)；
// - 缓存已过期但存在旧地址时，先返回旧地址 (staleAddrs, true, nil) 并在后台异步刷新（刷新失败或空结果时保留旧地址，1 分钟后重试）；
// - 首次完全无缓存时返回 (nil, false, waitCh)，供调用方在统一上限内等待首次解析完成；
// - 成功缓存 10 分钟、失败缓存 1 分钟，总量上限 512 条，淘汰时绝不误删刚刷新的条目。
func (m *topologyManager) lookupExtHostAsync(baseCtx context.Context, rawHost string) ([]netip.Addr, bool, <-chan struct{}) {
	host := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(rawHost, ".")))
	if host == "" {
		return nil, false, nil
	}
	now := m.nowTime()

	m.dnsMu.Lock()
	if m.dnsCache == nil {
		m.dnsCache = make(map[string]topologyDNSCacheEntry)
	}
	if m.dnsInFlight == nil {
		m.dnsInFlight = make(map[string]chan struct{})
	}
	if m.dnsSem == nil {
		m.dnsSem = make(chan struct{}, topologyExtDNSMaxConcurrent)
	}
	ent, hasEnt := m.dnsCache[host]
	if hasEnt && now.Before(ent.expiresAt) {
		addrs := ent.addrs
		m.dnsMu.Unlock()
		return addrs, true, nil
	}
	staleAddrs := ent.addrs
	hasStale := hasEnt && len(staleAddrs) > 0

	if ch, busy := m.dnsInFlight[host]; busy {
		m.dnsMu.Unlock()
		if hasStale {
			return staleAddrs, true, nil
		}
		return nil, false, ch
	}
	// 非阻塞抢占并发槽位；满载时本次跳过刷新，有旧地址则继续返回旧地址
	select {
	case m.dnsSem <- struct{}{}:
	default:
		m.dnsMu.Unlock()
		if hasStale {
			return staleAddrs, true, nil
		}
		return nil, false, nil
	}
	ch := make(chan struct{})
	m.dnsInFlight[host] = ch
	lookupFn := m.dnsLookup
	if lookupFn == nil {
		lookupFn = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}
	}
	m.dnsMu.Unlock()

	go func() {
		defer func() {
			<-m.dnsSem
			m.dnsMu.Lock()
			delete(m.dnsInFlight, host)
			m.dnsMu.Unlock()
			close(ch)
		}()
		parent := baseCtx
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithTimeout(parent, topologyExtDNSLookupTimeout)
		rawAddrs, err := lookupFn(ctx, host)
		cancel()

		var valid []netip.Addr
		if err == nil && len(rawAddrs) > 0 {
			seen := make(map[netip.Addr]struct{}, len(rawAddrs))
			for _, a := range rawAddrs {
				if !a.IsValid() || a.Zone() != "" {
					continue
				}
				u := a.Unmap()
				if u.IsLoopback() || u.IsUnspecified() || u.IsMulticast() {
					continue
				}
				if _, dup := seen[u]; dup {
					continue
				}
				seen[u] = struct{}{}
				valid = append(valid, u)
			}
		}

		doneAt := m.nowTime()

		m.dnsMu.Lock()
		prev := m.dnsCache[host]
		storeAddrs := valid
		ttl := topologyExtDNSCacheTTL
		if len(valid) == 0 {
			// 刷新失败或结果为空时，若此前已有成功结果则保留旧地址，1 分钟后再试
			if len(prev.addrs) > 0 {
				storeAddrs = prev.addrs
			}
			ttl = topologyExtDNSFailTTL
		}
		if _, exists := m.dnsCache[host]; !exists && len(m.dnsCache) >= topologyExtDNSMaxEntries {
			// 先清理过期条目（跳过当前刚刷新的 host）；仍超限时淘汰最早过期的条目
			for k, v := range m.dnsCache {
				if k == host {
					continue
				}
				if !doneAt.Before(v.expiresAt) {
					delete(m.dnsCache, k)
				}
			}
			if len(m.dnsCache) >= topologyExtDNSMaxEntries {
				var oldestKey string
				var oldestExp time.Time
				for k, v := range m.dnsCache {
					if k == host {
						continue
					}
					if oldestKey == "" || v.expiresAt.Before(oldestExp) {
						oldestKey = k
						oldestExp = v.expiresAt
					}
				}
				if oldestKey != "" {
					delete(m.dnsCache, oldestKey)
				}
			}
		}
		m.dnsCache[host] = topologyDNSCacheEntry{
			addrs:     storeAddrs,
			expiresAt: doneAt.Add(ttl),
		}
		m.dnsMu.Unlock()
	}()

	if hasStale {
		return staleAddrs, true, nil
	}
	return nil, false, ch
}

// resolveExtHostsForTopology 解析本次拓扑涉及的域名型外部入口（未填 source_ips、含已停用入口）：
// 已有缓存（含过期旧值）零等待；首次未缓存域名共用同一个 500ms 等待上限（不持锁等待），
// 无域名型入口时零等待直接返回。
func (m *topologyManager) resolveExtHostsForTopology(
	reqCtx context.Context,
	baseCtx context.Context,
	extEntries []store.ExtEntry,
) map[string][]netip.Addr {
	type pendingHost struct {
		domain string
		ch     <-chan struct{}
	}
	var (
		out     map[string][]netip.Addr
		seen    map[string]struct{}
		pending []pendingHost
	)
	for _, ee := range extEntries {
		if strings.TrimSpace(ee.SourceIPs) != "" {
			continue
		}
		h := strings.TrimSpace(ee.Host)
		if h == "" {
			continue
		}
		if _, ok := hub.ParseIPHost(h); ok {
			continue
		}
		domain := strings.ToLower(strings.TrimSuffix(h, "."))
		if seen == nil {
			seen = make(map[string]struct{})
		}
		if _, dup := seen[domain]; dup {
			continue
		}
		seen[domain] = struct{}{}

		addrs, hit, waitCh := m.lookupExtHostAsync(baseCtx, domain)
		if len(addrs) > 0 {
			if out == nil {
				out = make(map[string][]netip.Addr)
			}
			out[domain] = addrs
		} else if !hit && waitCh != nil {
			pending = append(pending, pendingHost{domain: domain, ch: waitCh})
		}
	}
	if len(pending) == 0 {
		return out
	}

	waitLimit := m.dnsFirstWait
	if waitLimit <= 0 {
		waitLimit = topologyExtDNSFirstWait
	}
	timer := time.NewTimer(waitLimit)
	defer timer.Stop()

	for _, p := range pending {
		select {
		case <-p.ch:
			if addrs := m.getCachedExtHostIPs(p.domain); len(addrs) > 0 {
				if out == nil {
					out = make(map[string][]netip.Addr)
				}
				out[p.domain] = addrs
			}
		case <-timer.C:
			return out
		case <-reqCtx.Done():
			return out
		}
	}
	return out
}

// loadExtEntriesForTopology 加载全部外部入口及其解析摘要；出错时记日志并返回错误，不静默吞错。
func (s *Server) loadExtEntriesForTopology(ctx context.Context) ([]store.ExtEntry, error) {
	entries, err := s.store.ListExtEntries(ctx)
	if err != nil {
		if s.log != nil {
			s.log.Error("topology: list ext_entries failed", "err", err)
		}
		return nil, fmt.Errorf("list ext_entries: %w", err)
	}
	return entries, nil
}

// ensureTopologyManager 线程安全懒初始化（New() 中已初始化；兼容单测直接构造 &Server{}）。
func (s *Server) ensureTopologyManager() *topologyManager {
	s.topologyOnce.Do(func() {
		if s.topology == nil {
			s.topology = newTopologyManager()
		}
	})
	return s.topology
}

// topoPtr helpers
func intPtr(v int) *int             { return &v }
func int64Ptr(v int64) *int64       { return &v }
func float64Ptr(v float64) *float64 { return &v }
func stringPtr(v string) *string    { return &v }
func boolPtr(v bool) *bool          { return &v }

func optStringPtr(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

// 供测试校验 store 包被引用
var _ = store.Now
