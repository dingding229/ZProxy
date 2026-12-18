package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	ipBlockPushDebounce     = 500 * time.Millisecond
	ipBlockExpiryPollPeriod = 5 * time.Second
	ipBlockMaxFailKeys      = 20000
	ipBlockLastOKSkipSec    = 24 * 3600
)

var (
	loopbackV4Prefix = netip.MustParsePrefix("127.0.0.0/8")
	loopbackV6Prefix = netip.MustParsePrefix("::1/128")
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	thisNetV4Prefix  = netip.MustParsePrefix("0.0.0.0/8")
)

type protectedPrefix struct {
	prefix netip.Prefix
	label  string
}

type failSample struct {
	ts    int64
	count int
	ports []int
}

type failWindowState struct {
	samples  []failSample
	lastSeen int64
}

type ipBlockManager struct {
	sources func(context.Context, []store.Node) (sourceIndex, error)
	cfg     *config.Config
	store   *store.Store
	hub     *hub.Hub
	log     *slog.Logger
	now     func() time.Time

	revMu   sync.Mutex
	lastRev int64

	nodeLocksMu sync.Mutex
	nodeLocks   map[int64]*sync.Mutex

	pushMu        sync.Mutex
	pushAll       bool
	pushNodes     map[int64]struct{}
	pushTimer     *time.Timer
	pushStopped   bool
	pushScheduled uint64
	debounce      time.Duration

	failMu   sync.Mutex
	failWin  map[string]*failWindowState
	recentOK map[string]int64 // prefix -> 最近一次收到 24h 内 LastOK 的时间（保护同 /64）

	watchMu       sync.Mutex
	watchRunning  bool
	watchStopped  bool
	watchResetGen uint64
	watchResetAt  int64
	watchWake     chan struct{}
	watchCtx      context.Context
	watchWG       *sync.WaitGroup
}

func newIPBlockManager(cfg *config.Config, st *store.Store, h *hub.Hub, log *slog.Logger, nowFn func() time.Time) *ipBlockManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	m := &ipBlockManager{
		cfg:       cfg,
		store:     st,
		hub:       h,
		log:       log,
		now:       nowFn,
		nodeLocks: make(map[int64]*sync.Mutex),
		pushNodes: make(map[int64]struct{}),
		debounce:  ipBlockPushDebounce,
		failWin:   make(map[string]*failWindowState),
		recentOK:  make(map[string]int64),
		watchWake: make(chan struct{}, 1),
	}
	return m
}

func (m *ipBlockManager) initRevision(ctx context.Context) {
	if m == nil {
		return
	}
	var saved int64
	if m.store != nil {
		saved = m.store.LoadIPBlockRevision(ctx)
	}
	nowMs := m.now().UnixMilli()
	m.revMu.Lock()
	if saved > m.lastRev {
		m.lastRev = saved
	}
	if nowMs > m.lastRev {
		m.lastRev = nowMs
	}
	cur := m.lastRev
	m.revMu.Unlock()
	if m.store != nil && cur > saved {
		_ = m.store.SaveIPBlockRevision(ctx, cur)
	}
}

func (m *ipBlockManager) nextRevision(ctx context.Context) int64 {
	nowMs := m.now().UnixMilli()
	m.revMu.Lock()
	next := m.lastRev
	if nowMs > next {
		next = nowMs
	}
	next++
	m.lastRev = next
	m.revMu.Unlock()
	if m.store != nil {
		if err := m.store.SaveIPBlockRevision(ctx, next); err != nil && m.log != nil {
			m.log.Warn("save ip_block_revision failed", "rev", next, "err", err)
		}
	}
	return next
}

func (m *ipBlockManager) lockForNode(nodeID int64) *sync.Mutex {
	m.nodeLocksMu.Lock()
	defer m.nodeLocksMu.Unlock()
	mu := m.nodeLocks[nodeID]
	if mu == nil {
		mu = &sync.Mutex{}
		m.nodeLocks[nodeID] = mu
	}
	return mu
}

func (m *ipBlockManager) Stop() {
	m.pushMu.Lock()
	m.pushStopped = true
	if m.pushTimer != nil {
		m.pushTimer.Stop()
		m.pushTimer = nil
	}
	m.pushMu.Unlock()

	m.watchMu.Lock()
	m.watchStopped = true
	select {
	case m.watchWake <- struct{}{}:
	default:
	}
	m.watchMu.Unlock()
}

func (m *ipBlockManager) ResetState(ctx context.Context) {
	m.failMu.Lock()
	clear(m.failWin)
	clear(m.recentOK)
	m.failMu.Unlock()
	m.watchMu.Lock()
	m.watchResetGen++
	m.watchResetAt = m.now().Unix()
	m.watchMu.Unlock()
	m.initRevision(ctx)
	m.NotifyExpiryChanged()
}

// StartExpiryWatcher 注册按需到期监视器：仅在存在限时（expires_at > 0）屏蔽条目时运行定时等待，
// 无限时条目时自动退出不产生空载轮询；新增/修改/恢复条目时由 NotifyExpiryChanged 唤醒重启。
func (m *ipBlockManager) StartExpiryWatcher(ctx context.Context, wg *sync.WaitGroup) {
	if m.store == nil || m.hub == nil {
		return
	}
	m.watchMu.Lock()
	m.watchCtx = ctx
	m.watchWG = wg
	m.watchStopped = false
	m.watchMu.Unlock()

	m.NotifyExpiryChanged()
}

// NotifyExpiryChanged 在屏蔽条目变更或数据库恢复时唤醒/按需启动到期监视协程。
func (m *ipBlockManager) NotifyExpiryChanged() {
	if m == nil || m.store == nil || m.hub == nil {
		return
	}
	m.watchMu.Lock()
	defer m.watchMu.Unlock()
	if m.watchStopped || m.watchCtx == nil || m.watchCtx.Err() != nil {
		return
	}
	if m.watchRunning {
		select {
		case m.watchWake <- struct{}{}:
		default:
		}
		return
	}
	m.watchRunning = true
	ctx := m.watchCtx
	wg := m.watchWG
	startGen := m.watchResetGen
	startCheck := m.now().Unix()
	if startGen > 0 {
		startCheck = m.watchResetAt
	}
	if wg != nil {
		wg.Add(1)
	}
	go func() {
		if wg != nil {
			defer wg.Done()
		}
		m.runExpiryWatcher(ctx, startCheck, startGen)
	}()
}

func (m *ipBlockManager) isWatchStopped() bool {
	m.watchMu.Lock()
	stopped := m.watchStopped
	m.watchMu.Unlock()
	return stopped
}

func (m *ipBlockManager) runExpiryWatcher(ctx context.Context, startCheck int64, startGen uint64) {
	const maxErrBackoff = 1 * time.Minute
	lastCheck := startCheck
	seenResetGen := startGen
	var errBackoff time.Duration
	var timer *time.Timer
	exitedCleanly := false
	defer func() {
		if timer != nil {
			timer.Stop()
		}
		if !exitedCleanly {
			m.watchMu.Lock()
			m.watchRunning = false
			m.watchMu.Unlock()
		}
	}()

	sleepBackoff := func() bool {
		if errBackoff <= 0 {
			errBackoff = ipBlockExpiryPollPeriod
		} else {
			errBackoff *= 2
			if errBackoff > maxErrBackoff {
				errBackoff = maxErrBackoff
			}
		}
		if timer == nil {
			timer = time.NewTimer(errBackoff)
		} else {
			timer.Reset(errBackoff)
		}
		select {
		case <-ctx.Done():
			m.Stop()
			return false
		case <-m.watchWake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return !m.isWatchStopped()
		case <-timer.C:
			return !m.isWatchStopped()
		}
	}

	for {
		if ctx.Err() != nil || m.isWatchStopped() {
			return
		}
		m.watchMu.Lock()
		if m.watchResetGen != seenResetGen {
			seenResetGen = m.watchResetGen
			lastCheck = m.watchResetAt
			errBackoff = 0
		}
		iterGen := seenResetGen
		m.watchMu.Unlock()
		nextExp, hasExp, err := m.store.NextIPBlockExpiry(ctx, lastCheck)
		if err != nil {
			if ctx.Err() != nil || m.isWatchStopped() {
				return
			}
			if m.log != nil {
				m.log.Warn("query next ip_block expiry failed", "err", err)
			}
			if !sleepBackoff() {
				return
			}
			continue
		}
		errBackoff = 0

		if !hasExp {
			// 判定退出与清空 watchRunning 必须在同一把锁内，防止与 NotifyExpiryChanged/ResetState 启停竞态
			m.watchMu.Lock()
			if m.watchStopped {
				m.watchRunning = false
				exitedCleanly = true
				m.watchMu.Unlock()
				return
			}
			if m.watchResetGen != seenResetGen {
				m.watchMu.Unlock()
				continue
			}
			select {
			case <-m.watchWake:
				m.watchMu.Unlock()
				continue
			default:
				m.watchRunning = false
				exitedCleanly = true
				m.watchMu.Unlock()
				return
			}
		}

		now := m.now().Unix()
		wait := time.Duration(nextExp-now) * time.Second
		if wait < ipBlockExpiryPollPeriod {
			wait = ipBlockExpiryPollPeriod
		}
		if wait > 5*time.Minute {
			wait = 5 * time.Minute
		}
		if nextExp <= now {
			wait = 0
		}

		if wait > 0 {
			if timer == nil {
				timer = time.NewTimer(wait)
			} else {
				timer.Reset(wait)
			}
			select {
			case <-ctx.Done():
				m.Stop()
				return
			case <-m.watchWake:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if m.isWatchStopped() {
					return
				}
				continue
			case <-timer.C:
				if m.isWatchStopped() {
					return
				}
			}
		}

		now = m.now().Unix()
		if now <= lastCheck {
			continue
		}
		expired, err := m.store.ListRecentlyExpiredIPBlocks(ctx, lastCheck, now)
		if err != nil {
			if ctx.Err() != nil || m.isWatchStopped() {
				return
			}
			if m.log != nil {
				m.log.Warn("check expired ip_blocks failed", "err", err)
			}
			if !sleepBackoff() {
				return
			}
			continue
		}
		errBackoff = 0
		m.watchMu.Lock()
		if m.watchResetGen == iterGen {
			lastCheck = now
		}
		m.watchMu.Unlock()
		if len(expired) == 0 {
			continue
		}
		pushAll := false
		var nodeIDs []int64
		for _, b := range expired {
			if b.AllNodes {
				pushAll = true
				break
			}
			nodeIDs = append(nodeIDs, b.NodeIDs...)
		}
		if pushAll {
			m.SchedulePushAll()
		} else if len(nodeIDs) > 0 {
			m.SchedulePushNodes(nodeIDs...)
		}
	}
}

// SchedulePushAll 在约 500ms 合并窗口后向所有在线节点推送最新名单。
func (m *ipBlockManager) SchedulePushAll() {
	if m == nil || m.hub == nil || m.store == nil {
		return
	}
	m.pushMu.Lock()
	if m.pushStopped {
		m.pushMu.Unlock()
		return
	}
	m.pushAll = true
	m.pushScheduled++
	m.armPushTimerLocked()
	m.pushMu.Unlock()
	m.NotifyExpiryChanged()
}

// SchedulePushNodes 在约 500ms 合并窗口后向指定节点推送最新名单。
func (m *ipBlockManager) SchedulePushNodes(nodeIDs ...int64) {
	if m == nil || m.hub == nil || m.store == nil || len(nodeIDs) == 0 {
		return
	}
	m.pushMu.Lock()
	if m.pushStopped {
		m.pushMu.Unlock()
		return
	}
	for _, id := range nodeIDs {
		if id > 0 {
			m.pushNodes[id] = struct{}{}
		}
	}
	m.pushScheduled++
	m.armPushTimerLocked()
	m.pushMu.Unlock()
	m.NotifyExpiryChanged()
}

func (m *ipBlockManager) armPushTimerLocked() {
	if m.pushTimer != nil {
		return
	}
	delay := m.debounce
	if delay <= 0 {
		delay = time.Millisecond
	}
	m.pushTimer = time.AfterFunc(delay, m.flushScheduledPushes)
}

func (m *ipBlockManager) flushScheduledPushes() {
	m.pushMu.Lock()
	m.pushTimer = nil
	if m.pushStopped {
		m.pushMu.Unlock()
		return
	}
	all := m.pushAll
	m.pushAll = false
	var targetIDs []int64
	if !all {
		targetIDs = make([]int64, 0, len(m.pushNodes))
		for id := range m.pushNodes {
			targetIDs = append(targetIDs, id)
		}
	}
	clear(m.pushNodes)
	m.pushMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if all {
		targetIDs = m.hub.OnlineNodeIDs()
	}
	if len(targetIDs) == 0 {
		return
	}
	m.PushNodesNow(ctx, targetIDs...)
}

// PushNodeNow 立即向单个在线节点推送全量屏蔽名单（上线或 DB 恢复时使用）。
func (m *ipBlockManager) PushNodeNow(ctx context.Context, nodeID int64) {
	if m == nil || m.hub == nil || m.store == nil || nodeID <= 0 {
		return
	}
	m.PushNodesNow(ctx, nodeID)
}

// PushNodesNow 立即向指定节点集合推送全量屏蔽名单（不修改 nodes.revision）。
// 按节点串行化且先取单调 revision 再读取名单并发送，避免并发推送时旧快照拿到更大 revision。
func (m *ipBlockManager) PushNodesNow(ctx context.Context, nodeIDs ...int64) {
	if m == nil || m.hub == nil || m.store == nil || len(nodeIDs) == 0 {
		return
	}
	for _, nid := range nodeIDs {
		if nid <= 0 {
			continue
		}
		m.pushSingleNode(ctx, nid)
	}
}

func (m *ipBlockManager) pushSingleNode(ctx context.Context, nid int64) {
	nl := m.lockForNode(nid)
	nl.Lock()
	defer nl.Unlock()

	allNodes, err := m.store.ListNodes(ctx)
	if err != nil {
		if m.log != nil {
			m.log.Warn("list nodes for ip_block push failed", "node_id", nid, "err", err)
		}
		return
	}
	var target *store.Node
	for i := range allNodes {
		if allNodes[i].ID == nid {
			target = &allNodes[i]
			break
		}
	}
	if target == nil || !target.Enabled {
		return
	}

	// FA-B-L16：仅在确认节点启用后再递增/持久化版本号，避免无意义写库。
	rev := m.nextRevision(ctx)

	settings := m.store.LoadIPBlockSettings(ctx)
	extEntries, _ := m.store.ListEnabledExtEntrySourceIPs(ctx)
	if m.sources != nil {
		idx, err := m.sources(ctx, allNodes)
		if err != nil {
			m.log.Error("load protected sources failed", "err", err)
			return
		}
		for ip := range idx {
			settings.Whitelist = append(settings.Whitelist, ip.String())
		}
	}
	allow := buildAllowList(settings, allNodes, extEntries...)
	now := m.now().Unix()

	active, err := m.store.ListActiveIPBlocksForNode(ctx, nid, now)
	if err != nil {
		if m.log != nil {
			m.log.Warn("list active ip_blocks for node failed", "node_id", nid, "err", err)
		}
		return
	}
	entries := make([]wire.IPBlockEntry, 0, len(active))
	for _, b := range active {
		entries = append(entries, wire.IPBlockEntry{
			ID:        b.ID,
			Prefix:    b.Prefix,
			ExpiresAt: b.ExpiresAt,
		})
	}
	apply := wire.IPBlockApply{
		Revision:  rev,
		Entries:   entries,
		Allow:     allow,
		AutoWatch: settings.AutoMode != store.IPBlockAutoModeOff,
	}
	if err := m.hub.Send(nid, wire.TypeIPBlockApply, apply); err != nil && !errors.Is(err, hub.ErrNodeOffline) && m.log != nil {
		m.log.Warn("send ip_block.apply failed", "node_id", nid, "rev", rev, "err", err)
	}
}

func buildAllowList(settings store.IPBlockSettings, nodes []store.Node, extEntries ...store.ExtEntrySourceIPs) []string {
	seen := make(map[string]struct{}, len(settings.Whitelist)+len(nodes)*2+len(extEntries)*2)
	out := make([]string, 0, len(settings.Whitelist)+len(nodes)*2+len(extEntries)*2)
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		_, norm, err := store.NormalizeIPBlockPrefix(raw)
		if err != nil {
			return
		}
		if _, ok := seen[norm]; ok {
			return
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	for _, w := range settings.Whitelist {
		add(w)
	}
	for _, n := range nodes {
		add(n.ReportedIPv4)
		add(n.ReportedIPv6)
		if a, err := netip.ParseAddr(strings.TrimSpace(n.Address)); err == nil && a.Zone() == "" {
			add(a.Unmap().String())
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(n.RelayAddress)); err == nil && a.Zone() == "" {
			add(a.Unmap().String())
		}
		for _, ip := range store.ParseEgressIPs(n.EgressIPs) {
			add(ip)
		}
	}
	for _, ee := range extEntries {
		if a, err := netip.ParseAddr(strings.TrimSpace(ee.Host)); err == nil && a.Zone() == "" {
			add(a.Unmap().String())
		}
		for _, ip := range ee.SourceIPs {
			add(ip)
		}
	}
	sort.Strings(out)
	return out
}

func (m *ipBlockManager) buildProtectedPrefixes(ctx context.Context, settings store.IPBlockSettings, nodes []store.Node) []protectedPrefix {
	list := []protectedPrefix{
		{prefix: loopbackV4Prefix, label: "回环地址 127.0.0.0/8"},
		{prefix: loopbackV6Prefix, label: "回环地址 ::1/128"},
	}
	for _, n := range nodes {
		if pfx, _, err := store.NormalizeIPBlockPrefix(n.ReportedIPv4); err == nil {
			list = append(list, protectedPrefix{prefix: pfx, label: fmt.Sprintf("服务器 %s 上报公网 IP (%s)", n.Name, n.ReportedIPv4)})
		}
		if pfx, _, err := store.NormalizeIPBlockPrefix(n.ReportedIPv6); err == nil {
			list = append(list, protectedPrefix{prefix: pfx, label: fmt.Sprintf("服务器 %s 上报公网 IP (%s)", n.Name, n.ReportedIPv6)})
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(n.Address)); err == nil && a.Zone() == "" {
			u := a.Unmap()
			list = append(list, protectedPrefix{prefix: netip.PrefixFrom(u, u.BitLen()), label: fmt.Sprintf("服务器 %s 地址 (%s)", n.Name, u.String())})
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(n.RelayAddress)); err == nil && a.Zone() == "" {
			u := a.Unmap()
			list = append(list, protectedPrefix{prefix: netip.PrefixFrom(u, u.BitLen()), label: fmt.Sprintf("服务器 %s 中转地址 (%s)", n.Name, u.String())})
		}
		for _, ip := range store.ParseEgressIPs(n.EgressIPs) {
			if pfx, _, err := store.NormalizeIPBlockPrefix(ip); err == nil {
				list = append(list, protectedPrefix{prefix: pfx, label: fmt.Sprintf("服务器 %s 出口 IP (%s)", n.Name, ip)})
			}
		}
	}
	if m.store != nil {
		if extEntries, err := m.store.ListEnabledExtEntrySourceIPs(ctx); err == nil {
			for _, ee := range extEntries {
				if a, err := netip.ParseAddr(strings.TrimSpace(ee.Host)); err == nil && a.Zone() == "" {
					u := a.Unmap()
					list = append(list, protectedPrefix{prefix: netip.PrefixFrom(u, u.BitLen()), label: fmt.Sprintf("外部入口 %s 地址 (%s)", ee.EntryName, u.String())})
				}
				for _, ip := range ee.SourceIPs {
					if pfx, _, err := store.NormalizeIPBlockPrefix(ip); err == nil {
						list = append(list, protectedPrefix{prefix: pfx, label: fmt.Sprintf("外部入口 %s 转发源 IP (%s)", ee.EntryName, ip)})
					}
				}
			}
		}
	}
	if m.sources != nil {
		idx, err := m.sources(ctx, nodes)
		if err != nil {
			m.log.Error("protected source lookup failed", "err", err)
			// Fail closed rather than installing a block that may lock out a relay.
			for _, ip := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
				list = append(list, protectedPrefix{prefix: netip.PrefixFrom(ip, 0), label: "服务器地址保护检查失败，请稍后重试"})
			}
		} else {
			list = append(list, idx.protected()...)
		}
	}
	for _, w := range settings.Whitelist {
		if pfx, norm, err := store.NormalizeIPBlockPrefix(w); err == nil {
			list = append(list, protectedPrefix{prefix: pfx, label: fmt.Sprintf("白名单 %s", norm)})
		}
	}
	if m.cfg != nil && strings.TrimSpace(m.cfg.PublicURL) != "" {
		if u, err := url.Parse(m.cfg.PublicURL); err == nil {
			if a, err := netip.ParseAddr(u.Hostname()); err == nil && a.Zone() == "" {
				ua := a.Unmap()
				list = append(list, protectedPrefix{prefix: netip.PrefixFrom(ua, ua.BitLen()), label: fmt.Sprintf("主控地址 (%s)", ua.String())})
			}
		}
	}
	if m.store != nil {
		if raw, err := m.store.GetSetting(ctx, "panel_url"); err == nil && strings.TrimSpace(raw) != "" {
			if u, err := url.Parse(strings.TrimSpace(raw)); err == nil {
				if a, err := netip.ParseAddr(u.Hostname()); err == nil && a.Zone() == "" {
					ua := a.Unmap()
					list = append(list, protectedPrefix{prefix: netip.PrefixFrom(ua, ua.BitLen()), label: fmt.Sprintf("主控面板地址 (%s)", ua.String())})
				}
			}
		}
	}
	return list
}

func findProtectedConflict(pfx netip.Prefix, protected []protectedPrefix) (string, bool) {
	for _, pp := range protected {
		if pfx.Overlaps(pp.prefix) {
			return pp.label, true
		}
	}
	return "", false
}

// isAutoBanSkippedAddr 判断地址是否属于私有/保留/非公网单播地址（自动封禁须跳过）。
func isAutoBanSkippedAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() {
		return true
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	if a.Is4() {
		if cgnatPrefix.Contains(a) || thisNetV4Prefix.Contains(a) {
			return true
		}
	}
	return false
}

// HandleReport 处理 Agent 上报的拦截命中增量与认证失败统计。
func (m *ipBlockManager) HandleReport(ctx context.Context, nodeID int64, nodeName string, rep wire.IPBlockReport) {
	if m == nil || m.store == nil {
		return
	}

	// 1. 批量累加拦截命中计数与丢包数（单事务）
	if len(rep.Hits) > 0 {
		deltas := make([]store.IPBlockHitDelta, 0, len(rep.Hits))
		for _, h := range rep.Hits {
			if h.EntryID <= 0 || (h.Count <= 0 && h.Packets <= 0) {
				continue
			}
			lastSeen := h.LastSeen
			if lastSeen <= 0 {
				lastSeen = rep.Time
			}
			if lastSeen <= 0 {
				lastSeen = m.now().Unix()
			}
			deltas = append(deltas, store.IPBlockHitDelta{
				EntryID:  h.EntryID,
				Count:    h.Count,
				Packets:  h.Packets,
				LastSeen: lastSeen,
			})
		}
		if len(deltas) > 0 {
			if err := m.store.AddIPBlockHitsBatch(ctx, deltas); err != nil && m.log != nil {
				m.log.Warn("add ip_block hits batch failed", "node_id", nodeID, "err", err)
			}
		}
	}

	// 2. 自动封禁 / 试运行判定
	if len(rep.Failures) == 0 {
		return
	}
	settings := m.store.LoadIPBlockSettings(ctx)
	if settings.AutoMode == store.IPBlockAutoModeOff {
		return
	}

	allNodes, err := m.store.ListNodes(ctx)
	if err != nil {
		if m.log != nil {
			m.log.Warn("list nodes for ip_block auto-ban failed", "node_id", nodeID, "err", err)
		}
		return
	}
	if nodeName == "" {
		for _, n := range allNodes {
			if n.ID == nodeID {
				nodeName = n.Name
				break
			}
		}
	}
	protected := m.buildProtectedPrefixes(ctx, settings, allNodes)

	now := m.now().Unix()
	windowSec := int64(settings.WindowMin) * 60
	cutoff := now - windowSec

	targetPrefixForAddr := func(addr netip.Addr) netip.Prefix {
		addr = addr.Unmap()
		if addr.Is4() {
			return netip.PrefixFrom(addr, 32)
		}
		bits := 64
		if settings.IPv6Prefix == 128 {
			bits = 128
		}
		return netip.PrefixFrom(addr, bits).Masked()
	}

	type autoBanCandidate struct {
		pfx       netip.Prefix
		prefix    string
		failCount int
		portCount int
		key       string
	}
	var candidates []autoBanCandidate

	// M5：在加 failMu 锁前一次性快照全部在线来源 IP 并归一化为目标前缀集合，避免循环内 N+1 SQL 与长时间持锁。
	var onlineTargets map[string]struct{}
	if m.hub != nil && len(rep.Failures) > 0 {
		addrs := m.hub.SnapshotOnlineSourceAddrs(ctx)
		if len(addrs) > 0 {
			onlineTargets = make(map[string]struct{}, len(addrs))
			for _, a := range addrs {
				onlineTargets[targetPrefixForAddr(a).String()] = struct{}{}
			}
		}
	}

	m.failMu.Lock()
	// 先扫描本批中 24 小时内有过成功认证的来源 IP，将其对应目标前缀（含 IPv6 /64）记入 recentOK
	for _, f := range rep.Failures {
		if f.LastOK <= 0 || now-f.LastOK >= ipBlockLastOKSkipSec {
			continue
		}
		if pfx, _, err := store.NormalizeIPBlockPrefix(f.IP); err == nil {
			tp := targetPrefixForAddr(pfx.Addr())
			k := tp.String()
			if _, exists := m.recentOK[k]; !exists && len(m.recentOK) >= ipBlockMaxFailKeys {
				m.evictOldestRecentOKLocked(now)
			}
			m.recentOK[k] = f.LastOK
		}
	}

	for _, f := range rep.Failures {
		if f.Count <= 0 {
			continue
		}
		pfx, _, err := store.NormalizeIPBlockPrefix(f.IP)
		if err != nil {
			continue
		}
		// 仅对单个来源 IP 上报做归一化聚合
		if (pfx.Addr().Is4() && pfx.Bits() != 32) || (pfx.Addr().Is6() && pfx.Bits() != 128) {
			continue
		}
		if isAutoBanSkippedAddr(pfx.Addr()) {
			continue
		}

		targetPfx := targetPrefixForAddr(pfx.Addr())
		norm := targetPfx.String()

		// 整个目标前缀（含 IPv6 /64）的保护检查：保护地址、24h 内 LastOK、全局在线 IP
		if _, isProt := findProtectedConflict(targetPfx, protected); isProt {
			continue
		}
		if lastOK, ok := m.recentOK[norm]; ok && now-lastOK < ipBlockLastOKSkipSec {
			continue
		}
		if _, isOnline := onlineTargets[norm]; isOnline {
			continue
		}

		key := norm
		if settings.AutoScope != store.IPBlockScopeAll {
			key = strconv.FormatInt(nodeID, 10) + "|" + norm
		}
		st := m.failWin[key]
		if st == nil {
			if len(m.failWin) >= ipBlockMaxFailKeys {
				m.evictOldestFailWinLocked(cutoff)
			}
			st = &failWindowState{}
			m.failWin[key] = st
		}

		ports := f.Ports
		if len(ports) > 32 {
			ports = ports[:32]
		}
		portsCopy := append([]int(nil), ports...)
		// 滑动窗口统一使用主控接收时间 now，避免 Agent 时钟慢于 window_min 导致样本立即过期
		st.samples = append(st.samples, failSample{
			ts:    now,
			count: f.Count,
			ports: portsCopy,
		})
		st.lastSeen = now

		// 裁剪滑动窗口并统计
		kept := st.samples[:0]
		totalFails := 0
		portSet := make(map[int]struct{})
		for _, smp := range st.samples {
			if smp.ts < cutoff {
				continue
			}
			kept = append(kept, smp)
			totalFails += smp.count
			for _, p := range smp.ports {
				if p > 0 {
					portSet[p] = struct{}{}
				}
			}
		}
		st.samples = kept

		if totalFails >= settings.FailThreshold || len(portSet) >= settings.ScanPorts {
			candidates = append(candidates, autoBanCandidate{
				pfx:       targetPfx,
				prefix:    norm,
				failCount: totalFails,
				portCount: len(portSet),
				key:       key,
			})
			delete(m.failWin, key)
		}
	}
	m.failMu.Unlock()

	if len(candidates) == 0 {
		return
	}

	expiresAt := now + int64(settings.BanMin)*60
	allScope := settings.AutoScope == store.IPBlockScopeAll
	var pushAll bool
	var pushNode bool

	for _, c := range candidates {
		reason := fmt.Sprintf("服务器 %s：%d 分钟内累计认证失败 %d 次，涉及 %d 个端口",
			nodeName, settings.WindowMin, c.failCount, c.portCount)

		// 1. 已知用户 IP 保护检查（针对整个前缀，含 IPv6 /64；observe 与 enforce 均不自动封，记为 known_user 候选）
		if settings.KnownIPDays > 0 {
			sinceUnix := now - int64(settings.KnownIPDays)*86400
			knownUsers, kerr := m.store.FindKnownUsersForPrefix(ctx, c.pfx, sinceUnix, 5)
			if kerr != nil {
				// 保守处理：查询失败时本次跳过、不封禁，避免误伤已知用户
				if m.log != nil {
					m.log.Warn("check known_client_ips failed, skipping auto-ban", "prefix", c.prefix, "err", kerr)
				}
				continue
			}
			if len(knownUsers) > 0 {
				if uerr := m.store.UpsertIPBlockCandidate(ctx, store.IPBlockCandidate{
					Prefix:    c.prefix,
					NodeID:    nodeID,
					NodeName:  nodeName,
					Verdict:   store.CandidateVerdictKnownUser,
					FailCount: c.failCount,
					PortCount: c.portCount,
					Users:     knownUsers,
					Reason:    reason,
					FirstSeen: now,
					LastSeen:  now,
				}); uerr != nil && m.log != nil {
					m.log.Warn("upsert known_user candidate failed", "prefix", c.prefix, "err", uerr)
				}
				continue
			}
		}

		// 2. 试运行模式（observe）：只写候选 would_block，不封禁、不发告警
		if settings.AutoMode == store.IPBlockAutoModeObserve {
			if uerr := m.store.UpsertIPBlockCandidate(ctx, store.IPBlockCandidate{
				Prefix:    c.prefix,
				NodeID:    nodeID,
				NodeName:  nodeName,
				Verdict:   store.CandidateVerdictWouldBlock,
				FailCount: c.failCount,
				PortCount: c.portCount,
				Reason:    reason,
				FirstSeen: now,
				LastSeen:  now,
			}); uerr != nil && m.log != nil {
				m.log.Warn("upsert would_block candidate failed", "prefix", c.prefix, "err", uerr)
			}
			continue
		}

		// 3. 正式启用模式（enforce）：写入 auto 屏蔽条目
		block := store.IPBlock{
			Prefix:    c.prefix,
			Remark:    "",
			Source:    store.IPBlockSourceAuto,
			Reason:    reason,
			AllNodes:  allScope,
			Enabled:   true,
			ExpiresAt: expiresAt,
			CreatedBy: "auto",
		}
		if !allScope {
			block.NodeIDs = []int64{nodeID}
		}
		saved, _, skipped, err := m.store.UpsertIPBlock(store.WithoutHistory(ctx), block, true)
		if err != nil {
			if m.log != nil {
				m.log.Warn("auto-ban upsert ip_block failed", "prefix", c.prefix, "node_id", nodeID, "err", err)
			}
			continue
		}
		if skipped {
			// 已有手动条目，不覆盖
			continue
		}
		if allScope {
			pushAll = true
		} else {
			pushNode = true
		}

		_ = m.store.CreateEvent(ctx, store.EventIPBlockAutoBan, 0, 0, nodeID, map[string]any{
			"block_id":   saved.ID,
			"prefix":     saved.Prefix,
			"node_id":    nodeID,
			"node_name":  nodeName,
			"fail_count": c.failCount,
			"port_count": c.portCount,
			"reason":     reason,
			"scope":      settings.AutoScope,
			"expires_at": expiresAt,
		})

		alerts.Emit(ctx, alerts.Event{
			Type:     alerts.EventIPBlockAutoBan,
			Severity: alerts.SeverityWarning,
			Subject: alerts.Subject{
				Kind: "node",
				ID:   strconv.FormatInt(nodeID, 10),
				Name: nodeName,
			},
			Message: reason,
			Fields: map[string]string{
				"来源 IP": saved.Prefix,
				"服务器":   nodeName,
				"失败次数":  strconv.Itoa(c.failCount),
				"端口数":   strconv.Itoa(c.portCount),
				"封禁时长":  fmt.Sprintf("%d 分钟", settings.BanMin),
			},
			DedupKey: fmt.Sprintf("ip_block_auto:%d:%s", nodeID, saved.Prefix),
		})
	}

	if pushAll {
		m.SchedulePushAll()
	} else if pushNode {
		m.SchedulePushNodes(nodeID)
	}
}

func (m *ipBlockManager) evictOldestRecentOKLocked(now int64) {
	for k, ts := range m.recentOK {
		if now-ts >= ipBlockLastOKSkipSec {
			delete(m.recentOK, k)
		}
	}
	if len(m.recentOK) < ipBlockMaxFailKeys {
		return
	}
	target := ipBlockMaxFailKeys / 2
	type kv struct {
		k  string
		ts int64
	}
	all := make([]kv, 0, len(m.recentOK))
	for k, ts := range m.recentOK {
		all = append(all, kv{k: k, ts: ts})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ts < all[j].ts })
	for i := 0; i < len(all) && len(m.recentOK) > target; i++ {
		delete(m.recentOK, all[i].k)
	}
}

func (m *ipBlockManager) evictOldestFailWinLocked(cutoff int64) {
	for k, v := range m.failWin {
		if v.lastSeen < cutoff {
			delete(m.failWin, k)
		}
	}
	if len(m.failWin) < ipBlockMaxFailKeys {
		return
	}
	target := ipBlockMaxFailKeys / 2
	type kv struct {
		k  string
		ts int64
	}
	all := make([]kv, 0, len(m.failWin))
	for k, v := range m.failWin {
		all = append(all, kv{k: k, ts: v.lastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ts < all[j].ts })
	for i := 0; i < len(all) && len(m.failWin) > target; i++ {
		delete(m.failWin, all[i].k)
	}
}
