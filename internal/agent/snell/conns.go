package snell

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/wire"
)

const (
	defaultConnCacheTTL       = 5 * time.Second
	defaultConnCacheMaxStale  = 30 * time.Second
	defaultConnScanTimeout    = 1500 * time.Millisecond
	defaultSourceWindow       = 60 * time.Second
	defaultSourceMaxRetention = 5 * time.Minute
)

type sourceIPRecord struct {
	ip       string
	lastSeen time.Time
}

type snellSourceSnapshot struct {
	sampledAt time.Time
	byKey     map[procKey][]sourceIPRecord
}

func normalizeSnellSourceIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return ""
}

func (m *Manager) updateSourceSnapshot(conns []wire.ConnInfo, now time.Time) {
	win := m.sourceWindow
	if win <= 0 {
		win = defaultSourceWindow
	}
	retention := m.sourceMaxRetention
	if retention < win {
		retention = win
	}
	pruneBefore := now.Add(-retention)

	m.sourceMu.Lock()
	if m.recentSources == nil {
		m.recentSources = make(map[procKey]map[string]time.Time)
	}
	for k, ips := range m.recentSources {
		for ip, ts := range ips {
			if ts.Before(pruneBefore) {
				delete(ips, ip)
			}
		}
		if len(ips) == 0 {
			delete(m.recentSources, k)
		}
	}
	for _, c := range conns {
		if c.InboundTag == "" || c.UserID <= 0 {
			continue
		}
		ip := normalizeSnellSourceIP(c.Source)
		if ip == "" {
			continue
		}
		k := procKey{tag: c.InboundTag, userID: c.UserID}
		ips := m.recentSources[k]
		if ips == nil {
			ips = make(map[string]time.Time, 2)
			m.recentSources[k] = ips
		}
		ips[ip] = now
	}
	byKey := make(map[procKey][]sourceIPRecord, len(m.recentSources))
	for k, ips := range m.recentSources {
		if len(ips) == 0 {
			continue
		}
		list := make([]sourceIPRecord, 0, len(ips))
		for ip, ts := range ips {
			list = append(list, sourceIPRecord{ip: ip, lastSeen: ts})
		}
		byKey[k] = list
	}
	m.sourceMu.Unlock()

	m.sourceSnap.Store(&snellSourceSnapshot{
		sampledAt: now,
		byKey:     byKey,
	})
}

// LookupUniqueSourceIP 从入站事件和只读采样快照中查询 (tag, userID) 的唯一客户端 IP（不带端口）。
// 无阻塞、无系统调用；仅当快照有效且最近窗口/连接存续期内只出现过单一客户端 IP 时返回该 IP，否则返回空串（不猜测）。
func (m *Manager) LookupUniqueSourceIP(tag string, userID int64, flowStart time.Time) string {
	if m == nil || tag == "" || userID <= 0 {
		return ""
	}
	now := m.now()
	win := m.sourceWindow
	if win <= 0 {
		win = defaultSourceWindow
	}
	cutoff := now.Add(-win)
	if !flowStart.IsZero() && flowStart.Before(cutoff) {
		cutoff = flowStart
	}
	key := procKey{tag: tag, userID: userID}
	var unique string
	if m.audit != nil {
		if seen := m.audit.sources.lookup(key); seen != nil && !seen.latest.lastSeen.Before(cutoff) {
			if !seen.previous.lastSeen.Before(cutoff) {
				return ""
			}
			unique = seen.latest.ip
		}
	}
	snap := m.sourceSnap.Load()
	if snap == nil || snap.sampledAt.IsZero() {
		return unique
	}
	maxStale := m.connCacheMaxStale
	if maxStale <= 0 {
		maxStale = defaultConnCacheMaxStale
	}
	// 过期快照不能单独提供来源，但窗口内的不同 IP 仍可否决事件归属。
	if unique == "" && now.Sub(snap.sampledAt) > maxStale {
		return ""
	}
	recs := snap.byKey[key]
	for _, r := range recs {
		if r.lastSeen.Before(cutoff) {
			continue
		}
		if unique == "" {
			unique = r.ip
		} else if unique != r.ip {
			return ""
		}
	}
	return unique
}

type snellConnKey struct {
	network    string // "tcp" | "udp"
	localPort  int
	remoteIP   netip.Addr // unmapped
	remotePort int
}

// IsSnellConnID 判断连接 ID 是否由 Snell 连接枚举生成。
func IsSnellConnID(id string) bool {
	return strings.HasPrefix(id, "snell-")
}

func formatSnellConnID(network string, localPort int, remoteIP netip.Addr, remotePort int) string {
	return fmt.Sprintf("snell-%s-%d-%s-%d", network, localPort, remoteIP.Unmap().String(), remotePort)
}

func parseSnellConnID(id string) (snellConnKey, bool) {
	rest, ok := strings.CutPrefix(id, "snell-")
	if !ok {
		return snellConnKey{}, false
	}
	network, rest, ok := strings.Cut(rest, "-")
	if !ok || (network != "tcp" && network != "udp") {
		return snellConnKey{}, false
	}
	localPortStr, rest, ok := strings.Cut(rest, "-")
	if !ok {
		return snellConnKey{}, false
	}
	localPort, err := strconv.Atoi(localPortStr)
	if err != nil || localPort < 1 || localPort > 65535 {
		return snellConnKey{}, false
	}
	lastDash := strings.LastIndexByte(rest, '-')
	if lastDash <= 0 || lastDash >= len(rest)-1 {
		return snellConnKey{}, false
	}
	ipStr := rest[:lastDash]
	remPortStr := rest[lastDash+1:]
	remoteIP, err := netip.ParseAddr(ipStr)
	if err != nil {
		return snellConnKey{}, false
	}
	remotePort, err := strconv.Atoi(remPortStr)
	if err != nil || remotePort < 1 || remotePort > 65535 {
		return snellConnKey{}, false
	}
	return snellConnKey{
		network:    network,
		localPort:  localPort,
		remoteIP:   remoteIP.Unmap(),
		remotePort: remotePort,
	}, true
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func (m *Manager) enumSocketsWithErr(ports map[int]struct{}) ([]rawSocket, error) {
	if m.enumErrFn != nil {
		return m.enumErrFn(ports)
	}
	if m.enumFn != nil {
		return m.enumFn(ports), nil
	}
	return enumerateSnellSocketsWithErr(ports, m.log)
}

func (m *Manager) destroyTCP(key snellConnKey) error {
	if m.destroyFn != nil {
		return m.destroyFn(key)
	}
	return destroyTCPSocket(key)
}

func (m *Manager) invalidateConnCache() {
	m.connCacheMu.Lock()
	m.cachedAt = time.Time{}
	m.cachedConns = nil
	m.connCacheMu.Unlock()
}

func cloneConnSlice(src []wire.ConnInfo) []wire.ConnInfo {
	if len(src) == 0 {
		return nil
	}
	dst := make([]wire.ConnInfo, len(src))
	copy(dst, src)
	return dst
}

func filterConnsByUser(all []wire.ConnInfo, userID int64) []wire.ConnInfo {
	if userID <= 0 || len(all) == 0 {
		return cloneConnSlice(all)
	}
	out := make([]wire.ConnInfo, 0, len(all))
	for _, c := range all {
		if c.UserID == userID {
			out = append(out, c)
		}
	}
	return out
}

func (m *Manager) scanAllConnections() ([]wire.ConnInfo, error) {
	stlsOut := m.listShadowTLSConnections(0)
	m.mu.Lock()
	if m.closed || len(m.portOwners) == 0 {
		m.mu.Unlock()
		m.connMu.Lock()
		clear(m.firstSeen)
		m.connMu.Unlock()
		sort.Slice(stlsOut, func(i, j int) bool {
			if stlsOut[i].Start != stlsOut[j].Start {
				return stlsOut[i].Start < stlsOut[j].Start
			}
			return stlsOut[i].ID < stlsOut[j].ID
		})
		return stlsOut, nil
	}
	owners := make(map[int]portOwner, len(m.portOwners))
	ports := make(map[int]struct{}, len(m.portOwners))
	for p, o := range m.portOwners {
		owners[p] = o
		ports[p] = struct{}{}
	}
	m.mu.Unlock()

	raws, err := m.enumSocketsWithErr(ports)
	if err != nil {
		return nil, err
	}
	nowUnix := m.now().Unix()

	// 在应用 userID 过滤之前，基于全量活跃连接更新并清理首见时间缓存。
	liveIDs := make(map[string]struct{}, len(raws))
	type resolvedItem struct {
		id    string
		owner portOwner
		raw   rawSocket
	}
	resolved := make([]resolvedItem, 0, len(raws))
	for _, r := range raws {
		owner, ok := owners[r.localPort]
		if !ok {
			continue
		}
		id := formatSnellConnID(r.network, r.localPort, r.remoteIP, r.remotePort)
		if _, dup := liveIDs[id]; dup {
			continue
		}
		liveIDs[id] = struct{}{}
		resolved = append(resolved, resolvedItem{id: id, owner: owner, raw: r})
	}

	m.connMu.Lock()
	for id := range m.firstSeen {
		if _, alive := liveIDs[id]; !alive {
			delete(m.firstSeen, id)
		}
	}
	out := make([]wire.ConnInfo, 0, len(resolved)+len(stlsOut))
	for _, item := range resolved {
		start, seen := m.firstSeen[item.id]
		if !seen {
			start = nowUnix
			m.firstSeen[item.id] = start
		}
		out = append(out, wire.ConnInfo{
			ID:          item.id,
			UserID:      item.owner.userID,
			InboundTag:  item.owner.tag,
			Network:     item.raw.network,
			Source:      net.JoinHostPort(item.raw.remoteIP.Unmap().String(), strconv.Itoa(item.raw.remotePort)),
			Destination: "",
			Start:       start,
			Up:          item.raw.up,
			Down:        item.raw.down,
		})
	}
	m.connMu.Unlock()

	out = append(out, stlsOut...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *Manager) staleOrSTLSFallbackLocked(now time.Time) []wire.ConnInfo {
	maxStale := m.connCacheMaxStale
	if maxStale <= 0 {
		maxStale = defaultConnCacheMaxStale
	}
	if !m.cachedAt.IsZero() && now.Sub(m.cachedAt) <= maxStale {
		return cloneConnSlice(m.cachedConns)
	}
	m.cachedAt = time.Time{}
	m.cachedConns = nil
	return nil
}

// ListConnectionsCached 返回所有活跃 Snell 连接的短时缓存快照（供心跳、在线用户与在线 IP 上报共享）。
// 缓存命中时零系统调用；过期刷新使用 singleflight + 超时保护，失败或超时在 maxStale 窗口内沿用上次快照，不阻塞心跳/上报。
func (m *Manager) ListConnectionsCached(maxAge time.Duration) []wire.ConnInfo {
	if maxAge <= 0 {
		maxAge = m.connCacheTTL
		if maxAge <= 0 {
			maxAge = defaultConnCacheTTL
		}
	}
	scanTimeout := m.connScanTimeout
	if scanTimeout <= 0 {
		scanTimeout = defaultConnScanTimeout
	}

	now := m.now()
	m.connCacheMu.Lock()
	if !m.cachedAt.IsZero() && now.Sub(m.cachedAt) < maxAge {
		res := cloneConnSlice(m.cachedConns)
		m.connCacheMu.Unlock()
		return res
	}
	if m.cacheRefreshing {
		done := m.cacheRefreshDone
		m.connCacheMu.Unlock()
		timer := time.NewTimer(scanTimeout)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
			m.log.Warn("snell connection cache wait timed out, using fallback")
		}
		m.connCacheMu.Lock()
		res := m.staleOrSTLSFallbackLocked(m.now())
		m.connCacheMu.Unlock()
		if res != nil {
			return res
		}
		return m.listShadowTLSConnections(0)
	}

	m.cacheRefreshing = true
	done := make(chan struct{})
	m.cacheRefreshDone = done
	m.connCacheMu.Unlock()

	type scanResult struct {
		conns []wire.ConnInfo
		err   error
	}
	ch := make(chan scanResult, 1)
	go func() {
		conns, err := m.scanAllConnections()
		finishedAt := m.now()
		if err == nil {
			m.updateSourceSnapshot(conns, finishedAt)
		}
		m.connCacheMu.Lock()
		if err == nil {
			m.cachedConns = conns
			m.cachedAt = finishedAt
		}
		m.cacheRefreshing = false
		close(done)
		m.connCacheMu.Unlock()
		ch <- scanResult{conns: conns, err: err}
	}()

	timer := time.NewTimer(scanTimeout)
	select {
	case res := <-ch:
		timer.Stop()
		if res.err == nil {
			return cloneConnSlice(res.conns)
		}
		m.log.Warn("snell socket scan failed, falling back to cached connections", "err", res.err)
	case <-timer.C:
		m.log.Warn("snell socket scan timed out, falling back to cached connections", "timeout", scanTimeout)
	}

	m.connCacheMu.Lock()
	fallback := m.staleOrSTLSFallbackLocked(m.now())
	m.connCacheMu.Unlock()
	if fallback != nil {
		return fallback
	}
	return m.listShadowTLSConnections(0)
}

// ListConnections 枚举当前所有活跃的 Snell 客户端连接（可按 userID 过滤）。
// 执行实时扫描并同步刷新短时缓存与首见时间表；扫描失败时在允许窗口内回退到最近快照。
func (m *Manager) ListConnections(userID int64) []wire.ConnInfo {
	all, err := m.scanAllConnections()
	now := m.now()
	if err != nil {
		m.log.Warn("snell socket scan failed in ListConnections, falling back to cached snapshot", "err", err)
		m.connCacheMu.Lock()
		fallback := m.staleOrSTLSFallbackLocked(now)
		m.connCacheMu.Unlock()
		if fallback != nil {
			return filterConnsByUser(fallback, userID)
		}
		return m.listShadowTLSConnections(userID)
	}
	m.connCacheMu.Lock()
	m.cachedConns = all
	m.cachedAt = now
	m.connCacheMu.Unlock()
	m.updateSourceSnapshot(all, now)
	return filterConnsByUser(all, userID)
}

// KillConnections 断开指定的 Snell 连接 ID（忽略非 Snell ID）。
// TCP 优先尝试内核 SOCK_DESTROY；内核不支持或失败时退回重启对应用户的 snell-server 进程并记录原因。
func (m *Manager) KillConnections(ids []string) {
	if len(ids) == 0 {
		return
	}
	m.invalidateConnCache()
	m.killShadowTLSConnections(ids)
	m.mu.Lock()
	if m.closed || len(m.portOwners) == 0 {
		m.mu.Unlock()
		return
	}
	owners := make(map[int]portOwner, len(m.portOwners))
	for p, o := range m.portOwners {
		owners[p] = o
	}
	m.mu.Unlock()

	restartSet := make(map[procKey]struct{})
	for _, id := range ids {
		key, ok := parseSnellConnID(id)
		if !ok {
			continue
		}
		owner, ok := owners[key.localPort]
		if !ok {
			continue
		}
		pk := procKey{tag: owner.tag, userID: owner.userID}
		if key.network == "tcp" {
			err := m.destroyTCP(key)
			if err == nil || errors.Is(err, errSocketNotFound) {
				if err == nil {
					m.log.Info("snell tcp connection destroyed via SOCK_DESTROY",
						"conn_id", id,
						"inbound", owner.tag,
						"user_id", owner.userID,
						"port", key.localPort,
					)
				}
				m.connMu.Lock()
				delete(m.firstSeen, id)
				m.connMu.Unlock()
				continue
			}
			m.log.Warn("snell SOCK_DESTROY unavailable or failed, falling back to restarting snell-server",
				"conn_id", id,
				"inbound", owner.tag,
				"user_id", owner.userID,
				"port", key.localPort,
				"err", err,
			)
			restartSet[pk] = struct{}{}
		} else {
			m.log.Info("snell udp connection kill falling back to restarting snell-server",
				"conn_id", id,
				"inbound", owner.tag,
				"user_id", owner.userID,
				"port", key.localPort,
			)
			restartSet[pk] = struct{}{}
		}
	}

	if len(restartSet) > 0 {
		keys := make([]procKey, 0, len(restartSet))
		for k := range restartSet {
			keys = append(keys, k)
		}
		m.restartProcs(keys)
	}
}

// KillUser 重启指定用户的全部 snell-server 子进程，以断开该用户的所有 Snell 连接并立即恢复监听。
func (m *Manager) KillUser(userID int64) {
	if userID <= 0 {
		return
	}
	m.killShadowTLSUser(userID)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	var keys []procKey
	for k := range m.procs {
		if k.userID == userID {
			keys = append(keys, k)
		}
	}
	m.mu.Unlock()

	if len(keys) == 0 {
		return
	}
	m.log.Info("restarting snell-server processes for user conn.kill", "user_id", userID, "count", len(keys))
	m.restartProcs(keys)
}

func (m *Manager) restartProcs(keys []procKey) {
	if len(keys) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, k := range keys {
		wg.Add(1)
		go func(key procKey) {
			defer wg.Done()
			m.restartOneProc(key)
		}(k)
	}
	wg.Wait()
}

func (m *Manager) restartOneProc(key procKey) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	cur, ok := m.procs[key]
	if !ok {
		m.mu.Unlock()
		return
	}
	spec := cur.getSpec()
	m.mu.Unlock()

	// 先停止旧进程释放端口，再在锁外按审计/非审计权限重写配置，随后立即拉起新进程（零退避）。
	cur.stop()
	if err := writeConfigFileForSpec(spec); err != nil {
		m.log.Warn("rewrite snell config before restart failed",
			"inbound", key.tag, "user_id", key.userID, "port", spec.port, "err", err)
	}

	m.mu.Lock()
	if m.closed || m.procs[key] != cur {
		m.mu.Unlock()
		return
	}
	newProc := m.startProc(m.runCtx, spec)
	m.procs[key] = newProc
	m.mu.Unlock()
}

// KillByIP 断开所有来源 IP 命中 match 的 Snell 连接（含 ShadowTLS 外层与直连 snell-server）。
func (m *Manager) KillByIP(match func(netip.Addr) bool) {
	if m == nil || match == nil {
		return
	}
	// 1. 先断开 ShadowTLS 外层连接
	m.mu.Lock()
	stlsList := make([]*snellSTLSServer, 0, len(m.stlsServers))
	for _, s := range m.stlsServers {
		if s != nil && s.srv != nil {
			stlsList = append(stlsList, s)
		}
	}
	m.mu.Unlock()
	for _, s := range stlsList {
		s.srv.KillByIP(match)
	}

	// 2. 断开直连 snell-server 的匹配连接（复用现有 SOCK_DESTROY / KillConnections 机制）
	var ids []string
	for _, c := range m.ListConnections(0) {
		host := c.Source
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && match(addr.Unmap()) {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) > 0 {
		m.KillConnections(ids)
	}
}
