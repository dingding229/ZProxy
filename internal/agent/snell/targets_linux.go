package snell

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

const (
	maxProcessTargets = 200
	maxNodeTargets    = 2000
)

type targetOwner struct {
	key                     procKey
	pid, port, internalPort int
	slot                    uint32
}

type targetIdentity struct {
	key   procKey
	pid   int
	inode uint64
	addr  netip.AddrPort
}

type targetKeys map[procKey]struct{}

type targetSnapshot struct {
	keys      targetKeys
	rows      []wire.ConnTarget
	truncated bool
	at        time.Time
}

type targetCache struct {
	mu        sync.Mutex
	completed *targetSnapshot // immutable once published, retained during refresh
	refresh   chan struct{}
	firstSeen map[targetIdentity]int64                                    // only accessed by the single scanner
	scanFn    func(context.Context, targetKeys) ([]wire.ConnTarget, bool) // test hook
}

// Leave most of the master's default 2s per-server aggregate RPC budget for
// visitor enumeration, transport and serialization. The scanner may outlive a caller.
const targetWaitLimit = 300 * time.Millisecond

func (m *Manager) LiveTargets(rows []wire.ConnInfo) ([]wire.ConnTarget, bool) {
	if len(rows) == 0 {
		return nil, false
	}
	keys := make(targetKeys)
	for _, r := range rows {
		keys[procKey{r.InboundTag, r.UserID}] = struct{}{}
	}
	ttl, timeout, maxStale := m.connCacheTTL, m.connScanTimeout, m.connCacheMaxStale
	if ttl <= 0 {
		ttl = defaultConnCacheTTL
	}
	if timeout <= 0 {
		timeout = defaultConnScanTimeout
	}
	if maxStale <= 0 {
		maxStale = defaultConnCacheMaxStale
	}
	cache := &m.targets
	cache.mu.Lock()
	last := cache.completed
	if last != nil && time.Since(last.at) < min(ttl, maxStale) && maps.Equal(last.keys, keys) {
		cache.mu.Unlock()
		return last.rows, last.truncated
	}
	done := cache.refresh
	if done == nil {
		done = make(chan struct{})
		cache.refresh = done
		go m.refreshTargets(keys, timeout)
	}
	cache.mu.Unlock()
	select {
	case <-done:
	case <-time.After(min(timeout, targetWaitLimit)):
	}
	cache.mu.Lock()
	last = cache.completed
	cache.mu.Unlock()
	if last == nil || time.Since(last.at) > maxStale {
		return nil, true
	}
	if maps.Equal(last.keys, keys) {
		return last.rows, last.truncated
	}
	// A refresh can span a change of active users. Only return targets for
	// currently requested processes; never mutate the shared snapshot.
	var filtered []wire.ConnTarget
	for _, row := range last.rows {
		if _, ok := keys[procKey{row.InboundTag, row.UserID}]; ok {
			filtered = append(filtered, row)
		}
	}
	if len(filtered) == 0 {
		// An observed process with zero targets is different from a process
		// that was never part of this snapshot.
		for key := range keys {
			if _, ok := last.keys[key]; ok {
				return nil, last.truncated
			}
		}
		return nil, true
	}
	return filtered, last.truncated
}

func (m *Manager) refreshTargets(keys targetKeys, timeout time.Duration) {
	cache := &m.targets
	defer safego.Recover(m.log, "snell.live_targets")
	var result *targetSnapshot
	defer func() {
		cache.mu.Lock()
		if result != nil {
			cache.completed = result
		}
		close(cache.refresh)
		cache.refresh = nil
		cache.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	scan := cache.scanFn
	if scan == nil {
		scan = m.scanTargets
	}
	rows, truncated := scan(ctx, keys)
	result = &targetSnapshot{keys: keys, rows: rows, truncated: truncated, at: time.Now()}
}

func (m *Manager) scanTargets(ctx context.Context, keys targetKeys) ([]wire.ConnTarget, bool) {
	m.mu.Lock()
	procs := map[procKey]*userProc{}
	for key := range keys {
		if p := m.procs[key]; p != nil {
			procs[key] = p
		}
	}
	m.mu.Unlock()
	owners := map[uint64]targetOwner{}
	slots := map[uint32]procKey{}
	var scanErr error
	for key, p := range procs {
		if ctx.Err() != nil {
			break
		}
		p.mu.Lock()
		spec, pid := p.spec, p.pid
		p.mu.Unlock()
		if pid <= 0 {
			continue
		}
		owner := targetOwner{key: key, pid: pid, port: spec.port, internalPort: spec.internalPort}
		if spec.auditEnabled {
			owner.slot = spec.auditSlot.Slot
		}
		ids, err := socketInodes(ctx, pid)
		if err != nil {
			scanErr = err
		}
		// Adopted processes can exit between supervisor checks. Do not attribute
		// descriptors of a recycled PID or of a replacement process.
		if p.PID() != pid || !verifyProcess(pid, spec.binPath, spec.configPath) {
			continue
		}
		if owner.slot != 0 {
			slots[owner.slot] = key
		}
		for _, inode := range ids {
			if prev, ok := owners[inode]; ok && prev != owner {
				owners[inode] = targetOwner{}
				continue
			}
			owners[inode] = owner
		}
	}
	var entries []diagSocketEntry
	if len(owners) > 0 {
		var err error
		entries, err = dumpFilteredSockets(ctx, nil, owners)
		if err != nil {
			m.log.Debug("Snell target sock_diag fallback", "err", err)
			for _, v6 := range []bool{false, true} {
				if ctx.Err() != nil {
					break
				}
				path := "/proc/net/tcp"
				if v6 {
					path += "6"
				}
				f, e := os.Open(path)
				if e != nil {
					if !v6 || !os.IsNotExist(e) {
						scanErr = e
					}
					continue
				}
				extra, e := readTargetProcNet(ctx, f, v6, owners)
				_ = f.Close()
				if e != nil {
					scanErr = e
				}
				entries = append(entries, extra...)
			}
		}
	}
	if ctx.Err() != nil {
		scanErr = ctx.Err()
	}
	if scanErr != nil {
		m.log.Warn("Snell target snapshot incomplete", "err", scanErr)
	}
	var dns *DNSCache
	if m.audit != nil {
		dns = m.audit.dnsCache
	}
	out, truncated := m.targets.collect(owners, entries, dns, m.now().Unix())
	if len(slots) > 0 && m.audit != nil && ctx.Err() == nil {
		var cut bool
		out, cut = m.audit.appendActiveUDP(ctx, slots, out)
		truncated = truncated || cut
	}
	return out, truncated || scanErr != nil
}

func socketInodes(ctx context.Context, pid int) ([]uint64, error) {
	path := "/proc/" + strconv.Itoa(pid) + "/fd"
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var ids []uint64
	var firstErr error
	for {
		names, err := dir.Readdirnames(128)
		for _, name := range names {
			if ctx.Err() != nil {
				return ids, ctx.Err()
			}
			link, e := os.Readlink(path + "/" + name)
			if e != nil {
				if !os.IsNotExist(e) && firstErr == nil {
					firstErr = e
				}
				continue
			}
			if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			if id, e := strconv.ParseUint(link[8:len(link)-1], 10, 64); e == nil && id != 0 {
				ids = append(ids, id)
			}
		}
		if errors.Is(err, io.EOF) {
			return ids, firstErr
		}
		if err != nil {
			return ids, err
		}
	}
}

func readTargetProcNet(ctx context.Context, r io.Reader, v6 bool, owners map[uint64]targetOwner) ([]diagSocketEntry, error) {
	var out []diagSocketEntry
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != "01" {
			continue
		}
		id, err := strconv.ParseUint(f[9], 10, 64)
		if err != nil || owners[id].pid == 0 {
			continue
		}
		_, port, ok := parseProcAddrPort(f[1], v6)
		ip, remote, valid := parseProcAddrPort(f[2], v6)
		if ok && valid {
			out = append(out, diagSocketEntry{inode: id, raw: rawSocket{network: "tcp", localPort: port, remoteIP: ip, remotePort: remote}})
		}
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("read TCP targets: %w", err)
	}
	return out, nil
}

func (c *targetCache) collect(owners map[uint64]targetOwner, entries []diagSocketEntry, dns *DNSCache, now int64) ([]wire.ConnTarget, bool) {
	next := map[targetIdentity]int64{}
	counts := map[procKey]int{}
	var rows []wire.ConnTarget
	truncated := false
	for _, e := range entries {
		o := owners[e.inode]
		r := e.raw
		ip := r.remoteIP.Unmap()
		// IsLoopback includes the audit DNS subnet and IPv4-mapped loopback.
		if o.pid == 0 || r.network != "tcp" || r.localPort == o.port || r.localPort == o.internalPort || r.remotePort <= 0 || r.remotePort == 53 || !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		addr := netip.AddrPortFrom(ip, uint16(r.remotePort))
		id := targetIdentity{o.key, o.pid, e.inode, addr}
		if _, seen := next[id]; seen {
			continue
		}
		if len(rows) >= maxNodeTargets {
			truncated = true
			break
		}
		if counts[o.key] >= maxProcessTargets {
			truncated = true
			continue
		}
		start, ok := c.firstSeen[id]
		if !ok {
			start = now
		}
		next[id] = start
		counts[o.key]++
		// rawSocket uses the incoming direction. This is an active open, so
		// bytes_acked is upload and includes the SYN sequence number.
		sent := r.down
		if sent > 0 {
			sent--
		}
		row := wire.ConnTarget{InboundTag: o.key.tag, UserID: o.key.userID, Network: "tcp", Destination: addr.String(), Start: start, Up: sent, Down: r.up}
		if dns != nil && o.slot != 0 {
			row.Domain = dns.Lookup(o.slot, ip.String())
		}
		rows = append(rows, row)
	}
	c.firstSeen = next
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Start != rows[j].Start {
			return rows[i].Start > rows[j].Start
		}
		return rows[i].Destination < rows[j].Destination
	})
	return rows, truncated
}

// Only the audit monitor sees UDP destinations for unconnected sockets. Its
// active set contains marked NEWs until DESTROY. If events were lost, omit UDP
// rather than showing possibly expired entries. Never wait for an audit reload.
func (a *AuditController) appendActiveUDP(ctx context.Context, slots map[uint32]procKey, rows []wire.ConnTarget) ([]wire.ConnTarget, bool) {
	if !a.mu.TryLock() {
		return rows, true
	}
	mon := a.ctMon
	for slot, key := range slots {
		b, ok := a.bindings[slot]
		if !ok || b.Tag != key.tag || b.UserID != key.userID {
			delete(slots, slot)
		}
	}
	a.mu.Unlock()
	if mon == nil || len(slots) == 0 {
		return rows, false
	}
	if mon.enobufs.Load() != 0 {
		return rows, true
	}
	counts := make(map[procKey]int)
	for _, row := range rows {
		counts[procKey{row.InboundTag, row.UserID}]++
	}
	ft := mon.tracker
	if !ft.mu.TryLock() {
		return rows, true
	}
	var active []trackedFlow
	cut := false
	// Only copy identifiers and destination data under the flow lock. The
	// monitor does not have reliable byte totals until DESTROY.
	for el := ft.order.Back(); el != nil; el = el.Prev() {
		if ctx.Err() != nil {
			cut = true
			break
		}
		f := el.Value.(*trackedFlow)
		key, ok := slots[f.slot]
		if !ok || f.proto != 17 || f.destPort == 0 || f.destPort == 53 {
			continue
		}
		if len(rows)+len(active) >= maxNodeTargets {
			cut = true
			break
		}
		if counts[key] >= maxProcessTargets {
			cut = true
			continue
		}
		counts[key]++
		active = append(active, *f)
	}
	ft.mu.Unlock()
	if mon.enobufs.Load() != 0 {
		return rows, true
	}
	for _, f := range active {
		key := slots[f.slot]
		ip, err := netip.ParseAddr(f.destIP)
		if err != nil || ip.IsUnspecified() || ip.Unmap().IsLoopback() {
			continue
		}
		rows = append(rows, wire.ConnTarget{InboundTag: key.tag, UserID: key.userID, Network: "udp", Destination: netip.AddrPortFrom(ip, f.destPort).String(), Domain: a.dnsCache.Lookup(f.slot, f.destIP), Start: f.startTime.Unix()})
	}
	return rows, cut
}
