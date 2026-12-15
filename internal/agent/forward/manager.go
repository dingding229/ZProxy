package forward

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/agent/ondemand"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

const maxConnEventsPerReport = 1000

type ruleRunner struct {
	id      int64
	tag     string
	listen  string
	port    int
	network string

	dns       *DNSCache
	tracker   *tracker.Tracker
	ipBlocker *ipblock.Blocker
	balancer  *Balancer
	health    *HealthChecker
	log       *slog.Logger

	onConnEvent func(wire.ConnEvent)

	connLog     atomic.Bool
	udpIdleSec  atomic.Int64
	sendThrough atomic.Pointer[netip.Addr]

	up   atomic.Uint64
	down atomic.Uint64

	activeTCP  atomic.Int64
	droppedTCP atomic.Uint64
	droppedUDP atomic.Uint64

	maxTCPConns     int
	maxUDPSessions  int
	udpIdleOverride time.Duration
	udpReapInterval time.Duration

	tcpLn   *net.TCPListener
	udpConn *net.UDPConn

	udpMu       sync.Mutex
	udpSessions map[netip.AddrPort]*udpSession
	udpDialing  map[netip.AddrPort]struct{}
	udpClosed   bool
	udpReaper   ondemand.Loop

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (r *ruleRunner) setSendThrough(raw string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		r.sendThrough.Store(nil)
		return
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		r.sendThrough.Store(nil)
		return
	}
	u := addr.Unmap()
	if u.IsUnspecified() || u.IsMulticast() {
		r.sendThrough.Store(nil)
		return
	}
	r.sendThrough.Store(&u)
}

func (r *ruleRunner) getSendThrough() (netip.Addr, bool) {
	p := r.sendThrough.Load()
	if p == nil || !p.IsValid() {
		return netip.Addr{}, false
	}
	return *p, true
}

func (r *ruleRunner) UpdateInPlace(ctx context.Context, spec wire.ForwardSpec) {
	r.setSendThrough(spec.SendThrough)
	r.balancer.Update(spec.Balance, spec.Targets)
	r.connLog.Store(spec.ConnLog)
	r.udpIdleSec.Store(int64(spec.UDPIdleSec))
	r.health.Configure(ctx, spec.HealthCheck, spec.Targets)
}

func (r *ruleRunner) Stop() {
	r.health.Stop()
	if r.cancel != nil {
		r.cancel()
	}
	if r.tcpLn != nil {
		_ = r.tcpLn.Close()
	}
	if r.udpConn != nil {
		_ = r.udpConn.Close()
	}
	r.closeAllUDPSessions()
	r.udpReaper.Stop()
	if r.tracker != nil {
		r.tracker.KillUsersNotIn(r.tag, nil)
	}
	r.wg.Wait()
}

// StopAccepting 在平滑升级切换时停止接受新连接，但保留已建立的 TCP 连接继续传输直至排空。
func (r *ruleRunner) StopAccepting() {
	r.health.Stop()
	if r.tcpLn != nil {
		_ = r.tcpLn.Close()
	}
	if r.udpConn != nil {
		_ = r.udpConn.Close()
	}
	r.closeAllUDPSessions()
	r.udpReaper.Stop()
}

func (r *ruleRunner) swapTraffic() (uint64, uint64) {
	return r.up.Swap(0), r.down.Swap(0)
}

// Manager 管理 Agent 上的全部端口转发规则生命周期、健康检查、流量计数与连接事件缓冲。
type Manager struct {
	tracker   *tracker.Tracker
	log       *slog.Logger
	dns       *DNSCache
	fdStore   *upgrade.FDStore
	ipBlocker atomic.Pointer[ipblock.Blocker]

	mu      sync.Mutex
	rules   map[string]*ruleRunner
	retired map[int64]*wire.ForwardTraffic

	evMu          sync.Mutex
	connEvents    []wire.ConnEvent
	droppedEvents uint64
}

func NewManager(tr *tracker.Tracker, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		tracker: tr,
		log:     log,
		dns:     NewDNSCache(),
		rules:   make(map[string]*ruleRunner),
		retired: make(map[int64]*wire.ForwardTraffic),
	}
}

// SetFDStore 注入从旧进程继承的监听 FD 仓库（用于平滑升级接管端口）。
func (m *Manager) SetFDStore(s *upgrade.FDStore) {
	m.mu.Lock()
	m.fdStore = s
	m.mu.Unlock()
}

// ExportListeners 导出当前所有运行中转发规则的 TCP/UDP 监听 socket 副本，供平滑升级传递给新进程。
func (m *Manager) ExportListeners() ([]upgrade.ExportedFD, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []upgrade.ExportedFD
	for _, r := range m.rules {
		if r.tcpLn != nil {
			f, err := r.tcpLn.File()
			if err != nil {
				m.log.Warn("dup tcp listener failed", "tag", r.tag, "err", err)
			} else {
				out = append(out, upgrade.ExportedFD{
					Entry: upgrade.FDEntry{
						Tag:     r.tag,
						Network: "tcp",
						Listen:  r.listen,
						Port:    r.port,
					},
					File: f,
				})
			}
		}
		if r.udpConn != nil {
			f, err := r.udpConn.File()
			if err != nil {
				m.log.Warn("dup udp listener failed", "tag", r.tag, "err", err)
			} else {
				out = append(out, upgrade.ExportedFD{
					Entry: upgrade.FDEntry{
						Tag:     r.tag,
						Network: "udp",
						Listen:  r.listen,
						Port:    r.port,
					},
					File: f,
				})
			}
		}
	}
	return out, nil
}

// StopAccepting 停止所有转发规则接受新连接，保留现有 TCP 连接排空。
func (m *Manager) StopAccepting() {
	m.mu.Lock()
	runners := make([]*ruleRunner, 0, len(m.rules))
	for _, r := range m.rules {
		runners = append(runners, r)
	}
	m.mu.Unlock()

	for _, r := range runners {
		r.StopAccepting()
	}
}

func (m *Manager) recordConnEvent(ev wire.ConnEvent) {
	m.evMu.Lock()
	if len(m.connEvents) >= maxConnEventsPerReport {
		m.droppedEvents++
	} else {
		m.connEvents = append(m.connEvents, ev)
	}
	m.evMu.Unlock()
}

// Apply 按 Tag 计算差异：
// - 已删除的规则停止并回收；
// - 仅 Targets/Balance/HealthCheck/ConnLog/UDPIdleSec 变化的规则原地更新，不断开现有连接、不重新监听；
// - Listen/Port/Network 变化的规则重建。
func (m *Manager) Apply(ctx context.Context, specs []wire.ForwardSpec, outbound wire.OutboundSpec) []wire.InboundError {
	m.dns.UpdateOutbound(outbound)

	m.mu.Lock()
	defer m.mu.Unlock()

	desired := make(map[string]wire.ForwardSpec, len(specs))
	for _, s := range specs {
		desired[s.Tag] = s
	}

	// 1. 停止已删除的规则
	for tag, cur := range m.rules {
		if _, ok := desired[tag]; !ok {
			cur.Stop()
			m.stashRetiredTrafficLocked(cur)
			delete(m.rules, tag)
		}
	}

	var errs []wire.InboundError

	// 2. 新增、原地更新或重建
	for _, spec := range specs {
		listen := spec.Listen
		if listen == "" {
			listen = "::"
		}
		cur, exists := m.rules[spec.Tag]
		if exists && cur.listen == listen && cur.port == spec.Port && cur.network == spec.Network {
			cur.UpdateInPlace(ctx, spec)
			continue
		}

		if exists {
			cur.Stop()
			m.stashRetiredTrafficLocked(cur)
			delete(m.rules, spec.Tag)
		}

		runner, err := m.startRuleWithRetry(ctx, spec, listen)
		if err != nil {
			m.log.Warn("start forward rule failed", "tag", spec.Tag, "port", spec.Port, "network", spec.Network, "err", err)
			errs = append(errs, wire.InboundError{
				Tag:   spec.Tag,
				Error: err.Error(),
			})
			continue
		}
		m.rules[spec.Tag] = runner
	}

	return errs
}

func (m *Manager) startRuleWithRetry(ctx context.Context, spec wire.ForwardSpec, listen string) (*ruleRunner, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		r, err := m.startRule(ctx, spec, listen)
		if err == nil {
			return r, nil
		}
		lastErr = err
		if attempt < 4 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return nil, lastErr
}

func (m *Manager) startRule(ctx context.Context, spec wire.ForwardSpec, listen string) (*ruleRunner, error) {
	runCtx, cancel := context.WithCancel(ctx)
	bal := NewBalancer(spec.Balance, spec.Targets)

	var rlog *slog.Logger
	if m.log != nil {
		rlog = m.log.With("forward_id", spec.ID, "tag", spec.Tag)
	}
	r := &ruleRunner{
		id:          spec.ID,
		tag:         spec.Tag,
		listen:      listen,
		port:        spec.Port,
		network:     spec.Network,
		dns:         m.dns,
		tracker:     m.tracker,
		ipBlocker:   m.ipBlocker.Load(),
		balancer:    bal,
		log:         rlog,
		onConnEvent: m.recordConnEvent,
		cancel:      cancel,
	}
	r.setSendThrough(spec.SendThrough)
	r.connLog.Store(spec.ConnLog)
	r.udpIdleSec.Store(int64(spec.UDPIdleSec))
	hc := NewHealthChecker(
		spec.ID,
		spec.Network,
		m.dns,
		bal,
		WithHealthDial(r.dialHealthTCP),
		WithHealthSendThrough(r.getSendThrough),
	)
	r.health = hc

	if spec.Network == wire.ForwardNetTCP || spec.Network == wire.ForwardNetTCPUDP {
		var inheritedTCP *net.TCPListener
		if m.fdStore != nil {
			if ln, ok := m.fdStore.TakeTCP(spec.Tag, listen, spec.Port); ok {
				inheritedTCP = ln
				m.log.Info("adopted inherited tcp forward listener", "tag", spec.Tag, "port", spec.Port)
			}
		}
		if err := r.startTCP(runCtx, inheritedTCP); err != nil {
			cancel()
			return nil, err
		}
	}
	if spec.Network == wire.ForwardNetUDP || spec.Network == wire.ForwardNetTCPUDP {
		var inheritedUDP *net.UDPConn
		if m.fdStore != nil {
			if uc, ok := m.fdStore.TakeUDP(spec.Tag, listen, spec.Port); ok {
				inheritedUDP = uc
				m.log.Info("adopted inherited udp forward listener", "tag", spec.Tag, "port", spec.Port)
			}
		}
		if err := r.startUDP(runCtx, inheritedUDP); err != nil {
			r.Stop()
			return nil, err
		}
	}

	hc.Configure(runCtx, spec.HealthCheck, spec.Targets)
	return r, nil
}

func (m *Manager) stashRetiredTrafficLocked(r *ruleRunner) {
	up, down := r.swapTraffic()
	if up == 0 && down == 0 {
		return
	}
	cur := m.retired[r.id]
	if cur == nil {
		m.retired[r.id] = &wire.ForwardTraffic{ForwardID: r.id, Up: up, Down: down}
	} else {
		cur.Up += up
		cur.Down += down
	}
}

// HealthSnapshot 返回全部开启健康检查的转发规则的健康状态快照。
func (m *Manager) HealthSnapshot() []wire.ForwardHealth {
	m.mu.Lock()
	runners := make([]*ruleRunner, 0, len(m.rules))
	for _, r := range m.rules {
		runners = append(runners, r)
	}
	m.mu.Unlock()

	var out []wire.ForwardHealth
	for _, r := range runners {
		if snap, ok := r.health.Snapshot(); ok {
			out = append(out, snap)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ForwardID < out[j].ForwardID })
	return out
}

// SnapshotTraffic 原子读取并清零各转发规则的流量增量（含已删除规则的剩余增量）。
func (m *Manager) SnapshotTraffic() []wire.ForwardTraffic {
	m.mu.Lock()
	agg := make(map[int64]*wire.ForwardTraffic, len(m.rules)+len(m.retired))
	for fid, rt := range m.retired {
		cp := *rt
		agg[fid] = &cp
	}
	clear(m.retired)
	for _, r := range m.rules {
		up, down := r.swapTraffic()
		if up == 0 && down == 0 {
			continue
		}
		cur := agg[r.id]
		if cur == nil {
			agg[r.id] = &wire.ForwardTraffic{ForwardID: r.id, Up: up, Down: down}
		} else {
			cur.Up += up
			cur.Down += down
		}
	}
	m.mu.Unlock()

	if len(agg) == 0 {
		return nil
	}
	out := make([]wire.ForwardTraffic, 0, len(agg))
	for _, v := range agg {
		if v.Up > 0 || v.Down > 0 {
			out = append(out, *v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ForwardID < out[j].ForwardID })
	return out
}

// DrainConnEvents 取出并清空缓冲的连接事件与期间丢弃的计数。
func (m *Manager) DrainConnEvents() ([]wire.ConnEvent, uint64) {
	m.evMu.Lock()
	ev := m.connEvents
	dropped := m.droppedEvents
	m.connEvents = nil
	m.droppedEvents = 0
	m.evMu.Unlock()
	return ev, dropped
}

// Close 停止所有转发规则。
func (m *Manager) Close() {
	m.mu.Lock()
	runners := make([]*ruleRunner, 0, len(m.rules))
	for tag, r := range m.rules {
		runners = append(runners, r)
		delete(m.rules, tag)
	}
	m.mu.Unlock()

	for _, r := range runners {
		r.Stop()
		m.mu.Lock()
		m.stashRetiredTrafficLocked(r)
		m.mu.Unlock()
	}
}

// SetIPBlocker 注入节点来源 IP 屏蔽器（IPBLOCK1）。
func (m *Manager) SetIPBlocker(b *ipblock.Blocker) {
	if m == nil {
		return
	}
	m.ipBlocker.Store(b)
}

// KillByIP 立即关闭来源 IP 命中 match 的所有转发 UDP 会话（TCP 连接由 tracker.KillByIP 统一断开）。
func (m *Manager) KillByIP(match func(netip.Addr) bool) {
	if m == nil || match == nil {
		return
	}
	m.mu.Lock()
	runners := make([]*ruleRunner, 0, len(m.rules))
	for _, r := range m.rules {
		runners = append(runners, r)
	}
	m.mu.Unlock()
	for _, r := range runners {
		r.killUDPSessionsByIP(match)
	}
}

// ListeningPorts 返回当前所有转发规则监听的 TCP/UDP 端口列表（供 nftables zproxy_ipblock 集合使用）。
func (m *Manager) ListeningPorts() (tcpPorts, udpPorts []int) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.rules {
		if r.port <= 0 {
			continue
		}
		if r.network == "tcp" || r.network == "tcp+udp" || r.network == "" {
			tcpPorts = append(tcpPorts, r.port)
		}
		if r.network == "udp" || r.network == "tcp+udp" {
			udpPorts = append(udpPorts, r.port)
		}
	}
	return tcpPorts, udpPorts
}

// ListeningPortAllowed 返回全部活跃转发规则的端口与标签（供端口防护展示放行来源与说明）。
func (m *Manager) ListeningPortAllowed() []wire.PortGuardAllowed {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []wire.PortGuardAllowed
	for _, r := range m.rules {
		if r.port <= 0 {
			continue
		}
		if r.network == "tcp" || r.network == "tcp+udp" || r.network == "" {
			out = append(out, wire.PortGuardAllowed{Proto: "tcp", Port: r.port, Source: "zproxy", Label: r.tag})
		}
		if r.network == "udp" || r.network == "tcp+udp" {
			out = append(out, wire.PortGuardAllowed{Proto: "udp", Port: r.port, Source: "zproxy", Label: r.tag})
		}
	}
	return out
}
