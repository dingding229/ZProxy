// Package client 实现 Agent 与主控之间的 WebSocket 长连接、退避重连、握手、心跳与流量/配置/连接消息处理。
package client

import (
	"context"
	"crypto/tls"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/logreport"
	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/probe"
	"zproxy/internal/agent/sysinfo"
	"zproxy/internal/agent/traffic"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/buildinfo"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

const (
	maxMessageSize      = 1 << 20 // 1 MiB
	defaultMinBackoff   = 1 * time.Second
	defaultMaxBackoff   = 60 * time.Second
	defaultAuthBackoff  = 60 * time.Second
	defaultDialTimeout  = 15 * time.Second
	defaultWriteTimeout = 15 * time.Second
	defaultWelcomeWait  = 15 * time.Second
	defaultPingInterval = 30 * time.Second
	defaultPongTimeout  = 15 * time.Second // DIAGFIX-B2：适配 Cloudflare 代理链路的短时抖动，同时远小于主控 45s 在线超时与 CF 100s 空闲超时

	defaultReconnectGraceWindow      = 60 * time.Second
	defaultReconnectFrequentWindow   = 1 * time.Hour
	defaultReconnectFrequentMaxCount = 6
)

type writeMsgFunc func(context.Context, wire.Type, string, any) error

type Option func(*Client)

func WithBackoff(min, max, authBackoff time.Duration) Option {
	return func(c *Client) {
		if min > 0 {
			c.minBackoff = min
		}
		if max > 0 {
			c.maxBackoff = max
		}
		if authBackoff > 0 {
			c.authBackoff = authBackoff
		}
	}
}

func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		c.httpClient = hc
	}
}

func WithAgentVersion(v string) Option {
	return func(c *Client) {
		if v != "" {
			c.agentVersion = v
		}
	}
}

func WithManager(m *manager.Manager) Option {
	return func(c *Client) {
		c.mgr = m
	}
}

func WithTrafficReporter(r *traffic.Reporter) Option {
	return func(c *Client) {
		c.reporter = r
	}
}

func WithUpgrader(u *upgrade.Upgrader) Option {
	return func(c *Client) {
		c.upgrader = u
	}
}

func WithOnUpgradeExit(fn func()) Option {
	return func(c *Client) {
		c.onUpgradeExit = fn
	}
}

// WithLogPathResolver 注入实时日志源文件路径解析器（source="agent"|"access"）。
func WithLogPathResolver(fn func(source string) string) Option {
	return func(c *Client) {
		c.logPathFor = fn
	}
}

// WithPingInterval 设置 Agent 主动 Ping 主控的周期（默认 20s，便于单测注入短间隔）。
func WithPingInterval(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.pingInterval = d
		}
	}
}

// WithPongTimeout 设置等待主控 Pong 回应的超时（默认 10s，便于单测注入短超时）。
func WithPongTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.pongTimeout = d
		}
	}
}

// WithCapabilities 设置 Hello 握手上报的能力列表。
func WithCapabilities(caps []string) Option {
	return func(c *Client) {
		c.capabilities = append([]string(nil), caps...)
	}
}

// WithTrafficInterval 设置进程级流量采样与落盘间隔（默认 30s，测试可注入短间隔）。
func WithTrafficInterval(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.trafficIntervalFixed = true
			c.trafficIntervalNs.Store(int64(d))
		}
	}
}

type Client struct {
	cfg             *config.Config
	log             *slog.Logger
	sampler         *sysinfo.Sampler
	mgr             *manager.Manager
	reporter        *traffic.Reporter
	httpClient      *http.Client
	minBackoff      time.Duration
	maxBackoff      time.Duration
	authBackoff     time.Duration
	pingInterval    time.Duration
	pongTimeout     time.Duration
	agentVersion    string
	protocolVersion int
	capabilities    []string
	publicIP        publicIPCache

	revision            atomic.Int64
	hasMasterClock      atomic.Bool
	masterClockOffsetMs atomic.Int64

	probeSched    *probe.Scheduler
	relayListener *probe.RelayListener
	probeMu       sync.Mutex
	outbound      wire.OutboundSpec
	sendProbe     func(wire.ProbeReport)

	logPathFor  func(source string) string
	logReporter *logreport.Collector

	upgrader             *upgrade.Upgrader
	onUpgradeExit        func()
	upgradeInProgress    atomic.Bool
	activeUpgradeMu      sync.Mutex
	activeUpgradeID      int64
	activeUpgradeTaskUID string
	switching            atomic.Bool
	draining             atomic.Bool
	switchWakeCh         chan struct{}
	drainWG              sync.WaitGroup
	readyOnce            sync.Once
	pendingUpResMu       sync.Mutex
	pendingUpRes         *wire.UpgradeResult
	outboxWakeCh         chan struct{}
	outboxRetryInterval  time.Duration
	loadOutboxFn         func(dataDir string) ([]upgrade.OutboxEntry, error)

	activeSessMu   sync.Mutex
	activeSessCtx  context.Context
	activeWriteMsg writeMsgFunc
	accessLogSem   chan struct{}
	connListSem    chan struct{}
	connListSlowAt atomic.Int64

	trafficIntervalFixed bool
	trafficIntervalNs    atomic.Int64
	trafficSendCh        chan struct{}
	trafficInFlightSeq   atomic.Uint64
	trafficNackUntil     atomic.Int64 // T-05：NACK 退避截止时间戳（unix nano），退避窗口内禁止 ticker 绕过重发
	trafficOpMu          sync.Mutex   // R4-H10：采样/取队头与升级切换预封账的互斥同步屏障
	trafficCollectWG     sync.WaitGroup

	netSnapMu   sync.Mutex
	hasNetSnap  bool
	lastNetRx   uint64
	lastNetTx   uint64
	lastNetHour int64

	// DIAGFIX-B1：短断重连分级状态，避免单次瞬断或主控重启产生告警噪音。
	reconnectTracker *wsDisconnectTracker
}

func New(cfg *config.Config, log *slog.Logger, opts ...Option) *Client {
	c := &Client{
		cfg:                 cfg,
		log:                 log,
		sampler:             sysinfo.NewSampler(),
		minBackoff:          defaultMinBackoff,
		maxBackoff:          defaultMaxBackoff,
		authBackoff:         defaultAuthBackoff,
		pingInterval:        defaultPingInterval,
		pongTimeout:         defaultPongTimeout,
		agentVersion:        buildinfo.Version,
		protocolVersion:     wire.ProtocolVersion,
		switchWakeCh:        make(chan struct{}, 1),
		outboxWakeCh:        make(chan struct{}, 1),
		outboxRetryInterval: 5 * time.Second,
		accessLogSem:        make(chan struct{}, 2),
		connListSem:         make(chan struct{}, 4),
		trafficSendCh:       make(chan struct{}, 1),
		reconnectTracker:    newWSDisconnectTracker(defaultReconnectGraceWindow, defaultReconnectFrequentWindow, defaultReconnectFrequentMaxCount, time.Now),
	}
	c.trafficIntervalNs.Store(int64(30 * time.Second))
	if cfg.InsecureSkipVerify {
		c.httpClient = &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			},
		}
	}
	for _, opt := range opts {
		opt(c)
	}
	if c.mgr != nil {
		c.revision.Store(c.mgr.Revision())
		c.mgr.SetGeoDownloader(cfg.MasterURL, c.httpClient)
	}
	c.probeSched = probe.NewScheduler(c.emitProbeReport)
	c.relayListener = probe.NewRelayListener()
	if c.mgr != nil {
		c.relayListener.SetPortHooks(
			func(ctx context.Context, port int) {
				c.mgr.SetTempRelayProbePort(ctx, port)
			},
			func(_ int) {
				c.mgr.SetTempRelayProbePort(context.Background(), 0)
			},
		)
	}
	return c
}

func (c *Client) setProbeSender(fn func(wire.ProbeReport)) {
	c.probeMu.Lock()
	c.sendProbe = fn
	c.probeMu.Unlock()
}

func (c *Client) emitProbeReport(rep wire.ProbeReport) {
	c.probeMu.Lock()
	fn := c.sendProbe
	c.probeMu.Unlock()
	if fn == nil {
		return
	}
	fn(rep)
}

type connOutcome int

const (
	outcomeTransient connOutcome = iota
	outcomeAuthOrProto
	outcomeShutdown
)

// Run 持续保持与主控的连接，直到 ctx 被取消（或平滑升级排空完成）。
func (c *Client) Run(ctx context.Context) error {
	defer c.drainWG.Wait()
	defer c.probeSched.Close()
	defer c.flushPendingTraffic()
	defer c.trafficCollectWG.Wait()

	// 启动进程级流量采集与持久化协程：与 WS 会话生命周期解耦，断线期间照常按时段落盘（H06）。
	c.startProcessTrafficCollector(ctx)

	// 启动后台公网 IP 探测器（启动立即探测一次，之后每 30 分钟一次，失败不影响心跳）。
	go c.runPublicIPProber(ctx)

	backoff := c.minBackoff
	for {
		if ctx.Err() != nil || c.draining.Load() {
			return nil
		}

		connected, outcome, err := c.runOnce(ctx)
		if outcome == outcomeShutdown || ctx.Err() != nil || c.draining.Load() {
			return nil
		}
		// 若正在执行平滑切换，新进程连上主控会踢掉旧进程的 WS，此时等待切换结果，
		// 避免旧进程抢占重连。
		if c.switching.Load() {
			select {
			case <-ctx.Done():
				return nil
			case <-c.switchWakeCh:
			}
			if c.draining.Load() {
				return nil
			}
			backoff = c.minBackoff
			continue
		}
		if connected {
			backoff = c.minBackoff
		}

		var wait time.Duration
		if outcome == outcomeAuthOrProto {
			wait = c.authBackoff
			backoff = c.maxBackoff
			c.log.Error("master rejected connection, retrying later", "err", err, "retry_in", wait.String())
		} else {
			wait = withJitter(backoff)
			if isGracefulWSClose(err) {
				c.log.Info("master connection closed gracefully, reconnecting", "err", err, "retry_in", wait.String())
			} else if c.reconnectTracker != nil {
				warn, msg, count1h, dialRetries := c.reconnectTracker.RecordDisconnect(connected, err)
				if warn {
					c.log.Warn(msg, "reconnect_count_1h", count1h, "dial_retries", dialRetries, "last_reason", errString(err), "retry_in", wait.String())
				} else {
					c.log.Info("master connection lost, reconnecting", "err", err, "reconnect_count_1h", count1h, "dial_retries", dialRetries, "retry_in", wait.String())
				}
			} else {
				c.log.Info("master connection lost, reconnecting", "err", err, "retry_in", wait.String())
			}
			backoff *= 2
			if backoff > c.maxBackoff {
				backoff = c.maxBackoff
			}
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func (c *Client) collectTrafficSnapshots() (
	snap []stats.Item,
	fwdSnap []wire.ForwardTraffic,
	connEvs []wire.ConnEvent,
	dropped uint64,
	outSnap []wire.OutboundTraffic,
	hitSnap []wire.RuleHit,
) {
	snap = c.mgr.Stats().Snapshot()
	if fm := c.mgr.Forwards(); fm != nil {
		fwdSnap = fm.SnapshotTraffic()
		connEvs, dropped = fm.DrainConnEvents()
	}
	if rt := c.mgr.Router(); rt != nil {
		outSnap, hitSnap = rt.SnapshotRoutingStats()
	}
	return snap, fwdSnap, connEvs, dropped, outSnap, hitSnap
}

func (c *Client) setActiveSession(sessCtx context.Context, writeMsg writeMsgFunc) {
	c.activeSessMu.Lock()
	c.activeSessCtx = sessCtx
	c.activeWriteMsg = writeMsg
	c.activeSessMu.Unlock()
}

func (c *Client) getActiveSession() (context.Context, writeMsgFunc) {
	c.activeSessMu.Lock()
	ctx, fn := c.activeSessCtx, c.activeWriteMsg
	c.activeSessMu.Unlock()
	return ctx, fn
}

func (c *Client) currentTrafficInterval() time.Duration {
	if ns := c.trafficIntervalNs.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return 30 * time.Second
}

func (c *Client) notifyTrafficSend() {
	select {
	case c.trafficSendCh <- struct{}{}:
	default:
	}
}

func (c *Client) collectNetSnapshots(hasOtherTraffic bool) []wire.NetCounterSnapshot {
	if c.sampler == nil {
		return nil
	}
	rx, tx, ok := c.sampler.ReadNetTotals()
	if !ok {
		return nil
	}
	nowUnix := time.Now().Unix()
	curHour := nowUnix / 3600
	_, activeWrite := c.getActiveSession()
	wsConnected := activeWrite != nil

	c.netSnapMu.Lock()
	defer c.netSnapMu.Unlock()
	if c.hasNetSnap && rx == c.lastNetRx && tx == c.lastNetTx {
		return nil
	}
	reset := c.hasNetSnap && (rx < c.lastNetRx || tx < c.lastNetTx)
	// 在线且空载（无代理/转发流量、未跨小时且未发生网卡计数器复位）时跳过网卡快照落盘，避免空载每 30s 触发磁盘写与 WS 唤醒（保留 int19 空载优化）。
	if wsConnected && !hasOtherTraffic && !reset && c.hasNetSnap && curHour == c.lastNetHour {
		return nil
	}
	c.hasNetSnap = true
	c.lastNetRx = rx
	c.lastNetTx = tx
	c.lastNetHour = curHour
	return []wire.NetCounterSnapshot{{
		Time:    nowUnix,
		RxTotal: rx,
		TxTotal: tx,
	}}
}

func (c *Client) startProcessTrafficCollector(ctx context.Context) {
	if c.mgr == nil || c.reporter == nil {
		return
	}
	c.trafficCollectWG.Add(1)
	go func() {
		defer c.trafficCollectWG.Done()
		interval := c.currentTrafficInterval()
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if !c.switching.Load() {
					c.collectAndPersistOnce(ctx)
				}
				nextInterval := c.currentTrafficInterval()
				timer.Reset(nextInterval)
			}
		}
	}()
}

// FreezeTrafficForSwitchover 设置切换冻结标志并等待任何在途周期采样/取队头操作到达同步点（R4-H10），
// 保证随后执行 SealPreSwitchover 时不会与并发采样交错。
func (c *Client) FreezeTrafficForSwitchover() {
	c.switching.Store(true)
	c.trafficOpMu.Lock()
	c.trafficOpMu.Unlock()
}

func (c *Client) collectAndPersistOnce(ctx context.Context) {
	if c.mgr == nil || c.reporter == nil {
		return
	}
	c.trafficOpMu.Lock()
	defer c.trafficOpMu.Unlock()
	if c.switching.Load() {
		return
	}
	done := watchdog.Begin("agent_traffic")
	var retErr error
	defer func() { done(retErr) }()

	collectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	c.mgr.CollectSnellTraffic(collectCtx)
	cancel()

	snap, fwdSnap, connEvs, dropped, outSnap, hitSnap := c.collectTrafficSnapshots()
	hasOther := len(snap) > 0 || len(fwdSnap) > 0 || len(connEvs) > 0 || dropped > 0 || len(outSnap) > 0 || len(hitSnap) > 0
	netSnaps := c.collectNetSnapshots(hasOther)
	rep, err := c.reporter.CollectAndSaveAllWithNet(snap, fwdSnap, connEvs, dropped, outSnap, hitSnap, netSnaps, nil)
	retErr = err
	if err != nil {
		c.log.Error("persist traffic report failed (keeping in-memory spool; will auto-retry)",
			"seq", rep.Seq, "degraded", c.reporter.Degraded(), "err", err)
	}
	if rep.Seq > 0 {
		c.notifyTrafficSend()
	}
}

func (c *Client) flushPendingTraffic() {
	if c.mgr == nil || c.reporter == nil {
		return
	}
	// 平滑升级排空退出时已由 SealDrainHandoff 封账交接给子进程，不再重写本代 active 文件（H07）。
	if c.draining.Load() {
		return
	}
	collectCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	c.mgr.CollectSnellTraffic(collectCtx)
	cancel()
	snap, fwdSnap, connEvs, dropped, outSnap, hitSnap := c.collectTrafficSnapshots()
	hasOther := len(snap) > 0 || len(fwdSnap) > 0 || len(connEvs) > 0 || dropped > 0 || len(outSnap) > 0 || len(hitSnap) > 0
	netSnaps := c.collectNetSnapshots(hasOther)
	if err := c.reporter.FlushToDiskAllWithNet(snap, fwdSnap, connEvs, dropped, outSnap, hitSnap, netSnaps); err != nil {
		c.log.Warn("flush pending traffic failed on shutdown", "err", err)
	}
}

func normalizeClientOnlineIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
		return a.Unmap().String()
	}
	return s
}

// mergeOnlineUsers 合并内核 Tracker 与 Snell（含 ShadowTLS 前置）活跃连接为统一的在线用户视图：
// 同一用户跨协议累加连接数、去重并归一化来源 IP（去除端口、IPv4-mapped 转 IPv4），并按 UserID/IP 稳定排序。
func mergeOnlineUsers(trackerUsers []tracker.OnlineUser, snellConns []wire.ConnInfo) []wire.OnlineUser {
	if len(trackerUsers) == 0 && len(snellConns) == 0 {
		return nil
	}
	type agg struct {
		conns int
		ips   map[string]struct{}
	}
	byUser := make(map[int64]*agg, len(trackerUsers)+len(snellConns))
	getOrCreate := func(uid int64) *agg {
		a := byUser[uid]
		if a == nil {
			a = &agg{ips: make(map[string]struct{})}
			byUser[uid] = a
		}
		return a
	}
	for _, u := range trackerUsers {
		if u.UserID <= 0 {
			continue
		}
		a := getOrCreate(u.UserID)
		a.conns += u.Conns
		for _, ip := range u.IPs {
			if norm := normalizeClientOnlineIP(ip); norm != "" {
				a.ips[norm] = struct{}{}
			}
		}
	}
	for _, c := range snellConns {
		if c.UserID <= 0 {
			continue
		}
		a := getOrCreate(c.UserID)
		a.conns++
		if norm := normalizeClientOnlineIP(c.Source); norm != "" {
			a.ips[norm] = struct{}{}
		}
	}
	if len(byUser) == 0 {
		return nil
	}
	out := make([]wire.OnlineUser, 0, len(byUser))
	for uid, a := range byUser {
		if a.conns <= 0 {
			continue
		}
		ips := make([]string, 0, len(a.ips))
		for ip := range a.ips {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		out = append(out, wire.OnlineUser{
			UserID: uid,
			Conns:  a.conns,
			IPs:    ips,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out
}

func (c *Client) onlineUsers() []wire.OnlineUser {
	if c.mgr == nil {
		return nil
	}
	return mergeOnlineUsers(c.mgr.Tracker().Online(), c.mgr.ListSnellConnsCached(0))
}

// withJitter 给退避时长加上 ±20% 抖动。
func withJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	factor := 0.8 + rand.Float64()*0.4 // [0.8, 1.2)
	return time.Duration(float64(d) * factor)
}
