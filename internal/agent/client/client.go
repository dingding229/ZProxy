// Package client 实现 Agent 与主控之间的 WebSocket 长连接、退避重连、握手、心跳与流量/配置/连接消息处理。
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/diag"
	"zproxy/internal/agent/logtail"
	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/probe"
	"zproxy/internal/agent/sysinfo"
	"zproxy/internal/agent/traffic"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/buildinfo"
	"zproxy/internal/wire"
)

const (
	maxMessageSize      = 1 << 20 // 1 MiB
	defaultMinBackoff   = 1 * time.Second
	defaultMaxBackoff   = 60 * time.Second
	defaultAuthBackoff  = 60 * time.Second
	defaultDialTimeout  = 15 * time.Second
	defaultWriteTimeout = 10 * time.Second
	defaultWelcomeWait  = 15 * time.Second
)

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

// WithCapabilities 设置 Hello 握手上报的能力列表（未设置时默认上报 CapRouting）。
func WithCapabilities(caps []string) Option {
	return func(c *Client) {
		c.capabilities = append([]string(nil), caps...)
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
	agentVersion    string
	protocolVersion int
	capabilities    []string
	publicIP        publicIPCache

	revision            atomic.Int64
	hasMasterClock      atomic.Bool
	masterClockOffsetMs atomic.Int64

	probeSched *probe.Scheduler
	probeMu    sync.Mutex
	outbound   wire.OutboundSpec
	sendProbe  func(wire.ProbeReport)

	logPathFor func(source string) string

	upgrader          *upgrade.Upgrader
	onUpgradeExit     func()
	upgradeInProgress atomic.Bool
	switching         atomic.Bool
	draining          atomic.Bool
	switchWakeCh      chan struct{}
	drainWG           sync.WaitGroup
	readyOnce         sync.Once
	pendingUpResMu    sync.Mutex
	pendingUpRes      *wire.UpgradeResult
}

func New(cfg *config.Config, log *slog.Logger, opts ...Option) *Client {
	c := &Client{
		cfg:             cfg,
		log:             log,
		sampler:         sysinfo.NewSampler(),
		minBackoff:      defaultMinBackoff,
		maxBackoff:      defaultMaxBackoff,
		authBackoff:     defaultAuthBackoff,
		agentVersion:    buildinfo.Version,
		protocolVersion: wire.ProtocolVersion,
		switchWakeCh:    make(chan struct{}, 1),
	}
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
			c.log.Warn("master connection lost, reconnecting", "err", err, "retry_in", wait.String())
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

func (c *Client) flushPendingTraffic() {
	if c.mgr == nil || c.reporter == nil {
		return
	}
	snap := c.mgr.Stats().Snapshot()
	var fwdSnap []wire.ForwardTraffic
	var connEvs []wire.ConnEvent
	var dropped uint64
	if fm := c.mgr.Forwards(); fm != nil {
		fwdSnap = fm.SnapshotTraffic()
		connEvs, dropped = fm.DrainConnEvents()
	}
	var outSnap []wire.OutboundTraffic
	var hitSnap []wire.RuleHit
	if rt := c.mgr.Router(); rt != nil {
		outSnap, hitSnap = rt.SnapshotRoutingStats()
	}
	if err := c.reporter.FlushToDiskAll(snap, fwdSnap, connEvs, dropped, outSnap, hitSnap); err != nil {
		c.log.Warn("flush pending traffic failed on shutdown", "err", err)
	}
}

func (c *Client) runOnce(ctx context.Context) (bool, connOutcome, error) {
	wsURL := c.cfg.WSURL(wire.AgentWSPath)
	dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	defer cancel()

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.cfg.Token)

	conn, resp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: headers,
		HTTPClient: c.httpClient,
	})
	if err != nil {
		if ctx.Err() != nil {
			return false, outcomeShutdown, ctx.Err()
		}
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return false, outcomeAuthOrProto, fmt.Errorf("unauthorized (HTTP 401)")
		}
		return false, outcomeTransient, fmt.Errorf("dial %s: %w", wsURL, err)
	}
	conn.SetReadLimit(maxMessageSize)

	var writeMu sync.Mutex
	writeMsg := func(wctx context.Context, typ wire.Type, id string, payload any) error {
		b, err := wire.Encode(typ, id, payload)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		tctx, tcancel := context.WithTimeout(wctx, defaultWriteTimeout)
		defer tcancel()
		return conn.Write(tctx, websocket.MessageText, b)
	}

	// 1. 发送 hello。
	caps := c.capabilities
	if len(caps) == 0 {
		caps = []string{wire.CapRouting}
	}
	hello := wire.Hello{
		AgentVersion:    c.agentVersion,
		ProtocolVersion: c.protocolVersion,
		Revision:        c.revision.Load(),
		SysInfo:         sysinfo.Collect(),
		Capabilities:    caps,
	}
	if err := writeMsg(ctx, wire.TypeHello, "", hello); err != nil {
		_ = conn.CloseNow()
		if ctx.Err() != nil {
			return false, outcomeShutdown, ctx.Err()
		}
		return false, outcomeTransient, fmt.Errorf("send hello: %w", err)
	}

	// 2. 等待 welcome。
	welcomeCtx, welcomeCancel := context.WithTimeout(ctx, defaultWelcomeWait)
	typ, data, err := conn.Read(welcomeCtx)
	welcomeCancel()
	if err != nil {
		_ = conn.CloseNow()
		if ctx.Err() != nil {
			return false, outcomeShutdown, ctx.Err()
		}
		return false, outcomeTransient, fmt.Errorf("read welcome: %w", err)
	}
	if typ != websocket.MessageText {
		_ = conn.CloseNow()
		return false, outcomeTransient, errors.New("unexpected non-text handshake message")
	}
	env, err := wire.Decode(data)
	if err != nil {
		_ = conn.CloseNow()
		return false, outcomeTransient, fmt.Errorf("decode handshake: %w", err)
	}
	if env.Type == wire.TypeError {
		e, _ := wire.DecodeData[wire.Error](env)
		_ = conn.CloseNow()
		if e.Code == "protocol_mismatch" {
			return false, outcomeAuthOrProto, fmt.Errorf("protocol_mismatch: %s", e.Message)
		}
		return false, outcomeTransient, fmt.Errorf("master error %s: %s", e.Code, e.Message)
	}
	if env.Type != wire.TypeWelcome {
		_ = conn.CloseNow()
		return false, outcomeTransient, fmt.Errorf("expected welcome, got %s", env.Type)
	}
	welcome, err := wire.DecodeData[wire.Welcome](env)
	if err != nil {
		_ = conn.CloseNow()
		return false, outcomeTransient, fmt.Errorf("decode welcome: %w", err)
	}

	if welcome.ServerTime > 0 {
		c.masterClockOffsetMs.Store(time.Now().UnixMilli() - welcome.ServerTime*1000)
		c.hasMasterClock.Store(true)
	}
	c.log.Info("connected to master",
		"node_id", welcome.NodeID,
		"node", welcome.NodeName,
		"heartbeat_sec", welcome.HeartbeatIntervalSec,
		"traffic_sec", welcome.TrafficIntervalSec,
	)
	if c.cfg != nil && c.cfg.DataDir != "" {
		_ = os.WriteFile(filepath.Join(c.cfg.DataDir, "connected"), []byte(strconv.FormatInt(time.Now().Unix(), 10)+"\n"), 0o600)
	}

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	// 若上次升级在观察期内崩溃并由 ExecStartPre 回滚，重连后立即上报 rolled_back。
	if st, ok := upgrade.ConsumeRolledBack(c.cfg.DataDir); ok {
		res := wire.UpgradeResult{
			OK:      false,
			Version: st.TargetVersion,
			Error:   st.Message,
		}
		if err := writeMsg(sessCtx, wire.TypeUpgradeResult, "", res); err != nil {
			c.log.Warn("send rollback upgrade.result failed", "err", err)
		} else {
			c.log.Warn("reported automatic rollback to master", "target_version", st.TargetVersion, "prev_version", st.PrevVersion)
		}
	}
	if pending := c.takePendingUpgradeResult(); pending != nil {
		if err := writeMsg(sessCtx, wire.TypeUpgradeResult, "", *pending); err != nil {
			c.log.Warn("send pending upgrade.result failed", "err", err)
		}
	}

	pathFor := c.logPathFor
	if pathFor == nil {
		pathFor = func(source string) string {
			if source == "agent" && c.cfg != nil {
				return c.cfg.Log.File
			}
			return ""
		}
	}
	tailer := logtail.New(pathFor, func(chunk wire.LogsChunk) error {
		return writeMsg(sessCtx, wire.TypeLogsChunk, "", chunk)
	})
	defer tailer.StopAll()

	c.setProbeSender(func(rep wire.ProbeReport) {
		if err := writeMsg(sessCtx, wire.TypeProbeReport, "", rep); err != nil && sessCtx.Err() == nil {
			c.log.Warn("send probe.report failed", "err", err)
		}
	})
	defer c.setProbeSender(nil)

	if c.mgr != nil {
		c.mgr.SetOnRuntimeWarnChange(func() {
			if res, ok := c.mgr.CurrentConfigResult(); ok {
				if err := writeMsg(sessCtx, wire.TypeConfigResult, "", res); err != nil && sessCtx.Err() == nil {
					c.log.Warn("send runtime config.result warning failed", "err", err)
				}
			}
		})
		defer c.mgr.SetOnRuntimeWarnChange(nil)
	}

	var closeOnce sync.Once
	closeGraceful := func() {
		closeOnce.Do(func() {
			_ = conn.Close(websocket.StatusGoingAway, "agent shutting down")
		})
	}
	closeAbort := func() {
		closeOnce.Do(func() {
			_ = conn.CloseNow()
		})
	}

	var wg sync.WaitGroup
	// V9C 规则命中异步批量上报 + 策略下发串行工作协程（受 wg 管理，断连时先等待完成再 ClearOnlineIPPolicy）。
	var policyCh chan func()
	if c.mgr != nil {
		hitCh := make(chan wire.AccessRuleHit, 256)
		c.mgr.SetOnAccessRuleHit(func(hit wire.AccessRuleHit) {
			select {
			case hitCh <- hit:
			default:
			}
		})
		defer c.mgr.SetOnAccessRuleHit(nil)

		wg.Add(1)
		go func() {
			defer wg.Done()
			const maxBatch = 64
			batch := make([]wire.AccessRuleHit, 0, maxBatch)
			flush := func() {
				if len(batch) == 0 {
					return
				}
				toSend := make([]wire.AccessRuleHit, len(batch))
				copy(toSend, batch)
				batch = batch[:0]
				if err := writeMsg(sessCtx, wire.TypeAccessRuleHits, "", wire.AccessRuleHits{Hits: toSend}); err != nil && sessCtx.Err() == nil {
					c.log.Debug("send access_rule.hits failed", "count", len(toSend), "err", err)
				}
			}
			timer := time.NewTimer(200 * time.Millisecond)
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timerArmed := false
			defer timer.Stop()
			for {
				select {
				case <-sessCtx.Done():
					return
				case hit := <-hitCh:
					batch = append(batch, hit)
					if len(batch) >= maxBatch {
						if timerArmed {
							if !timer.Stop() {
								select {
								case <-timer.C:
								default:
								}
							}
							timerArmed = false
						}
						flush()
					} else if !timerArmed {
						timer.Reset(200 * time.Millisecond)
						timerArmed = true
					}
				case <-timer.C:
					timerArmed = false
					flush()
				}
			}
		}()

		policyCh = make(chan func(), 64)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-sessCtx.Done():
					return
				case fn := <-policyCh:
					if fn != nil {
						fn()
					}
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			closeGraceful()
		case <-sessCtx.Done():
		}
	}()

	// 3. 心跳协程。
	hbInterval := time.Duration(welcome.HeartbeatIntervalSec) * time.Second
	if hbInterval <= 0 {
		hbInterval = 15 * time.Second
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		sendHB := func() error {
			hb := c.sampler.Sample(c.revision.Load())
			hb.PublicIPv4, hb.PublicIPv6 = c.publicIP.get()
			if c.mgr != nil {
				hb.ProxyConns = c.mgr.Tracker().Count()
				hb.AccessLogBytes, hb.AccessLogDays = c.mgr.AccessLogStats()
				if fm := c.mgr.Forwards(); fm != nil {
					hb.ForwardHealth = fm.HealthSnapshot()
				}
				if om := c.mgr.Outbounds(); om != nil {
					hb.Outbounds = om.HealthSnapshot(sessCtx)
				}
			}
			return writeMsg(sessCtx, wire.TypeHeartbeat, "", hb)
		}
		if err := sendHB(); err != nil {
			if ctx.Err() == nil {
				c.log.Warn("send initial heartbeat failed", "err", err)
			}
			sessCancel()
			closeAbort()
			return
		}
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				if err := sendHB(); err != nil {
					if ctx.Err() == nil {
						c.log.Warn("send heartbeat failed", "err", err)
					}
					sessCancel()
					closeAbort()
					return
				}
			}
		}
	}()

	// 4. 流量上报协程（重连后先重发 pending，随后按 traffic_interval_sec 定期上报）。
	if c.mgr != nil && c.reporter != nil {
		trInterval := time.Duration(welcome.TrafficIntervalSec) * time.Second
		if trInterval <= 0 {
			trInterval = 30 * time.Second
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if pendingRep, ok := c.reporter.Pending(c.onlineUsers()); ok {
				if err := writeMsg(sessCtx, wire.TypeTrafficReport, "", pendingRep); err != nil {
					if ctx.Err() == nil {
						c.log.Warn("resend pending traffic failed", "seq", pendingRep.Seq, "err", err)
					}
					sessCancel()
					closeAbort()
					return
				}
			}

			ticker := time.NewTicker(trInterval)
			defer ticker.Stop()
			for {
				select {
				case <-sessCtx.Done():
					return
				case <-ticker.C:
					c.mgr.CollectSnellTraffic(sessCtx)
					snap := c.mgr.Stats().Snapshot()
					var fwdSnap []wire.ForwardTraffic
					var connEvs []wire.ConnEvent
					var dropped uint64
					if fm := c.mgr.Forwards(); fm != nil {
						fwdSnap = fm.SnapshotTraffic()
						connEvs, dropped = fm.DrainConnEvents()
					}
					var outSnap []wire.OutboundTraffic
					var hitSnap []wire.RuleHit
					if rt := c.mgr.Router(); rt != nil {
						outSnap, hitSnap = rt.SnapshotRoutingStats()
					}
					rep, err := c.reporter.CollectAndSaveAll(snap, fwdSnap, connEvs, dropped, outSnap, hitSnap, c.onlineUsers())
					if err != nil {
						c.log.Error("prepare traffic report failed", "err", err)
						continue
					}
					if err := writeMsg(sessCtx, wire.TypeTrafficReport, "", rep); err != nil {
						if ctx.Err() == nil {
							c.log.Warn("send traffic report failed", "seq", rep.Seq, "err", err)
						}
						sessCancel()
						closeAbort()
						return
					}
				}
			}
		}()
	}

	// 4.5 V9B 在线 IP 周期上报协程（默认 30 秒，可通过环境变量 ZPROXY_ONLINE_IP_REPORT_SEC 缩短用于联调）。
	if c.mgr != nil {
		reportSec := 30
		if raw := strings.TrimSpace(os.Getenv("ZPROXY_ONLINE_IP_REPORT_SEC")); raw != "" {
			if v, err := strconv.Atoi(raw); err == nil && v >= 1 && v <= 300 {
				reportSec = v
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(time.Duration(reportSec) * time.Second)
			defer t.Stop()
			for {
				select {
				case <-sessCtx.Done():
					return
				case <-t.C:
					rep := c.mgr.CollectOnlineIPReport()
					if err := writeMsg(sessCtx, wire.TypeOnlineIPReport, "", rep); err != nil {
						if ctx.Err() == nil {
							c.log.Debug("send online_ip.report failed", "err", err)
						}
						return
					}
				}
			}
		}()
	}

	// 5. 读循环。
	var readErr error
	for {
		mtyp, mdata, err := conn.Read(sessCtx)
		if err != nil {
			readErr = err
			break
		}
		if mtyp != websocket.MessageText {
			continue
		}
		menv, err := wire.Decode(mdata)
		if err != nil {
			c.log.Warn("decode master message failed", "err", err)
			continue
		}
		c.handleMessage(ctx, sessCtx, menv, writeMsg, tailer, policyCh)
	}

	sessCancel()
	if ctx.Err() != nil {
		closeGraceful()
		wg.Wait()
		// V9B fail-open：等待会话内策略协程全部退出后再清空，避免与在途 ApplyOnlineIPPolicy 竞态。
		if c.mgr != nil {
			clearCtx, clearCancel := context.WithTimeout(context.Background(), 2*time.Second)
			c.mgr.ClearOnlineIPPolicy(clearCtx)
			clearCancel()
		}
		return true, outcomeShutdown, nil
	}
	closeAbort()
	wg.Wait()
	// V9B fail-open：与主控断连时清空在线 IP 限制策略，避免主控故障期间误拦截。
	if c.mgr != nil {
		clearCtx, clearCancel := context.WithTimeout(context.Background(), 2*time.Second)
		c.mgr.ClearOnlineIPPolicy(clearCtx)
		clearCancel()
	}
	return true, outcomeTransient, readErr
}

func (c *Client) onlineUsers() []wire.OnlineUser {
	if c.mgr == nil {
		return nil
	}
	list := c.mgr.Tracker().Online()
	out := make([]wire.OnlineUser, 0, len(list))
	for _, u := range list {
		out = append(out, wire.OnlineUser{
			UserID: u.UserID,
			Conns:  u.Conns,
			IPs:    u.IPs,
		})
	}
	return out
}

func (c *Client) handleMessage(
	runCtx context.Context,
	sessCtx context.Context,
	env wire.Envelope,
	writeMsg func(context.Context, wire.Type, string, any) error,
	tailer *logtail.Tailer,
	policyCh chan<- func(),
) {
	switch env.Type {
	case wire.TypeConfigApply:
		apply, err := wire.DecodeData[wire.ConfigApply](env)
		if err != nil {
			c.log.Warn("decode config.apply failed", "err", err)
			return
		}
		var res wire.ConfigResult
		if c.mgr != nil {
			// 入站的生命周期绑定在 runCtx 上，避免 WebSocket 断线重连时关闭正在运行的入站。
			res = c.mgr.Apply(runCtx, apply)
		} else {
			res = wire.ConfigResult{
				Revision: apply.Revision,
				OK:       len(apply.Inbounds) == 0,
			}
			if len(apply.Inbounds) > 0 {
				res.Errors = make([]wire.InboundError, 0, len(apply.Inbounds))
				for _, inb := range apply.Inbounds {
					res.Errors = append(res.Errors, wire.InboundError{
						Tag:   inb.Tag,
						Error: "not implemented",
					})
				}
			}
		}
		c.revision.Store(apply.Revision)
		c.probeMu.Lock()
		c.outbound = apply.Outbound
		c.probeMu.Unlock()
		if c.probeSched != nil {
			c.probeSched.Apply(runCtx, apply.Probes, apply.Outbound)
		}
		if err := writeMsg(sessCtx, wire.TypeConfigResult, env.ID, res); err != nil && sessCtx.Err() == nil {
			c.log.Warn("send config.result failed", "revision", apply.Revision, "err", err)
		}
		if res.OK && upgrade.IsUpgradeChild() {
			c.readyOnce.Do(func() {
				if c.mgr != nil {
					c.mgr.CloseUnusedFDs()
				}
				if err := upgrade.Notify(upgrade.FormatMainPIDReady(os.Getpid())); err != nil {
					c.log.Warn("sd_notify MAINPID/READY failed", "err", err)
				}
				if err := upgrade.SignalParentReady(); err != nil {
					c.log.Warn("signal parent ready failed", "err", err)
				}
				if err := writeMsg(sessCtx, wire.TypeUpgradeResult, "", wire.UpgradeResult{
					OK:      true,
					Version: c.agentVersion,
				}); err != nil && sessCtx.Err() == nil {
					c.log.Warn("send child upgrade.result failed", "err", err)
				}
			})
		}

	case wire.TypeTrafficAck:
		ack, err := wire.DecodeData[wire.TrafficAck](env)
		if err != nil {
			c.log.Warn("decode traffic.ack failed", "err", err)
			return
		}
		if c.reporter != nil {
			if err := c.reporter.Ack(ack.Seq); err != nil {
				c.log.Warn("ack traffic failed", "seq", ack.Seq, "err", err)
			} else if nextRep, ok := c.reporter.Pending(c.onlineUsers()); ok {
				if err := writeMsg(sessCtx, wire.TypeTrafficReport, "", nextRep); err != nil && sessCtx.Err() == nil {
					c.log.Warn("send promoted traffic report failed", "seq", nextRep.Seq, "err", err)
				}
			}
		}

	case wire.TypeConnList:
		req, err := wire.DecodeData[wire.ConnList](env)
		if err != nil {
			c.log.Warn("decode conn.list failed", "err", err)
			return
		}
		resp := wire.ConnListResp{Conns: []wire.ConnInfo{}}
		if c.mgr != nil {
			for _, ci := range c.mgr.Tracker().List(req.UserID) {
				resp.Conns = append(resp.Conns, wire.ConnInfo{
					ID:          ci.ID,
					UserID:      ci.UserID,
					InboundTag:  ci.InboundTag,
					Network:     ci.Network,
					Source:      ci.Source,
					Destination: ci.Destination,
					Start:       ci.Start,
					Up:          ci.Up,
					Down:        ci.Down,
				})
			}
			resp.Conns = append(resp.Conns, c.mgr.ListSnellConns(req.UserID)...)
		}
		if err := writeMsg(sessCtx, wire.TypeConnListResp, env.ID, resp); err != nil && sessCtx.Err() == nil {
			c.log.Warn("send conn.list.resp failed", "err", err)
		}

	case wire.TypeAccessLogQuery:
		req, err := wire.DecodeData[wire.AccessLogQuery](env)
		if err != nil {
			c.log.Warn("decode accesslog.query failed", "err", err)
			return
		}
		go func(id string, q wire.AccessLogQuery) {
			var resp wire.AccessLogQueryResp
			if c.mgr != nil {
				resp = c.mgr.QueryAccessLog(sessCtx, q)
			}
			if err := writeMsg(sessCtx, wire.TypeAccessLogQueryResp, id, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send accesslog.query.resp failed", "err", err)
			}
		}(env.ID, req)

	case wire.TypeDiagRun:
		req, err := wire.DecodeData[wire.DiagRun](env)
		if err != nil {
			c.log.Warn("decode diag.run failed", "err", err)
			return
		}
		go func(id string, q wire.DiagRun) {
			deps := diag.Deps{
				AgentVersion:      c.agentVersion,
				ProtocolVersion:   c.protocolVersion,
				HasMasterClock:    c.hasMasterClock.Load(),
				MasterClockOffset: time.Duration(c.masterClockOffsetMs.Load()) * time.Millisecond,
			}
			if c.mgr != nil {
				deps.ManagerSnap = c.mgr.DiagSnapshot()
			} else if c.cfg != nil {
				deps.ManagerSnap.DataDir = c.cfg.DataDir
				deps.ManagerSnap.AccessLogDir = c.cfg.AccessLogDir
			}
			resp := diag.Run(sessCtx, q, deps)
			if err := writeMsg(sessCtx, wire.TypeDiagRunResp, id, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send diag.run.resp failed", "err", err)
			}
		}(env.ID, req)

	case wire.TypeAccessRulesApply:
		apply, err := wire.DecodeData[wire.AccessRulesApply](env)
		if err != nil {
			c.log.Warn("decode access_rules.apply failed", "err", err)
			return
		}
		if c.mgr != nil && policyCh != nil {
			select {
			case policyCh <- func() { c.mgr.ApplyAccessRules(sessCtx, apply) }:
			case <-sessCtx.Done():
			}
		}

	case wire.TypeOnlineIPPolicy:
		pol, err := wire.DecodeData[wire.OnlineIPPolicy](env)
		if err != nil {
			c.log.Warn("decode online_ip.policy failed", "err", err)
			return
		}
		if c.mgr != nil && policyCh != nil {
			select {
			case policyCh <- func() { c.mgr.ApplyOnlineIPPolicy(sessCtx, pol) }:
			case <-sessCtx.Done():
			}
		}

	case wire.TypeOnlineIPKick:
		kick, err := wire.DecodeData[wire.OnlineIPKick](env)
		if err != nil {
			c.log.Warn("decode online_ip.kick failed", "err", err)
			return
		}
		if c.mgr != nil && policyCh != nil {
			select {
			case policyCh <- func() { c.mgr.KickUserIP(sessCtx, kick) }:
			case <-sessCtx.Done():
			}
		}

	case wire.TypeConnKill:
		req, err := wire.DecodeData[wire.ConnKill](env)
		if err != nil {
			c.log.Warn("decode conn.kill failed", "err", err)
			return
		}
		if c.mgr != nil {
			if len(req.IDs) > 0 {
				c.mgr.Tracker().Kill(req.IDs...)
				c.mgr.KillSnellConns(req.IDs)
			}
			if req.UserID > 0 {
				c.mgr.Tracker().KillUser(req.UserID)
				c.mgr.KillSnellUser(req.UserID)
			}
		}

	case wire.TypeOutboundTest:
		req, err := wire.DecodeData[wire.OutboundTest](env)
		if err != nil {
			c.log.Warn("decode outbound.test failed", "err", err)
			return
		}
		reqID := env.ID
		go func() {
			var resp wire.OutboundTestResp
			if c.mgr != nil && c.mgr.Outbounds() != nil {
				resp = c.mgr.Outbounds().Test(sessCtx, req)
			} else {
				resp = wire.OutboundTestResp{Tag: req.Tag, OK: false, Error: "outbound manager unavailable"}
			}
			if err := writeMsg(sessCtx, wire.TypeOutboundTestResp, reqID, resp); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send outbound.test.resp failed", "id", reqID, "err", err)
			}
		}()

	case wire.TypeProbeRun:
		req, err := wire.DecodeData[wire.ProbeRun](env)
		if err != nil {
			c.log.Warn("decode probe.run failed", "err", err)
			return
		}
		reqID := env.ID
		c.probeMu.Lock()
		out := c.outbound
		c.probeMu.Unlock()
		go func() {
			switch req.Kind {
			case wire.ProbeKindRealityDest:
				resp := probe.RunReality(sessCtx, req, out)
				if err := writeMsg(sessCtx, wire.TypeProbeRunResp, reqID, resp); err != nil && sessCtx.Err() == nil {
					c.log.Warn("send probe.run.resp failed", "id", reqID, "err", err)
				}
			default:
				if err := writeMsg(sessCtx, wire.TypeError, reqID, wire.Error{
					Code:    "unsupported_probe_kind",
					Message: fmt.Sprintf("unsupported probe kind: %s", req.Kind),
				}); err != nil && sessCtx.Err() == nil {
					c.log.Warn("send probe error failed", "id", reqID, "err", err)
				}
			}
		}()

	case wire.TypeLogsTail:
		req, err := wire.DecodeData[wire.LogsTail](env)
		if err != nil {
			c.log.Warn("decode logs.tail failed", "err", err)
			return
		}
		if tailer != nil {
			tailer.Handle(sessCtx, req)
		}

	case wire.TypeUpgrade:
		req, err := wire.DecodeData[wire.Upgrade](env)
		if err != nil {
			c.log.Warn("decode upgrade failed", "err", err)
			return
		}
		reqID := env.ID
		if c.upgrader == nil {
			_ = writeMsg(sessCtx, wire.TypeUpgradeResult, reqID, wire.UpgradeResult{
				OK:      false,
				Version: req.Version,
				Error:   "upgrader not configured",
			})
			return
		}
		if !c.upgradeInProgress.CompareAndSwap(false, true) {
			_ = writeMsg(sessCtx, wire.TypeUpgradeResult, reqID, wire.UpgradeResult{
				OK:      false,
				Version: req.Version,
				Error:   "upgrade already in progress",
			})
			return
		}
		c.drainWG.Add(1)
		go c.runUpgrade(runCtx, sessCtx, reqID, req, writeMsg)

	case wire.TypeError:
		e, err := wire.DecodeData[wire.Error](env)
		if err != nil {
			c.log.Warn("decode master error failed", "err", err)
			return
		}
		c.log.Warn("master reported error", "code", e.Code, "message", e.Message)

	default:
		c.log.Warn("ignoring unknown master message type", "type", env.Type)
	}
}

func (c *Client) wakeSwitch() {
	select {
	case c.switchWakeCh <- struct{}{}:
	default:
	}
}

func (c *Client) stashPendingUpgradeResult(res wire.UpgradeResult) {
	c.pendingUpResMu.Lock()
	cp := res
	c.pendingUpRes = &cp
	c.pendingUpResMu.Unlock()
}

func (c *Client) takePendingUpgradeResult() *wire.UpgradeResult {
	c.pendingUpResMu.Lock()
	res := c.pendingUpRes
	c.pendingUpRes = nil
	c.pendingUpResMu.Unlock()
	return res
}

func (c *Client) runUpgrade(
	runCtx context.Context,
	sessCtx context.Context,
	reqID string,
	req wire.Upgrade,
	writeMsg func(context.Context, wire.Type, string, any) error,
) {
	defer c.drainWG.Done()
	reportFail := func(err error) {
		res := wire.UpgradeResult{
			OK:      false,
			Version: req.Version,
			Error:   err.Error(),
		}
		if werr := writeMsg(sessCtx, wire.TypeUpgradeResult, reqID, res); werr != nil {
			c.stashPendingUpgradeResult(res)
		}
	}

	c.log.Info("starting agent upgrade", "target_version", req.Version, "url", req.URL)
	newBin, err := c.upgrader.DownloadAndVerify(runCtx, req)
	if err != nil {
		c.log.Error("agent upgrade download/verify failed", "version", req.Version, "err", err)
		reportFail(err)
		c.upgradeInProgress.Store(false)
		return
	}
	if err := c.upgrader.SelfTest(runCtx, newBin, req.Version); err != nil {
		c.log.Error("agent upgrade self-test failed", "version", req.Version, "err", err)
		reportFail(err)
		c.upgradeInProgress.Store(false)
		return
	}

	c.switching.Store(true)
	err = c.upgrader.Switchover(runCtx, newBin, req.Version, func() {
		c.draining.Store(true)
		c.wakeSwitch()
	})
	if err != nil {
		c.log.Error("agent upgrade switchover failed", "version", req.Version, "err", err)
		c.switching.Store(false)
		c.upgradeInProgress.Store(false)
		c.wakeSwitch()
		reportFail(err)
		return
	}

	c.log.Info("old agent finished draining after upgrade, exiting")
	if c.onUpgradeExit != nil {
		c.onUpgradeExit()
	}
}

// withJitter 给退避时长加上 ±20% 抖动。
func withJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	factor := 0.8 + rand.Float64()*0.4 // [0.8, 1.2)
	return time.Duration(float64(d) * factor)
}
