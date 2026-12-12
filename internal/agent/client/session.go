package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/agent/logtail"
	"zproxy/internal/agent/sysinfo"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/logx"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

func (c *Client) runOnce(ctx context.Context) (bool, connOutcome, error) {
	conn, welcome, writeMsg, masterPeerIP, outcome, err := c.dialAndHandshake(ctx)
	if err != nil {
		return false, outcome, err
	}
	if c.mgr != nil && masterPeerIP.IsValid() {
		c.mgr.SetMasterPeerIP(ctx, masterPeerIP)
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

	c.setActiveSession(sessCtx, writeMsg)
	defer c.setActiveSession(nil, nil)

	hasUpV2 := false
	for _, capName := range welcome.Capabilities {
		if capName == wire.CapUpgradeV2 {
			hasUpV2 = true
			break
		}
	}
	c.masterHasUpgradeV2.Store(hasUpV2)

	c.reportPendingUpgradeResults(sessCtx, writeMsg)

	tailer := c.newSessionLogTailer(sessCtx, writeMsg)
	defer tailer.StopAll()

	c.setProbeSender(func(rep wire.ProbeReport) {
		if err := writeMsg(sessCtx, wire.TypeProbeReport, "", rep); err != nil && sessCtx.Err() == nil {
			c.log.Warn("send probe.report failed", "err", err)
		}
	})
	defer c.setProbeSender(nil)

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
	var policyQ *policyQueue
	if c.mgr != nil {
		// 异步合并触发运行期告警与状态变更上报，绝不在 Manager/Snell 锁内回调或阻塞网络写。
		warnNotifyCh := make(chan struct{}, 1)
		ipListNotifyCh := make(chan struct{}, 1)
		pgNotifyCh := make(chan struct{}, 1)
		signalNonBlocking := func(ch chan struct{}) {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-sessCtx.Done():
					return
				case <-warnNotifyCh:
					safego.Run(c.log, "agent.state_notify_worker", func() {
						if res, ok := c.mgr.CurrentConfigResult(); ok {
							if err := writeMsg(sessCtx, wire.TypeConfigResult, "", res); err != nil && sessCtx.Err() == nil {
								c.log.Warn("send runtime config.result warning failed", "err", err)
							}
						}
					})
				case <-ipListNotifyCh:
					safego.Run(c.log, "agent.state_notify_worker", func() {
						if rep, ok := c.mgr.CollectIPListReport(true); ok {
							if err := writeMsg(sessCtx, wire.TypeIPListReport, "", rep); err != nil {
								// FA-A-M06：无论会话是否已取消，写失败都必须放回已消费的命中增量与状态，供重连后补报。
								c.mgr.RequeueIPListReport(rep)
								if sessCtx.Err() == nil {
									c.log.Debug("send immediate ip_list.report failed, requeued", "err", err)
								}
							}
						}
					})
				case <-pgNotifyCh:
					safego.Run(c.log, "agent.state_notify_worker", func() {
						rep := c.mgr.CollectPortGuardReport(false)
						if err := writeMsg(sessCtx, wire.TypePortGuardReport, "", rep); err != nil && sessCtx.Err() == nil {
							c.log.Debug("send immediate port_guard.report failed", "err", err)
						}
					})
				}
			}
		}()

		c.mgr.SetOnRuntimeWarnChange(func() { signalNonBlocking(warnNotifyCh) })
		defer c.mgr.SetOnRuntimeWarnChange(nil)
		c.mgr.SetOnIPListStateChange(func() { signalNonBlocking(ipListNotifyCh) })
		defer c.mgr.SetOnIPListStateChange(nil)
		c.mgr.SetOnPortGuardStateChange(func() { signalNonBlocking(pgNotifyCh) })
		defer c.mgr.SetOnPortGuardStateChange(nil)

		cleanupHit := c.startAccessRuleHitWorker(sessCtx, &wg, writeMsg)
		defer cleanupHit()
		policyQ = c.startPolicyWorker(sessCtx, &wg, func() {
			sessCancel()
			closeAbort()
		})
	}

	enqueueConfigApply := c.startConfigApplyWorker(ctx, sessCtx, &wg, writeMsg)

	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			closeGraceful()
		case <-sessCtx.Done():
		}
	}()

	if welcome.TrafficIntervalSec > 0 && !c.trafficIntervalFixed {
		c.trafficIntervalNs.Store(int64(time.Duration(welcome.TrafficIntervalSec) * time.Second))
	}
	c.startPingWorker(sessCtx, &wg, conn, sessCancel, closeAbort)
	c.startHeartbeatWorker(ctx, sessCtx, &wg, welcome.HeartbeatIntervalSec, writeMsg, sessCancel, closeAbort)
	// X07.2：仅当生效的流量发送间隔严格等于默认在线 IP 间隔（30s）且未显式覆盖 ZPROXY_ONLINE_IP_REPORT_SEC 时，
	// 才把在线 IP 上报并入流量发送 ticker；否则保持独立定时协程。
	effTrafficInterval := time.Duration(welcome.TrafficIntervalSec) * time.Second
	if c.trafficIntervalFixed {
		effTrafficInterval = c.currentTrafficInterval()
	} else if effTrafficInterval <= 0 {
		effTrafficInterval = 30 * time.Second
	}
	onlineIPMerged := shouldMergeOnlineIPWithReporter(c.reporter != nil, os.Getenv("ZPROXY_ONLINE_IP_REPORT_SEC"), effTrafficInterval)
	c.startTrafficSender(ctx, sessCtx, &wg, welcome.TrafficIntervalSec, onlineIPMerged, writeMsg, sessCancel, closeAbort)
	if !onlineIPMerged {
		c.startOnlineIPWorker(ctx, sessCtx, &wg, writeMsg, sessCancel, closeAbort)
	}

	// 将默认同为 10s 周期的 ip_block / ip_list / log_report 合并到单个 ticker 协程；若环境变量覆盖了独立周期则回退独立协程。
	customIPBlock := strings.TrimSpace(os.Getenv("ZPROXY_IPBLOCK_REPORT_SEC")) != ""
	customIPList := strings.TrimSpace(os.Getenv("ZPROXY_IPLIST_REPORT_SEC")) != ""
	c.startAuxReportWorker(ctx, sessCtx, &wg, welcome.Capabilities, !customIPBlock, !customIPList, writeMsg, sessCancel, closeAbort)
	if customIPBlock {
		c.startIPBlockReportWorker(ctx, sessCtx, &wg, writeMsg, sessCancel, closeAbort)
	}
	if customIPList {
		c.startIPListReportWorker(ctx, sessCtx, &wg, writeMsg, sessCancel, closeAbort)
	}
	c.startPortGuardReportWorker(ctx, sessCtx, &wg, writeMsg, sessCancel, closeAbort)
	c.startUpgradeOutboxRetryWorker(sessCtx, &wg, writeMsg)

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
		c.handleMessage(ctx, sessCtx, &wg, menv, writeMsg, tailer, policyQ, enqueueConfigApply)
	}

	sessCancel()
	if ctx.Err() != nil {
		closeGraceful()
		wg.Wait()
		if !c.switching.Load() && !c.draining.Load() {
			c.clearOnlineIPPolicyFailOpen()
		}
		return true, outcomeShutdown, nil
	}
	closeAbort()
	wg.Wait()
	if !c.switching.Load() && !c.draining.Load() {
		c.clearOnlineIPPolicyFailOpen()
	}
	return true, outcomeTransient, readErr
}

// startPingWorker 定期向主控发送 WebSocket Ping；超时未收到 Pong 立即断连触发重连（H4）。
func (c *Client) startPingWorker(
	sessCtx context.Context,
	wg *sync.WaitGroup,
	conn *websocket.Conn,
	sessCancel context.CancelFunc,
	closeAbort func(),
) {
	interval := c.pingInterval
	if interval <= 0 {
		interval = defaultPingInterval
	}
	timeout := c.pongTimeout
	if timeout <= 0 {
		timeout = defaultPongTimeout
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				failed := false
				safego.Run(c.log, "agent.ws_ping", func() {
					pctx, pcancel := context.WithTimeout(sessCtx, timeout)
					err := conn.Ping(pctx)
					pcancel()
					if err != nil && sessCtx.Err() == nil {
						c.log.Warn("master ws ping failed, reconnecting", "timeout", timeout, "err", err)
						sessCancel()
						closeAbort()
						failed = true
					}
				})
				if failed {
					return
				}
			}
		}
	}()
}

// startConfigApplyWorker 启动串行配置应用协程（多份排队时合并只应用最新一份），避免慢配置阻塞读循环与 pong 处理（H4）。
func (c *Client) startConfigApplyWorker(
	runCtx context.Context,
	sessCtx context.Context,
	wg *sync.WaitGroup,
	writeMsg writeMsgFunc,
) func(wire.Envelope) {
	var mu sync.Mutex
	var latest *wire.Envelope
	notify := make(chan struct{}, 1)

	enqueue := func(env wire.Envelope) {
		cp := env
		mu.Lock()
		latest = &cp
		mu.Unlock()
		select {
		case notify <- struct{}{}:
		default:
		}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-notify:
				for {
					if sessCtx.Err() != nil {
						return
					}
					mu.Lock()
					env := latest
					latest = nil
					mu.Unlock()
					if env == nil {
						break
					}
					c.runConfigApplySafely(runCtx, sessCtx, *env, writeMsg)
				}
			}
		}
	}()

	return enqueue
}

// runConfigApplySafely 单次执行配置应用并独立捕获 panic，保证 worker 循环不退出且向主控上报失败结果。
func (c *Client) runConfigApplySafely(runCtx, sessCtx context.Context, env wire.Envelope, writeMsg writeMsgFunc) {
	defer func() {
		if r := recover(); r != nil {
			safego.LogPanic(c.log, "agent.config_apply", r)
			var rev int64
			if cfg, err := wire.DecodeData[wire.ConfigApply](env); err == nil {
				rev = cfg.Revision
			}
			failRes := wire.ConfigResult{
				Revision: rev,
				OK:       false,
				Errors: []wire.InboundError{{
					Tag:   "_agent",
					Error: fmt.Sprintf("panic applying config: %v", r),
				}},
			}
			if err := writeMsg(sessCtx, wire.TypeConfigResult, env.ID, failRes); err != nil && sessCtx.Err() == nil {
				c.log.Warn("send panic config.result failed", "revision", rev, "err", err)
			}
		}
	}()
	c.handleConfigApply(runCtx, sessCtx, env, writeMsg)
}

func (c *Client) dialAndHandshake(ctx context.Context) (*websocket.Conn, wire.Welcome, writeMsgFunc, netip.Addr, connOutcome, error) {
	wsURL := c.cfg.WSURL(wire.AgentWSPath)
	dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	defer cancel()

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.cfg.Token)

	var peerIP atomic.Pointer[netip.Addr]
	hc := c.httpClientWithPeerCapture(&peerIP)
	defer hc.CloseIdleConnections()

	conn, resp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: headers,
		HTTPClient: hc,
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeShutdown, ctx.Err()
		}
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeAuthOrProto, fmt.Errorf("unauthorized (HTTP 401)")
		}
		return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeTransient, fmt.Errorf("dial %s: %w", sanitizeURLForLog(wsURL), err)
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

	caps := c.capabilities
	if len(caps) == 0 {
		caps = []string{wire.CapRouting}
	}
	activeUpID, activeUpUID := c.currentActiveUpgrade()
	hello := wire.Hello{
		AgentVersion:         c.agentVersion,
		ProtocolVersion:      c.protocolVersion,
		Revision:             c.revision.Load(),
		SysInfo:              sysinfo.Collect(),
		Capabilities:         caps,
		ActiveUpgradeID:      activeUpID,
		ActiveUpgradeTaskUID: activeUpUID,
	}
	if err := writeMsg(ctx, wire.TypeHello, "", hello); err != nil {
		_ = conn.CloseNow()
		if ctx.Err() != nil {
			return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeShutdown, ctx.Err()
		}
		return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeTransient, fmt.Errorf("send hello: %w", err)
	}

	welcomeCtx, welcomeCancel := context.WithTimeout(ctx, defaultWelcomeWait)
	typ, data, err := conn.Read(welcomeCtx)
	welcomeCancel()
	if err != nil {
		_ = conn.CloseNow()
		if ctx.Err() != nil {
			return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeShutdown, ctx.Err()
		}
		return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeTransient, fmt.Errorf("read welcome: %w", err)
	}
	if typ != websocket.MessageText {
		_ = conn.CloseNow()
		return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeTransient, errors.New("unexpected non-text handshake message")
	}
	env, err := wire.Decode(data)
	if err != nil {
		_ = conn.CloseNow()
		return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeTransient, fmt.Errorf("decode handshake: %w", err)
	}
	if env.Type == wire.TypeError {
		e, _ := wire.DecodeData[wire.Error](env)
		_ = conn.CloseNow()
		if e.Code == "protocol_mismatch" {
			return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeAuthOrProto, fmt.Errorf("protocol_mismatch: %s", e.Message)
		}
		return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeTransient, fmt.Errorf("master error %s: %s", e.Code, e.Message)
	}
	if env.Type != wire.TypeWelcome {
		_ = conn.CloseNow()
		return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeTransient, fmt.Errorf("expected welcome, got %s", env.Type)
	}
	welcome, err := wire.DecodeData[wire.Welcome](env)
	if err != nil {
		_ = conn.CloseNow()
		return nil, wire.Welcome{}, nil, netip.Addr{}, outcomeTransient, fmt.Errorf("decode welcome: %w", err)
	}
	var resolvedPeer netip.Addr
	if p := peerIP.Load(); p != nil && p.IsValid() {
		resolvedPeer = *p
	} else if u, perr := url.Parse(wsURL); perr == nil {
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
			resolvedPeer = ip.Unmap()
		}
	}
	return conn, welcome, writeMsg, resolvedPeer, outcomeTransient, nil
}

func (c *Client) httpClientWithPeerCapture(dst *atomic.Pointer[netip.Addr]) *http.Client {
	var base *http.Transport
	if c.httpClient != nil {
		if tr, ok := c.httpClient.Transport.(*http.Transport); ok && tr != nil {
			base = tr.Clone()
		} else if c.httpClient.Transport != nil {
			return c.httpClient
		}
	}
	if base == nil {
		if def, ok := http.DefaultTransport.(*http.Transport); ok {
			base = def.Clone()
		} else {
			base = &http.Transport{}
		}
	}
	base.DisableKeepAlives = true
	origDial := base.DialContext
	if origDial == nil {
		d := &net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 30 * time.Second}
		origDial = d.DialContext
	}
	base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := origDial(ctx, network, addr)
		if err == nil && conn != nil && conn.RemoteAddr() != nil {
			if ap, perr := netip.ParseAddrPort(conn.RemoteAddr().String()); perr == nil {
				u := ap.Addr().Unmap()
				dst.Store(&u)
			}
		}
		return conn, err
	}
	hc := &http.Client{Transport: base}
	if c.httpClient != nil {
		hc.Timeout = c.httpClient.Timeout
	}
	return hc
}

func (c *Client) wakeOutboxRetry() {
	if c.outboxWakeCh == nil {
		return
	}
	select {
	case c.outboxWakeCh <- struct{}{}:
	default:
	}
}

// startUpgradeOutboxRetryWorker 在连接持续存活但 ACK 丢失时按退避周期重发未确认的升级终态 outbox（M07）。
// outbox 为空时挂起等待唤醒信号，零轮询开销。
func (c *Client) startUpgradeOutboxRetryWorker(sessCtx context.Context, wg *sync.WaitGroup, writeMsg writeMsgFunc) {
	if c.cfg == nil || c.cfg.DataDir == "" {
		return
	}
	baseInterval := c.outboxRetryInterval
	if baseInterval <= 0 {
		baseInterval = 5 * time.Second
	}
	maxInterval := baseInterval * 12
	if maxInterval < 60*time.Second && baseInterval >= time.Second {
		maxInterval = 60 * time.Second
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		loadOutbox := c.loadOutboxFn
		if loadOutbox == nil {
			loadOutbox = upgrade.LoadOutbox
		}
		errRL := logx.NewRateLimiter(time.Minute, 8)
		backoff := baseInterval
		for {
			entries, err := loadOutbox(c.cfg.DataDir)
			if err != nil {
				// R5-18 / FR9-J：读取错误与空队列分离，不得休眠等待唤醒；若 outbox.json 仍有可读条目则先投递，同时按有界指数退避重试。
				if ok, sup := errRL.Allow("outbox_read_failed"); ok {
					args := []any{"reason_code", "outbox_read_failed", "entries", len(entries), "backoff", backoff.String(), "err", err}
					if sup > 0 {
						args = append(args, "suppressed", sup)
					}
					c.log.Error("load upgrade outbox failed; scheduling bounded retry", args...)
				}
				if len(entries) > 0 {
					c.sendOutboxEntriesOn(sessCtx, writeMsg, entries)
				}
				timer := time.NewTimer(backoff)
				select {
				case <-sessCtx.Done():
					timer.Stop()
					return
				case <-c.outboxWakeCh:
					timer.Stop()
					backoff = baseInterval
					continue
				case <-timer.C:
				}
				backoff *= 2
				if backoff > maxInterval {
					backoff = maxInterval
				}
				continue
			}
			if len(entries) == 0 {
				backoff = baseInterval
				select {
				case <-sessCtx.Done():
					return
				case <-c.outboxWakeCh:
					continue
				}
			}
			timer := time.NewTimer(backoff)
			select {
			case <-sessCtx.Done():
				timer.Stop()
				return
			case <-c.outboxWakeCh:
				timer.Stop()
				backoff = baseInterval
				continue
			case <-timer.C:
			}
			entries, err = loadOutbox(c.cfg.DataDir)
			if err != nil {
				if ok, sup := errRL.Allow("outbox_read_failed"); ok {
					args := []any{"reason_code", "outbox_read_failed", "backoff", backoff.String(), "err", err}
					if sup > 0 {
						args = append(args, "suppressed", sup)
					}
					c.log.Warn("load upgrade outbox failed before flush; scheduling bounded retry", args...)
				}
				backoff *= 2
				if backoff > maxInterval {
					backoff = maxInterval
				}
				continue
			}
			if len(entries) == 0 {
				backoff = baseInterval
				continue
			}
			c.flushUpgradeOutboxOn(sessCtx, writeMsg)
			backoff *= 2
			if backoff > maxInterval {
				backoff = maxInterval
			}
		}
	}()
}

func (c *Client) reportPendingUpgradeResults(sessCtx context.Context, writeMsg writeMsgFunc) {
	// N26 / M07：升级终态统一通过持久 outbox 投递，主控按任务 ID 幂等 ACK 后才清除，绝不提前改写 state.json。
	if c.cfg != nil && c.cfg.DataDir != "" {
		if err := upgrade.EnsureLegacyRolledBackInOutbox(c.cfg.DataDir); err != nil {
			c.log.Warn("ensure legacy rolled_back in outbox failed", "err", err)
		}
		c.flushUpgradeOutboxOn(sessCtx, writeMsg)
		c.wakeOutboxRetry()
	}
	if pending := c.takePendingUpgradeResult(); pending != nil {
		if err := writeMsg(sessCtx, wire.TypeUpgradeResult, "", *pending); err != nil {
			c.log.Warn("send pending upgrade.result failed, re-stashing", "err", err)
			c.stashPendingUpgradeResult(*pending)
		}
	}
	// 非平滑切换子进程（如 OpenRC 重启或重启后重连）若处于 unconfirmed 且版本匹配，上报 installed（等待确认期满再上报 confirmed）。
	if !upgrade.IsUpgradeChild() && c.cfg != nil && c.cfg.DataDir != "" {
		if st, ok, err := upgrade.LoadState(c.cfg.DataDir); err == nil && ok &&
			st.Phase == upgrade.PhaseUnconfirmed && st.TargetVersion == c.agentVersion {
			if werr := writeMsg(sessCtx, wire.TypeUpgradeResult, "", wire.UpgradeResult{
				UpgradeID:    st.UpgradeID,
				TaskUID:      st.TaskUID,
				DBInstanceID: st.DBInstanceID,
				BinarySHA256: st.TargetSHA256,
				Generation:   st.Generation,
				OK:           true,
				Version:      c.agentVersion,
				Phase:        wire.UpgradePhaseInstalled,
			}); werr != nil && sessCtx.Err() == nil {
				c.log.Warn("send unconfirmed upgrade installed result failed", "upgrade_id", st.UpgradeID, "version", c.agentVersion, "err", werr)
			}
		}
	}
}

func (c *Client) flushUpgradeOutboxOn(sessCtx context.Context, writeMsg writeMsgFunc) {
	if c.cfg == nil || c.cfg.DataDir == "" || writeMsg == nil {
		return
	}
	entries, err := upgrade.LoadOutbox(c.cfg.DataDir)
	if err != nil {
		c.log.Error("load upgrade outbox failed", "reason_code", "outbox_read_failed", "entries", len(entries), "err", err)
		if len(entries) == 0 {
			return
		}
	}
	c.sendOutboxEntriesOn(sessCtx, writeMsg, entries)
}

func (c *Client) sendOutboxEntriesOn(sessCtx context.Context, writeMsg writeMsgFunc, entries []upgrade.OutboxEntry) {
	if writeMsg == nil {
		return
	}
	for _, e := range entries {
		res := wire.UpgradeResult{
			UpgradeID:    e.UpgradeID,
			TaskUID:      e.TaskUID,
			DBInstanceID: e.DBInstanceID,
			OK:           e.OK,
			Version:      e.Version,
			Phase:        e.Phase,
			Error:        e.Error,
			BinarySHA256: e.BinarySHA256,
			Generation:   e.Generation,
		}
		if err := writeMsg(sessCtx, wire.TypeUpgradeResult, "", res); err != nil {
			c.log.Warn("send upgrade outbox entry failed; will retry",
				"upgrade_id", e.UpgradeID, "task_uid", e.TaskUID, "phase", e.Phase, "err", err)
			return
		}
		// 若主控尚未声明 upgrade.v2（不支持 upgrade.result.ack），写成功后本地清理兼容旧主控；
		// 若主控支持 upgrade.v2，则保留在磁盘 outbox，等待主控下发 upgrade.result.ack 再清除。
		if !c.masterHasUpgradeV2.Load() && c.cfg != nil && c.cfg.DataDir != "" {
			_, _ = upgrade.AckOutboxExact(c.cfg.DataDir, e.UpgradeID, e.TaskUID, e.DBInstanceID, e.Phase, e.Generation)
		}
	}
}

// FlushUpgradeOutbox 立即尝试通过当前活跃会话发送持久 outbox 中的升级终态记录（N26 / M07）。
func (c *Client) FlushUpgradeOutbox() {
	c.wakeOutboxRetry()
	curCtx, curWrite := c.getActiveSession()
	if curWrite == nil {
		return
	}
	c.flushUpgradeOutboxOn(curCtx, curWrite)
}

// waitAndReportUpgradeInstalled 等待父进程完成磁盘正式文件替换并落盘 unconfirmed 状态后，再上报 installed。
func (c *Client) waitAndReportUpgradeInstalled(runCtx context.Context, upgradeID int64) {
	if c.cfg == nil || c.cfg.DataDir == "" {
		return
	}
	deadline := time.Now().Add(15 * time.Second)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if st, ok, err := upgrade.LoadState(c.cfg.DataDir); err == nil && ok &&
			st.Phase == upgrade.PhaseUnconfirmed &&
			st.TargetVersion == c.agentVersion &&
			(upgradeID == 0 || st.UpgradeID == upgradeID) {
			res := wire.UpgradeResult{
				UpgradeID:    st.UpgradeID,
				TaskUID:      st.TaskUID,
				DBInstanceID: st.DBInstanceID,
				BinarySHA256: st.TargetSHA256,
				Generation:   st.Generation,
				OK:           true,
				Version:      c.agentVersion,
				Phase:        wire.UpgradePhaseInstalled,
			}
			curCtx, curWrite := c.getActiveSession()
			if curWrite == nil || curWrite(curCtx, wire.TypeUpgradeResult, "", res) != nil {
				c.stashPendingUpgradeResult(res)
			}
			return
		}
		if time.Now().After(deadline) {
			c.log.Warn("timed out waiting for parent disk install state", "upgrade_id", upgradeID, "version", c.agentVersion)
			return
		}
		select {
		case <-runCtx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ReportUpgradeConfirmed 在观察期满并落盘 confirmed 后向主控上报已确认（M19 / N26 / FA-A-M07 / H12）。
func (c *Client) ReportUpgradeConfirmed(upgradeID int64) {
	if c.cfg != nil && c.cfg.DataDir != "" {
		// H12：若 ConfirmWithIdentity 已通过单次原子提交将 confirmed PendingDelivery 写入 state.json，直接触发发送与周期重试即可。
		if entries, lerr := upgrade.LoadOutbox(c.cfg.DataDir); lerr == nil {
			for _, e := range entries {
				if e.UpgradeID == upgradeID && strings.EqualFold(e.Phase, wire.UpgradePhaseConfirmed) {
					c.FlushUpgradeOutbox()
					return
				}
			}
		}
		if err := upgrade.EnqueueOutbox(c.cfg.DataDir, upgrade.OutboxEntry{
			UpgradeID: upgradeID,
			OK:        true,
			Version:   c.agentVersion,
			Phase:     wire.UpgradePhaseConfirmed,
		}); err != nil {
			c.log.Warn("enqueue confirmed upgrade outbox failed; falling back to in-memory delivery",
				"upgrade_id", upgradeID, "version", c.agentVersion, "err", err)
		} else {
			c.FlushUpgradeOutbox()
			return
		}
	}
	res := wire.UpgradeResult{
		UpgradeID: upgradeID,
		OK:        true,
		Version:   c.agentVersion,
		Phase:     wire.UpgradePhaseConfirmed,
	}
	curCtx, curWrite := c.getActiveSession()
	if curWrite == nil || curWrite(curCtx, wire.TypeUpgradeResult, "", res) != nil {
		c.stashPendingUpgradeResult(res)
	}
}

// sanitizeURLForLog 剥离 URL 中的凭据与查询参数，避免在日志/错误中泄露密钥或预签名令牌（FA-A-L05）。
func sanitizeURLForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return raw
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.Redacted()
}

func shouldMergeOnlineIPWithReporter(hasReporter bool, envRaw string, effTrafficInterval time.Duration) bool {
	if !hasReporter {
		return false
	}
	return shouldMergeOnlineIP(envRaw, effTrafficInterval)
}

func (c *Client) newSessionLogTailer(sessCtx context.Context, writeMsg writeMsgFunc) *logtail.Tailer {
	pathFor := c.logPathFor
	if pathFor == nil {
		pathFor = func(source string) string {
			if source == "agent" && c.cfg != nil {
				return c.cfg.Log.File
			}
			return ""
		}
	}
	return logtail.New(pathFor, func(chunk wire.LogsChunk) error {
		return writeMsg(sessCtx, wire.TypeLogsChunk, "", chunk)
	})
}

func (c *Client) startAccessRuleHitWorker(sessCtx context.Context, wg *sync.WaitGroup, writeMsg writeMsgFunc) func() {
	hitCh := make(chan wire.AccessRuleHit, 256)
	c.mgr.SetOnAccessRuleHit(func(hit wire.AccessRuleHit) {
		select {
		case hitCh <- hit:
		default:
		}
	})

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
	return func() { c.mgr.SetOnAccessRuleHit(nil) }
}

func (c *Client) startPolicyWorker(sessCtx context.Context, wg *sync.WaitGroup, onOverflow func()) *policyQueue {
	q := newPolicyQueue(c.log, defaultPolicyEventQueueLimit, onOverflow)
	wg.Add(1)
	go func() {
		defer wg.Done()
		q.run(sessCtx)
	}()
	return q
}

func (c *Client) startHeartbeatWorker(
	runCtx, sessCtx context.Context,
	wg *sync.WaitGroup,
	intervalSec int,
	writeMsg writeMsgFunc,
	sessCancel context.CancelFunc,
	closeAbort func(),
) {
	hbInterval := time.Duration(intervalSec) * time.Second
	if hbInterval <= 0 {
		hbInterval = 15 * time.Second
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		sendHB := func() (retErr error) {
			done := watchdog.Begin("agent_heartbeat")
			defer func() { done(retErr) }()
			hb := c.sampler.Sample(c.revision.Load())
			// R-02：队列中尚有待补报历史流量（可能含离线多日 NetSnapshots）时，心跳暂不附带累计网卡计数，
			// 避免主控抢先推进 nodes.last_net_at 导致后续历史网卡快照被跳过。
			if c.reporter != nil && c.reporter.HasPending() {
				hb.NetRxTotal = 0
				hb.NetTxTotal = 0
			}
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
			if runCtx.Err() == nil {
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
					if runCtx.Err() == nil {
						c.log.Warn("send heartbeat failed", "err", err)
					}
					sessCancel()
					closeAbort()
					return
				}
			}
		}
	}()
}

func (c *Client) startTrafficSender(
	runCtx, sessCtx context.Context,
	wg *sync.WaitGroup,
	intervalSec int,
	includeOnlineIP bool,
	writeMsg writeMsgFunc,
	sessCancel context.CancelFunc,
	closeAbort func(),
) {
	if c.mgr == nil || c.reporter == nil {
		return
	}
	trInterval := time.Duration(intervalSec) * time.Second
	if c.trafficIntervalFixed {
		trInterval = c.currentTrafficInterval()
	} else if trInterval <= 0 {
		trInterval = 30 * time.Second
	}
	// 新会话建立时重置在途序号与退避窗口，确保队头未确认批次立即重发。
	c.trafficInFlightSeq.Store(0)
	c.trafficNackUntil.Store(0)

	wg.Add(1)
	go func() {
		defer wg.Done()

		sendPending := func(forceResend bool) bool {
			if until := c.trafficNackUntil.Load(); until > 0 {
				if time.Now().UnixNano() < until {
					// T-05：处于 NACK 退避窗口内，30s 定时器的 forceResend 不得绕过退避提前重发。
					return true
				}
				c.trafficNackUntil.CompareAndSwap(until, 0)
			}
			// R2-09 / R4-H10：计费流量与在线用户列表分离发送；取队头前检查 switching 冻结屏障，避免切换封账期间并发发送。
			c.trafficOpMu.Lock()
			if c.switching.Load() {
				c.trafficOpMu.Unlock()
				return true
			}
			pendingRep, ok := c.reporter.Pending(nil)
			c.trafficOpMu.Unlock()
			if !ok {
				c.trafficInFlightSeq.Store(0)
				return false
			}
			if !forceResend && c.trafficInFlightSeq.Load() == pendingRep.Seq {
				return true
			}
			c.trafficInFlightSeq.Store(pendingRep.Seq)
			if err := writeMsg(sessCtx, wire.TypeTrafficReport, "", pendingRep); err != nil {
				c.trafficInFlightSeq.Store(0)
				if runCtx.Err() == nil {
					c.log.Warn("send traffic report failed", "seq", pendingRep.Seq, "err", err)
				}
				sessCancel()
				closeAbort()
				return false
			}
			return true
		}

		var lastHadOnline bool
		var lastOnlineIPNonEmpty bool
		var lastSentPolicyRev int64

		// 重连后立即发送队头未确认批次（含离线期间落盘和升级交接的批次）。
		sendPending(true)

		ticker := time.NewTicker(trInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-c.trafficSendCh:
				sendPending(false)
			case <-ticker.C:
				sendPending(true)
				if sessCtx.Err() != nil {
					return
				}
				// R2-09：在线用户列表独立以 Seq=0 发送（空载跳过，仅在有在线用户或刚从在线变为离线时发送），
				// 并对完整 Envelope 做 1 MiB 硬预算截断保护，绝不阻塞计费批次。
				online := c.onlineUsers()
				if len(online) > 0 || lastHadOnline {
					boundedOnline, truncated := boundOnlineUsersToEnvelopeBudget(online, maxOnlineEnvelopeBytes)
					if truncated {
						c.log.Warn("online users report truncated to fit WS envelope budget",
							"total_users", len(online), "sent_users", len(boundedOnline), "budget_bytes", maxOnlineEnvelopeBytes)
					}
					rep := wire.TrafficReport{
						Seq:            0,
						Time:           time.Now().Unix(),
						Online:         boundedOnline,
						OnlineSnapshot: true,
					}
					if err := writeMsg(sessCtx, wire.TypeTrafficReport, "", rep); err != nil {
						if runCtx.Err() == nil {
							c.log.Warn("send online traffic report failed", "err", err)
						}
						sessCancel()
						closeAbort()
						return
					}
					lastHadOnline = len(online) > 0
				}
				if includeOnlineIP {
					ipRep := c.mgr.CollectOnlineIPReport()
					if shouldSendOnlineIPReport(ipRep, lastOnlineIPNonEmpty, lastSentPolicyRev) {
						if err := writeMsg(sessCtx, wire.TypeOnlineIPReport, "", ipRep); err != nil {
							if runCtx.Err() == nil {
								c.log.Warn("send online_ip.report failed, reconnecting", "err", err)
							}
							// X01：写失败不得静默退出发送协程却不断开 WS（否则节点假在线而计费上报永久停止）。
							sessCancel()
							closeAbort()
							return
						}
						lastOnlineIPNonEmpty = len(ipRep.Users) > 0
						lastSentPolicyRev = ipRep.PolicyRevision
					}
				}
			}
		}
	}()
}

const (
	defaultOnlineIPReportInterval = 30 * time.Second
	maxOnlineEnvelopeBytes        = 960 * 1024 // < 1 MiB WS maxMessageSize，为 Envelope 留足安全余量（R2-09）
)

// boundOnlineUsersToEnvelopeBudget 对独立发送的 Seq=0 在线用户报文按完整 wire.Envelope 编码长度做硬预算保护（R2-09）。
func boundOnlineUsersToEnvelopeBudget(online []wire.OnlineUser, maxBytes int) ([]wire.OnlineUser, bool) {
	if len(online) == 0 || maxBytes <= 0 {
		return online, false
	}
	fits := func(n int) bool {
		raw, err := json.Marshal(wire.TrafficReport{
			Seq:    0,
			Time:   time.Now().Unix(),
			Online: online[:n],
		})
		if err != nil {
			return false
		}
		env, err := json.Marshal(wire.Envelope{
			Type: wire.TypeTrafficReport,
			Data: raw,
		})
		return err == nil && len(env) <= maxBytes
	}
	if fits(len(online)) {
		return online, false
	}
	lo, hi := 0, len(online)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if fits(mid) {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return online[:lo], true
}

// shouldMergeOnlineIP 仅当流量间隔严格等于默认在线 IP 上报间隔（30s）且未设置环境变量覆盖时返回 true（X07.2）。
func shouldMergeOnlineIP(envVal string, trafficInterval time.Duration) bool {
	if strings.TrimSpace(envVal) != "" {
		return false
	}
	return trafficInterval == defaultOnlineIPReportInterval
}

// shouldSendOnlineIPReport 判断本周期是否需要发送 online_ip.report：
// 有在线用户、刚从非空变为清空、或 PolicyRevision 相对上次已回执版本发生变化（T-03 / R2-14，避免空载节点不回执策略导致主控每 15s 重发）。
func shouldSendOnlineIPReport(rep wire.OnlineIPReport, lastNonEmpty bool, lastSentPolicyRev int64) bool {
	if len(rep.Users) > 0 || lastNonEmpty {
		return true
	}
	return rep.PolicyRevision > 0 && rep.PolicyRevision != lastSentPolicyRev
}

func (c *Client) startOnlineIPWorker(
	runCtx, sessCtx context.Context,
	wg *sync.WaitGroup,
	writeMsg writeMsgFunc,
	sessCancel context.CancelFunc,
	closeAbort func(),
) {
	if c.mgr == nil {
		return
	}
	reportSec := 30
	if raw := strings.TrimSpace(os.Getenv("ZPROXY_ONLINE_IP_REPORT_SEC")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 1 && v <= 300 {
			reportSec = v
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		var lastNonEmpty bool
		var lastSentPolicyRev int64
		t := time.NewTicker(time.Duration(reportSec) * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-t.C:
				rep := c.mgr.CollectOnlineIPReport()
				if !shouldSendOnlineIPReport(rep, lastNonEmpty, lastSentPolicyRev) {
					continue
				}
				if !c.sendOrReconnect(
					runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
					wire.TypeOnlineIPReport, "online_ip.report", rep, nil,
				) {
					return
				}
				lastNonEmpty = len(rep.Users) > 0
				lastSentPolicyRev = rep.PolicyRevision
			}
		}
	}()
}

// clearOnlineIPPolicyFailOpen 在等待会话策略协程全部退出后清空在线 IP 限制策略，避免主控断连期间误拦截。
func (c *Client) clearOnlineIPPolicyFailOpen() {
	if c.mgr == nil {
		return
	}
	clearCtx, clearCancel := context.WithTimeout(context.Background(), 2*time.Second)
	c.mgr.ClearOnlineIPPolicy(clearCtx)
	clearCancel()
}

// startIPBlockReportWorker 每 10 秒聚合上报来源 IP 屏蔽拦截计数与认证失败（无内容不发）。
func (c *Client) startIPBlockReportWorker(
	runCtx, sessCtx context.Context,
	wg *sync.WaitGroup,
	writeMsg writeMsgFunc,
	sessCancel context.CancelFunc,
	closeAbort func(),
) {
	if c.mgr == nil {
		return
	}
	reportSec := 10
	if raw := strings.TrimSpace(os.Getenv("ZPROXY_IPBLOCK_REPORT_SEC")); raw != "" {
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
				rep, ok := c.mgr.CollectIPBlockReport(sessCtx)
				if !ok {
					continue
				}
				if !c.sendOrReconnect(
					runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
					wire.TypeIPBlockReport, "ip_block.report", rep,
					func() { c.mgr.RequeueIPBlockReport(rep) },
				) {
					return
				}
			}
		}
	}()
}

// startIPListReportWorker 在会话建立时上报一次当前状态，并每 10 秒增量上报 IP 名单命中与状态变化。
func (c *Client) startIPListReportWorker(
	runCtx, sessCtx context.Context,
	wg *sync.WaitGroup,
	writeMsg writeMsgFunc,
	sessCancel context.CancelFunc,
	closeAbort func(),
) {
	if c.mgr == nil {
		return
	}
	reportSec := 10
	if raw := strings.TrimSpace(os.Getenv("ZPROXY_IPLIST_REPORT_SEC")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 1 && v <= 300 {
			reportSec = v
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		// 会话重连后立即重新上报一次状态
		if rep, ok := c.mgr.CollectIPListReport(true); ok {
			if !c.sendOrReconnect(
				runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
				wire.TypeIPListReport, "initial ip_list.report", rep,
				func() { c.mgr.RequeueIPListReport(rep) },
			) {
				return
			}
		}
		t := time.NewTicker(time.Duration(reportSec) * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-t.C:
				rep, ok := c.mgr.CollectIPListReport(false)
				if !ok {
					continue
				}
				if !c.sendOrReconnect(
					runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
					wire.TypeIPListReport, "ip_list.report", rep,
					func() { c.mgr.RequeueIPListReport(rep) },
				) {
					return
				}
			}
		}
	}()
}

// startPortGuardReportWorker 在连接建立时立即上报一次当前状态，并每 60 秒上报一次丢弃统计增量。
func (c *Client) startPortGuardReportWorker(
	runCtx, sessCtx context.Context,
	wg *sync.WaitGroup,
	writeMsg writeMsgFunc,
	sessCancel context.CancelFunc,
	closeAbort func(),
) {
	if c.mgr == nil {
		return
	}
	dropSec := 60
	if raw := strings.TrimSpace(os.Getenv("ZPROXY_PORTGUARD_DROP_SEC")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= 1 && v <= 600 {
			dropSec = v
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		// 连接建立时立即上报一次状态
		initRep := c.mgr.CollectPortGuardReport(false)
		if !c.sendOrReconnect(
			runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
			wire.TypePortGuardReport, "initial port_guard.report", initRep, nil,
		) {
			return
		}
		t := time.NewTicker(time.Duration(dropSec) * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-t.C:
				rep := c.mgr.CollectPortGuardReport(true)
				if len(rep.Drops) == 0 {
					continue
				}
				if !c.sendOrReconnect(
					runCtx, sessCtx, writeMsg, sessCancel, closeAbort,
					wire.TypePortGuardReport, "port_guard.report drops", rep,
					func() { c.mgr.RequeuePortGuardDrops(rep.Drops) },
				) {
					return
				}
			}
		}
	}()
}
