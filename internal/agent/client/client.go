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
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/sysinfo"
	"zproxy/internal/agent/traffic"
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

func WithProtocolVersion(v int) Option {
	return func(c *Client) {
		c.protocolVersion = v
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

	revision atomic.Int64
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
	}
	return c
}

type connOutcome int

const (
	outcomeTransient connOutcome = iota
	outcomeAuthOrProto
	outcomeShutdown
)

// Run 持续保持与主控的连接，直到 ctx 被取消。
func (c *Client) Run(ctx context.Context) error {
	defer c.flushPendingTraffic()

	backoff := c.minBackoff
	for {
		if ctx.Err() != nil {
			return nil
		}

		connected, outcome, err := c.runOnce(ctx)
		if outcome == outcomeShutdown || ctx.Err() != nil {
			return nil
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
	if err := c.reporter.FlushToDisk(snap); err != nil {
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
	hello := wire.Hello{
		AgentVersion:    c.agentVersion,
		ProtocolVersion: c.protocolVersion,
		Revision:        c.revision.Load(),
		SysInfo:         sysinfo.Collect(),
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

	c.log.Info("connected to master",
		"node_id", welcome.NodeID,
		"node", welcome.NodeName,
		"heartbeat_sec", welcome.HeartbeatIntervalSec,
		"traffic_sec", welcome.TrafficIntervalSec,
	)

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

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
			if c.mgr != nil {
				hb.ProxyConns = c.mgr.Tracker().Count()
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
					snap := c.mgr.Stats().Snapshot()
					rep, err := c.reporter.CollectAndSave(snap, c.onlineUsers())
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
		c.handleMessage(ctx, sessCtx, menv, writeMsg)
	}

	sessCancel()
	if ctx.Err() != nil {
		closeGraceful()
		wg.Wait()
		return true, outcomeShutdown, nil
	}
	closeAbort()
	wg.Wait()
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
		if err := writeMsg(sessCtx, wire.TypeConfigResult, env.ID, res); err != nil && sessCtx.Err() == nil {
			c.log.Warn("send config.result failed", "revision", apply.Revision, "err", err)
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
		}
		if err := writeMsg(sessCtx, wire.TypeConnListResp, env.ID, resp); err != nil && sessCtx.Err() == nil {
			c.log.Warn("send conn.list.resp failed", "err", err)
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
			}
			if req.UserID > 0 {
				c.mgr.Tracker().KillUser(req.UserID)
			}
		}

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

// withJitter 给退避时长加上 ±20% 抖动。
func withJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	factor := 0.8 + rand.Float64()*0.4 // [0.8, 1.2)
	return time.Duration(float64(d) * factor)
}
