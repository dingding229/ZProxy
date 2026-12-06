// Package client 实现 Agent 与主控之间的 WebSocket 长连接、退避重连、握手与消息处理。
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
	"zproxy/internal/agent/sysinfo"
	"zproxy/internal/buildinfo"
	"zproxy/internal/wire"
)

const (
	maxMessageSize       = 1 << 20 // 1 MiB
	defaultMinBackoff    = 1 * time.Second
	defaultMaxBackoff    = 60 * time.Second
	defaultAuthBackoff   = 60 * time.Second
	defaultDialTimeout   = 15 * time.Second
	defaultWriteTimeout  = 10 * time.Second
	defaultWelcomeWait   = 15 * time.Second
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

type Client struct {
	cfg             *config.Config
	log             *slog.Logger
	sampler         *sysinfo.Sampler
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

	// 收到 SIGTERM/ctx 取消时发送 1001 GoingAway 关闭帧。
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

	// 4. 读循环。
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
		c.handleMessage(sessCtx, menv, writeMsg)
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

func (c *Client) handleMessage(
	ctx context.Context,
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
		c.revision.Store(apply.Revision)
		res := wire.ConfigResult{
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
		if err := writeMsg(ctx, wire.TypeConfigResult, env.ID, res); err != nil && ctx.Err() == nil {
			c.log.Warn("send config.result failed", "revision", apply.Revision, "err", err)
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
