package probe

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"zproxy/internal/wire"
)

const (
	relayChallengeLen        = 32
	relayHMACLen             = sha256.Size
	relayListenMaxTTLSec     = 25
	relayListenMaxConcurrent = 128
	relayListenMaxTotalConns = 2048
	relayConnTimeout         = 3 * time.Second
	relayDialMaxCandidates   = 16
	relayDialMaxFallbacks    = 2
	relayDialMaxTimeoutMs    = 3000
	relayDialConcurrency     = 8
	relayVerifySamples       = 3
)

// RelayListener 管理落地节点上的临时中转路径探测监听（同时最多 1 个）。
// 并发上限 128（超并发仅关闭该连接并继续监听），累计上限 2048；绝不记录 nonce 或 HMAC。
type RelayListener struct {
	active atomic.Bool

	onPortOpen  func(ctx context.Context, port int)
	onPortClose func(port int)

	// 供单测覆盖默认上限；零值使用生产常量。
	maxConcurrent int
	maxTotalConns int
	connTimeout   time.Duration
	maxTTL        time.Duration
	listenAddr    string
}

func NewRelayListener() *RelayListener {
	return &RelayListener{}
}

// SetPortHooks 设置监听端口打开/关闭回调（用于端口防护临时放行与撤回）。
func (rl *RelayListener) SetPortHooks(onOpen func(ctx context.Context, port int), onClose func(port int)) {
	rl.onPortOpen = onOpen
	rl.onPortClose = onClose
}

func (rl *RelayListener) effectiveMaxConcurrent() int {
	if rl.maxConcurrent > 0 {
		return rl.maxConcurrent
	}
	return relayListenMaxConcurrent
}

func (rl *RelayListener) effectiveMaxTotalConns() int {
	if rl.maxTotalConns > 0 {
		return rl.maxTotalConns
	}
	return relayListenMaxTotalConns
}

func (rl *RelayListener) effectiveConnTimeout() time.Duration {
	if rl.connTimeout > 0 {
		return rl.connTimeout
	}
	return relayConnTimeout
}

func (rl *RelayListener) effectiveMaxTTL() time.Duration {
	if rl.maxTTL > 0 {
		return rl.maxTTL
	}
	return relayListenMaxTTLSec * time.Second
}

func decodeRelayNonce(raw string) ([]byte, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 32 || len(s) > 128 || len(s)%2 != 0 {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) < 16 || len(b) > 64 {
		return nil, false
	}
	return b, true
}

// Start 在随机端口启动支持 IPv4+IPv6 的临时 TCP 挑战应答监听，监听成功（及端口防护临时放行完成）后才返回端口。
// 到期、sessCtx 取消（会话断开/进程退出）或达到累计连接上限后自动关闭监听、撤回临时放行并释放槽位。
func (rl *RelayListener) Start(sessCtx context.Context, req wire.RelayListenReq) wire.ProbeRunResp {
	nonce, ok := decodeRelayNonce(req.Nonce)
	if !ok {
		return wire.ProbeRunResp{
			Kind:        wire.ProbeKindRelayListen,
			RelayListen: &wire.RelayListenResp{Error: "invalid_request"},
		}
	}
	if !rl.active.CompareAndSwap(false, true) {
		return wire.ProbeRunResp{
			Kind:        wire.ProbeKindRelayListen,
			RelayListen: &wire.RelayListenResp{Error: "busy"},
		}
	}

	ttl := time.Duration(req.TTLSec) * time.Second
	maxTTL := rl.effectiveMaxTTL()
	if ttl <= 0 || ttl > maxTTL {
		ttl = maxTTL
	}

	addr := rl.listenAddr
	if addr == "" {
		addr = ":0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil && rl.listenAddr == "" {
		ln, err = net.Listen("tcp4", "0.0.0.0:0")
	}
	if err != nil {
		rl.active.Store(false)
		return wire.ProbeRunResp{
			Kind:        wire.ProbeKindRelayListen,
			RelayListen: &wire.RelayListenResp{Error: "listen_failed"},
		}
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		_ = ln.Close()
		rl.active.Store(false)
		return wire.ProbeRunResp{
			Kind:        wire.ProbeKindRelayListen,
			RelayListen: &wire.RelayListenResp{Error: "listen_failed"},
		}
	}
	port := tcpAddr.Port

	if rl.onPortOpen != nil {
		rl.onPortOpen(sessCtx, port)
	}

	lctx, cancel := context.WithTimeout(sessCtx, ttl)
	maxConcurrent := rl.effectiveMaxConcurrent()
	maxTotal := rl.effectiveMaxTotalConns()
	connTimeout := rl.effectiveConnTimeout()

	go func() {
		<-lctx.Done()
		_ = ln.Close()
	}()

	go func() {
		defer rl.active.Store(false)
		defer func() {
			if rl.onPortClose != nil {
				rl.onPortClose(port)
			}
		}()
		defer cancel()
		defer ln.Close()

		sem := make(chan struct{}, maxConcurrent)
		var wg sync.WaitGroup
		totalAccepted := 0
		for {
			conn, err := ln.Accept()
			if err != nil {
				break
			}
			totalAccepted++
			if totalAccepted > maxTotal {
				_ = conn.Close()
				break
			}
			select {
			case sem <- struct{}{}:
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					defer func() { <-sem }()
					serveRelayChallengeConn(c, nonce, connTimeout)
				}(conn)
			default:
				// 超出并发上限时直接关闭该连接，但继续监听后续连接。
				_ = conn.Close()
			}
			if totalAccepted >= maxTotal {
				_ = ln.Close()
				break
			}
		}
		wg.Wait()
	}()

	return wire.ProbeRunResp{
		Kind:        wire.ProbeKindRelayListen,
		RelayListen: &wire.RelayListenResp{Port: port},
	}
}

func serveRelayChallengeConn(conn net.Conn, nonce []byte, timeout time.Duration) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var challenge [relayChallengeLen]byte
	if _, err := io.ReadFull(conn, challenge[:]); err != nil {
		// 错误长度或超时直接断开，不返回任何可识别信息。
		return
	}
	mac := hmac.New(sha256.New, nonce)
	_, _ = mac.Write(challenge[:])
	resp := mac.Sum(nil)
	_, _ = conn.Write(resp)
}

// RunRelayDial 在转发节点上直接走本机网络探测落地节点候选地址。
// 监听端口与回退端口并行探测（监听端口验证成功或 mismatch 优先），单候选最坏约 singleTimeout。
func RunRelayDial(ctx context.Context, req wire.RelayDialReq) wire.ProbeRunResp {
	nonce, ok := decodeRelayNonce(req.Nonce)
	if !ok || req.Port < 1 || req.Port > 65535 {
		return wire.ProbeRunResp{
			Kind:      wire.ProbeKindRelayDial,
			RelayDial: &wire.RelayDialResp{Error: "invalid_request"},
		}
	}

	candidates := make([]string, 0, len(req.Candidates))
	for _, raw := range req.Candidates {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		candidates = append(candidates, s)
		if len(candidates) >= relayDialMaxCandidates {
			break
		}
	}

	fallbacks := make([]int, 0, relayDialMaxFallbacks)
	for _, p := range req.FallbackPorts {
		if p < 1 || p > 65535 || p == req.Port {
			continue
		}
		fallbacks = append(fallbacks, p)
		if len(fallbacks) >= relayDialMaxFallbacks {
			break
		}
	}

	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 || timeoutMs > relayDialMaxTimeoutMs {
		timeoutMs = relayDialMaxTimeoutMs
	}
	if timeoutMs < 200 {
		timeoutMs = 200
	}
	singleTimeout := time.Duration(timeoutMs) * time.Millisecond

	results := make([]wire.RelayDialResult, len(candidates))
	sem := make(chan struct{}, relayDialConcurrency)
	var wg sync.WaitGroup

	for i, addr := range candidates {
		wg.Add(1)
		go func(idx int, targetAddr string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = wire.RelayDialResult{
					Address: targetAddr,
					Status:  wire.RelayProbeStatusUnreachable,
					Error:   "timeout",
				}
				return
			}
			results[idx] = probeRelayCandidate(ctx, targetAddr, req.Port, nonce, fallbacks, singleTimeout)
		}(i, addr)
	}
	wg.Wait()

	return wire.ProbeRunResp{
		Kind:      wire.ProbeKindRelayDial,
		RelayDial: &wire.RelayDialResp{Results: results},
	}
}

func probeRelayCandidate(
	ctx context.Context,
	addr string,
	listenPort int,
	nonce []byte,
	fallbackPorts []int,
	singleTimeout time.Duration,
) wire.RelayDialResult {
	// 单候选整体预算：包含首连、额外采样与并行回退端口探测。
	candDeadline := time.Now().Add(singleTimeout)

	// 并行探测回退端口，确保不可达候选最坏耗时保持在约 singleTimeout（~3s）以内。
	type fbResult struct {
		ok        bool
		latencyMs int
	}
	fbCtx, fbCancel := context.WithCancel(ctx)
	defer fbCancel()
	var fbCh chan fbResult
	if len(fallbackPorts) > 0 {
		fbCh = make(chan fbResult, len(fallbackPorts))
		for _, fp := range fallbackPorts {
			go func(port int) {
				ms, err := dialRelayTCPOnly(fbCtx, addr, port, singleTimeout)
				fbCh <- fbResult{ok: err == nil, latencyMs: ms}
			}(fp)
		}
	}

	latMs, verified, mismatch, dialErr := dialAndVerifyRelay(ctx, addr, listenPort, nonce, singleTimeout)
	if verified {
		fbCancel()
		minLat := latMs
		for i := 1; i < relayVerifySamples; i++ {
			rem := time.Until(candDeadline)
			if ctx.Err() != nil || rem < 50*time.Millisecond {
				break
			}
			ms, ok, _, _ := dialAndVerifyRelay(ctx, addr, listenPort, nonce, rem)
			if ok && ms < minLat {
				minLat = ms
			}
		}
		return wire.RelayDialResult{
			Address:   addr,
			Status:    wire.RelayProbeStatusVerified,
			LatencyMs: minLat,
		}
	}
	if mismatch {
		// 监听端口已建连但挑战应答不对，明确记 mismatch，绝不当成可用或回退。
		fbCancel()
		return wire.RelayDialResult{
			Address: addr,
			Status:  wire.RelayProbeStatusMismatch,
			Error:   "mismatch",
		}
	}

	// 监听端口不可达时，收集并行回退端口的结果（任一回退成功即记 reachable，取最小延迟）。
	if fbCh != nil {
		bestFB := -1
		for i := 0; i < len(fallbackPorts); i++ {
			res := <-fbCh
			if res.ok && (bestFB < 0 || res.latencyMs < bestFB) {
				bestFB = res.latencyMs
			}
		}
		if bestFB >= 0 {
			return wire.RelayDialResult{
				Address:   addr,
				Status:    wire.RelayProbeStatusReachable,
				LatencyMs: bestFB,
			}
		}
	}

	return wire.RelayDialResult{
		Address: addr,
		Status:  wire.RelayProbeStatusUnreachable,
		Error:   classifyRelayDialError(dialErr),
	}
}

func dialAndVerifyRelay(
	ctx context.Context,
	addr string,
	port int,
	nonce []byte,
	timeout time.Duration,
) (latencyMs int, verified bool, mismatch bool, dialErr error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// 直接走本机网络，不经过分流出站。
	dialer := &net.Dialer{Timeout: timeout}
	target := net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(port))
	t0 := time.Now()
	conn, err := dialer.DialContext(dctx, "tcp", target)
	if err != nil {
		return 0, false, false, err
	}
	dialDur := time.Since(t0)
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	var challenge [relayChallengeLen]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return 0, false, true, nil
	}
	if _, err := conn.Write(challenge[:]); err != nil {
		return 0, false, true, nil
	}
	var got [relayHMACLen]byte
	if _, err := io.ReadFull(conn, got[:]); err != nil {
		return 0, false, true, nil
	}
	mac := hmac.New(sha256.New, nonce)
	_, _ = mac.Write(challenge[:])
	expected := mac.Sum(nil)
	if !hmac.Equal(got[:], expected) {
		return 0, false, true, nil
	}
	return int(dialDur.Milliseconds()), true, false, nil
}

func dialRelayTCPOnly(ctx context.Context, addr string, port int, timeout time.Duration) (int, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: timeout}
	target := net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(port))
	t0 := time.Now()
	conn, err := dialer.DialContext(dctx, "tcp", target)
	if err != nil {
		return 0, err
	}
	dur := time.Since(t0)
	_ = conn.Close()
	return int(dur.Milliseconds()), nil
}

func classifyRelayDialError(err error) string {
	if err == nil {
		return "unreachable"
	}
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	default:
		return "unreachable"
	}
}
