package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func mustRandomNonce(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b)
}

func waitPortClosed(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return
		}
		_ = c.Close()
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected %s to be closed within %v", addr, timeout)
}

func TestRelayListenerVerifiedAndBusyAndSessionCancel(t *testing.T) {
	rl := NewRelayListener()
	nonce := mustRandomNonce(t)

	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()

	resp := rl.Start(sessCtx, wire.RelayListenReq{Nonce: nonce, TTLSec: 20})
	if resp.RelayListen == nil || resp.RelayListen.Error != "" || resp.RelayListen.Port <= 0 {
		t.Fatalf("unexpected listen resp: %+v", resp)
	}
	port := resp.RelayListen.Port

	// 同时最多 1 个监听
	busy := rl.Start(sessCtx, wire.RelayListenReq{Nonce: nonce, TTLSec: 20})
	if busy.RelayListen == nil || busy.RelayListen.Error != "busy" {
		t.Fatalf("expected busy on concurrent start, got %+v", busy)
	}

	// 正常挑战应答 -> verified
	dialResp := RunRelayDial(context.Background(), wire.RelayDialReq{
		Candidates: []string{"127.0.0.1"},
		Port:       port,
		Nonce:      nonce,
		TimeoutMs:  2000,
	})
	if dialResp.RelayDial == nil || len(dialResp.RelayDial.Results) != 1 {
		t.Fatalf("unexpected dial resp: %+v", dialResp)
	}
	r := dialResp.RelayDial.Results[0]
	if r.Status != wire.RelayProbeStatusVerified || r.Error != "" {
		t.Fatalf("expected verified, got %+v", r)
	}

	// 会话断开 -> 监听立即关闭并释放槽位
	sessCancel()
	waitPortClosed(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)

	// 槽位释放后可再次启动
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	deadline := time.Now().Add(2 * time.Second)
	for {
		again := rl.Start(ctx2, wire.RelayListenReq{Nonce: nonce, TTLSec: 5})
		if again.RelayListen != nil && again.RelayListen.Error == "" && again.RelayListen.Port > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected listener slot released after session cancel, got %+v", again)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRelayListenerTTLAndMaxConnsAndBadChallenge(t *testing.T) {
	// 1. TTL 到期关闭
	rlTTL := NewRelayListener()
	rlTTL.maxTTL = 250 * time.Millisecond
	nonce := mustRandomNonce(t)
	resp := rlTTL.Start(context.Background(), wire.RelayListenReq{Nonce: nonce, TTLSec: 20})
	if resp.RelayListen == nil || resp.RelayListen.Port <= 0 {
		t.Fatalf("start ttl listener: %+v", resp)
	}
	waitPortClosed(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(resp.RelayListen.Port)), 2*time.Second)

	// 2. 错误长度挑战不返回任何可识别信息
	rlBad := NewRelayListener()
	rlBad.connTimeout = 200 * time.Millisecond
	ctxBad, cancelBad := context.WithCancel(context.Background())
	defer cancelBad()
	respBad := rlBad.Start(ctxBad, wire.RelayListenReq{Nonce: nonce, TTLSec: 10})
	if respBad.RelayListen == nil || respBad.RelayListen.Port <= 0 {
		t.Fatalf("start bad-challenge listener: %+v", respBad)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(respBad.RelayListen.Port)), time.Second)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	_, _ = conn.Write([]byte("short"))
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	got, _ := io.ReadAll(conn)
	_ = conn.Close()
	if len(got) != 0 {
		t.Fatalf("expected 0 bytes on bad challenge, got %d bytes", len(got))
	}
	cancelBad()

	// 3. 累计连接数上限
	rlCap := NewRelayListener()
	rlCap.maxTotalConns = 3
	ctxCap, cancelCap := context.WithCancel(context.Background())
	defer cancelCap()
	respCap := rlCap.Start(ctxCap, wire.RelayListenReq{Nonce: nonce, TTLSec: 10})
	if respCap.RelayListen == nil || respCap.RelayListen.Port <= 0 {
		t.Fatalf("start cap listener: %+v", respCap)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(respCap.RelayListen.Port))
	for i := 0; i < 3; i++ {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		_ = c.Close()
	}
	waitPortClosed(t, addr, 2*time.Second)
}

func TestRelayDialMismatchFallbackAndErrorClassification(t *testing.T) {
	// 1. 身份不符（不同 nonce 的监听）-> mismatch，绝不回退或当成可用
	otherRL := NewRelayListener()
	otherCtx, otherCancel := context.WithCancel(context.Background())
	defer otherCancel()
	otherNonce := mustRandomNonce(t)
	otherResp := otherRL.Start(otherCtx, wire.RelayListenReq{Nonce: otherNonce, TTLSec: 10})
	if otherResp.RelayListen == nil || otherResp.RelayListen.Port <= 0 {
		t.Fatalf("start other listener: %+v", otherResp)
	}

	// 启动一个回退 TCP 端口
	fbLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fallback: %v", err)
	}
	defer fbLn.Close()
	go func() {
		for {
			c, err := fbLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	fbPort := fbLn.Addr().(*net.TCPAddr).Port

	myNonce := mustRandomNonce(t)
	mismatchResp := RunRelayDial(context.Background(), wire.RelayDialReq{
		Candidates:    []string{"127.0.0.1"},
		Port:          otherResp.RelayListen.Port,
		Nonce:         myNonce,
		FallbackPorts: []int{fbPort},
		TimeoutMs:     1500,
	})
	if len(mismatchResp.RelayDial.Results) != 1 {
		t.Fatalf("expected 1 result, got %+v", mismatchResp)
	}
	if r := mismatchResp.RelayDial.Results[0]; r.Status != wire.RelayProbeStatusMismatch || r.Error != "mismatch" {
		t.Fatalf("expected mismatch (without fallback), got %+v", r)
	}

	// 2. 主端口 refused + 回退端口可通 -> reachable（未确认身份）
	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	fbResp := RunRelayDial(context.Background(), wire.RelayDialReq{
		Candidates:    []string{"127.0.0.1"},
		Port:          closedPort,
		Nonce:         myNonce,
		FallbackPorts: []int{fbPort},
		TimeoutMs:     1500,
	})
	if r := fbResp.RelayDial.Results[0]; r.Status != wire.RelayProbeStatusReachable || r.Error != "" {
		t.Fatalf("expected reachable via fallback port, got %+v", r)
	}

	// 3. 主端口 refused 且无回退端口 -> unreachable + error=refused
	refusedResp := RunRelayDial(context.Background(), wire.RelayDialReq{
		Candidates: []string{"127.0.0.1"},
		Port:       closedPort,
		Nonce:      myNonce,
		TimeoutMs:  1500,
	})
	if r := refusedResp.RelayDial.Results[0]; r.Status != wire.RelayProbeStatusUnreachable || r.Error != "refused" {
		t.Fatalf("expected unreachable/refused, got %+v", r)
	}

	// 4. 超时分类（TEST-NET-2 198.51.100.1 或 context deadline）
	timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer timeoutCancel()
	if got := classifyRelayDialError(context.DeadlineExceeded); got != "timeout" {
		t.Fatalf("expected timeout classification, got %q", got)
	}
	_ = timeoutCtx
}

func TestRelayDialIPv6(t *testing.T) {
	// 检查容器是否支持 IPv6 loopback
	probeLn, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable in this environment: %v", err)
	}
	_ = probeLn.Close()

	rl := NewRelayListener()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nonce := mustRandomNonce(t)
	resp := rl.Start(ctx, wire.RelayListenReq{Nonce: nonce, TTLSec: 10})
	if resp.RelayListen == nil || resp.RelayListen.Port <= 0 {
		t.Fatalf("start ipv6 listener: %+v", resp)
	}
	dialResp := RunRelayDial(context.Background(), wire.RelayDialReq{
		Candidates: []string{"::1"},
		Port:       resp.RelayListen.Port,
		Nonce:      nonce,
		TimeoutMs:  2000,
	})
	if r := dialResp.RelayDial.Results[0]; r.Status != wire.RelayProbeStatusVerified || r.Error != "" {
		t.Fatalf("expected IPv6 verified, got %+v", r)
	}
}

func TestRelayListenerHighFanout16Sources8Candidates(t *testing.T) {
	rl := NewRelayListener()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var openedPort, closedPort atomic.Int32
	rl.SetPortHooks(
		func(_ context.Context, port int) { openedPort.Store(int32(port)) },
		func(port int) { closedPort.Store(int32(port)) },
	)

	nonce := mustRandomNonce(t)
	resp := rl.Start(ctx, wire.RelayListenReq{Nonce: nonce, TTLSec: 20})
	if resp.RelayListen == nil || resp.RelayListen.Error != "" || resp.RelayListen.Port <= 0 {
		t.Fatalf("start listener: %+v", resp)
	}
	port := resp.RelayListen.Port
	if int(openedPort.Load()) != port {
		t.Fatalf("expected onPortOpen(%d), got %d", port, openedPort.Load())
	}

	// 16 来源 × 8 个可用候选 × 3 次采样 = 384 次连接（超过旧的 128 总上限），必须全部 verified
	cands := make([]string, 8)
	for i := range cands {
		cands[i] = "127.0.0.1"
	}
	var wg sync.WaitGroup
	errCh := make(chan string, 16)
	for s := 0; s < 16; s++ {
		wg.Add(1)
		go func(srcIdx int) {
			defer wg.Done()
			d := RunRelayDial(context.Background(), wire.RelayDialReq{
				Candidates: cands,
				Port:       port,
				Nonce:      nonce,
				TimeoutMs:  3000,
			})
			if d.RelayDial == nil || len(d.RelayDial.Results) != len(cands) {
				errCh <- "missing results"
				return
			}
			for _, r := range d.RelayDial.Results {
				if r.Status != wire.RelayProbeStatusVerified {
					errCh <- "source " + strconv.Itoa(srcIdx) + " got " + r.Status + " (" + r.Error + ")"
					return
				}
			}
		}(s)
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatalf("high fanout failed: %s", msg)
	}

	cancel()
	waitPortClosed(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for int(closedPort.Load()) != port && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if int(closedPort.Load()) != port {
		t.Fatalf("expected onPortClose(%d), got %d", port, closedPort.Load())
	}
}

func TestRelayListenerConcurrentOverflowContinuesListening(t *testing.T) {
	rl := NewRelayListener()
	rl.maxConcurrent = 2
	rl.maxTotalConns = 100
	rl.connTimeout = 500 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nonce := mustRandomNonce(t)
	resp := rl.Start(ctx, wire.RelayListenReq{Nonce: nonce, TTLSec: 10})
	if resp.RelayListen == nil || resp.RelayListen.Port <= 0 {
		t.Fatalf("start listener: %+v", resp)
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(resp.RelayListen.Port))

	// 占满 2 个并发槽位
	c1, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	c2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		_ = c1.Close()
		t.Fatalf("dial c2: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	// 第 3 条超并发连接被直接关闭，但监听不退出
	c3, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		_ = c3.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = io.ReadAll(c3)
		_ = c3.Close()
	}

	// 释放占用的 2 条连接后，后续正常探测仍应 verified
	_ = c1.Close()
	_ = c2.Close()
	time.Sleep(80 * time.Millisecond)

	dialResp := RunRelayDial(context.Background(), wire.RelayDialReq{
		Candidates: []string{"127.0.0.1"},
		Port:       resp.RelayListen.Port,
		Nonce:      nonce,
		TimeoutMs:  2000,
	})
	if r := dialResp.RelayDial.Results[0]; r.Status != wire.RelayProbeStatusVerified {
		t.Fatalf("expected listener to stay alive after concurrent overflow, got %+v", r)
	}
}
