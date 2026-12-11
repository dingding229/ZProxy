package forward

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// TestR04_UDPReaperConcurrentStartStop 验证转发 UDP reaper 在高频并发启停 1000 次后仍保持运行态且无数据竞争。
func TestR04_UDPReaperConcurrentStartStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := &ruleRunner{
		udpSessions:     make(map[netip.AddrPort]*udpSession),
		udpReapInterval: 200 * time.Microsecond,
		udpIdleOverride: time.Hour,
	}
	defer r.udpReaper.Stop()

	key := netip.MustParseAddrPort("127.0.0.1:12345")
	sess := &udpSession{clientAddr: key}
	sess.lastActive.Store(time.Now().UnixNano())

	for i := 0; i < 1000; i++ {
		r.udpMu.Lock()
		delete(r.udpSessions, key)
		r.udpMu.Unlock()
		if i%3 == 0 {
			r.udpReaper.Stop()
		}
		r.udpMu.Lock()
		r.udpSessions[key] = sess
		r.udpMu.Unlock()
		r.ensureUDPReaper(ctx)
	}

	if !r.udpReaper.Running() {
		t.Fatalf("expected udp reaper to be running after 1000 start/stop cycles (R-04)")
	}

	// 清空会话后应自动退出
	r.udpMu.Lock()
	delete(r.udpSessions, key)
	r.udpMu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !r.udpReaper.Running() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected udp reaper to exit after sessions cleared")
}

// TestR06_DNSSingleflightLeaderCancelDoesNotAbortWaiters 验证 singleflight 领航者取消 ctx 时，
// 仅领航者自身返回 context.Canceled，其他健康等待者仍可正常拿到解析结果。
func TestR06_DNSSingleflightLeaderCancelDoesNotAbortWaiters(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	cache := NewDNSCache(WithDNSLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		calls.Add(1)
		close(started)
		select {
		case <-release:
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}))

	leaderCtx, leaderCancel := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() {
		_, err := cache.ResolveHost(leaderCtx, "example.com", true)
		leaderDone <- err
	}()

	<-started

	waiterDone := make(chan struct {
		addrs []netip.Addr
		err   error
	}, 1)
	go func() {
		addrs, err := cache.ResolveHost(context.Background(), "example.com", true)
		waiterDone <- struct {
			addrs []netip.Addr
			err   error
		}{addrs, err}
	}()

	// 给等待者一点时间挂上 inflight
	time.Sleep(20 * time.Millisecond)

	// 取消领航者
	leaderCancel()
	select {
	case err := <-leaderDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("leader err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("leader did not return promptly after cancel")
	}

	// 放行底层 DNS 查询，等待者必须成功拿到结果
	close(release)
	select {
	case res := <-waiterDone:
		if res.err != nil {
			t.Fatalf("waiter failed after leader cancel (R-06): %v", res.err)
		}
		if len(res.addrs) != 1 || res.addrs[0] != netip.MustParseAddr("198.51.100.10") {
			t.Fatalf("unexpected waiter addrs: %v", res.addrs)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("waiter did not finish")
	}

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 singleflight lookup, got %d", got)
	}
}
