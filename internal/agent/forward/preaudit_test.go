package forward

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDNSCacheSingleflightAndStaleBackoff(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	var calls atomic.Int32
	var failMode atomic.Bool
	gate := make(chan struct{})

	cache := NewDNSCache(
		WithDNSNow(curNow),
		WithDNSTTL(30*time.Second, 60*time.Second, 5*time.Minute),
		WithDNSLookup(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			n := calls.Add(1)
			if n == 2 {
				<-gate
			}
			if failMode.Load() {
				return nil, errors.New("dns timeout")
			}
			return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
		}),
	)

	// 1. 首次解析成功并缓存
	addrs, err := cache.ResolveHost(context.Background(), "example.test", true)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "1.2.3.4" {
		t.Fatalf("initial resolve failed: addrs=%v err=%v", addrs, err)
	}

	// 2. 缓存过期后切换为故障模式，并发 5 个请求只应触发 1 次上游查询（singleflight）
	mu.Lock()
	now = now.Add(61 * time.Second)
	mu.Unlock()
	failMode.Store(true)

	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, rerr := cache.ResolveHost(context.Background(), "example.test", true)
			if rerr != nil || len(got) != 1 || got[0].String() != "1.2.3.4" {
				t.Errorf("expected stale fallback 1.2.3.4, got %v err=%v", got, rerr)
			}
		}()
	}
	// 等待首个请求进入 lookupFn 后放行
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	close(gate)
	wg.Wait()

	if got := calls.Load(); got != 2 {
		t.Fatalf("expected singleflight to coalesce 5 concurrent lookups into 1 (total 2), got %d", got)
	}

	// 3. stale 兜底后 5 秒内再次查询应命中退避窗口，不再打上游
	mu.Lock()
	now = now.Add(5 * time.Second)
	mu.Unlock()
	got, err := cache.ResolveHost(context.Background(), "example.test", true)
	if err != nil || len(got) != 1 {
		t.Fatalf("expected stale backoff hit, got %v err=%v", got, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected no upstream lookup during stale retry backoff, calls=%d", calls.Load())
	}
}

func TestBuildForwardResolverRotatesUDPServers(t *testing.T) {
	r := buildForwardResolver([]string{"127.0.0.1:5301", "127.0.0.1:5302"})
	c1, err1 := r.Dial(context.Background(), "udp", "ignored:53")
	if err1 != nil {
		t.Fatalf("dial 1: %v", err1)
	}
	defer c1.Close()
	c2, err2 := r.Dial(context.Background(), "udp", "ignored:53")
	if err2 != nil {
		t.Fatalf("dial 2: %v", err2)
	}
	defer c2.Close()

	if c1.RemoteAddr().String() == c2.RemoteAddr().String() {
		t.Fatalf("expected round-robin across UDP DNS servers, both hit %s", c1.RemoteAddr().String())
	}
}

func TestLookupUDPSessionReportsFullWithoutSpawn(t *testing.T) {
	rr := &ruleRunner{
		maxUDPSessions: 1,
		udpSessions: map[netip.AddrPort]*udpSession{
			netip.MustParseAddrPort("192.0.2.1:1000"): {},
		},
	}
	sess, full := rr.lookupUDPSession(netip.MustParseAddrPort("192.0.2.2:2000"))
	if sess != nil || !full {
		t.Fatalf("expected (nil, true) when table is full, got (%v, %v)", sess, full)
	}
}
