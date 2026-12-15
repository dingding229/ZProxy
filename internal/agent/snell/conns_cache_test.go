package snell

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestListConnectionsCachedTTLAndSingleflight(t *testing.T) {
	mgr := NewManager(t.TempDir(), BinPaths{}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	mgr.mu.Lock()
	mgr.portOwners[33000] = portOwner{tag: "snell-v6", userID: 42}
	mgr.mu.Unlock()

	var nowMu sync.Mutex
	cur := time.Unix(1_760_000_000, 0)
	mgr.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		cur = cur.Add(d)
		nowMu.Unlock()
	}

	var calls atomic.Int32
	gate := make(chan struct{})
	mgr.enumErrFn = func(ports map[int]struct{}) ([]rawSocket, error) {
		n := calls.Add(1)
		if n == 1 {
			<-gate
		}
		return []rawSocket{
			{
				network:    "tcp",
				localPort:  33000,
				remoteIP:   netip.MustParseAddr("203.0.113.10"),
				remotePort: 50001,
			},
		}, nil
	}

	// Launch 8 concurrent callers while first scan is in-flight -> singleflight collapses to 1 scan.
	var wg sync.WaitGroup
	results := make([][]int, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			conns := mgr.ListConnectionsCached(5 * time.Second)
			results[idx] = []int{len(conns)}
		}(i)
	}
	time.Sleep(25 * time.Millisecond)
	close(gate)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("expected singleflight to run 1 scan, got %d", got)
	}
	for i, r := range results {
		if len(r) != 1 || r[0] != 1 {
			t.Fatalf("caller %d expected 1 conn, got %v", i, r)
		}
	}

	// Within TTL (4s < 5s): zero new scans.
	advance(4 * time.Second)
	if conns := mgr.ListConnectionsCached(5 * time.Second); len(conns) != 1 {
		t.Fatalf("expected 1 cached conn within TTL, got %d", len(conns))
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected cache hit with 1 total scan, got %d", got)
	}

	// After TTL (6s >= 5s): triggers refresh.
	advance(2 * time.Second)
	if conns := mgr.ListConnectionsCached(5 * time.Second); len(conns) != 1 {
		t.Fatalf("expected 1 refreshed conn after TTL, got %d", len(conns))
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 total scans after TTL expiry, got %d", got)
	}
}

func TestListConnectionsCachedErrorFallbackAndMaxStale(t *testing.T) {
	mgr := NewManager(t.TempDir(), BinPaths{}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	mgr.connCacheTTL = 5 * time.Second
	mgr.connCacheMaxStale = 20 * time.Second

	mgr.mu.Lock()
	mgr.portOwners[33001] = portOwner{tag: "snell-v6", userID: 7}
	mgr.mu.Unlock()

	var nowMu sync.Mutex
	cur := time.Unix(1_760_000_000, 0)
	mgr.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		cur = cur.Add(d)
		nowMu.Unlock()
	}

	var failNext atomic.Bool
	mgr.enumErrFn = func(ports map[int]struct{}) ([]rawSocket, error) {
		if failNext.Load() {
			return nil, errors.New("injected netlink failure")
		}
		return []rawSocket{
			{
				network:    "tcp",
				localPort:  33001,
				remoteIP:   netip.MustParseAddr("198.51.100.5"),
				remotePort: 40001,
			},
		}, nil
	}

	// Seed cache at t=0
	if conns := mgr.ListConnectionsCached(0); len(conns) != 1 {
		t.Fatalf("seed scan: expected 1 conn, got %d", len(conns))
	}

	// Inject scan error at t=10s (past TTL 5s, within maxStale 20s) -> must reuse cached snapshot
	failNext.Store(true)
	advance(10 * time.Second)
	if conns := mgr.ListConnectionsCached(0); len(conns) != 1 {
		t.Fatalf("expected stale fallback (1 conn) within maxStale, got %d", len(conns))
	}

	// Advance to t=25s (> maxStale 20s) while still failing -> stale snapshot must expire
	advance(15 * time.Second)
	if conns := mgr.ListConnectionsCached(0); len(conns) != 0 {
		t.Fatalf("expected stale snapshot expired (> maxStale), got %d", len(conns))
	}
}

func TestListConnectionsCachedTimeoutNonBlocking(t *testing.T) {
	mgr := NewManager(t.TempDir(), BinPaths{}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	mgr.connCacheTTL = 5 * time.Second
	mgr.connCacheMaxStale = 30 * time.Second
	mgr.connScanTimeout = 60 * time.Millisecond

	mgr.mu.Lock()
	mgr.portOwners[33002] = portOwner{tag: "snell-v6", userID: 9}
	mgr.mu.Unlock()

	var nowMu sync.Mutex
	cur := time.Unix(1_760_000_000, 0)
	mgr.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return cur
	}

	unblock := make(chan struct{})
	defer close(unblock)
	var callCount atomic.Int32
	mgr.enumErrFn = func(ports map[int]struct{}) ([]rawSocket, error) {
		if callCount.Add(1) == 1 {
			return []rawSocket{{network: "tcp", localPort: 33002, remoteIP: netip.MustParseAddr("203.0.113.9"), remotePort: 12345}}, nil
		}
		<-unblock
		return nil, nil
	}

	if conns := mgr.ListConnectionsCached(0); len(conns) != 1 {
		t.Fatalf("seed scan: expected 1 conn, got %d", len(conns))
	}

	nowMu.Lock()
	cur = cur.Add(10 * time.Second)
	nowMu.Unlock()

	start := time.Now()
	conns := mgr.ListConnectionsCached(0)
	elapsed := time.Since(start)
	if len(conns) != 1 {
		t.Fatalf("expected fallback 1 conn on timeout, got %d", len(conns))
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("expected non-blocking timeout fallback, took %v", elapsed)
	}
}

func TestListConnectionsCachedPopulatesFirstSeenEarly(t *testing.T) {
	mgr := NewManager(t.TempDir(), BinPaths{}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	mgr.mu.Lock()
	mgr.portOwners[33003] = portOwner{tag: "snell-v6", userID: 11}
	mgr.mu.Unlock()

	t0 := time.Unix(1_760_000_100, 0)
	cur := t0
	mgr.nowFn = func() time.Time { return cur }
	mgr.enumErrFn = func(ports map[int]struct{}) ([]rawSocket, error) {
		return []rawSocket{{network: "tcp", localPort: 33003, remoteIP: netip.MustParseAddr("198.51.100.11"), remotePort: 51111}}, nil
	}

	// Periodic heartbeat/report samples at t0
	_ = mgr.ListConnectionsCached(5 * time.Second)

	// User opens live connections page 60 seconds later -> Start must reflect t0, not t0+60s
	cur = t0.Add(60 * time.Second)
	conns := mgr.ListConnections(11)
	if len(conns) != 1 {
		t.Fatalf("expected 1 conn, got %d", len(conns))
	}
	if conns[0].Start != t0.Unix() {
		t.Fatalf("expected Start=%d (recorded during periodic sample), got %d", t0.Unix(), conns[0].Start)
	}
}

func TestListConnections1000ConnsLatency(t *testing.T) {
	mgr := NewManager(t.TempDir(), BinPaths{}, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	mgr.mu.Lock()
	for i := 0; i < 10; i++ {
		mgr.portOwners[34000+i] = portOwner{tag: "snell-v6", userID: int64(i + 1)}
	}
	mgr.mu.Unlock()

	raws := make([]rawSocket, 0, 1000)
	for i := 0; i < 1000; i++ {
		raws = append(raws, rawSocket{
			network:    "tcp",
			localPort:  34000 + (i % 10),
			remoteIP:   netip.MustParseAddr(fmt.Sprintf("198.51.%d.%d", (i/250)+1, (i%250)+1)),
			remotePort: 20000 + i,
			up:         uint64(i * 1024),
			down:       uint64(i * 2048),
		})
	}
	mgr.enumErrFn = func(ports map[int]struct{}) ([]rawSocket, error) {
		return raws, nil
	}

	t0 := time.Now()
	conns := mgr.ListConnectionsCached(5 * time.Second)
	coldDur := time.Since(t0)
	if len(conns) != 1000 {
		t.Fatalf("expected 1000 conns, got %d", len(conns))
	}

	t1 := time.Now()
	cached := mgr.ListConnectionsCached(5 * time.Second)
	hotDur := time.Since(t1)
	if len(cached) != 1000 {
		t.Fatalf("expected 1000 cached conns, got %d", len(cached))
	}
	t.Logf("1000 Snell connections: cold_scan_and_build=%v, cache_hit=%v", coldDur, hotDur)
}
