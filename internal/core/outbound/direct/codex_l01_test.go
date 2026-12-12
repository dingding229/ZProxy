package direct

import (
	"context"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
)

// TestL01_DNSCacheGenerationIsolationAndBatchEvict 验证 L01：
// 1. 热更新配置前发出的在途查询完成后，不得回填污染新配置代次的缓存；
// 2. 缓存满载（4096）时执行有界批量淘汰（1/8 = 512 条），而非每次只腾 1 条。
func TestL01_DNSCacheGenerationIsolationAndBatchEvict(t *testing.T) {
	t.Run("generation_isolation_blocks_stale_inflight_fill", func(t *testing.T) {
		inFlightStarted := make(chan struct{})
		releaseInFlight := make(chan struct{})
		var calls atomic.Int32

		ob := New(Config{DNS: []string{"1.1.1.1"}}, WithLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			n := calls.Add(1)
			if n == 1 {
				close(inFlightStarted)
				<-releaseInFlight
				return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.2")}, nil
		}))

		done1 := make(chan netip.Addr, 1)
		go func() {
			a, _ := ob.ResolveAddr(context.Background(), core.Destination{Host: "example.com", Port: 443})
			done1 <- a
		}()

		<-inFlightStarted
		// 热更新 DNS 配置，提升配置代次并清空缓存
		ob.UpdateConfig(Config{DNS: []string{"8.8.8.8"}})
		// 放行旧在途查询
		close(releaseInFlight)
		<-done1

		// 新配置下再解析，必须命中新 resolver（.2），不能被旧查询回填的 .1 污染
		got, err := ob.ResolveAddr(context.Background(), core.Destination{Host: "example.com", Port: 443})
		if err != nil {
			t.Fatal(err)
		}
		if got != netip.MustParseAddr("198.51.100.2") {
			t.Fatalf("got stale cached IP %v, want 198.51.100.2 (L01)", got)
		}
	})

	t.Run("full_cache_batch_evicts", func(t *testing.T) {
		now := time.Now()
		ob := New(Config{},
			WithNow(func() time.Time { return now }),
			WithLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
			}),
		)

		// 填满 maxDNSCacheSize 条未过期缓存
		ob.cacheMu.Lock()
		for i := 0; i < maxDNSCacheSize; i++ {
			ob.cache[dnsCacheKey{host: fmt.Sprintf("h%d.example", i)}] = dnsCacheEntry{
				addrs:     []netip.Addr{netip.MustParseAddr("198.51.100.10")},
				expiresAt: now.Add(time.Minute),
			}
		}
		ob.cacheMu.Unlock()

		// 触发一次未命中写入，应批量淘汰 1/8（512 条），保留约 3585 条而非 4096 条
		if _, err := ob.ResolveAddr(context.Background(), core.Destination{Host: "trigger.example", Port: 443}); err != nil {
			t.Fatal(err)
		}
		ob.cacheMu.Lock()
		sz := len(ob.cache)
		ob.cacheMu.Unlock()
		if sz > maxDNSCacheSize-maxDNSCacheSize/16 {
			t.Fatalf("expected batch eviction, cache size = %d (max=%d) (L01)", sz, maxDNSCacheSize)
		}
	})
}
