package forward

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"

	"zproxy/internal/wire"
)

// TestFAG10_DNSCacheUpdateOutboundPreventsStaleBackfill 验证 FA-G-10：
// 在途单飞 DNS 查询尚未返回时调用 UpdateOutbound 切换 DNS 配置，
// 旧查询完成后不得将旧 DNS 结果回填污染新配置缓存。
func TestFAG10_DNSCacheUpdateOutboundPreventsStaleBackfill(t *testing.T) {
	started := make(chan struct{})
	releaseFirst := make(chan struct{})
	var callNum atomic.Int32

	c := NewDNSCache(WithDNSLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		n := callNum.Add(1)
		if n == 1 {
			close(started)
			<-releaseFirst
			return []netip.Addr{netip.MustParseAddr("198.51.100.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.2")}, nil
	}))

	firstDone := make(chan []netip.Addr, 1)
	go func() {
		addrs, err := c.ResolveHost(context.Background(), "stale.example", true)
		if err == nil {
			firstDone <- addrs
		}
	}()

	<-started
	// 首次查询在途期间热更新 DNS 配置
	c.UpdateOutbound(wire.OutboundSpec{DNS: []string{"8.8.8.8"}})
	close(releaseFirst)
	<-firstDone

	// 新配置下的查询必须重新解析并返回新 IP，不得命中旧查询回填的 198.51.100.1
	addrs, err := c.ResolveHost(context.Background(), "stale.example", true)
	if err != nil {
		t.Fatalf("second ResolveHost failed: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("203.0.113.2") {
		t.Fatalf("FA-G-10: expected fresh IP 203.0.113.2 after UpdateOutbound, got %v (calls=%d)", addrs, callNum.Load())
	}
	if callNum.Load() != 2 {
		t.Fatalf("FA-G-10: expected 2 lookups, got %d", callNum.Load())
	}
}
