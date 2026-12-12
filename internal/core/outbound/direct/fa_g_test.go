package direct

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"zproxy/internal/core"
)

// TestFAG02_DirectResolverRoundRobin 验证 FA-G-02：
// buildResolver 在配置多个自定义 DNS 服务器时，UDP Dial 按轮询分布到全部上游服务器，避免主 DNS 丢包时备 DNS 成为死代码。
func TestFAG02_DirectResolverRoundRobin(t *testing.T) {
	pc1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp1: %v", err)
	}
	defer pc1.Close()
	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp2: %v", err)
	}
	defer pc2.Close()

	a1 := pc1.LocalAddr().String()
	a2 := pc2.LocalAddr().String()
	res := buildResolver([]string{a1, a2})

	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		c, err := res.Dial(context.Background(), "udp", "ignored:53")
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		seen[c.RemoteAddr().String()] = true
		_ = c.Close()
	}
	if !seen[a1] || !seen[a2] {
		t.Fatalf("FA-G-02: buildResolver UDP dial did not round-robin across servers: seen=%v want {%s, %s}", seen, a1, a2)
	}
}

// TestFAG09_DNSCacheKeyNormalization 验证 FA-G-09：大小写及尾部点号变体共享同一 DNS 缓存项。
func TestFAG09_DNSCacheKeyNormalization(t *testing.T) {
	var calls atomic.Int32
	ob := New(Config{}, WithLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
	}))
	for _, h := range []string{"Example.COM", "example.com", "EXAMPLE.COM."} {
		addr, err := ob.ResolveAddr(context.Background(), core.Destination{Host: h, Port: 443})
		if err != nil {
			t.Fatalf("ResolveAddr(%q): %v", h, err)
		}
		if addr != netip.MustParseAddr("198.51.100.9") {
			t.Fatalf("ResolveAddr(%q) = %s", h, addr)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("FA-G-09: expected 1 DNS lookup for normalized variants, got %d", calls.Load())
	}
}
