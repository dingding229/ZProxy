package direct_test

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
)

func TestBlockPrivateIPAndDNSRebinding(t *testing.T) {
	ctx := context.Background()

	var lookups atomic.Int32
	curTime := time.Unix(1_700_000_000, 0)

	out := direct.New(
		direct.Config{BlockPrivateIP: true, DisableIPv6: true},
		direct.WithNow(func() time.Time { return curTime }),
		direct.WithLookup(func(_ context.Context, network, host string) ([]netip.Addr, error) {
			lookups.Add(1)
			if network != "ip4" {
				t.Errorf("expected ip4 lookup when DisableIPv6=true, got %s", network)
			}
			switch host {
			case "rebind.test":
				return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
			case "cgnat.test":
				return []netip.Addr{netip.MustParseAddr("100.64.0.5")}, nil
			case "public.test":
				return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
			default:
				return nil, errors.New("nxdomain")
			}
		}),
	)

	// 字面内网/回环/链路本地/CGNAT/组播 IP 均应被拦截
	blockedIPs := []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.1.1", "224.0.0.1", "::1", "fc00::1", "fe80::1",
	}
	for _, ip := range blockedIPs {
		a := netip.MustParseAddr(ip)
		if !direct.IsPrivateIP(a) {
			t.Fatalf("IsPrivateIP(%s) = false, want true", ip)
		}
		if _, err := out.ResolveAddr(ctx, core.Destination{Addr: a, Port: 80}); err == nil {
			t.Fatalf("expected %s to be blocked", ip)
		}
	}

	// 域名解析出内网地址 -> 被拦截（防 DNS rebinding）
	for _, host := range []string{"rebind.test", "cgnat.test"} {
		_, err := out.ResolveAddr(ctx, core.Destination{Host: host, Port: 80})
		if !errors.Is(err, direct.ErrPrivateIPBlocked) {
			t.Fatalf("expected ErrPrivateIPBlocked for %s, got %v", host, err)
		}
	}

	// 公网域名正常解析且命中 60s 缓存
	ip, err := out.ResolveAddr(ctx, core.Destination{Host: "public.test", Port: 443})
	if err != nil || ip != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("resolve public.test = (%v, %v)", ip, err)
	}
	before := lookups.Load()
	if _, err := out.ResolveAddr(ctx, core.Destination{Host: "public.test", Port: 443}); err != nil {
		t.Fatalf("cached resolve failed: %v", err)
	}
	if lookups.Load() != before {
		t.Fatalf("expected DNS cache hit, lookups changed %d -> %d", before, lookups.Load())
	}

	// 超过 60s TTL 后重新查询
	curTime = curTime.Add(61 * time.Second)
	if _, err := out.ResolveAddr(ctx, core.Destination{Host: "public.test", Port: 443}); err != nil {
		t.Fatalf("post-TTL resolve failed: %v", err)
	}
	if lookups.Load() != before+1 {
		t.Fatalf("expected cache miss after TTL, lookups=%d want %d", lookups.Load(), before+1)
	}
}
