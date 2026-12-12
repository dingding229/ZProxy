package direct

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"zproxy/internal/core"
)

// TestCORE05_DirectIPv6OnlyRejectsLiteralIPv4 验证 domain_strategy=ipv6_only 同时拒绝
// Destination.Addr 与 Destination.Host 中的字面 IPv4 地址。
func TestCORE05_DirectIPv6OnlyRejectsLiteralIPv4(t *testing.T) {
	ob := New(Config{DomainStrategy: "ipv6_only"})

	if _, err := ob.ResolveAddr(context.Background(), core.Destination{
		Addr: netip.MustParseAddr("1.1.1.1"),
		Port: 443,
	}); !errors.Is(err, ErrIPv4Disabled) {
		t.Fatalf("CORE-05: expected ErrIPv4Disabled for Addr=1.1.1.1, got %v", err)
	}

	if _, err := ob.ResolveAddr(context.Background(), core.Destination{
		Host: "1.1.1.1",
		Port: 443,
	}); !errors.Is(err, ErrIPv4Disabled) {
		t.Fatalf("CORE-05: expected ErrIPv4Disabled for Host=1.1.1.1, got %v", err)
	}

	if got, err := ob.ResolveAddr(context.Background(), core.Destination{
		Addr: netip.MustParseAddr("2606:4700:4700::1111"),
		Port: 443,
	}); err != nil || !got.Is6() {
		t.Fatalf("CORE-05: expected literal IPv6 to succeed under ipv6_only, got addr=%v err=%v", got, err)
	}
}
