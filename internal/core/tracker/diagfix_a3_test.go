package tracker

import (
	"net/netip"
	"testing"
	"time"

	"zproxy/internal/core"
)

func TestDiagfixA3_TrackerList10kUnder200ms(t *testing.T) {
	tr := New()
	src := netip.MustParseAddrPort("198.51.100.1:12345")
	dst := core.Destination{Host: "example.com", Port: 443}
	const total = 10000
	for i := 0; i < total; i++ {
		tr.Register(core.Metadata{
			UserID:      int64(i%20 + 1),
			Inbound:     "vless-1",
			Network:     "tcp",
			Source:      src,
			Destination: dst,
		}, nil)
	}

	start := time.Now()
	all := tr.List(0)
	durAll := time.Since(start)
	if len(all) != total {
		t.Fatalf("List(0) len = %d, want %d", len(all), total)
	}
	if durAll > 200*time.Millisecond {
		t.Fatalf("List(0) with %d conns took %v, want <= 200ms", total, durAll)
	}

	start = time.Now()
	u1 := tr.List(1)
	durU1 := time.Since(start)
	if len(u1) != total/20 {
		t.Fatalf("List(1) len = %d, want %d", len(u1), total/20)
	}
	if durU1 > 200*time.Millisecond {
		t.Fatalf("List(1) with %d conns took %v, want <= 200ms", total, durU1)
	}
}

func BenchmarkDiagfixA3_TrackerList10k(b *testing.B) {
	tr := New()
	src := netip.MustParseAddrPort("198.51.100.1:12345")
	dst := core.Destination{Host: "example.com", Port: 443}
	for i := 0; i < 10000; i++ {
		tr.Register(core.Metadata{
			UserID:      int64(i%20 + 1),
			Inbound:     "vless-1",
			Network:     "tcp",
			Source:      src,
			Destination: dst,
		}, nil)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tr.List(1)
	}
}
