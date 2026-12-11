package tracker

import (
	"net/netip"
	"testing"

	"zproxy/internal/core"
)

func TestPERF2TrackerLazyFormatAndRecentIPsCap(t *testing.T) {
	tr := New()

	var closedInfo Info
	tr.SetOnClose(func(info Info) {
		closedInfo = info
	})

	meta := core.Metadata{
		UserID:      42,
		Inbound:     "socks5-1",
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("203.0.113.10:54321"),
		Destination: core.Destination{Host: "example.com", Port: 443},
	}
	e := tr.RegisterPending(meta, func() error { return nil })
	if e.ID != "c-1" {
		t.Fatalf("expected strconv ID c-1, got %q", e.ID)
	}
	tr.Activate(e.ID, "93.184.216.34", 0, "", "")

	list := tr.List(42)
	if len(list) != 1 || list[0].Source != "203.0.113.10:54321" || list[0].Destination != "example.com:443" {
		t.Fatalf("unexpected lazy-formatted list info: %+v", list)
	}

	if killed := tr.KillByUserIP(42, "203.0.113.10"); killed != 1 {
		t.Fatalf("expected KillByUserIP=1, got %d", killed)
	}
	tr.Unregister(e.ID)
	if closedInfo.Source != "203.0.113.10:54321" || closedInfo.Destination != "example.com:443" {
		t.Fatalf("unexpected onClose info: %+v", closedInfo)
	}

	// 验证 recentIPs 每用户上限（maxRecentIPsPerUser）
	tr.DrainRecentUserIPs()
	for i := 0; i < maxRecentIPsPerUser+200; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		ent := tr.Register(core.Metadata{
			UserID:  7,
			Inbound: "socks5-1",
			Network: "tcp",
			Source:  netip.AddrPortFrom(ip, 10000),
		}, nil)
		tr.Unregister(ent.ID)
	}
	drained := tr.DrainRecentUserIPs()
	if got := len(drained[7]); got != maxRecentIPsPerUser {
		t.Fatalf("expected recentIPs capped at %d, got %d", maxRecentIPsPerUser, got)
	}
}

func BenchmarkTrackerRegisterUnregister(b *testing.B) {
	tr := New()
	meta := core.Metadata{
		UserID:      1,
		Inbound:     "socks5-1",
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("198.51.100.5:12345"),
		Destination: core.Destination{Addr: netip.MustParseAddr("1.1.1.1"), Port: 443},
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			e := tr.RegisterPending(meta, nil)
			tr.Activate(e.ID, "1.1.1.1", 0, "", "")
			tr.Unregister(e.ID)
		}
	})
}
