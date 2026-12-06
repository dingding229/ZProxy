package tracker_test

import (
	"net/netip"
	"sync/atomic"
	"testing"

	"zproxy/internal/core"
	"zproxy/internal/core/tracker"
)

func TestTrackerOperations(t *testing.T) {
	tr := tracker.New()

	var closed1, closed2, closed3 atomic.Bool
	e1 := tr.Register(core.Metadata{
		Inbound:     "socks-a",
		UserID:      1,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("1.1.1.1:1001"),
		Destination: core.Destination{Host: "example.com", Port: 443},
	}, func() error { closed1.Store(true); return nil })
	e1.AddUp(100)
	e1.AddDown(200)

	e2 := tr.Register(core.Metadata{
		Inbound:     "socks-a",
		UserID:      1,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("1.1.1.2:1002"),
		Destination: core.Destination{Host: "example.com", Port: 80},
	}, func() error { closed2.Store(true); return nil })

	e3 := tr.Register(core.Metadata{
		Inbound:     "socks-a",
		UserID:      2,
		Network:     "udp",
		Source:      netip.MustParseAddrPort("2.2.2.2:2001"),
		Destination: core.Destination{Addr: netip.MustParseAddr("8.8.8.8"), Port: 53},
	}, func() error { closed3.Store(true); return nil })

	if tr.Count() != 3 {
		t.Fatalf("Count = %d, want 3", tr.Count())
	}
	if len(tr.List(0)) != 3 || len(tr.List(1)) != 2 || len(tr.List(2)) != 1 {
		t.Fatalf("unexpected List counts")
	}

	online := tr.Online()
	if len(online) != 2 || online[0].UserID != 1 || online[0].Conns != 2 || len(online[0].IPs) != 2 {
		t.Fatalf("unexpected Online: %+v", online)
	}

	// KillUsersNotIn 只保留 user 1，应断开 user 2 (e3)
	if n := tr.KillUsersNotIn("socks-a", map[int64]bool{1: true}); n != 1 {
		t.Fatalf("KillUsersNotIn = %d, want 1", n)
	}
	if !closed3.Load() || closed1.Load() || closed2.Load() {
		t.Fatalf("unexpected close states after KillUsersNotIn: c1=%v c2=%v c3=%v", closed1.Load(), closed2.Load(), closed3.Load())
	}
	tr.Unregister(e3.ID)

	// Kill 单条连接
	if n := tr.Kill(e1.ID); n != 1 || !closed1.Load() {
		t.Fatalf("Kill e1 failed: n=%d closed1=%v", n, closed1.Load())
	}
	tr.Unregister(e1.ID)

	// KillUser 断开剩余连接
	if n := tr.KillUser(1); n != 1 || !closed2.Load() {
		t.Fatalf("KillUser 1 failed: n=%d closed2=%v", n, closed2.Load())
	}
	tr.Unregister(e2.ID)
	if tr.Count() != 0 {
		t.Fatalf("expected 0 conns left, got %d", tr.Count())
	}
}
