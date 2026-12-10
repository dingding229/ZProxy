package snell

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestSanitizeNFTPortSpecAndDedup(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"80", "80"},
		{" 443 ", "443"},
		{"8000-8080", "8000-8080"},
		{"1-65535", "1-65535"},
	}
	for _, tc := range valid {
		got, ok := sanitizeNFTPortSpec(tc.in)
		if !ok || got != tc.want {
			t.Fatalf("sanitizeNFTPortSpec(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}

	invalid := []string{
		"",
		"0",
		"65536",
		"100-50",
		"80-65536",
		"0-80",
		"80\ndelete table inet zproxy",
		"80; drop",
		"abc",
		"80-90-100",
	}
	for _, in := range invalid {
		if got, ok := sanitizeNFTPortSpec(in); ok {
			t.Fatalf("sanitizeNFTPortSpec(%q) unexpectedly accepted as %q", in, got)
		}
	}

	deduped := dedupSortedStrings([]string{"443", "80", "443", "8000-8080", "80"})
	if len(deduped) != 3 || deduped[0] != "443" || deduped[1] != "80" || deduped[2] != "8000-8080" {
		t.Fatalf("unexpected dedupSortedStrings: %v", deduped)
	}
}

func TestDNSCacheLRUEvictionO1(t *testing.T) {
	c := NewDNSCache(10)
	for i := 0; i < 15; i++ {
		ip := netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
		c.Set(1, ip.String(), "host.example", time.Hour)
	}
	if n := c.Len(); n > 10 {
		t.Fatalf("expected cache len <= 10, got %d", n)
	}
}

func TestFlowTrackerEvictionO1(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ft := NewFlowTracker(10, 30*time.Second, 180*time.Second, nil)
	ft.nowFn = func() time.Time { return now }

	for i := 0; i < 15; i++ {
		now = now.Add(time.Second)
		ft.HandleEvent(ConntrackEvent{
			MsgType: ipctnlMsgCTNew,
			ID:      uint32(i + 1),
			Mark:    AuditMarkPrefix | 1,
			Proto:   6,
			SrcIP:   netip.AddrFrom4([4]byte{192, 0, 2, 1}),
			SrcPort: uint16(10000 + i),
			DstIP:   netip.AddrFrom4([4]byte{1, 1, 1, 1}),
			DstPort: 443,
		})
	}
	if ft.ActiveCount() > 10 {
		t.Fatalf("expected active <= 10, got %d", ft.ActiveCount())
	}
	if ft.Evictions() < 5 {
		t.Fatalf("expected evictions >= 5, got %d", ft.Evictions())
	}
}

func TestUserProcSpecConcurrentAccess(t *testing.T) {
	up := &userProc{
		spec: desiredProc{
			key:          procKey{tag: "snell-test", userID: 1},
			port:         30000,
			auditEnabled: true,
			auditUID:     3000000001,
			configPath:   "/tmp/audit/user-1.conf",
		},
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = up.getSpec()
			}
		}(i)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				up.updateSpec(func(s *desiredProc) {
					s.auditEnabled = (j+n)%2 == 0
					s.port = 30000 + (j % 10)
				})
			}
		}(i)
	}
	wg.Wait()
}
