package tracker

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
)

// TestTracker_KillConcurrentAndBoundedWait 验证单个连接 Close 卡住时，
// KillUser / KillUsersNotIn 仍并发关闭其余连接并在有界时间内返回（H2）。
func TestTracker_KillConcurrentAndBoundedWait(t *testing.T) {
	tr := New()
	blockCh := make(chan struct{})
	defer close(blockCh)

	var healthyClosed atomic.Int32

	// 注册 1 个卡死的连接和 5 个正常连接
	tr.Register(core.Metadata{
		Inbound:     "anytls-1",
		UserID:      42,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:10000"),
		Destination: core.Destination{Host: "example.com", Port: 443},
	}, func() error {
		<-blockCh
		return nil
	})
	for i := 0; i < 5; i++ {
		tr.Register(core.Metadata{
			Inbound:     "anytls-1",
			UserID:      42,
			Network:     "tcp",
			Source:      netip.MustParseAddrPort("127.0.0.1:10001"),
			Destination: core.Destination{Host: "example.com", Port: 443},
		}, func() error {
			healthyClosed.Add(1)
			return nil
		})
	}

	start := time.Now()
	killed := tr.KillUsersNotIn("anytls-1", map[int64]bool{})
	elapsed := time.Since(start)

	if killed != 6 {
		t.Fatalf("killed = %d, want 6", killed)
	}
	if healthyClosed.Load() != 5 {
		t.Fatalf("healthyClosed = %d, want 5 (stuck entry blocked other closes)", healthyClosed.Load())
	}
	t.Logf("KillUsersNotIn elapsed=%v", elapsed)
	if elapsed > 8*time.Second {
		t.Fatalf("KillUsersNotIn took %v, expected <= 8s", elapsed)
	}
}
