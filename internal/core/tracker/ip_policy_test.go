package tracker

import (
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestIPPolicyTableAllowRejectKickFailOpen(t *testing.T) {
	tbl := NewIPPolicyTable()
	now := time.Unix(1700000000, 0)
	tbl.nowFn = func() time.Time { return now }

	// 默认无策略：全部放行
	if !tbl.Allow(1, "1.2.3.4") {
		t.Fatalf("empty table should allow")
	}

	// 应用 reject 策略：仅允许 1.2.3.4，新 IP 5.6.7.8 被拒
	tbl.Apply(wire.OnlineIPPolicy{
		Users: []wire.OnlineIPUserPolicy{
			{
				UserID:       1,
				MaxOnlineIPs: 1,
				Action:       wire.OnlineIPActionReject,
				AllowedIPs:   []string{"1.2.3.4"},
			},
			{
				UserID:       2,
				MaxOnlineIPs: 1,
				Action:       wire.OnlineIPActionAlert,
				AllowedIPs:   []string{"1.2.3.4"},
			},
		},
	})

	if !tbl.Allow(1, "1.2.3.4") {
		t.Fatalf("allowed IP should pass")
	}
	if !tbl.Allow(1, "::ffff:1.2.3.4") {
		t.Fatalf("IPv4-mapped allowed IP should pass")
	}
	if tbl.Allow(1, "5.6.7.8") {
		t.Fatalf("unlisted IP should be rejected when allowed >= max")
	}
	// alert 模式不拒绝新 IP
	if !tbl.Allow(2, "5.6.7.8") {
		t.Fatalf("alert mode should not reject new IP")
	}

	// 手动 Kick：10 分钟内拒绝，即使在 alert 模式下
	tbl.Kick(2, "5.6.7.8", 10*time.Minute)
	if tbl.Allow(2, "5.6.7.8") {
		t.Fatalf("kicked IP should be blocked")
	}
	// 再次 Apply 下发策略时应保留未过期的本地 Kick
	tbl.Apply(wire.OnlineIPPolicy{
		Users: []wire.OnlineIPUserPolicy{
			{UserID: 2, MaxOnlineIPs: 1, Action: wire.OnlineIPActionAlert, AllowedIPs: []string{"1.2.3.4"}},
		},
	})
	if tbl.Allow(2, "5.6.7.8") {
		t.Fatalf("local kick should survive Apply before expiry")
	}

	// 超过 10 分钟后自动解除
	now = now.Add(11 * time.Minute)
	if !tbl.Allow(2, "5.6.7.8") {
		t.Fatalf("kicked IP should be allowed after expiry")
	}

	// Clear() 模拟主控断连 fail-open
	tbl.Clear()
	if !tbl.Allow(1, "5.6.7.8") {
		t.Fatalf("Clear should fail-open")
	}
}

func TestIPPolicyTableConcurrentRace(t *testing.T) {
	tbl := NewIPPolicyTable()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if id%2 == 0 {
					tbl.Apply(wire.OnlineIPPolicy{
						Users: []wire.OnlineIPUserPolicy{
							{UserID: 1, MaxOnlineIPs: 1, Action: wire.OnlineIPActionReject, AllowedIPs: []string{"10.0.0.1"}},
						},
					})
				} else if id == 1 {
					tbl.Kick(1, "10.0.0.2", time.Minute)
				} else {
					_ = tbl.Allow(1, "10.0.0.1")
					_ = tbl.Allow(1, "10.0.0.2")
				}
			}
		}(i)
	}
	wg.Wait()
}
