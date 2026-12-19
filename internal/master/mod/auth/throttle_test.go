package auth

import (
	"testing"
	"time"
)

func TestLogin429AuditThrottleUnit(t *testing.T) {
	tr := newLoginAuditThrottler(5*time.Minute, 3)
	base := time.Unix(1_700_000_000, 0)

	// 首次放行，suppressed=0
	if emit, sup := tr.Allow("portal.login_failed|1.2.3.4|rate_limited", base); !emit || sup != 0 {
		t.Fatalf("first hit: emit=%v sup=%d, want true, 0", emit, sup)
	}
	// 5 分钟内连续 4 次全部合并
	for i := 1; i <= 4; i++ {
		if emit, sup := tr.Allow("portal.login_failed|1.2.3.4|rate_limited", base.Add(time.Duration(i)*time.Minute)); emit || sup != 0 {
			t.Fatalf("within window hit %d: emit=%v sup=%d, want false, 0", i, emit, sup)
		}
	}
	// 满 5 分钟后再次触发，携带 suppressed=4
	if emit, sup := tr.Allow("portal.login_failed|1.2.3.4|rate_limited", base.Add(5*time.Minute)); !emit || sup != 4 {
		t.Fatalf("after window: emit=%v sup=%d, want true, 4", emit, sup)
	}
	// 不同原因独立计数
	if emit, sup := tr.Allow("portal.login_failed|1.2.3.4|account_locked", base.Add(5*time.Minute+time.Second)); !emit || sup != 0 {
		t.Fatalf("different reason: emit=%v sup=%d, want true, 0", emit, sup)
	}
	// 容量上限校验（maxKeys=3）
	tr.Allow("portal.login_failed|5.6.7.8|rate_limited", base.Add(5*time.Minute+2*time.Second))
	tr.Allow("portal.login_failed|9.10.11.12|rate_limited", base.Add(5*time.Minute+3*time.Second))
	tr.mu.Lock()
	gotLen := len(tr.entries)
	tr.mu.Unlock()
	if gotLen > 3 {
		t.Fatalf("entries len=%d exceeds maxKeys=3", gotLen)
	}
}
