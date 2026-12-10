package auth

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

func TestRateLimiterAllowAndRecordAndCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rl := NewRateLimiter(3, 5*time.Minute, func() time.Time { return now })

	for i := 0; i < 3; i++ {
		if !rl.AllowAndRecord("k1") {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
	}
	if rl.AllowAndRecord("k1") {
		t.Fatalf("4th attempt should be rejected")
	}

	// Verify bounded map size under high-cardinality key flood.
	for i := 0; i < rateLimiterMaxEntries+500; i++ {
		rl.RecordFailure(fmt.Sprintf("ip-%d", i))
	}
	rl.mu.Lock()
	n := len(rl.failures)
	rl.mu.Unlock()
	if n > rateLimiterMaxEntries {
		t.Fatalf("failures map exceeded cap: got %d > %d", n, rateLimiterMaxEntries)
	}
}

func TestAdminLockoutResetAfterExpiry(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	cfg.DataDir = dir
	now := time.Unix(1_700_000_000, 0)
	svc := NewService(st, &cfg, nil, WithNow(func() time.Time { return now }), WithBcryptCost(4))

	// Trigger lockout with maxUserLoginFailures failures.
	for i := 0; i < maxUserLoginFailures; i++ {
		svc.recordUserLoginFailure(ctx, "admin")
	}
	locked, err := svc.checkUserLockout(ctx, "admin")
	if err != nil || !locked {
		t.Fatalf("expected account locked, got locked=%v err=%v", locked, err)
	}

	// Advance past lockout window; a single failure should reset counter to 1 and NOT re-lock immediately.
	now = now.Add(userLockoutDuration + time.Second)
	svc.recordUserLoginFailure(ctx, "admin")
	locked, err = svc.checkUserLockout(ctx, "admin")
	if err != nil {
		t.Fatalf("check lockout: %v", err)
	}
	if locked {
		t.Fatalf("single failure after lockout expiry should not immediately re-lock account")
	}
}
