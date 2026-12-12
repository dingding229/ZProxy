package acceptbackoff

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

type countingHandler struct {
	warns atomic.Int32
}

func (h *countingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *countingHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn {
		h.warns.Add(1)
	}
	return nil
}
func (h *countingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingHandler) WithGroup(string) slog.Handler      { return h }

func TestBackoff_ExponentialCapResetAndLogThrottle(t *testing.T) {
	now := time.Unix(1000, 0)
	ch := &countingHandler{}
	logger := slog.New(ch)

	b := Backoff{
		Initial:     2 * time.Millisecond,
		Max:         8 * time.Millisecond,
		LogInterval: 10 * time.Second,
		now:         func() time.Time { return now },
	}

	ctx := context.Background()
	wantDelays := []time.Duration{
		2 * time.Millisecond,
		4 * time.Millisecond,
		8 * time.Millisecond,
		8 * time.Millisecond,
	}
	for i, want := range wantDelays {
		if ok := b.Wait(ctx, logger, "accept failed", "iter", i); !ok {
			t.Fatalf("iter %d: Wait returned false", i)
		}
		if b.delay != want {
			t.Fatalf("iter %d: delay = %v, want %v", i, b.delay, want)
		}
		now = now.Add(time.Second)
	}
	if got := ch.warns.Load(); got != 1 {
		t.Fatalf("warn count within 10s = %d, want 1", got)
	}

	// 超过 10s 后再次记录 Warn，且 Reset 后从 Initial 重新开始
	now = now.Add(10 * time.Second)
	b.Reset()
	if ok := b.Wait(ctx, logger, "accept failed"); !ok {
		t.Fatal("Wait after reset returned false")
	}
	if b.delay != 2*time.Millisecond {
		t.Fatalf("delay after reset = %v, want 2ms", b.delay)
	}
	if got := ch.warns.Load(); got != 2 {
		t.Fatalf("warn count after 10s = %d, want 2", got)
	}
}

func TestBackoff_InterruptibleByCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := Backoff{
		Initial: 5 * time.Second,
		Max:     5 * time.Second,
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	if ok := b.Wait(ctx, nil, "accept failed"); ok {
		t.Fatal("expected Wait to return false on context cancel")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Wait was not interrupted promptly: %v", elapsed)
	}
}
