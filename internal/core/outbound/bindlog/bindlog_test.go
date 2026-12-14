package bindlog

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

type capturedRecord struct {
	Level slog.Level
	Msg   string
	Attrs map[string]any
}

type captureHandler struct {
	mu      sync.Mutex
	records []capturedRecord
}

func (h *captureHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, capturedRecord{
		Level: r.Level,
		Msg:   r.Message,
		Attrs: attrs,
	})
	h.mu.Unlock()
	return nil
}

func (h *captureHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *captureHandler) warnRecords() []capturedRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []capturedRecord
	for _, r := range h.records {
		if r.Level >= slog.LevelWarn {
			out = append(out, r)
		}
	}
	return out
}

func TestIsLocalBindError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil",
			err:  nil,
			want: false,
		},
		{
			name: "EADDRNOTAVAIL wrapped in dial OpError",
			err:  &net.OpError{Op: "dial", Net: "tcp4", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EADDRNOTAVAIL}},
			want: true,
		},
		{
			name: "EADDRNOTAVAIL direct",
			err:  fmt.Errorf("wrap: %w", syscall.EADDRNOTAVAIL),
			want: true,
		},
		{
			name: "bind EINVAL",
			err:  &net.OpError{Op: "dial", Net: "tcp4", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EINVAL}},
			want: true,
		},
		{
			name: "bind EADDRINUSE",
			err:  &net.OpError{Op: "listen", Net: "udp4", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EADDRINUSE}},
			want: true,
		},
		{
			name: "connect ECONNREFUSED",
			err:  &net.OpError{Op: "dial", Net: "tcp4", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}},
			want: false,
		},
		{
			name: "connect EINVAL is not bind error",
			err:  &net.OpError{Op: "dial", Net: "tcp4", Err: &os.SyscallError{Syscall: "connect", Err: syscall.EINVAL}},
			want: false,
		},
		{
			name: "connect ETIMEDOUT",
			err:  &net.OpError{Op: "dial", Net: "tcp4", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ETIMEDOUT}},
			want: false,
		},
		{
			name: "connect ENETUNREACH",
			err:  &net.OpError{Op: "dial", Net: "tcp4", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ENETUNREACH}},
			want: false,
		},
		{
			name: "context deadline exceeded",
			err:  context.DeadlineExceeded,
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsLocalBindError(tc.err); got != tc.want {
				t.Fatalf("IsLocalBindError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestWarnIfLocalBindErrorRateLimitAndCount(t *testing.T) {
	h := &captureHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	defer slog.SetDefault(prev)

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	lim := NewLimiter(5 * time.Minute)
	lim.SetNow(func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	})

	bindErr := &net.OpError{Op: "dial", Net: "tcp4", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EADDRNOTAVAIL}}
	connRefused := &net.OpError{Op: "dial", Net: "tcp4", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}

	// Non-bind error must never warn
	if WarnIfLocalBindErrorWith(lim, "test", "203.0.113.10", connRefused) {
		t.Fatal("expected ECONNREFUSED not to emit warn")
	}
	if len(h.warnRecords()) != 0 {
		t.Fatalf("expected 0 warns for ECONNREFUSED, got %d", len(h.warnRecords()))
	}

	// First bind error warns with count=1
	if !WarnIfLocalBindErrorWith(lim, "test", "203.0.113.10", bindErr) {
		t.Fatal("expected first bind error to emit warn")
	}
	// Next 2 bind errors within 5 minutes are suppressed
	nowMu.Lock()
	now = now.Add(1 * time.Minute)
	nowMu.Unlock()
	if WarnIfLocalBindErrorWith(lim, "test", "203.0.113.10", bindErr) {
		t.Fatal("expected 2nd bind error within 5m to be rate-limited")
	}
	if WarnIfLocalBindErrorWith(lim, "test", "203.0.113.10", bindErr) {
		t.Fatal("expected 3rd bind error within 5m to be rate-limited")
	}

	// Different local_ip is tracked independently
	if !WarnIfLocalBindErrorWith(lim, "test", "203.0.113.11", bindErr) {
		t.Fatal("expected different local_ip to emit warn independently")
	}

	// Advance past 5-minute window for 203.0.113.10 -> emits again with count=4, suppressed=2
	nowMu.Lock()
	now = now.Add(5 * time.Minute)
	nowMu.Unlock()
	if !WarnIfLocalBindErrorWith(lim, "test", "203.0.113.10", bindErr) {
		t.Fatal("expected bind error after 5m to emit warn again")
	}

	warns := h.warnRecords()
	if len(warns) != 3 {
		t.Fatalf("expected 3 total warns, got %d: %+v", len(warns), warns)
	}
	if warns[0].Attrs["local_ip"] != "203.0.113.10" || warns[0].Attrs["count"] != uint64(1) {
		t.Fatalf("unexpected 1st warn attrs: %+v", warns[0].Attrs)
	}
	if warns[1].Attrs["local_ip"] != "203.0.113.11" || warns[1].Attrs["count"] != uint64(1) {
		t.Fatalf("unexpected 2nd warn attrs: %+v", warns[1].Attrs)
	}
	if warns[2].Attrs["local_ip"] != "203.0.113.10" || warns[2].Attrs["count"] != uint64(4) || warns[2].Attrs["suppressed"] != uint64(2) {
		t.Fatalf("unexpected 3rd warn attrs: %+v", warns[2].Attrs)
	}
}

func TestLimiterConcurrentRace(t *testing.T) {
	lim := NewLimiter(5 * time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", id%4)
			for j := 0; j < 50; j++ {
				lim.Allow(ip)
			}
		}(i)
	}
	wg.Wait()
}
