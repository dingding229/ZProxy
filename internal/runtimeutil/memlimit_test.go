package runtimeutil

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestComputeSoftLimit(t *testing.T) {
	cases := []struct {
		name  string
		avail int64
		want  int64
	}{
		{"128MB container", 128 * mib, 96 * mib},
		{"256MB VPS", 256 * mib, 192 * mib},
		{"512MB VPS", 512 * mib, 384 * mib},
		{"1GB VPS", 1024 * mib, (1024 * mib * 80) / 100},
		{"16GB host capped", 16 * gib, 2 * gib},
		{"zero", 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := computeSoftLimit(tc.avail); got != tc.want {
				t.Fatalf("computeSoftLimit(%d) = %d, want %d", tc.avail, got, tc.want)
			}
		})
	}
}

func TestReleaseMemoryRateLimit(t *testing.T) {
	origFree := freeOSMemoryFn
	origNow := nowFn
	defer func() {
		freeOSMemoryFn = origFree
		nowFn = origNow
		lastReleaseNano.Store(0)
	}()

	var calls atomic.Int32
	cur := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	nowFn = func() time.Time { return cur }
	freeOSMemoryFn = func() { calls.Add(1) }
	lastReleaseNano.Store(0)

	ReleaseMemory()
	if calls.Load() != 1 {
		t.Fatalf("expected 1 call, got %d", calls.Load())
	}

	// 30 秒内再次调用应被节流跳过
	cur = cur.Add(30 * time.Second)
	ReleaseMemory()
	if calls.Load() != 1 {
		t.Fatalf("expected throttled (still 1 call), got %d", calls.Load())
	}

	// 满 1 分钟后允许再次调用
	cur = cur.Add(31 * time.Second)
	ReleaseMemory()
	if calls.Load() != 2 {
		t.Fatalf("expected 2 calls after 1 minute, got %d", calls.Load())
	}
}
