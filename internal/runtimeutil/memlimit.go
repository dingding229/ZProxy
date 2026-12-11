// Package runtimeutil configures Go runtime memory limits for low-memory VPS
// and containers, and exposes helpers to return memory to the OS after large operations.
package runtimeutil

import (
	"bufio"
	"log/slog"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	mib = 1 << 20
	gib = 1 << 30

	minSoftLimitBytes  = 128 * mib
	maxSoftLimitBytes  = 2 * gib
	minReleaseInterval = time.Minute
)

var (
	lastReleaseNano atomic.Int64
	freeOSMemoryFn  = debug.FreeOSMemory
	nowFn           = time.Now
)

// ConfigureMemoryLimit sets a sensible default GOMEMLIMIT (based on container cgroup
// or host RAM) when the user has not explicitly configured it via env vars.
// GOGC is left at Go's default (100, or user-configured) to avoid extra GC CPU overhead
// during high-throughput bursts while still capping memory on 256MB/512MB VPS.
func ConfigureMemoryLimit(log *slog.Logger) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	avail := detectAvailableMemoryBytes()
	if avail <= 0 {
		return
	}
	limit := computeSoftLimit(avail)
	if limit <= 0 {
		return
	}
	debug.SetMemoryLimit(limit)
	if log != nil {
		log.Info("configured runtime memory limit",
			"avail_mb", avail/mib,
			"limit_mb", limit/mib,
			"gogc", os.Getenv("GOGC"),
		)
	}
}

// ReleaseMemory hints the Go runtime to immediately return unused heap spans to the OS.
// Because debug.FreeOSMemory triggers STW, calls are rate-limited to at most once per minute.
// Call only after infrequent large memory spikes (backup, geodata/IP list compile, upgrade download).
func ReleaseMemory() {
	now := nowFn().UnixNano()
	for {
		prev := lastReleaseNano.Load()
		if prev != 0 && now-prev < int64(minReleaseInterval) {
			return
		}
		if lastReleaseNano.CompareAndSwap(prev, now) {
			freeOSMemoryFn()
			return
		}
	}
}

func computeSoftLimit(availBytes int64) int64 {
	if availBytes <= 0 {
		return 0
	}
	// On 256MB-512MB VPS, reserve ~25% for OS/page-cache/SQLite/kernel buffers.
	var pct int64 = 80
	if availBytes <= 512*mib {
		pct = 75
	}
	limit := (availBytes * pct) / 100
	if limit < minSoftLimitBytes && availBytes >= minSoftLimitBytes {
		limit = minSoftLimitBytes
	}
	if limit > maxSoftLimitBytes {
		limit = maxSoftLimitBytes
	}
	return limit
}

func detectAvailableMemoryBytes() int64 {
	hostMem := readProcMemInfoTotal("/proc/meminfo")
	cgMem := readCgroupMemoryLimit()
	switch {
	case hostMem > 0 && cgMem > 0:
		if cgMem < hostMem {
			return cgMem
		}
		return hostMem
	case cgMem > 0:
		return cgMem
	default:
		return hostMem
	}
}

func readCgroupMemoryLimit() int64 {
	// cgroup v2
	if v := readSingleInt64File("/sys/fs/cgroup/memory.max"); v > 0 {
		return v
	}
	// cgroup v1
	if v := readSingleInt64File("/sys/fs/cgroup/memory/memory.limit_in_bytes"); v > 0 && v < (1<<60) {
		return v
	}
	return 0
}

func readSingleInt64File(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(b))
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func readProcMemInfoTotal(path string) int64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kb <= 0 {
			return 0
		}
		return kb * 1024
	}
	return 0
}
