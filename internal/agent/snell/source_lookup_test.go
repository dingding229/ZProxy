package snell

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/accesslog"
)

func TestLookupUniqueSourceIP(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	m := NewManager(t.TempDir(), BinPaths{}, nil, nil, nil)
	m.nowFn = func() time.Time { return now }
	m.connCacheTTL = 5 * time.Second
	m.connCacheMaxStale = 30 * time.Second
	m.sourceWindow = 60 * time.Second
	m.sourceMaxRetention = 5 * time.Minute
	m.portOwners[33001] = portOwner{tag: "snell-v6", userID: 7}

	var enumCalls atomic.Int32
	var sockets []rawSocket
	m.enumErrFn = func(ports map[int]struct{}) ([]rawSocket, error) {
		enumCalls.Add(1)
		return sockets, nil
	}

	// 1. 无采样：返回空
	if got := m.LookupUniqueSourceIP("snell-v6", 7, now); got != "" {
		t.Fatalf("expected empty before first sample, got %q", got)
	}

	// 2. 单一来源（含 IPv4-mapped IPv6 归一化）
	sockets = []rawSocket{
		{network: "tcp", localPort: 33001, remoteIP: netip.MustParseAddr("::ffff:203.0.113.10"), remotePort: 50001},
		{network: "tcp", localPort: 33001, remoteIP: netip.MustParseAddr("203.0.113.10"), remotePort: 50002},
	}
	m.ListConnectionsCached(0)
	callsBefore := enumCalls.Load()
	if got := m.LookupUniqueSourceIP("snell-v6", 7, now); got != "203.0.113.10" {
		t.Fatalf("expected 203.0.113.10 for single source, got %q", got)
	}
	if enumCalls.Load() != callsBefore {
		t.Fatalf("LookupUniqueSourceIP must not trigger socket enumeration")
	}

	// 3. 多来源：同一用户同一入站有两个不同 IP -> 返回空（不猜测）
	now = now.Add(6 * time.Second)
	sockets = []rawSocket{
		{network: "tcp", localPort: 33001, remoteIP: netip.MustParseAddr("203.0.113.10"), remotePort: 50001},
		{network: "tcp", localPort: 33001, remoteIP: netip.MustParseAddr("198.51.100.20"), remotePort: 50003},
	}
	m.ListConnectionsCached(0)
	if got := m.LookupUniqueSourceIP("snell-v6", 7, now); got != "" {
		t.Fatalf("expected empty for multiple concurrent sources, got %q", got)
	}

	// 4. 来源切换：仅剩 IP2，但 IP1 仍在 60s 窗口内 -> 仍返回空
	now = now.Add(10 * time.Second)
	sockets = []rawSocket{
		{network: "tcp", localPort: 33001, remoteIP: netip.MustParseAddr("198.51.100.20"), remotePort: 50004},
	}
	m.ListConnectionsCached(0)
	if got := m.LookupUniqueSourceIP("snell-v6", 7, now); got != "" {
		t.Fatalf("expected empty while old source is still in window, got %q", got)
	}

	// 推进到 IP1 超过 60s 窗口后：新连接（flowStart 在 IP1 过期后）应返回 IP2
	now = now.Add(55 * time.Second) // t = +71s; IP1 last seen at t=+6s (65s ago)
	m.ListConnectionsCached(0)
	if got := m.LookupUniqueSourceIP("snell-v6", 7, now.Add(-5*time.Second)); got != "198.51.100.20" {
		t.Fatalf("expected 198.51.100.20 after old source aged out, got %q", got)
	}
	// 但一条从 t=+5s 就开始的长连接，其存续期覆盖了 IP1（t=+6s）和 IP2（t=+71s）-> 仍应返回空
	longFlowStart := time.Date(2026, 12, 15, 12, 0, 5, 0, time.UTC)
	if got := m.LookupUniqueSourceIP("snell-v6", 7, longFlowStart); got != "" {
		t.Fatalf("expected empty for long-lived flow spanning source switch, got %q", got)
	}

	// 5. 经转发节点：转发节点 IP 作为唯一 peer -> 照实记录
	now = now.Add(70 * time.Second)
	sockets = []rawSocket{
		{network: "tcp", localPort: 33001, remoteIP: netip.MustParseAddr("172.18.0.5"), remotePort: 44321},
	}
	m.ListConnectionsCached(0)
	if got := m.LookupUniqueSourceIP("snell-v6", 7, now); got != "172.18.0.5" {
		t.Fatalf("expected relay IP 172.18.0.5, got %q", got)
	}

	// 6. 采样快照过期超过 maxStale -> 返回空
	now = now.Add(31 * time.Second)
	if got := m.LookupUniqueSourceIP("snell-v6", 7, now); got != "" {
		t.Fatalf("expected empty when source snapshot is stale, got %q", got)
	}
}

func TestAuditControllerHandleCompletedFlowFillsSource(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	al := accesslog.New(dir)
	al.SetConfig(map[string]bool{"snell-v6": true}, 7)
	defer al.Close()

	m := NewManager(t.TempDir(), BinPaths{}, nil, nil, nil)
	m.nowFn = func() time.Time { return now }
	m.SetAccessLogger(al)
	m.portOwners[33002] = portOwner{tag: "snell-v6", userID: 42}
	m.enumErrFn = func(ports map[int]struct{}) ([]rawSocket, error) {
		return []rawSocket{
			{network: "tcp", localPort: 33002, remoteIP: netip.MustParseAddr("203.0.113.88"), remotePort: 51234},
		}, nil
	}
	m.ListConnectionsCached(0)

	m.audit.mu.Lock()
	m.audit.bindings[1] = auditUserBinding{
		Tag:    "snell-v6",
		UserID: 42,
		Slot:   AuditSlot{Slot: 1, UID: 61001, GID: 61001},
	}
	m.audit.mu.Unlock()

	m.audit.handleCompletedFlow(CompletedFlow{
		Slot:       1,
		Network:    "tcp",
		DestIP:     "1.1.1.1",
		DestPort:   443,
		Up:         100,
		Down:       200,
		StartTime:  now,
		DurationMs: 50,
	})

	matches, err := filepath.Glob(filepath.Join(dir, "access-*.log"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("expected access log file in %s, err=%v", dir, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("read access log: %v", err)
	}
	var rec accesslog.Record
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &rec); err != nil {
		t.Fatalf("unmarshal record %q: %v", string(raw), err)
	}
	if rec.Source != "203.0.113.88" {
		t.Fatalf("expected Source=203.0.113.88, got %q", rec.Source)
	}
}
