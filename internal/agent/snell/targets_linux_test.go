package snell

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"zproxy/internal/wire"
)

func TestTargetFilterAndLifetime(t *testing.T) {
	var cache targetCache
	dns := NewDNSCache(100)
	dns.Set(7, "192.0.2.2", "example.com", time.Minute)
	dns.Set(8, "192.0.2.2", "other.example.com", time.Minute)
	o := targetOwner{pid: 11, key: procKey{"demo", 42}, slot: 7, port: 8000, internalPort: 8100}
	owners := map[uint64]targetOwner{}
	var entries []diagSocketEntry
	add := func(ip netip.Addr, local, remote int) {
		inode := uint64(len(entries) + 1)
		owners[inode] = o
		entries = append(entries, diagSocketEntry{inode: inode, raw: rawSocket{network: "tcp", localPort: local, remoteIP: ip, remotePort: remote, up: 77, down: 51}})
	}
	ip := netip.MustParseAddr("192.0.2.2")
	add(ip, 40000, 443)
	add(ip, 8000, 443)
	add(ip, 8100, 443)
	add(ip, 40000, 53)
	add(netip.MustParseAddr(slotToAuditSlot(7).DNSIP), 40000, 443)
	add(netip.IPv6Loopback(), 40000, 443)
	add(ip, 40000, 80)
	delete(owners, 7)
	for _, now := range []int64{100, 110} {
		rows, cut := cache.collect(owners, entries, dns, now)
		if cut || len(rows) != 1 || rows[0].Start != 100 || rows[0].Destination != "192.0.2.2:443" || rows[0].Domain != "example.com" || rows[0].Up != 50 || rows[0].Down != 77 {
			t.Fatal("incorrect target filter, lifetime, direction or DNS slot")
		}
	}
	o.slot = 0
	owners[8] = o
	entries[0].inode = 8
	rows, _ := cache.collect(owners, entries, dns, 120)
	if rows[0].Start != 120 || rows[0].Domain != "" {
		t.Fatal("new inode or disabled DNS lookup")
	}
}

func TestTargetLimits(t *testing.T) {
	var cache targetCache
	owners := map[uint64]targetOwner{}
	var entries []diagSocketEntry
	for user := 1; user <= 11; user++ {
		for i := 0; i < 201; i++ {
			id := uint64(len(entries) + 1)
			owners[id] = targetOwner{pid: user, key: procKey{"demo", int64(user)}}
			entries = append(entries, diagSocketEntry{inode: id, raw: rawSocket{network: "tcp", localPort: 30000 + i, remotePort: 443, remoteIP: netip.MustParseAddr("203.0.113.1")}})
		}
	}
	for n, want := range map[int]int{200: 200, 201: 200, len(entries): 2000} {
		rows, cut := cache.collect(owners, entries[:n], nil, 100)
		if len(rows) != want || cut != (n > want) || len(cache.firstSeen) != want {
			t.Fatalf("limit for %d: got %d truncated=%v", n, len(rows), cut)
		}
	}
}

func TestTargetChild(t *testing.T) {
	dst := os.Getenv("ZPROXY_TEST_TARGET_ADDR")
	if dst == "" {
		return
	}
	c, err := net.DialTimeout("tcp4", dst, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("demo")); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, c)
}

func TestTargetPIDIntegration(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var ip net.IP
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			ip = n.IP
			break
		}
	}
	if ip == nil {
		t.Skip("needs a non-loopback interface")
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// The parent and both children share a network namespace and UID. Only the
	// first child's PID is managed, even though both connect to the same endpoint.
	m := &Manager{log: slog.Default(), procs: map[procKey]*userProc{}}
	key := procKey{"demo", 42}
	for i := 0; i < 2; i++ {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestTargetChild$", "--", "-c", "demo")
		cmd.Env = append(os.Environ(), "ZPROXY_TEST_TARGET_ADDR="+ln.Addr().String())
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
		_ = ln.SetDeadline(time.Now().Add(4 * time.Second))
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err = io.ReadFull(c, make([]byte, 4)); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			m.procs[key] = &userProc{pid: cmd.Process.Pid, spec: desiredProc{key: key, port: 8000, binPath: exe, configPath: "demo"}}
		}
	}
	visitors := []wire.ConnInfo{{ID: "snell-demo", UserID: 42, InboundTag: "demo"}}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for ctx.Err() == nil {
				rows, cut := m.LiveTargets(visitors)
				if cut && len(rows) == 0 {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				if cut || len(rows) != 1 || rows[0].UserID != 42 || rows[0].InboundTag != "demo" || rows[0].Destination != ln.Addr().String() {
					t.Errorf("incorrect PID attribution, got %d rows", len(rows))
				}
				return
			}
			t.Error("target scan timed out")
		})
	}
	wg.Wait()
}

func TestTargetProcFallback(t *testing.T) {
	const line = "0: 010200C0:8000 020200C0:01BB 01 0 0 0 0 0 55\n"
	rows, err := readTargetProcNet(t.Context(), strings.NewReader(line+strings.Replace(line, " 01 ", " 0A ", 1)+strings.Replace(line, "55", "56", 1)), false, map[uint64]targetOwner{55: {pid: 7}})
	if err != nil || len(rows) != 1 || rows[0].inode != 55 || rows[0].raw.remotePort != 443 {
		t.Fatal("proc fallback ownership or TCP state")
	}
}

func TestActiveUDPTargets(t *testing.T) {
	ft := NewFlowTracker(10, 0, 0, func(CompletedFlow) {})
	a := &AuditController{ctMon: &conntrackMonitor{tracker: ft}, bindings: map[uint32]auditUserBinding{7: {Tag: "demo", UserID: 42}}, dnsCache: NewDNSCache(100)}
	slots := map[uint32]procKey{7: {"demo", 42}, 8: {"other", 43}}
	ev := ConntrackEvent{ID: 1, MsgType: ipctnlMsgCTNew, Mark: slotToAuditSlot(7).CTMark, Proto: 17, DstIP: netip.MustParseAddr("192.0.2.3"), DstPort: 443}
	ft.HandleEvent(ev)
	other := ev
	other.ID = 2
	other.Mark = slotToAuditSlot(8).CTMark
	ft.HandleEvent(other)
	other.ID = 3
	other.Mark = ev.Mark
	other.DstPort = 53
	ft.HandleEvent(other)
	rows, cut := a.appendActiveUDP(t.Context(), slots, nil)
	if cut || len(rows) != 1 || rows[0].Network != "udp" || rows[0].Destination != "192.0.2.3:443" || rows[0].UserID != 42 {
		t.Fatal("marked UDP ownership")
	}
	ev.MsgType = ipctnlMsgCTDelete
	ft.HandleEvent(ev)
	if rows, _ = a.appendActiveUDP(t.Context(), slots, nil); len(rows) != 0 {
		t.Fatal("expired UDP target")
	}
}

func TestLiveTargetsVisitorChurn(t *testing.T) {
	m := &Manager{log: slog.Default()}
	var scans atomic.Int32
	m.targets.scanFn = func(_ context.Context, keys targetKeys) ([]wire.ConnTarget, bool) {
		scans.Add(1)
		if len(keys) != 1 {
			t.Errorf("expected one process, got %d", len(keys))
		}
		return []wire.ConnTarget{{InboundTag: "demo", UserID: 7}}, false
	}
	visitor := wire.ConnInfo{ID: "a", InboundTag: "demo", UserID: 7}
	for _, ids := range [][]string{{"a"}, {"b", "c"}, {"d"}} {
		var visitors []wire.ConnInfo
		for _, id := range ids {
			visitor.ID = id
			visitors = append(visitors, visitor)
		}
		if rows, cut := m.LiveTargets(visitors); cut || len(rows) != 1 || scans.Load() != 1 {
			t.Fatalf("IDs %v: got %d targets, truncated=%v scans=%d", ids, len(rows), cut, scans.Load())
		}
	}
}

func TestLiveTargetsSlowRefresh(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			m := &Manager{log: slog.Default(), connCacheMaxStale: time.Second, connScanTimeout: 3 * time.Second}
			var scans atomic.Int32
			release := make(chan struct{})
			defer close(release)
			m.targets.scanFn = func(_ context.Context, keys targetKeys) ([]wire.ConnTarget, bool) {
				if scans.Add(1) > 1 {
					<-release
				}
				var rows []wire.ConnTarget
				for k := range keys {
					rows = append(rows, wire.ConnTarget{InboundTag: k.tag, UserID: k.userID})
				}
				return rows, truncated
			}
			visitors := []wire.ConnInfo{
				{ID: "a", InboundTag: "demo", UserID: 7},
				{ID: "b", InboundTag: "other", UserID: 7},
				{ID: "c", InboundTag: "demo", UserID: 8},
			}
			if rows, cut := m.LiveTargets(visitors); len(rows) != 3 || cut != truncated {
				t.Fatal("initial snapshot missing")
			}
			start := time.Now()
			rows, cut := m.LiveTargets(visitors[:1])
			if time.Since(start) != targetWaitLimit || len(rows) != 1 || rows[0].InboundTag != "demo" || rows[0].UserID != 7 || cut != truncated {
				t.Fatalf("filtered fallback: rows=%v truncated=%v want=%v", rows, cut, truncated)
			}
			unrelated := []wire.ConnInfo{{ID: "x", InboundTag: "other", UserID: 8}}
			if rows, cut = m.LiveTargets(unrelated); len(rows) != 0 || !cut {
				t.Fatal("unrelated process must not receive a previous snapshot")
			}
			time.Sleep(time.Second)
			if rows, cut = m.LiveTargets(visitors[:1]); len(rows) != 0 || !cut || scans.Load() != 2 {
				t.Fatal("expired snapshot reused or duplicate refresh started")
			}
		})
	}
}

func TestLiveTargetsConcurrentRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &Manager{log: slog.Default(), connScanTimeout: 100 * time.Millisecond}
		var scans atomic.Int32
		release := make(chan struct{})
		m.targets.scanFn = func(context.Context, targetKeys) ([]wire.ConnTarget, bool) {
			scans.Add(1)
			<-release
			return []wire.ConnTarget{{InboundTag: "demo", UserID: 7}}, false
		}
		visitors := []wire.ConnInfo{{ID: "a", InboundTag: "demo", UserID: 7}}
		var wg sync.WaitGroup
		start := time.Now()
		for range 16 {
			wg.Go(func() {
				if rows, cut := m.LiveTargets(visitors); len(rows) != 0 || !cut {
					t.Error("cold timeout must return empty and truncated")
				}
			})
		}
		wg.Wait()
		close(release)
		synctest.Wait()
		if scans.Load() != 1 || time.Since(start) != m.connScanTimeout {
			t.Fatalf("scans=%d wait=%v", scans.Load(), time.Since(start))
		}
		if rows, cut := m.LiveTargets(visitors); len(rows) != 1 || cut || scans.Load() != 1 {
			t.Fatal("completed background refresh was not reused")
		}
	})
}
