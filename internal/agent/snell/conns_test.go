package snell

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestSnellConnIDFormatAndParse(t *testing.T) {
	cases := []struct {
		network string
		lport   int
		rip     string
		rport   int
		wantID  string
	}{
		{"tcp", 30001, "198.51.100.5", 54321, "snell-tcp-30001-198.51.100.5-54321"},
		{"tcp", 30002, "::ffff:203.0.113.9", 44321, "snell-tcp-30002-203.0.113.9-44321"},
		{"tcp", 30003, "2001:db8::1", 51234, "snell-tcp-30003-2001:db8::1-51234"},
		{"udp", 30004, "192.0.2.8", 60000, "snell-udp-30004-192.0.2.8-60000"},
	}
	for _, tc := range cases {
		ip := netip.MustParseAddr(tc.rip)
		id := formatSnellConnID(tc.network, tc.lport, ip, tc.rport)
		if id != tc.wantID {
			t.Fatalf("formatSnellConnID: got %q, want %q", id, tc.wantID)
		}
		if !IsSnellConnID(id) {
			t.Fatalf("IsSnellConnID(%q) = false", id)
		}
		got, ok := parseSnellConnID(id)
		if !ok {
			t.Fatalf("parseSnellConnID(%q) failed", id)
		}
		if got.network != tc.network || got.localPort != tc.lport || got.remotePort != tc.rport || got.remoteIP != ip.Unmap() {
			t.Fatalf("parseSnellConnID(%q) = %+v", id, got)
		}
	}

	for _, bad := range []string{"", "conn-123", "snell-icmp-1-1.2.3.4-5", "snell-tcp-0-1.2.3.4-5", "snell-tcp-30001-notanip-5", "snell-tcp-30001-1.2.3.4-0"} {
		if _, ok := parseSnellConnID(bad); ok {
			t.Fatalf("expected parseSnellConnID(%q) to fail", bad)
		}
	}
}

func TestParseProcNetTCPAndUDP(t *testing.T) {
	// 30001 = 0x7531, 30002 = 0x7532, 8080 = 0x1F90
	// 54321 = 0xD431, 54322 = 0xD432
	// Little-endian IPv4: 198.51.100.5 -> 056433C6, 127.0.0.1 -> 0100007F
	tcpData := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:7531 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1", // LISTEN (skip)
		"   1: 0100007F:7531 056433C6:D431 01 00000000:00000000 00:00000000 00000000     0        0 1002 1", // ESTABLISHED match
		"   2: 0100007F:7531 056433C6:D432 06 00000000:00000000 00:00000000 00000000     0        0 1003 1", // TIME_WAIT (skip)
		"   3: 0100007F:1F90 056433C6:D431 01 00000000:00000000 00:00000000 00000000     0        0 1004 1", // wrong port (skip)
	}, "\n")

	ports := map[int]struct{}{30001: {}, 30002: {}}
	gotTCP := parseProcNet(strings.NewReader(tcpData), "tcp", false, ports)
	if len(gotTCP) != 1 {
		t.Fatalf("expected 1 tcp v4 socket, got %d: %+v", len(gotTCP), gotTCP)
	}
	if gotTCP[0].localPort != 30001 || gotTCP[0].remotePort != 54321 || gotTCP[0].remoteIP.String() != "198.51.100.5" {
		t.Fatalf("unexpected tcp v4 socket: %+v", gotTCP[0])
	}

	// IPv6:
	// ::ffff:203.0.113.9 -> 00000000 00000000 FFFF0000 097100CB
	// 2001:db8::1        -> B80D0120 00000000 00000000 01000000
	tcp6Data := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000000000000000000000000000:7532 0000000000000000FFFF0000097100CB:D431 01 00000000:00000000 00:00000000 00000000 0 0 2001 1",
		"   1: 00000000000000000000000000000000:7532 B80D0120000000000000000001000000:D432 01 00000000:00000000 00:00000000 00000000 0 0 2002 1",
	}, "\n")
	gotTCP6 := parseProcNet(strings.NewReader(tcp6Data), "tcp", true, ports)
	if len(gotTCP6) != 2 {
		t.Fatalf("expected 2 tcp v6 sockets, got %d: %+v", len(gotTCP6), gotTCP6)
	}
	if gotTCP6[0].remoteIP.String() != "203.0.113.9" || gotTCP6[0].remotePort != 54321 {
		t.Fatalf("unexpected v4-mapped v6 socket: %+v", gotTCP6[0])
	}
	if gotTCP6[1].remoteIP.String() != "2001:db8::1" || gotTCP6[1].remotePort != 54322 {
		t.Fatalf("unexpected v6 socket: %+v", gotTCP6[1])
	}

	// UDP: connected remote kept, unconnected 00000000:0000 skipped
	udpData := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops",
		"   0: 00000000:7531 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3001 2 0 0",
		"   1: 0100007F:7531 056433C6:D431 01 00000000:00000000 00:00000000 00000000     0        0 3002 2 0 0",
	}, "\n")
	gotUDP := parseProcNet(strings.NewReader(udpData), "udp", false, ports)
	if len(gotUDP) != 1 || gotUDP[0].network != "udp" || gotUDP[0].remoteIP.String() != "198.51.100.5" {
		t.Fatalf("unexpected udp sockets: %+v", gotUDP)
	}
}

func TestListConnectionsFirstSeenCacheAndUserFilter(t *testing.T) {
	mgr := NewManager(t.TempDir(), BinPaths{}, nil, nil, nil)
	defer mgr.Close()

	mgr.mu.Lock()
	mgr.portOwners = map[int]portOwner{
		30001: {tag: "snell-v6", userID: 10},
		30002: {tag: "snell-v6", userID: 20},
	}
	mgr.mu.Unlock()

	curTime := int64(1700000100)
	mgr.nowFn = func() time.Time { return time.Unix(curTime, 0) }

	var mockSockets []rawSocket
	mgr.enumFn = func(ports map[int]struct{}) []rawSocket {
		var out []rawSocket
		for _, s := range mockSockets {
			if _, ok := ports[s.localPort]; ok {
				out = append(out, s)
			}
		}
		return out
	}

	mockSockets = []rawSocket{
		{network: "tcp", localPort: 30001, remoteIP: netip.MustParseAddr("198.51.100.1"), remotePort: 50001, up: 111, down: 222},
		{network: "tcp", localPort: 30002, remoteIP: netip.MustParseAddr("198.51.100.2"), remotePort: 50002, up: 333, down: 444},
		{network: "tcp", localPort: 9999, remoteIP: netip.MustParseAddr("198.51.100.3"), remotePort: 50003}, // non-snell port
	}

	// 1. 首次枚举记录 Start = 1700000100
	list1 := mgr.ListConnections(0)
	if len(list1) != 2 {
		t.Fatalf("expected 2 conns, got %d: %+v", len(list1), list1)
	}
	if list1[0].UserID != 10 || list1[0].InboundTag != "snell-v6" || list1[0].Destination != "" || list1[0].Start != 1700000100 || list1[0].Up != 111 || list1[0].Down != 222 {
		t.Fatalf("unexpected conn[0]: %+v", list1[0])
	}

	// 2. 时间推进 60s，按 userID=20 过滤查询，不得清除 userID=10 的首见缓存
	curTime += 60
	filtered := mgr.ListConnections(20)
	if len(filtered) != 1 || filtered[0].UserID != 20 || filtered[0].Start != 1700000100 {
		t.Fatalf("unexpected filtered conns: %+v", filtered)
	}

	// 3. userID=10 消失后，缓存中该 ID 应被清理；再次出现时 Start 变为新时间
	mockSockets = []rawSocket{
		{network: "tcp", localPort: 30002, remoteIP: netip.MustParseAddr("198.51.100.2"), remotePort: 50002},
	}
	curTime += 60
	_ = mgr.ListConnections(0)
	mgr.connMu.Lock()
	if len(mgr.firstSeen) != 1 {
		mgr.connMu.Unlock()
		t.Fatalf("expected disappeared conn pruned from firstSeen, got %+v", mgr.firstSeen)
	}
	mgr.connMu.Unlock()

	curTime += 60
	mockSockets = append(mockSockets, rawSocket{network: "tcp", localPort: 30001, remoteIP: netip.MustParseAddr("198.51.100.1"), remotePort: 50001})
	listReappear := mgr.ListConnections(10)
	if len(listReappear) != 1 || listReappear[0].Start != curTime {
		t.Fatalf("expected reappeared conn to have new Start=%d, got %+v", curTime, listReappear)
	}
}

func TestKillConnectionsFallbackAndKillUser(t *testing.T) {
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "fake-snell.sh")
	script := "#!/bin/sh\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake bin: %v", err)
	}

	mgr := NewManager(dir, BinPaths{V6: fakeBin}, nil, nil, nil)
	mgr.baseBackoff = 50 * time.Millisecond
	defer mgr.Close()

	settings, _ := json.Marshal(wire.SnellSettings{Version: 6, Mode: "default", PortRangeStart: 31000, PortRangeEnd: 31010})
	fatals, _ := mgr.Apply(context.Background(), []wire.InboundSpec{{
		Tag:      "snell-test",
		Protocol: wire.ProtoSnell,
		Listen:   "::",
		Settings: settings,
		Users: []wire.UserCred{
			{ID: 1, Name: "u1", PSK: "psk-1", Port: 31001},
			{ID: 2, Name: "u2", PSK: "psk-2", Port: 31002},
		},
	}})
	if len(fatals) > 0 {
		t.Fatalf("Apply fatals: %+v", fatals)
	}

	waitPID := func(uid int64, notPID int) int {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			mgr.mu.Lock()
			up := mgr.procs[procKey{tag: "snell-test", userID: uid}]
			mgr.mu.Unlock()
			if up != nil {
				if pid := up.PID(); pid > 0 && pid != notPID {
					return pid
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for user %d pid (not %d)", uid, notPID)
		return 0
	}

	pid1 := waitPID(1, 0)
	pid2 := waitPID(2, 0)

	// 1. SOCK_DESTROY 成功时不应重启进程
	var destroyed []snellConnKey
	mgr.destroyFn = func(k snellConnKey) error {
		destroyed = append(destroyed, k)
		return nil
	}
	mgr.KillConnections([]string{"snell-tcp-31001-198.51.100.5-54321", "tracker-non-snell-id"})
	if len(destroyed) != 1 || destroyed[0].localPort != 31001 {
		t.Fatalf("expected destroyFn called for 31001, got %+v", destroyed)
	}
	if cur := waitPID(1, 0); cur != pid1 {
		t.Fatalf("process should not restart when SOCK_DESTROY succeeds: old=%d new=%d", pid1, cur)
	}

	// 2. SOCK_DESTROY 返回 EOPNOTSUPP 时退回重启用户 1 的进程，用户 2 不受影响
	mgr.destroyFn = func(k snellConnKey) error {
		return syscall.EOPNOTSUPP
	}
	mgr.KillConnections([]string{"snell-tcp-31001-198.51.100.5-54321"})
	pid1AfterFallback := waitPID(1, pid1)
	if pid1AfterFallback == pid1 {
		t.Fatalf("expected user 1 pid to change after fallback restart")
	}
	if cur2 := waitPID(2, 0); cur2 != pid2 {
		t.Fatalf("user 2 pid should remain unchanged: old=%d cur=%d", pid2, cur2)
	}

	// 3. KillUser(2) 重启用户 2 的进程，用户 1 不受影响
	mgr.KillUser(2)
	pid2AfterKill := waitPID(2, pid2)
	if pid2AfterKill == pid2 {
		t.Fatalf("expected user 2 pid to change after KillUser")
	}
	if cur1 := waitPID(1, 0); cur1 != pid1AfterFallback {
		t.Fatalf("user 1 pid should remain unchanged after KillUser(2)")
	}
}
