package probe

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"testing"

	"zproxy/internal/wire"
)

func TestRunPortCheck_TCP_UDP_Loopback_Range_Exclude_Errors(t *testing.T) {
	ctx := context.Background()

	// 1. 真实占用一个 TCP 端口（仅监听 127.0.0.1 回环）
	tcpLoopLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4 loopback: %v", err)
	}
	defer tcpLoopLn.Close()
	tcpLoopPort := tcpLoopLn.Addr().(*net.TCPAddr).Port

	// 2. 真实占用一个 UDP 端口
	udpLn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer udpLn.Close()
	udpPort := udpLn.LocalAddr().(*net.UDPAddr).Port

	// 3. 找一个空闲端口（bind 后立即释放）
	freeLn, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	freePort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	// 3a. 仅回环监听占用通配地址（listen="" / "::"）应被检出
	resp := RunPortCheck(ctx, wire.ProbeRun{
		Kind: wire.ProbeKindPortCheck,
		PortCheck: &wire.PortCheckReq{
			Network: "tcp",
			Listen:  "::",
			Ports:   []int{tcpLoopPort, freePort},
		},
	}, PortCheckDeps{})
	if resp.PortCheck == nil {
		t.Fatalf("expected non-nil PortCheck resp")
	}
	foundLoop := false
	for _, c := range resp.PortCheck.Conflicts {
		if c.Port == tcpLoopPort && c.Proto == "tcp" && c.Reason == "in_use" {
			foundLoop = true
		}
		if c.Port == freePort {
			t.Fatalf("unexpected conflict on free port %d: %+v", freePort, c)
		}
	}
	if !foundLoop {
		t.Fatalf("expected loopback-only TCP listener on port %d to conflict with wildcard bind, got %+v", tcpLoopPort, resp.PortCheck.Conflicts)
	}

	// 3b. UDP 占用被检出，但同端口 TCP 不被 UDP 阻塞
	respUDP := RunPortCheck(ctx, wire.ProbeRun{
		Kind: wire.ProbeKindPortCheck,
		PortCheck: &wire.PortCheckReq{
			Network: "udp",
			Listen:  "0.0.0.0",
			Ports:   []int{udpPort},
		},
	}, PortCheckDeps{})
	if len(respUDP.PortCheck.Conflicts) != 1 || respUDP.PortCheck.Conflicts[0].Port != udpPort || respUDP.PortCheck.Conflicts[0].Proto != "udp" {
		t.Fatalf("expected UDP conflict on port %d, got %+v", udpPort, respUDP.PortCheck.Conflicts)
	}

	// 3c. ExcludePorts 排除自身端口后无冲突
	respEx := RunPortCheck(ctx, wire.ProbeRun{
		Kind: wire.ProbeKindPortCheck,
		PortCheck: &wire.PortCheckReq{
			Network:      "tcp",
			Listen:       "::",
			Ports:        []int{tcpLoopPort},
			ExcludePorts: []int{tcpLoopPort},
		},
	}, PortCheckDeps{})
	if len(respEx.PortCheck.Conflicts) != 0 {
		t.Fatalf("expected excluded port %d to have no conflicts, got %+v", tcpLoopPort, respEx.PortCheck.Conflicts)
	}

	// 3d. 区间检查包含被占端口
	rangeStart := tcpLoopPort - 1
	rangeEnd := tcpLoopPort + 1
	if rangeStart < 1 {
		rangeStart = 1
	}
	if rangeEnd > 65535 {
		rangeEnd = 65535
	}
	respRange := RunPortCheck(ctx, wire.ProbeRun{
		Kind: wire.ProbeKindPortCheck,
		PortCheck: &wire.PortCheckReq{
			Network: "tcp",
			Listen:  "::",
			Ranges:  []wire.PortRange{{Start: rangeStart, End: rangeEnd}},
		},
	}, PortCheckDeps{})
	foundInRange := false
	for _, c := range respRange.PortCheck.Conflicts {
		if c.Port == tcpLoopPort {
			foundInRange = true
		}
	}
	if !foundInRange {
		t.Fatalf("expected port %d to be detected inside range [%d,%d], got %+v", tcpLoopPort, rangeStart, rangeEnd, respRange.PortCheck.Conflicts)
	}

	// 3e. IPv6 双栈：若系统支持 ::1，占 ::1 后通配 "::" 应检出冲突
	if v6Ln, v6Err := net.Listen("tcp6", "[::1]:0"); v6Err == nil {
		defer v6Ln.Close()
		v6Port := v6Ln.Addr().(*net.TCPAddr).Port
		respV6 := RunPortCheck(ctx, wire.ProbeRun{
			Kind: wire.ProbeKindPortCheck,
			PortCheck: &wire.PortCheckReq{
				Network: "tcp",
				Listen:  "::",
				Ports:   []int{v6Port},
			},
		}, PortCheckDeps{})
		if len(respV6.PortCheck.Conflicts) == 0 {
			t.Fatalf("expected ::1 listener on port %d to conflict with :: wildcard", v6Port)
		}
	}

	// 3f. 权限不足与地址不可用错误分类
	respErrs := RunPortCheck(ctx, wire.ProbeRun{
		Kind: wire.ProbeKindPortCheck,
		PortCheck: &wire.PortCheckReq{
			Network: "tcp",
			Listen:  "198.51.100.10",
			Ports:   []int{80, 8080},
		},
	}, PortCheckDeps{
		TryBind: func(_ context.Context, _ string, _ string, port int) error {
			if port == 80 {
				return fmt.Errorf("bind: %w", syscall.EACCES)
			}
			return fmt.Errorf("bind: %w", syscall.EADDRNOTAVAIL)
		},
	})
	if len(respErrs.PortCheck.Conflicts) != 2 {
		t.Fatalf("expected 2 conflicts, got %+v", respErrs.PortCheck.Conflicts)
	}
	if respErrs.PortCheck.Conflicts[0].Reason != "permission" {
		t.Fatalf("expected port 80 reason=permission, got %+v", respErrs.PortCheck.Conflicts[0])
	}
	if respErrs.PortCheck.Conflicts[1].Reason != "addr_not_available" {
		t.Fatalf("expected port 8080 reason=addr_not_available, got %+v", respErrs.PortCheck.Conflicts[1])
	}
}
