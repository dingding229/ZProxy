package probe

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestRunTCPDialSuccessSendsZeroBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var accepted atomic.Int32
	var receivedBytes atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, _ := io.Copy(io.Discard, conn)
				receivedBytes.Add(n)
			}(c)
		}
	}()

	resp := RunTCPDial(context.Background(), wire.ProbeRun{
		Kind: wire.ProbeKindTCPDial,
		TCPDial: &wire.TCPDialReq{
			Targets:   []string{ln.Addr().String()},
			Count:     3,
			TimeoutMs: 1000,
		},
	})
	if resp.Kind != wire.ProbeKindTCPDial || resp.TCPDial == nil || len(resp.TCPDial.Results) != 1 {
		t.Fatalf("unexpected resp: %+v", resp)
	}
	r := resp.TCPDial.Results[0]
	if r.Success != 3 || r.Failed != 0 || r.Error != "" {
		t.Fatalf("expected 3/3 success, got %+v", r)
	}
	if r.MinMs == nil || r.AvgMs == nil || r.MaxMs == nil {
		t.Fatalf("expected latency stats, got %+v", r)
	}
	if *r.MinMs > *r.AvgMs || *r.AvgMs > *r.MaxMs {
		t.Fatalf("invalid latency ordering: min=%v avg=%v max=%v", *r.MinMs, *r.AvgMs, *r.MaxMs)
	}
	if r.CheckedAt <= 0 {
		t.Fatalf("expected checked_at > 0")
	}
	// 等服务端 goroutine 完成 EOF 读取
	time.Sleep(50 * time.Millisecond)
	if accepted.Load() != 3 {
		t.Fatalf("expected 3 accepted conns, got %d", accepted.Load())
	}
	if receivedBytes.Load() != 0 {
		t.Fatalf("tcp_dial must not send any data, got %d bytes", receivedBytes.Load())
	}
}

func TestRunTCPDialRefusedAndLimits(t *testing.T) {
	// 分配一个立即关闭的端口以稳定触发 ECONNREFUSED
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	// 传入超过 8 个目标与超范围 count，验证截断与钳位
	targets := []string{closedAddr}
	for i := 0; i < 10; i++ {
		targets = append(targets, "127.0.0.1:1")
	}
	resp := RunTCPDial(context.Background(), wire.ProbeRun{
		Kind: wire.ProbeKindTCPDial,
		TCPDial: &wire.TCPDialReq{
			Targets:   targets,
			Count:     99, // 应钳位为 5
			TimeoutMs: 500,
		},
	})
	// 去重后只剩 2 个（closedAddr 与 127.0.0.1:1），且最多 8 个
	if resp.TCPDial == nil || len(resp.TCPDial.Results) != 2 {
		t.Fatalf("expected 2 deduplicated results, got %+v", resp.TCPDial)
	}
	r := resp.TCPDial.Results[0]
	if r.Success != 0 || r.Failed != tcpDialMaxCount || r.Error != "refused" {
		t.Fatalf("expected 0/%d refused, got %+v", tcpDialMaxCount, r)
	}
	if r.MinMs != nil || r.AvgMs != nil || r.MaxMs != nil {
		t.Fatalf("expected nil latency on all-failed target, got %+v", r)
	}
}

func TestRunTCPDialSendThroughBehavior(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// 1. 合法源 IP 127.0.0.1 成功
	okResp := RunTCPDial(context.Background(), wire.ProbeRun{
		Kind: wire.ProbeKindTCPDial,
		TCPDial: &wire.TCPDialReq{
			Targets:     []string{ln.Addr().String()},
			Count:       1,
			TimeoutMs:   1000,
			SendThrough: "127.0.0.1",
		},
	})
	if len(okResp.TCPDial.Results) != 1 || okResp.TCPDial.Results[0].Success != 1 {
		t.Fatalf("expected success with loopback send_through, got %+v", okResp.TCPDial.Results)
	}

	// 2. 不属于本机的源 IP 不得回退到默认网卡
	badResp := RunTCPDial(context.Background(), wire.ProbeRun{
		Kind: wire.ProbeKindTCPDial,
		TCPDial: &wire.TCPDialReq{
			Targets:     []string{ln.Addr().String()},
			Count:       1,
			TimeoutMs:   1000,
			SendThrough: "198.51.100.254",
		},
	})
	if len(badResp.TCPDial.Results) != 1 || badResp.TCPDial.Results[0].Failed != 1 {
		t.Fatalf("expected failure with unassigned send_through (no fallback), got %+v", badResp.TCPDial.Results)
	}

	// 3. 地址族不匹配（IPv6 源 IP vs IPv4 目标）失败且不回退
	famResp := RunTCPDial(context.Background(), wire.ProbeRun{
		Kind: wire.ProbeKindTCPDial,
		TCPDial: &wire.TCPDialReq{
			Targets:     []string{ln.Addr().String()},
			Count:       1,
			TimeoutMs:   1000,
			SendThrough: "::1",
		},
	})
	if len(famResp.TCPDial.Results) != 1 || famResp.TCPDial.Results[0].Failed != 1 {
		t.Fatalf("expected failure on address family mismatch, got %+v", famResp.TCPDial.Results)
	}
}

func TestRunTCPDialContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	resp := RunTCPDial(ctx, wire.ProbeRun{
		Kind: wire.ProbeKindTCPDial,
		TCPDial: &wire.TCPDialReq{
			Targets:   []string{"192.0.2.1:443"},
			Count:     3,
			TimeoutMs: 5000,
		},
	})
	if resp.TCPDial == nil || len(resp.TCPDial.Results) != 1 {
		t.Fatalf("unexpected resp: %+v", resp)
	}
	if resp.TCPDial.Results[0].Failed != 3 {
		t.Fatalf("expected all 3 failed on cancelled ctx, got %+v", resp.TCPDial.Results[0])
	}
}
