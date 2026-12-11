package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"zproxy/internal/core"
)

// TestM19_Socks5HandshakeAndUDPAssociateAbortOnCtxCancel 验证上游 SOCKS5 代理接受 TCP 后卡住时，
// 取消 ctx 能立即中断 DialTCP 与 ListenPacket（不苦等 10s defaultDialTimeout）。
func TestM19_Socks5HandshakeAndUDPAssociateAbortOnCtxCancel(t *testing.T) {
	runCase := func(t *testing.T, fn func(ctx context.Context, out *Outbound) error) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		accepted := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}()

		addr := ln.Addr().(*net.TCPAddr)
		out, err := New(Config{Server: "127.0.0.1", Port: addr.Port, UDP: true})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			c := <-accepted
			defer c.Close()
			time.Sleep(50 * time.Millisecond)
			cancel()
			time.Sleep(500 * time.Millisecond)
		}()

		start := time.Now()
		if err := fn(ctx, out); err == nil {
			t.Fatalf("expected error after ctx cancel")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("operation did not abort promptly on ctx cancel: elapsed=%v (M19)", elapsed)
		}
	}

	t.Run("dial_tcp", func(t *testing.T) {
		runCase(t, func(ctx context.Context, out *Outbound) error {
			c, err := out.DialTCP(ctx, core.Destination{Host: "example.com", Port: 443})
			if c != nil {
				_ = c.Close()
			}
			return err
		})
	})

	t.Run("listen_packet", func(t *testing.T) {
		runCase(t, func(ctx context.Context, out *Outbound) error {
			pc, err := out.ListenPacket(ctx)
			if pc != nil {
				_ = pc.Close()
			}
			return err
		})
	})
}

// TestR01_Socks5HandshakeDctxTimeoutOuterCtxActive 验证 dctx 超时而外层 ctx 未取消时，
// handshake/DialTCP 绝不返回 (nil, nil)，必须返回明确的超时错误。
func TestR01_Socks5HandshakeDctxTimeoutOuterCtxActive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		methods := make([]byte, int(hdr[1]))
		if _, err := io.ReadFull(c, methods); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00})
		time.Sleep(200 * time.Millisecond)
	}()

	addr := ln.Addr().(*net.TCPAddr)
	out, err := New(Config{Server: "127.0.0.1", Port: addr.Port, UDP: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	out.dialer.Timeout = 40 * time.Millisecond
	out.testAfterResponse = func() {
		time.Sleep(60 * time.Millisecond)
	}

	conn, err := out.DialTCP(context.Background(), core.Destination{Host: "example.com", Port: 443})
	if err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("expected non-nil error on dctx timeout, got conn=%v err=nil (R-01)", conn)
	}
	if conn != nil {
		_ = conn.Close()
		t.Fatalf("expected nil conn on error, got %v", conn)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}
