package socks5

import (
	"context"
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
