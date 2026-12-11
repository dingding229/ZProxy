package httpproxy

import (
	"context"
	"net"
	"testing"
	"time"

	"zproxy/internal/core"
)

// TestM19_DialTCPAbortsPromptlyOnCtxCancel 验证上游 HTTP 代理接受 TCP 后不回包时，
// 取消 ctx 能立即中断 DialTCP（不苦等 10s defaultDialTimeout）。
func TestM19_DialTCPAbortsPromptlyOnCtxCancel(t *testing.T) {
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
	out, err := New(Config{Server: "127.0.0.1", Port: addr.Port})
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
	conn, err := out.DialTCP(ctx, core.Destination{Host: "example.com", Port: 443})
	if err == nil {
		_ = conn.Close()
		t.Fatalf("expected DialTCP to fail after ctx cancel")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("DialTCP did not abort promptly on ctx cancel: elapsed=%v (M19)", elapsed)
	}
}
