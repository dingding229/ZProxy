package httpproxy

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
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

// TestR01_DialTCPDctxTimeoutOuterCtxActive 验证 dctx 超时而外层 ctx 未取消时，
// DialTCP 绝不返回 (nil, nil)，必须返回明确的超时错误。
func TestR01_DialTCPDctxTimeoutOuterCtxActive(t *testing.T) {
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
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		time.Sleep(200 * time.Millisecond)
	}()

	addr := ln.Addr().(*net.TCPAddr)
	out, err := New(Config{Server: "127.0.0.1", Port: addr.Port})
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
