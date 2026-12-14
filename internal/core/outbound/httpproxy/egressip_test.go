package httpproxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"zproxy/internal/core"
)

func TestHTTPProxyMultiAddressFallbackWithSourceIP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock http proxy: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_, _ = io.WriteString(conn, "ok")
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	ob, err := New(Config{
		Server:        "multi.http.test",
		Port:          port,
		SendThroughV4: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// 第一个候选 127.0.0.2:port 未监听（拒绝连接），第二个候选 127.0.0.1:port 正常
	ob.lookupFn = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("127.0.0.2"),
			netip.MustParseAddr("127.0.0.1"),
		}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ob.DialTCP(ctx, core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: 443})
	if err != nil {
		t.Fatalf("expected multi-address fallback to 127.0.0.1 to succeed, got: %v", err)
	}
	defer c.Close()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("unexpected payload %q, err=%v", string(buf), err)
	}

	// 验证非法本地源地址不会静默回退到无绑定拨号
	obBad, err := New(Config{
		Server:        "multi.http.test",
		Port:          port,
		SendThroughV4: "198.51.100.254",
	})
	if err != nil {
		t.Fatalf("New bad: %v", err)
	}
	obBad.lookupFn = ob.lookupFn
	if _, err := obBad.DialTCP(ctx, core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: 443}); err == nil || !strings.Contains(err.Error(), "198.51.100.254") {
		t.Fatalf("expected bind error mentioning 198.51.100.254 without fallback, got: %v", err)
	}
}
