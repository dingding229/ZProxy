package router_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
)

// BenchmarkRouterTCPUnthrottled 测量未限速场景下 Router.HandleTCP 的纯转发吞吐量，用于验收 PK3 性能回归 ≤ 3%。
func BenchmarkRouterTCPUnthrottled(b *testing.B) {
	// 本地 sink 服务器：收到客户端请求后只做高速丢弃（测单向大流吞吐，消除 echo 往返抖动）
	dstLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen dst: %v", err)
	}
	defer dstLn.Close()

	go func() {
		buf := make([]byte, 64*1024)
		for {
			c, err := dstLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	// 前端监听，用来提供真实 TCP net.Conn 给 Router.HandleTCP
	inLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen in: %v", err)
	}
	defer inLn.Close()

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	rt := router.New(out, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	dstAP := netip.MustParseAddrPort(dstLn.Addr().String())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		for {
			c, err := inLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				srcAP, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
				meta := core.Metadata{
					Inbound:     "bench-in",
					Protocol:    "socks5",
					UserID:      1,
					Network:     "tcp",
					Source:      srcAP,
					Destination: core.Destination{Addr: dstAP.Addr(), Port: dstAP.Port()},
				}
				rt.HandleTCP(ctx, meta, conn)
			}(c)
		}
	}()

	clientConn, err := net.Dial("tcp", inLn.Addr().String())
	if err != nil {
		b.Fatalf("dial in: %v", err)
	}
	defer clientConn.Close()

	const chunkSize = 1 << 20 // 1 MiB per iteration
	payload := make([]byte, chunkSize)
	for i := range payload {
		payload[i] = byte(i)
	}

	b.SetBytes(chunkSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := clientConn.Write(payload); err != nil {
			b.Fatalf("write: %v", err)
		}
	}
	b.StopTimer()
}
