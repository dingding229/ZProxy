package router

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
)

// noCloseWriteConn 包装 net.Conn 但隐藏 CloseWrite，模拟不支持半关闭的包装连接。
type noCloseWriteConn struct {
	net.Conn
}

type directTCPOutbound struct {
	addr string
}

func (o *directTCPOutbound) DialTCP(ctx context.Context, _ core.Destination) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", o.addr)
}
func (o *directTCPOutbound) ListenPacket(context.Context) (net.PacketConn, error) {
	return nil, io.EOF
}
func (o *directTCPOutbound) Close() error { return nil }

// TestM24_HalfCloseBothDirections_NoCloseWriteWrapper 验证：
// 1. 下行先 EOF（服务端 CloseWrite）时，不支持 CloseWrite 的入站包装连接不会立即截断客户端尚未发完的上行数据；
// 2. 上行先 EOF（客户端 CloseWrite）时，服务端剩余下行数据仍完整送达；
// 3. 若不支持 CloseWrite 且另一侧永久沉默，有界排空超时后协程正常退出不泄漏。
func TestM24_HalfCloseBothDirections_NoCloseWriteWrapper(t *testing.T) {
	origDrain := halfCloseDrainTimeout
	halfCloseDrainTimeout = 300 * time.Millisecond
	t.Cleanup(func() { halfCloseDrainTimeout = origDrain })

	t.Run("server_eof_first_does_not_truncate_client_uplink", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		wantUp := bytes.Repeat([]byte("U"), 64*1024)
		wantDown := []byte("HELLO-FROM-SERVER")
		srvUpGot := make(chan []byte, 1)

		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = c.Write(wantDown)
			// 服务端先关闭写端，但继续等待读取客户端上行 64 KiB
			_ = c.(*net.TCPConn).CloseWrite()
			got, _ := io.ReadAll(c)
			srvUpGot <- got
		}()

		st := stats.New()
		tr := tracker.New()
		r := New(&directTCPOutbound{addr: ln.Addr().String()}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))

		cliLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliLn.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			srvSide, err := cliLn.Accept()
			if err != nil {
				return
			}
			r.HandleTCP(context.Background(), core.Metadata{
				Inbound:     "in-m24",
				UserID:      1,
				Network:     "tcp",
				Destination: core.Destination{Host: "127.0.0.1", Port: 80},
			}, &noCloseWriteConn{Conn: srvSide})
		}()

		cli, err := net.Dial("tcp", cliLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		downGot := make([]byte, len(wantDown))
		if _, err := io.ReadFull(cli, downGot); err != nil {
			t.Fatalf("read down: %v", err)
		}
		if !bytes.Equal(downGot, wantDown) {
			t.Fatalf("down mismatch: got %q", downGot)
		}
		// 故意稍等片刻让路由器处理完下行 EOF，再发送客户端上行数据
		time.Sleep(50 * time.Millisecond)
		if _, err := cli.Write(wantUp); err != nil {
			t.Fatalf("client uplink write truncated after server EOF (M24): %v", err)
		}
		_ = cli.(*net.TCPConn).CloseWrite()

		select {
		case got := <-srvUpGot:
			if len(got) != len(wantUp) {
				t.Fatalf("server received %d bytes, want %d (M24 uplink truncated)", len(got), len(wantUp))
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timeout waiting for server to receive client uplink")
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("HandleTCP did not exit")
		}
	})

	t.Run("client_eof_first_receives_full_server_downlink", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		wantUp := []byte("CLIENT-REQ")
		wantDown := bytes.Repeat([]byte("D"), 64*1024)

		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			got, _ := io.ReadAll(c)
			if bytes.Equal(got, wantUp) {
				time.Sleep(50 * time.Millisecond)
				_, _ = c.Write(wantDown)
			}
		}()

		st := stats.New()
		tr := tracker.New()
		r := New(&directTCPOutbound{addr: ln.Addr().String()}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))

		cliLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliLn.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			srvSide, err := cliLn.Accept()
			if err != nil {
				return
			}
			r.HandleTCP(context.Background(), core.Metadata{
				Inbound:     "in-m24",
				UserID:      1,
				Network:     "tcp",
				Destination: core.Destination{Host: "127.0.0.1", Port: 80},
			}, &noCloseWriteConn{Conn: srvSide})
		}()

		cli, err := net.Dial("tcp", cliLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		if _, err := cli.Write(wantUp); err != nil {
			t.Fatal(err)
		}
		_ = cli.(*net.TCPConn).CloseWrite()

		downGot, err := io.ReadAll(cli)
		if err != nil {
			t.Fatalf("read down: %v", err)
		}
		if len(downGot) != len(wantDown) {
			t.Fatalf("client received %d bytes, want %d", len(downGot), len(wantDown))
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("HandleTCP did not exit")
		}
	})

	t.Run("bounded_drain_exits_when_peer_stalls", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.(*net.TCPConn).CloseWrite()
			time.Sleep(5 * time.Second)
		}()

		st := stats.New()
		tr := tracker.New()
		r := New(&directTCPOutbound{addr: ln.Addr().String()}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))

		cliLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliLn.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			srvSide, err := cliLn.Accept()
			if err != nil {
				return
			}
			r.HandleTCP(context.Background(), core.Metadata{
				Inbound:     "in-m24",
				UserID:      1,
				Network:     "tcp",
				Destination: core.Destination{Host: "127.0.0.1", Port: 80},
			}, &noCloseWriteConn{Conn: srvSide})
		}()

		cli, err := net.Dial("tcp", cliLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("HandleTCP hung instead of bounded drain exit (M24)")
		}
	})

	// C-06：半关闭排空期间，只要活跃方向持续有数据流动就自动续期，不得在固定 5s（测试 300ms）处强杀。
	t.Run("drain_timer_renews_while_active_data_flows", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvUpGot := make(chan int, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.(*net.TCPConn).CloseWrite()
			got, _ := io.ReadAll(c)
			srvUpGot <- len(got)
		}()

		tr := tracker.New()
		st := stats.New()
		r := New(&directTCPOutbound{addr: ln.Addr().String()}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))

		cliLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliLn.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			srvSide, err := cliLn.Accept()
			if err != nil {
				return
			}
			r.HandleTCP(context.Background(), core.Metadata{
				Inbound:     "in-c06",
				UserID:      1,
				Network:     "tcp",
				Destination: core.Destination{Host: "127.0.0.1", Port: 80},
			}, &noCloseWriteConn{Conn: srvSide})
		}()

		cli, err := net.Dial("tcp", cliLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		// 持续 500ms（大于 halfCloseDrainTimeout=300ms），每 60ms 发 1KB，共 8KB
		chunk := bytes.Repeat([]byte("A"), 1024)
		for i := 0; i < 8; i++ {
			time.Sleep(60 * time.Millisecond)
			if _, err := cli.Write(chunk); err != nil {
				t.Fatalf("write %d failed during active half-close drain (C-06): %v", i, err)
			}
		}
		_ = cli.(*net.TCPConn).CloseWrite()

		select {
		case got := <-srvUpGot:
			if got != 8*1024 {
				t.Fatalf("server got %d bytes, want %d (C-06 truncated active half-close stream)", got, 8*1024)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timeout waiting for server uplink")
		}
		<-done
	})
}
