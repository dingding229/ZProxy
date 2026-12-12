package shadowtls

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

type noCloseWriteConn struct {
	net.Conn
}

// TestM24_RelayBidirectionalBoundedDrain 验证 ShadowTLS 包装连接不支持 CloseWrite 时，
// 一侧正常 EOF 后既有反向数据可正常送达，且对端沉默时在有界排空超时后退出不挂死。
func TestM24_RelayBidirectionalBoundedDrain(t *testing.T) {
	orig := halfCloseDrainTimeout
	halfCloseDrainTimeout = 200 * time.Millisecond
	t.Cleanup(func() { halfCloseDrainTimeout = orig })

	t.Run("exits_on_stalled_peer", func(t *testing.T) {
		cCli, cSrv := net.Pipe()
		tCli, tSrv := net.Pipe()
		defer cCli.Close()
		defer tSrv.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			relayBidirectional(&noCloseWriteConn{Conn: cSrv}, cSrv, &noCloseWriteConn{Conn: tCli}, nil)
		}()

		// 仅关闭 target 侧写端（模拟下游 EOF），client 侧永久不关
		_ = tSrv.Close()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("relayBidirectional hung when wrapped conn lacked CloseWrite (M24)")
		}
	})

	t.Run("drains_reverse_direction_data_before_exit", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		wantUp := bytes.Repeat([]byte("S"), 32*1024)
		srvGot := make(chan []byte, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.(*net.TCPConn).CloseWrite()
			got, _ := io.ReadAll(c)
			srvGot <- got
		}()

		targetConn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		cliLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer cliLn.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := cliLn.Accept()
			if err != nil {
				return
			}
			relayBidirectional(&noCloseWriteConn{Conn: c}, c, targetConn, nil)
		}()

		cli, err := net.Dial("tcp", cliLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		time.Sleep(40 * time.Millisecond)
		if _, err := cli.Write(wantUp); err != nil {
			t.Fatalf("client write failed: %v", err)
		}
		_ = cli.(*net.TCPConn).CloseWrite()

		select {
		case got := <-srvGot:
			if len(got) != len(wantUp) {
				t.Fatalf("server got %d bytes, want %d", len(got), len(wantUp))
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for reverse data")
		}
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("relayBidirectional did not exit")
		}
	})
}

// TestShadowTLS_CancelDoesNotRaceCachedConnRead 稳定复现并验证：
// Server.Close() 取消 ctx 时，AfterFunc 仅关闭底层 raw net.Conn，绝不并发调用 bufio.CachedConn.Close()
// 从而彻底消除与 copyWithHook 正在执行的 CachedConn.Read() 之间的数据竞争。
func TestShadowTLS_CancelDoesNotRaceCachedConnRead(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	srv := &Server{
		cfg: Config{TargetAddr: backendLn.Addr().String()},
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	h := &tcpHandler{srv: srv}

	for i := 0; i < 40; i++ {
		rawCli, rawSrv := net.Pipe()
		cachedBuf := buf.NewSize(64)
		_, _ = cachedBuf.Write([]byte("cached-prefix-payload"))
		cachedConn := bufio.NewCachedConn(rawSrv, cachedBuf)

		ctx, cancel := context.WithCancel(context.WithValue(context.Background(), rawConnCtxKey{}, rawSrv))
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.NewConnectionEx(ctx, cachedConn, M.Socksaddr{}, M.Socksaddr{}, nil)
		}()

		// 立即并发取消 ctx，触发 AfterFunc 关闭 rawSrv，同时 copyWithHook 正在读取 cachedConn
		cancel()
		_ = rawCli.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("NewConnectionEx did not exit after cancel")
		}
	}
}
