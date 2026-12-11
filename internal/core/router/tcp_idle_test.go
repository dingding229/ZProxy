package router

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func newTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var server net.Conn
	var acceptErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		server, acceptErr = ln.Accept()
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	wg.Wait()
	if acceptErr != nil {
		_ = client.Close()
		t.Fatalf("accept: %v", acceptErr)
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

func startRouterWithPair(t *testing.T, tcpTimeout time.Duration, withSniff bool) (clientConn, remotePeer net.Conn, done <-chan struct{}) {
	t.Helper()
	clientConn, inboundConn := newTCPPair(t)
	outConn, remotePeer := newTCPPair(t)

	out := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			return outConn, nil
		},
	}
	tr := tracker.New()
	st := stats.New()
	r := New(out, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.tcpTimeout = tcpTimeout
	if withSniff {
		r.SetAccessLogInbounds(map[string]bool{"in-test": true})
	}

	meta := core.Metadata{
		Inbound:     "in-test",
		Protocol:    wire.ProtoSocks5,
		UserID:      1,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:40000"),
		Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.1"), Port: 80},
	}

	ch := make(chan struct{})
	go func() {
		defer close(ch)
		r.HandleTCP(context.Background(), meta, inboundConn)
	}()
	return clientConn, remotePeer, ch
}

// TestTCPIdle_DownloadOnlySurvivesMultipleTimeouts 验证仅下行持续传输超过 3 倍超时不断开（H1）。
func TestTCPIdle_DownloadOnlySurvivesMultipleTimeouts(t *testing.T) {
	const timeout = 150 * time.Millisecond
	clientConn, remotePeer, done := startRouterWithPair(t, timeout, true)

	// 客户端发送首包触发 sniff，随后完全静默只收数据
	if _, err := clientConn.Write([]byte("GET /big HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	reqBuf := make([]byte, 40)
	if _, err := io.ReadFull(remotePeer, reqBuf); err != nil {
		t.Fatalf("remote read req: %v", err)
	}

	// 远端每 40ms 发 1KB，持续 600ms（4 倍 tcpTimeout）
	const chunks = 15
	chunk := bytes.Repeat([]byte("D"), 1024)
	errCh := make(chan error, 1)
	go func() {
		for i := 0; i < chunks; i++ {
			if _, err := remotePeer.Write(chunk); err != nil {
				errCh <- err
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		_ = remotePeer.Close()
		errCh <- nil
	}()

	got := make([]byte, chunks*len(chunk))
	if _, err := io.ReadFull(clientConn, got); err != nil {
		t.Fatalf("download interrupted prematurely: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("remote write failed: %v", err)
	}
	_ = clientConn.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleTCP did not exit")
	}
}

// TestTCPIdle_UploadOnlySurvivesMultipleTimeouts 验证仅上行持续传输超过 3 倍超时不断开（H1）。
func TestTCPIdle_UploadOnlySurvivesMultipleTimeouts(t *testing.T) {
	const timeout = 150 * time.Millisecond
	clientConn, remotePeer, done := startRouterWithPair(t, timeout, false)

	const chunks = 15
	chunk := bytes.Repeat([]byte("U"), 1024)
	errCh := make(chan error, 1)
	go func() {
		for i := 0; i < chunks; i++ {
			if _, err := clientConn.Write(chunk); err != nil {
				errCh <- err
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
		_ = clientConn.Close()
		errCh <- nil
	}()

	got := make([]byte, chunks*len(chunk))
	if _, err := io.ReadFull(remotePeer, got); err != nil {
		t.Fatalf("upload interrupted prematurely: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	_ = remotePeer.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleTCP did not exit")
	}
}

// TestTCPIdle_BothSilentClosesOnTime 验证双向静默在 tcpTimeout 后按时断开（H1）。
func TestTCPIdle_BothSilentClosesOnTime(t *testing.T) {
	const timeout = 150 * time.Millisecond
	clientConn, remotePeer, done := startRouterWithPair(t, timeout, false)
	defer clientConn.Close()
	defer remotePeer.Close()

	start := time.Now()
	select {
	case <-done:
		elapsed := time.Since(start)
		if elapsed < timeout/2 {
			t.Fatalf("closed too early: %v (timeout=%v)", elapsed, timeout)
		}
	case <-time.After(timeout * 4):
		t.Fatalf("idle connection did not close within %v", timeout*4)
	}
}

// TestTCPIdle_WriteBlockedClosesOnTime 验证写端阻塞（对端停止读取）时看门狗按时断开（H1）。
func TestTCPIdle_WriteBlockedClosesOnTime(t *testing.T) {
	const timeout = 150 * time.Millisecond
	clientConn, inboundConn := net.Pipe()
	outConn, remotePeer := net.Pipe()
	defer clientConn.Close()
	defer remotePeer.Close()

	out := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			return outConn, nil
		},
	}
	tr := tracker.New()
	st := stats.New()
	r := New(out, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.tcpTimeout = timeout

	meta := core.Metadata{
		Inbound:     "in-test",
		Protocol:    wire.ProtoSocks5,
		UserID:      1,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:40001"),
		Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.2"), Port: 80},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.HandleTCP(context.Background(), meta, inboundConn)
	}()

	// 客户端写入数据，inboundConn 读出后写往 outConn，但 remotePeer 永远不读，导致写方向永久阻塞
	go func() {
		_, _ = clientConn.Write([]byte("blocked-write-payload"))
	}()

	start := time.Now()
	select {
	case <-done:
		elapsed := time.Since(start)
		if elapsed < timeout/2 {
			t.Fatalf("closed too early: %v", elapsed)
		}
	case <-time.After(timeout * 4):
		t.Fatalf("write-blocked connection did not close within %v", timeout*4)
	}
}
