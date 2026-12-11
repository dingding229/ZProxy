package xray

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"

	"zproxy/internal/core"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

type stubOutbound struct {
	dial func(ctx context.Context, dst core.Destination) (net.Conn, error)
}

func (s *stubOutbound) DialTCP(ctx context.Context, dst core.Destination) (net.Conn, error) {
	return s.dial(ctx, dst)
}

func (s *stubOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return nil, io.EOF
}

// TestLinkConnIdle_DownloadOnlyAndSniffClear 验证 xray linkConn(underlying=nil) 在嗅探后清零 readDeadline，
// 且仅下行持续传输超过 3 倍超时不断开（H1）。
func TestLinkConnIdle_DownloadOnlyAndSniffClear(t *testing.T) {
	const timeout = 150 * time.Millisecond

	upR, upW := pipe.New(pipe.WithSizeLimit(64 * 1024))
	downR, downW := pipe.New(pipe.WithSizeLimit(64 * 1024))

	clientConn := newLinkConn(&transport.Link{Reader: downR, Writer: upW}, nil, nil, nil)
	serverConn := newLinkConn(&transport.Link{Reader: upR, Writer: downW}, nil, nil, nil)
	defer clientConn.Close()
	defer serverConn.Close()

	outConn, remotePeer := net.Pipe()
	defer remotePeer.Close()

	rt := router.New(&stubOutbound{
		dial: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			return outConn, nil
		},
	}, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.SetTCPTimeout(timeout)
	rt.SetAccessLogInbounds(map[string]bool{"xray-in": true})

	meta := core.Metadata{
		Inbound:     "xray-in",
		Protocol:    wire.ProtoVLESS,
		UserID:      2,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:41000"),
		Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.10"), Port: 80},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.HandleTCP(context.Background(), meta, serverConn)
	}()

	// 客户端发首包触发 sniff，之后完全静默只接收下载数据
	req := []byte("GET /stream HTTP/1.1\r\nHost: video.example.com\r\n\r\n")
	if _, err := clientConn.Write(req); err != nil {
		t.Fatalf("client write: %v", err)
	}
	gotReq := make([]byte, len(req))
	if _, err := io.ReadFull(remotePeer, gotReq); err != nil {
		t.Fatalf("remote read req: %v", err)
	}

	// 验证 readDeadline 已被清零（0）
	if dl := serverConn.readDeadline.Load(); dl != 0 {
		t.Fatalf("expected serverConn readDeadline cleared to 0, got %d", dl)
	}

	const chunks = 15
	chunk := bytes.Repeat([]byte("X"), 1024)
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
		t.Fatalf("linkConn download interrupted: %v", err)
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
