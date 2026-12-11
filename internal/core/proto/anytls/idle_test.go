package anytls

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

type idleTestOutbound struct {
	dial func(ctx context.Context, dst core.Destination) (net.Conn, error)
}

func (o *idleTestOutbound) DialTCP(ctx context.Context, dst core.Destination) (net.Conn, error) {
	return o.dial(ctx, dst)
}

func (o *idleTestOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return nil, io.EOF
}

// TestAnyTLSStreamIdle_DownloadOnlySurvivesMultipleTimeouts 验证 anytlsStream 通过 Router 转发时，
// 仅下行持续传输超过 3 倍超时不断开（H1）。
func TestAnyTLSStreamIdle_DownloadOnlySurvivesMultipleTimeouts(t *testing.T) {
	const timeout = 150 * time.Millisecond

	clientWire, serverWire := net.Pipe()
	defer clientWire.Close()
	defer serverWire.Close()

	outConn, remotePeer := net.Pipe()
	defer remotePeer.Close()

	rt := router.New(&idleTestOutbound{
		dial: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			return outConn, nil
		},
	}, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.SetTCPTimeout(timeout)
	rt.SetAccessLogInbounds(map[string]bool{"anytls-in": true})

	inb := &Inbound{
		tag:      "anytls-in",
		handler:  rt,
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		sessions: make(map[*anytlsSession]struct{}),
	}
	sess := newSession(context.Background(), inb, serverWire, 3, [32]byte{}, netip.MustParseAddrPort("127.0.0.1:42000"))
	st := newAnyTLSStream(sess, 1)
	defer sess.closeAll()

	meta := core.Metadata{
		Inbound:     "anytls-in",
		Protocol:    wire.ProtoAnyTLS,
		UserID:      3,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:42000"),
		Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.20"), Port: 80},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.HandleTCP(context.Background(), meta, st)
	}()

	// 客户端发首包后完全静默，只收 PSH 帧
	req := []byte("GET /live HTTP/1.1\r\nHost: live.example.com\r\n\r\n")
	st.deliver(req)

	gotReq := make([]byte, len(req))
	if _, err := io.ReadFull(remotePeer, gotReq); err != nil {
		t.Fatalf("remote read req: %v", err)
	}

	const chunks = 15
	chunk := bytes.Repeat([]byte("A"), 1024)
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

	// 从 clientWire 读取服务端发出的 PSH 帧并累计字节数
	totalRead := 0
	wantBytes := chunks * len(chunk)
	for totalRead < wantBytes {
		f, err := ReadFrame(clientWire)
		if err != nil {
			t.Fatalf("read frame after %d/%d bytes: %v", totalRead, wantBytes, err)
		}
		if f.Command == CmdPSH && f.StreamID == 1 {
			totalRead += len(f.Data)
		} else if f.Command == CmdFIN && f.StreamID == 1 {
			t.Fatalf("received premature FIN after %d/%d bytes", totalRead, wantBytes)
		}
	}
	if err := <-errCh; err != nil {
		t.Fatalf("remote write failed: %v", err)
	}
	st.closeFromRemote()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleTCP did not exit")
	}
}
