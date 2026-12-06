package anytls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"zproxy/internal/core"
)

type blockingHandler struct {
	unblock chan struct{}
}

func (h *blockingHandler) HandleTCP(ctx context.Context, _ core.Metadata, conn net.Conn) {
	defer conn.Close()
	select {
	case <-ctx.Done():
	case <-h.unblock:
	}
}

func (h *blockingHandler) HandlePacket(ctx context.Context, _ core.Metadata, pc core.PacketConn) {
	defer pc.Close()
	select {
	case <-ctx.Done():
	case <-h.unblock:
	}
}

func newWhiteboxSession(t *testing.T, handler core.Handler) (*anytlsSession, net.Conn, context.CancelFunc) {
	t.Helper()
	cli, srv := net.Pipe()
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
	})
	pw := "test-pass"
	inb := &Inbound{
		tag:        "wb-anytls",
		paddingRaw: "stop=4\n0=16-16",
		paddingMD5: "00000000000000000000000000000000",
		handler:    handler,
		log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	_ = inb.UpdateUsers([]core.User{{ID: 1, Name: "u1", Password: pw}})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	sess := newSession(ctx, inb, srv, 1, sha256.Sum256([]byte(pw)), netip.MustParseAddrPort("127.0.0.1:12345"))
	return sess, cli, cancel
}

func TestStreamRecvBackpressureAndOrderedDelivery(t *testing.T) {
	sess, _, _ := newWhiteboxSession(t, &blockingHandler{unblock: make(chan struct{})})
	defer sess.closeAll()

	st := newAnyTLSStream(sess, 1)
	defer st.Close()

	const totalBytes = 4 * 1024 * 1024 // 4 MiB = 8x MaxStreamRecvBuf
	const chunkSize = 16 * 1024
	want := make([]byte, totalBytes)
	for i := range want {
		want[i] = byte((i * 31) ^ (i >> 8))
	}

	// 快速发送端
	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		for off := 0; off < totalBytes; off += chunkSize {
			end := off + chunkSize
			if end > totalBytes {
				end = totalBytes
			}
			st.deliver(want[off:end])
		}
		st.closeFromRemote()
	}()

	// 并发采样 BufferedLen，确保任何时刻都不超过 MaxStreamRecvBuf
	stopSample := make(chan struct{})
	sampleErr := make(chan int, 1)
	go func() {
		for {
			select {
			case <-stopSample:
				return
			default:
				if bl := st.BufferedLen(); bl > MaxStreamRecvBuf {
					select {
					case sampleErr <- bl:
					default:
					}
					return
				}
				time.Sleep(200 * time.Microsecond)
			}
		}
	}()

	// 慢速消费端
	var got bytes.Buffer
	got.Grow(totalBytes)
	buf := make([]byte, 8*1024)
	for {
		n, err := st.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
			// 制造轻微背压让发送端确实阻塞在 MaxStreamRecvBuf
			if got.Len()%(256*1024) == 0 {
				time.Sleep(2 * time.Millisecond)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("stream read error: %v", err)
		}
	}
	close(stopSample)

	select {
	case bl := <-sampleErr:
		t.Fatalf("BufferedLen exceeded MaxStreamRecvBuf: got %d > %d", bl, MaxStreamRecvBuf)
	default:
	}

	select {
	case <-sendDone:
	case <-time.After(3 * time.Second):
		t.Fatal("sender goroutine did not finish")
	}

	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("data mismatch: got %d bytes, want %d bytes", got.Len(), len(want))
	}
}

func TestBlockedDeliverExitsOnCloseAndSessionClose(t *testing.T) {
	// Case A: 本地 st.Close() 唤醒阻塞中的 deliver
	sessA, cliA, _ := newWhiteboxSession(t, &blockingHandler{unblock: make(chan struct{})})
	// 消费掉 st.Close() 发出的 CmdFIN，避免 net.Pipe 写阻塞
	go func() { _, _ = io.Copy(io.Discard, cliA) }()
	defer sessA.closeAll()

	stA := newAnyTLSStream(sessA, 1)
	stA.deliver(make([]byte, MaxStreamRecvBuf))

	doneA := make(chan struct{})
	go func() {
		defer close(doneA)
		stA.deliver(make([]byte, 1024))
	}()
	// 确认确实在阻塞
	select {
	case <-doneA:
		t.Fatal("deliver should have blocked when buffer is full")
	case <-time.After(30 * time.Millisecond):
	}
	_ = stA.Close()
	select {
	case <-doneA:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked deliver did not exit after st.Close()")
	}

	// Case B: 上层 ctx 取消（模拟会话关闭 / tracker 断开）唤醒阻塞中的 deliver
	sessB, cliB, cancelB := newWhiteboxSession(t, &blockingHandler{unblock: make(chan struct{})})
	go func() { _, _ = io.Copy(io.Discard, cliB) }()
	stB := newAnyTLSStream(sessB, 2)
	sessB.mu.Lock()
	sessB.streams[2] = stB
	sessB.mu.Unlock()
	stB.deliver(make([]byte, MaxStreamRecvBuf))

	doneB := make(chan struct{})
	go func() {
		defer close(doneB)
		stB.deliver(make([]byte, 1024))
	}()
	select {
	case <-doneB:
		t.Fatal("deliver should have blocked when buffer is full")
	case <-time.After(30 * time.Millisecond):
	}
	cancelB()
	sessB.closeAll()
	select {
	case <-doneB:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked deliver did not exit after session closeAll()")
	}
}

func TestSessionMaxConcurrentStreams(t *testing.T) {
	unblock := make(chan struct{})
	defer close(unblock)
	sess, cli, _ := newWhiteboxSession(t, &blockingHandler{unblock: unblock})
	defer sess.closeAll()

	// 异步读取服务端发出的所有帧
	framesCh := make(chan Frame, MaxStreamsPerSession+16)
	go func() {
		for {
			f, err := ReadFrame(cli)
			if err != nil {
				return
			}
			framesCh <- f
		}
	}()

	// 先发送 CmdSettings (v=2)
	if err := sess.handleFrame(Frame{
		Command: CmdSettings,
		Data:    []byte("v=2\npadding-md5=00000000000000000000000000000000"),
	}); err != nil {
		t.Fatalf("handle settings: %v", err)
	}
	// 消费 CmdServerSettings
	select {
	case f := <-framesCh:
		if f.Command != CmdServerSettings {
			t.Fatalf("expected CmdServerSettings, got cmd=%d", f.Command)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for CmdServerSettings")
	}

	// 打开 MaxStreamsPerSession 条并发流
	for i := uint32(1); i <= MaxStreamsPerSession; i++ {
		if err := sess.handleFrame(Frame{Command: CmdSYN, StreamID: i}); err != nil {
			t.Fatalf("open stream %d failed: %v", i, err)
		}
		select {
		case f := <-framesCh:
			if f.Command != CmdSYNACK || f.StreamID != i || len(f.Data) != 0 {
				t.Fatalf("stream %d unexpected synack: %+v", i, f)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timeout waiting for synack %d", i)
		}
	}

	// 第 MaxStreamsPerSession+1 条流应被拒并返回带错误信息的 CmdSYNACK
	overID := uint32(MaxStreamsPerSession + 1)
	if err := sess.handleFrame(Frame{Command: CmdSYN, StreamID: overID}); err != nil {
		t.Fatalf("over-limit SYN should not kill session: %v", err)
	}
	select {
	case f := <-framesCh:
		if f.Command != CmdSYNACK || f.StreamID != overID || !strings.Contains(string(f.Data), "too many concurrent streams") {
			t.Fatalf("expected error CmdSYNACK for stream %d, got %+v", overID, f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for error CmdSYNACK")
	}

	sess.mu.Lock()
	gotCount := len(sess.streams)
	sess.mu.Unlock()
	if gotCount != MaxStreamsPerSession {
		t.Fatalf("expected %d active streams, got %d", MaxStreamsPerSession, gotCount)
	}
}
