package anytls

import (
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestM22_HandleConnCancelsOnCtxDuringAuth 验证 AnyTLS 认证阶段收到 ctx 取消时立即关闭连接退出（不卡死在读/写阶段）。
func TestM22_HandleConnCancelsOnCtxDuringAuth(t *testing.T) {
	inb := &Inbound{
		tag: "anytls-m22",
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	inb.users.Store(&userTable{})

	c1, c2 := net.Pipe()
	defer c1.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		inb.handleConn(ctx, c2)
	}()

	time.Sleep(40 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("handleConn did not exit promptly after ctx cancel during auth (M22)")
	}
}

// TestM23_SessionRecvBufCapAcrossStreams 验证 AnyTLS 会话级总接收缓冲上限（MaxSessionRecvBuf）：
// 多个流同时积压数据时，会话总缓冲不会超过 MaxSessionRecvBuf；消费者读出或关闭流后释放配额并唤醒等待方。
func TestM23_SessionRecvBufCapAcrossStreams(t *testing.T) {
	origCap := MaxSessionRecvBuf
	origTimeout := streamDeliverTimeout
	MaxSessionRecvBuf = 16 * 1024 // 16 KiB，便于快速触发会话总上限
	streamDeliverTimeout = 2 * time.Second
	defer func() {
		MaxSessionRecvBuf = origCap
		streamDeliverTimeout = origTimeout
	}()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	inb := &Inbound{
		tag: "anytls-m23",
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	var h [32]byte
	copy(h[:], sha256.New().Sum(nil))
	sess := newSession(context.Background(), inb, c2, 1, h, netip.MustParseAddrPort("127.0.0.1:12345"))
	defer sess.closeAll()

	st1 := newAnyTLSStream(sess, 1)
	st2 := newAnyTLSStream(sess, 2)
	sess.mu.Lock()
	sess.streams[1] = st1
	sess.streams[2] = st2
	sess.mu.Unlock()

	// 先往 st1 灌满 16 KiB（达到 MaxSessionRecvBuf）
	chunk := make([]byte, 8*1024)
	st1.deliver(chunk)
	st1.deliver(chunk)
	if got := sess.SessionBufferedBytes(); got != 16*1024 {
		t.Fatalf("expected SessionBufferedBytes=16384, got %d", got)
	}

	// 此时再往 st2 deliver 8 KiB，必须阻塞（不能突破 MaxSessionRecvBuf）
	deliverDone := make(chan struct{})
	go func() {
		defer close(deliverDone)
		st2.deliver(chunk)
	}()

	select {
	case <-deliverDone:
		t.Fatalf("st2.deliver should block when session buffer is at MaxSessionRecvBuf (M23)")
	case <-time.After(100 * time.Millisecond):
	}
	if got := sess.SessionBufferedBytes(); got > MaxSessionRecvBuf {
		t.Fatalf("session buffered bytes exceeded cap: got=%d cap=%d", got, MaxSessionRecvBuf)
	}

	// 从 st1 读出 8 KiB，释放会话配额后，st2.deliver 应立即解除阻塞完成
	readBuf := make([]byte, 8*1024)
	if _, err := io.ReadFull(st1, readBuf); err != nil {
		t.Fatalf("st1.Read: %v", err)
	}
	select {
	case <-deliverDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("st2.deliver did not unblock after st1 freed session buffer quota")
	}
	if got := sess.SessionBufferedBytes(); got != 16*1024 {
		t.Fatalf("expected SessionBufferedBytes=16384 after st1 read + st2 deliver, got %d", got)
	}

	// 关闭 st1 与 st2 后，会话缓冲计数归零
	_ = st1.Close()
	_ = st2.Close()
	if got := sess.SessionBufferedBytes(); got != 0 {
		t.Fatalf("expected SessionBufferedBytes=0 after closing streams, got %d", got)
	}
}
