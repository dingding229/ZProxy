package anytls

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestReadFrameWithIdle_PartialHeaderNotIdle_AGT14(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// 情况 1：0 字节到达超时 -> idleTimeout 必须为 true
	_, idle, err := readFrameWithIdle(c1, 20*time.Millisecond, 50*time.Millisecond)
	if err == nil {
		t.Fatalf("expected timeout error")
	}
	if !idle {
		t.Fatalf("expected idleTimeout=true when 0 bytes read")
	}

	// 情况 2：写入 2 字节不完整帧头后超时 -> idleTimeout 必须为 false，避免帧错位
	go func() {
		_, _ = c2.Write([]byte{CmdPSH, 0x00})
	}()
	_, idle, err = readFrameWithIdle(c1, 100*time.Millisecond, 30*time.Millisecond)
	if err == nil {
		t.Fatalf("expected error on truncated header")
	}
	if idle {
		t.Fatalf("expected idleTimeout=false after partial header bytes were read")
	}
}

func TestStreamWriteDeadlineIsolation_AGT14(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// 排空 c2
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()

	sess := newSession(context.Background(), nil, c1, 1, [32]byte{}, netip.MustParseAddrPort("127.0.0.1:1000"))
	defer sess.closeAll()

	st1 := newAnyTLSStream(sess, 1)
	st2 := newAnyTLSStream(sess, 2)

	// 给 st1 设置已过期的写超时，不应影响 st2 正常写入
	_ = st1.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := st1.Write([]byte("expired")); err == nil {
		t.Fatalf("expected timeout error on st1 with past write deadline")
	}
	if n, err := st2.Write([]byte("ok")); err != nil || n != 2 {
		t.Fatalf("st2.Write affected by st1 deadline: n=%d err=%v", n, err)
	}
}

func TestStreamDeliverTimeoutDoesNotDeadlock_AGT14(t *testing.T) {
	orig := streamDeliverTimeout
	streamDeliverTimeout = 40 * time.Millisecond
	t.Cleanup(func() { streamDeliverTimeout = orig })

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := c2.Read(buf); err != nil {
				return
			}
		}
	}()

	sess := newSession(context.Background(), nil, c1, 1, [32]byte{}, netip.MustParseAddrPort("127.0.0.1:1000"))
	defer sess.closeAll()
	st := newAnyTLSStream(sess, 1)

	// 填满接收缓冲，随后再 deliver 额外数据，验证在 streamDeliverTimeout 后自动关闭该流并返回而非永久死锁
	full := make([]byte, MaxStreamRecvBuf)
	st.deliver(full)

	done := make(chan struct{})
	go func() {
		defer close(done)
		st.deliver([]byte("overflow"))
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("deliver deadlocked instead of timing out stalled stream")
	}
	if !st.closed.Load() {
		t.Fatalf("expected stalled stream to be closed after deliver timeout")
	}
}

func TestStreamReadDeadlineTimerCleanup_AGT31(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	sess := newSession(context.Background(), nil, c1, 1, [32]byte{}, netip.MustParseAddrPort("127.0.0.1:1000"))
	defer sess.closeAll()
	st := newAnyTLSStream(sess, 1)

	_ = st.SetReadDeadline(time.Now().Add(time.Hour))
	st.mu.Lock()
	hasTimer := st.readTimer != nil
	st.mu.Unlock()
	if !hasTimer {
		t.Fatalf("expected readTimer to be set")
	}

	_ = st.SetReadDeadline(time.Time{})
	st.mu.Lock()
	cleared := st.readTimer == nil
	st.mu.Unlock()
	if !cleared {
		t.Fatalf("expected readTimer to be cleared on zero deadline")
	}
}
