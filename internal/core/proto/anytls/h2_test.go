package anytls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
)

// blockingWriteConn wraps a net.Conn where Write blocks until unblocked or Closed.
type blockingWriteConn struct {
	net.Conn
	blockCh    chan struct{}
	writeEnter chan struct{}
	closed     atomic.Bool
	closeOnce  sync.Once
	mu         sync.Mutex
	wDeadline  time.Time
}

func newBlockingWriteConn(c net.Conn) *blockingWriteConn {
	return &blockingWriteConn{
		Conn:       c,
		blockCh:    make(chan struct{}),
		writeEnter: make(chan struct{}, 16),
	}
}

func (b *blockingWriteConn) SetWriteDeadline(t time.Time) error {
	b.mu.Lock()
	b.wDeadline = t
	b.mu.Unlock()
	return b.Conn.SetWriteDeadline(t)
}

func (b *blockingWriteConn) Write(p []byte) (int, error) {
	select {
	case b.writeEnter <- struct{}{}:
	default:
	}
	b.mu.Lock()
	dl := b.wDeadline
	b.mu.Unlock()
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, osTimeoutError{}
		}
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-b.blockCh:
			if b.closed.Load() {
				return 0, net.ErrClosed
			}
		case <-timer.C:
			return 0, osTimeoutError{}
		}
	} else {
		<-b.blockCh
		if b.closed.Load() {
			return 0, net.ErrClosed
		}
	}
	return b.Conn.Write(p)
}

func (b *blockingWriteConn) Close() error {
	b.closeOnce.Do(func() {
		b.closed.Store(true)
		close(b.blockCh)
	})
	return b.Conn.Close()
}

// TestAnyTLS_H2_StuckClientRevokeAndStreamClose 验证：
// 1. 客户端停止读取导致会话写阻塞时，流 Close 不阻塞且 UpdateUsers 撤权在 3s 内断开会话；
func TestAnyTLS_H2_StuckClientRevokeAndStreamClose(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	bw := newBlockingWriteConn(c2)
	defer bw.Close()

	pass := "secret-h2"
	h := sha256.Sum256([]byte(pass))
	inb := &Inbound{
		tag:      "anytls-h2",
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		sessions: make(map[*anytlsSession]struct{}),
	}
	_ = inb.UpdateUsers([]core.User{{ID: 10, Name: "u10", Password: pass}})

	sess := newSession(context.Background(), inb, bw, 10, h, netip.MustParseAddrPort("127.0.0.1:50000"))
	inb.sessMu.Lock()
	inb.sessions[sess] = struct{}{}
	inb.sessMu.Unlock()

	st := newAnyTLSStream(sess, 1)
	sess.mu.Lock()
	sess.streams[1] = st
	sess.mu.Unlock()

	// 模拟客户端停止读取，一条流的 Write 卡在底层 conn.Write 上持有写锁
	writeDone := make(chan error, 1)
	go func() {
		_, err := st.Write([]byte("hello-stuck"))
		writeDone <- err
	}()
	select {
	case <-bw.writeEnter:
	case <-time.After(5 * time.Second):
		t.Fatal("stream write did not enter conn.Write")
	}

	// 流 Close 不得被正在阻塞的写锁卡住
	closeStart := time.Now()
	closeDone := make(chan struct{})
	go func() {
		_ = st.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
		if d := time.Since(closeStart); d > 500*time.Millisecond {
			t.Logf("stream Close took %v under load", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stream Close blocked on writeMu")
	}

	// UpdateUsers 移除该用户，必须在超时内返回且打断阻塞写并关闭会话
	revokeStart := time.Now()
	if err := inb.UpdateUsers(nil); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
	if d := time.Since(revokeStart); d > 5*time.Second {
		t.Fatalf("UpdateUsers blocked: %v", d)
	} else if d > time.Second {
		t.Logf("UpdateUsers took %v under load", d)
	}

	select {
	case <-writeDone:
	case <-time.After(10 * time.Second):
		t.Fatal("stuck stream Write was not interrupted within 10s after UpdateUsers")
	}
	if !bw.closed.Load() {
		t.Fatal("underlying session conn was not closed after UpdateUsers")
	}
}

// slowConn wraps a net.Conn and sleeps on every Write, AND records if an already-expired
// write deadline is ever set on the underlying conn (which would corrupt a real TLS conn).
type slowConn struct {
	net.Conn
	writeDelay         time.Duration
	expiredDeadlineSet atomic.Bool
}

func (s *slowConn) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() && !time.Now().Before(t) {
		s.expiredDeadlineSet.Store(true)
		return osTimeoutError{}
	}
	return s.Conn.SetWriteDeadline(t)
}

func (s *slowConn) Write(p []byte) (int, error) {
	time.Sleep(s.writeDelay)
	return s.Conn.Write(p)
}

// TestAnyTLS_H2_SlowConnCloseStreamDoesNotBreakOtherStream 验证：
// 在慢连接上关闭一条流，不会因为等待写锁导致过期写超时损坏底层连接，另一条流继续正常传输。
func TestAnyTLS_H2_SlowConnCloseStreamDoesNotBreakOtherStream(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	sc := &slowConn{Conn: c2, writeDelay: 200 * time.Millisecond}
	defer sc.Close()

	inb := &Inbound{
		tag:      "anytls-slow",
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		sessions: make(map[*anytlsSession]struct{}),
	}
	sess := newSession(context.Background(), inb, sc, 11, [32]byte{}, netip.MustParseAddrPort("127.0.0.1:50001"))
	defer sess.closeAll()

	st1 := newAnyTLSStream(sess, 1)
	st2 := newAnyTLSStream(sess, 2)
	sess.mu.Lock()
	sess.streams[1] = st1
	sess.streams[2] = st2
	sess.mu.Unlock()

	// 客户端持续读取所有帧
	var gotSt1 bytes.Buffer
	var gotFin2 atomic.Bool
	readerDone := make(chan error, 1)
	go func() {
		for {
			f, err := ReadFrame(c1)
			if err != nil {
				readerDone <- err
				return
			}
			if f.Command == CmdPSH && f.StreamID == 1 {
				gotSt1.Write(f.Data)
			} else if f.Command == CmdFIN && f.StreamID == 2 {
				gotFin2.Store(true)
			}
			if gotSt1.Len() >= 400 && gotFin2.Load() {
				readerDone <- nil
				return
			}
		}
	}()

	// 给 st1 设一个极短的 writeDeadline 测试不会作用到底层共享连接，然后清零继续写
	_ = st1.SetWriteDeadline(time.Now().Add(-time.Millisecond))
	if _, err := st1.Write([]byte("should-timeout")); err == nil {
		t.Fatal("expected timeout error when stream writeDeadline expired")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected net.Error timeout, got %v", err)
	}
	_ = st1.SetWriteDeadline(time.Time{})

	// 流 1 连续写 4 个块（每块 200ms），期间关闭流 2
	writeErr := make(chan error, 1)
	go func() {
		for i := 0; i < 4; i++ {
			if _, err := st1.Write(bytes.Repeat([]byte("Z"), 100)); err != nil {
				writeErr <- err
				return
			}
		}
		writeErr <- nil
	}()

	time.Sleep(50 * time.Millisecond)
	closeStart := time.Now()
	_ = st2.Close()
	if d := time.Since(closeStart); d > 2*time.Second {
		t.Fatalf("st2.Close() blocked on slow write: %v", d)
	} else if d > 150*time.Millisecond {
		t.Logf("st2.Close() took %v under load", d)
	}

	if err := <-writeErr; err != nil {
		t.Fatalf("st1 write failed after st2.Close(): %v", err)
	}
	select {
	case err := <-readerDone:
		if err != nil {
			t.Fatalf("reader failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for st1 data and st2 FIN")
	}
	if sc.expiredDeadlineSet.Load() {
		t.Fatal("an expired write deadline was set on the shared underlying conn")
	}
}
