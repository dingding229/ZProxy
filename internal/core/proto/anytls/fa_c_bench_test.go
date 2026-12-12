package anytls

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// BenchmarkFAC03_10_AnyTLSFrameRoundtrip 测量 AnyTLS 会话层读帧（readFrameWithIdlePooled）与写帧（writeFrameWait）的吞吐与分配。
func BenchmarkFAC03_10_AnyTLSFrameRoundtrip(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()

	cliConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatalf("dial: %v", err)
	}
	defer cliConn.Close()
	srvConn := <-srvCh
	defer srvConn.Close()

	inb := &Inbound{
		tag: "anytls-bench",
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	s := newSession(context.Background(), inb, srvConn, 1, [32]byte{}, netip.MustParseAddrPort("127.0.0.1:12345"))

	payload := make([]byte, 1024)
	done := make(chan struct{})
	go func() {
		defer close(done)
		hdr := make([]byte, frameHeaderSize)
		buf := make([]byte, 1024)
		for i := 0; i < b.N; i++ {
			if err := WriteFrame(cliConn, Frame{Command: CmdPSH, StreamID: 1, Data: payload}); err != nil {
				return
			}
			if _, err := io.ReadFull(cliConn, hdr); err != nil {
				return
			}
			if _, err := io.ReadFull(cliConn, buf); err != nil {
				return
			}
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		fr, pooled, _, err := readFrameWithIdlePooled(srvConn, sessionIdleTimeout, frameReadTimeout)
		if err != nil {
			b.Fatalf("readFrame: %v", err)
		}
		if err := s.writeFrameWait(Frame{Command: CmdPSH, StreamID: fr.StreamID, Data: fr.Data}, time.Time{}); err != nil {
			pooled.Release()
			b.Fatalf("writeFrame: %v", err)
		}
		pooled.Release()
	}
	b.StopTimer()
	<-done
}

// TestFAC12_AnyTLSSessionGoroutines 测量 50 条空闲 AnyTLS 会话的 goroutine 增量。
func TestFAC12_AnyTLSSessionGoroutines(t *testing.T) {
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	before := runtime.NumGoroutine()

	const nSessions = 50
	ctx, cancel := context.WithCancel(context.Background())
	conns := make([]net.Conn, 0, nSessions*2)
	doneChs := make([]chan struct{}, 0, nSessions)
	inb := &Inbound{
		tag: "anytls-goroutine",
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	for i := 0; i < nSessions; i++ {
		c1, c2 := net.Pipe()
		conns = append(conns, c1, c2)
		s := newSession(ctx, inb, c1, 1, [32]byte{}, netip.MustParseAddrPort("127.0.0.1:12345"))
		done := make(chan struct{})
		doneChs = append(doneChs, done)
		go func(sess *anytlsSession, ch chan struct{}) {
			defer close(ch)
			sess.run()
		}(s, done)
	}
	time.Sleep(50 * time.Millisecond)
	during := runtime.NumGoroutine()
	t.Logf("FA-C-12: %d idle anytls sessions goroutines: before=%d during=%d delta=%d (per-session=%.2f)",
		nSessions, before, during, during-before, float64(during-before)/float64(nSessions))

	cancel()
	for _, c := range conns {
		_ = c.Close()
	}
	for _, ch := range doneChs {
		<-ch
	}
}
