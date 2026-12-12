package router

import (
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

type noopConn struct{}

func (noopConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (noopConn) Write(p []byte) (int, error)      { return len(p), nil }
func (noopConn) Close() error                     { return nil }
func (noopConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (noopConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2} }
func (noopConn) SetDeadline(time.Time) error      { return nil }
func (noopConn) SetReadDeadline(time.Time) error  { return nil }
func (noopConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkRouterTCPConnLimitReject(b *testing.B) {
	l := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo}))
	r := New(nil, tracker.New(), stats.New(), l)
	r.SetConnLimits(1, 1)
	release, ok, _ := r.tryAcquireSlotForInbound(false, 99, "in-1", 0)
	if !ok {
		b.Fatal("expected initial slot")
	}
	defer release()

	ctx := context.Background()
	meta := core.Metadata{
		Inbound:     "in-1",
		UserID:      1,
		Destination: core.Destination{Host: "example.com", Port: 443},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.HandleTCP(ctx, meta, noopConn{})
	}
}
