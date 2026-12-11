package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

// TestHandleTCP_KillDuringDialCancelsAndNoAccessLogOrOnlineStats 验证 M2：
// 1. 拨号期间停用用户（KillUser/KillUsersNotIn）能立刻取消拨号 ctx 并关闭连接；
// 2. 拨号中的连接不计入 Online/Count/List；
// 3. 拨号失败或被取消的连接不触发 onClose 访问日志，不进入 recentIPs。
func TestHandleTCP_KillDuringDialCancelsAndNoAccessLogOrOnlineStats(t *testing.T) {
	tr := tracker.New()
	var accessLogCount atomic.Int32
	tr.SetOnClose(func(info tracker.Info) {
		accessLogCount.Add(1)
	})

	dialEntered := make(chan struct{})
	var dialCanceled atomic.Bool

	out := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			close(dialEntered)
			<-ctx.Done()
			dialCanceled.Store(true)
			return nil, ctx.Err()
		},
	}

	r := New(out, tr, stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	meta := core.Metadata{
		Inbound:     "socks-m2",
		Protocol:    wire.ProtoSocks5,
		UserID:      99,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:52000"),
		Destination: core.Destination{Host: "slow.example.com", Port: 443},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.HandleTCP(context.Background(), meta, serverConn)
	}()

	select {
	case <-dialEntered:
	case <-time.After(time.Second):
		t.Fatal("DialTCP was not called")
	}

	// 拨号期间不得算作已建立在线连接
	if c := tr.Count(); c != 0 {
		t.Fatalf("Count() during dial = %d, want 0", c)
	}
	if online := tr.Online(); len(online) != 0 {
		t.Fatalf("Online() during dial = %+v, want empty", online)
	}

	// 停用用户 -> 必须能命中并取消正在拨号的连接
	killed := tr.KillUsersNotIn("socks-m2", map[int64]bool{})
	if killed != 1 {
		t.Fatalf("KillUsersNotIn during dial = %d, want 1", killed)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HandleTCP did not exit after KillUsersNotIn during dial")
	}

	if !dialCanceled.Load() {
		t.Fatal("dial context was not canceled")
	}
	if got := accessLogCount.Load(); got != 0 {
		t.Fatalf("access log fired %d times for failed/canceled dial, want 0", got)
	}
	if recent := tr.DrainRecentUserIPs(); len(recent) != 0 {
		t.Fatalf("DrainRecentUserIPs = %+v, want empty for failed dial", recent)
	}
}

// TestHandleTCP_DialErrorNoAccessLogOrOnlineStats 验证普通拨号失败不触发访问日志和在线 IP 记录（M2）。
func TestHandleTCP_DialErrorNoAccessLogOrOnlineStats(t *testing.T) {
	tr := tracker.New()
	var accessLogCount atomic.Int32
	tr.SetOnClose(func(info tracker.Info) {
		accessLogCount.Add(1)
	})

	out := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	}

	r := New(out, tr, stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	meta := core.Metadata{
		Inbound:     "socks-m2",
		Protocol:    wire.ProtoSocks5,
		UserID:      100,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:52001"),
		Destination: core.Destination{Host: "down.example.com", Port: 443},
	}

	r.HandleTCP(context.Background(), meta, serverConn)

	if got := accessLogCount.Load(); got != 0 {
		t.Fatalf("access log fired %d times for dial error, want 0", got)
	}
	if recent := tr.DrainRecentUserIPs(); len(recent) != 0 {
		t.Fatalf("DrainRecentUserIPs = %+v, want empty for dial error", recent)
	}
}
