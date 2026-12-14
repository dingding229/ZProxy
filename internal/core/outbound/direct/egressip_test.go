package direct

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/bindlog"
)

func TestDirectDualStackSendThroughLoopback(t *testing.T) {
	// 1. IPv4 listener on 127.0.0.1
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln4.Close()
	peer4Ch := make(chan string, 1)
	go func() {
		c, err := ln4.Accept()
		if err != nil {
			return
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		peer4Ch <- host
		_ = c.Close()
	}()

	// 2. IPv6 listener on [::1] (skip v6 sub-check if host lacks IPv6 loopback)
	ln6, err6 := net.Listen("tcp6", "[::1]:0")
	var peer6Ch chan string
	if err6 == nil {
		defer ln6.Close()
		peer6Ch = make(chan string, 1)
		go func() {
			c, err := ln6.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			peer6Ch <- host
			_ = c.Close()
		}()
	}

	ob := New(Config{
		BlockPrivateIP: false,
		SendThroughV4:  "127.0.0.1",
		SendThroughV6:  "::1",
	})

	// Dial IPv4 target -> bound to 127.0.0.1
	addr4 := ln4.Addr().(*net.TCPAddr)
	c4, err := ob.DialTCP(context.Background(), core.Destination{
		Addr: netip.MustParseAddr("127.0.0.1"),
		Port: uint16(addr4.Port),
	})
	if err != nil {
		t.Fatalf("DialTCP v4: %v", err)
	}
	_ = c4.Close()
	if peer := <-peer4Ch; peer != "127.0.0.1" {
		t.Fatalf("v4 peer = %q, want 127.0.0.1", peer)
	}

	// Dial IPv6 target -> bound to ::1
	if ln6 != nil {
		addr6 := ln6.Addr().(*net.TCPAddr)
		c6, err := ob.DialTCP(context.Background(), core.Destination{
			Addr: netip.MustParseAddr("::1"),
			Port: uint16(addr6.Port),
		})
		if err != nil {
			t.Fatalf("DialTCP v6: %v", err)
		}
		_ = c6.Close()
		if peer := <-peer6Ch; peer != "::1" {
			t.Fatalf("v6 peer = %q, want ::1", peer)
		}
	}
}

func TestDirectLegacySendThroughCompatMapping(t *testing.T) {
	v4, v6 := resolveConfigSendThrough(Config{SendThrough: "203.0.113.10"})
	if v4.String() != "203.0.113.10" || v6.IsValid() {
		t.Fatalf("legacy v4 mapping: v4=%v v6=%v", v4, v6)
	}
	v4, v6 = resolveConfigSendThrough(Config{SendThrough: "2001:db8::1"})
	if v4.IsValid() || v6.String() != "2001:db8::1" {
		t.Fatalf("legacy v6 mapping: v4=%v v6=%v", v4, v6)
	}
	// Explicit V4/V6 overrides legacy
	v4, v6 = resolveConfigSendThrough(Config{
		SendThrough:   "203.0.113.1",
		SendThroughV4: "203.0.113.2",
		SendThroughV6: "2001:db8::2",
	})
	if v4.String() != "203.0.113.2" || v6.String() != "2001:db8::2" {
		t.Fatalf("explicit override: v4=%v v6=%v", v4, v6)
	}
}

func TestDirectBindFailureDoesNotSilentlyFallback(t *testing.T) {
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln4.Close()

	// 198.51.100.254 is TEST-NET-2 and not assigned to any local interface
	ob := New(Config{
		BlockPrivateIP: false,
		SendThroughV4:  "198.51.100.254",
	})
	addr4 := ln4.Addr().(*net.TCPAddr)
	c, err := ob.DialTCP(context.Background(), core.Destination{
		Addr: netip.MustParseAddr("127.0.0.1"),
		Port: uint16(addr4.Port),
	})
	if err == nil {
		_ = c.Close()
		t.Fatalf("expected bind error for non-local IP 198.51.100.254, got nil")
	}
	if !strings.Contains(err.Error(), "198.51.100.254") {
		t.Fatalf("expected error to mention local IP 198.51.100.254, got: %v", err)
	}

	pc, err := ob.ListenPacket(context.Background())
	if err == nil {
		_ = pc.Close()
		t.Fatalf("expected ListenPacket bind error for non-local IP 198.51.100.254, got nil")
	}
	if !strings.Contains(err.Error(), "198.51.100.254") {
		t.Fatalf("expected ListenPacket error to mention 198.51.100.254, got: %v", err)
	}
}

type warnCaptureHandler struct {
	mu    sync.Mutex
	warns []map[string]any
}

func (h *warnCaptureHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *warnCaptureHandler) Handle(_ context.Context, r slog.Record) error {
	if r.Level < slog.LevelWarn {
		return nil
	}
	attrs := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Any()
		return true
	})
	h.mu.Lock()
	h.warns = append(h.warns, attrs)
	h.mu.Unlock()
	return nil
}

func (h *warnCaptureHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *warnCaptureHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *warnCaptureHandler) snapshot() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]map[string]any, len(h.warns))
	copy(out, h.warns)
	return out
}

func TestDirectBindWarnFilteringAndRateLimit(t *testing.T) {
	bindlog.Default.Reset()
	defer func() {
		bindlog.Default.SetNow(time.Now)
		bindlog.Default.Reset()
	}()

	now := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	bindlog.Default.SetNow(func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	})

	h := &warnCaptureHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	defer slog.SetDefault(prev)

	// 1. 远端拒绝连接（绑定合法本机 127.0.0.1，拨号已关闭端口）：返回错误保留 local_ip，但不触发 WARN
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	closedPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()

	obRefused := New(Config{
		BlockPrivateIP: false,
		SendThroughV4:  "127.0.0.1",
	})
	c, err := obRefused.DialTCP(context.Background(), core.Destination{
		Addr: netip.MustParseAddr("127.0.0.1"),
		Port: closedPort,
	})
	if err == nil {
		_ = c.Close()
		t.Fatalf("expected connection refused error on closed port %d", closedPort)
	}
	if !strings.Contains(err.Error(), "via local 127.0.0.1") {
		t.Fatalf("expected error to keep local_ip context, got: %v", err)
	}
	if warns := h.snapshot(); len(warns) != 0 {
		t.Fatalf("expected 0 warns for remote connection refused, got %d: %+v", len(warns), warns)
	}

	// 2. 绑定不存在的本机地址：首次触发 1 条 WARN，5 分钟内重复失败被限流，超过 5 分钟后带累计次数再次 WARN
	obMissing := New(Config{
		BlockPrivateIP: false,
		SendThroughV4:  "198.51.100.77",
	})
	for i := 0; i < 3; i++ {
		conn, derr := obMissing.DialTCP(context.Background(), core.Destination{
			Addr: netip.MustParseAddr("127.0.0.1"),
			Port: closedPort,
		})
		if derr == nil {
			_ = conn.Close()
			t.Fatalf("attempt %d: expected bind error, got nil", i+1)
		}
		if !strings.Contains(derr.Error(), "via local 198.51.100.77") {
			t.Fatalf("attempt %d: expected error to keep local_ip context, got: %v", i+1, derr)
		}
	}
	if warns := h.snapshot(); len(warns) != 1 {
		t.Fatalf("expected exactly 1 warn after 3 rapid bind failures, got %d: %+v", len(warns), warns)
	} else if warns[0]["local_ip"] != "198.51.100.77" || warns[0]["count"] != uint64(1) {
		t.Fatalf("unexpected 1st warn attrs: %+v", warns[0])
	}

	nowMu.Lock()
	now = now.Add(5 * time.Minute)
	nowMu.Unlock()

	conn, derr := obMissing.DialTCP(context.Background(), core.Destination{
		Addr: netip.MustParseAddr("127.0.0.1"),
		Port: closedPort,
	})
	if derr == nil {
		_ = conn.Close()
		t.Fatal("expected bind error after 5m, got nil")
	}
	warns := h.snapshot()
	if len(warns) != 2 {
		t.Fatalf("expected 2 warns after 5m window, got %d: %+v", len(warns), warns)
	}
	if warns[1]["local_ip"] != "198.51.100.77" || warns[1]["count"] != uint64(4) || warns[1]["suppressed"] != uint64(2) {
		t.Fatalf("unexpected 2nd warn attrs: %+v", warns[1])
	}
}
