package ss2022

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"

	"zproxy/internal/core"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/wire"
)

type noopHandler struct{}

func (noopHandler) HandleTCP(_ context.Context, _ core.Metadata, conn net.Conn) { _ = conn.Close() }
func (noopHandler) HandlePacket(_ context.Context, _ core.Metadata, pc core.PacketConn) {
	_ = pc.Close()
}

// TestCORE04_SS2022ShadowTLSAuthFailRecordsRealIP 验证开启 ShadowTLS 时，
// 认证失败上报给 ipblock 的是 PROXY protocol v2 里的真实客户端 IP 而非回环 127.0.0.1。
func TestCORE04_SS2022ShadowTLSAuthFailRecordsRealIP(t *testing.T) {
	srvKey := base64.StdEncoding.EncodeToString(make([]byte, 16))
	userKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))

	settings, err := json.Marshal(wire.SS2022Settings{
		Method:    "2022-blake3-aes-128-gcm",
		ServerKey: srvKey,
		ShadowTLS: &wire.ShadowTLSSettings{Enabled: true},
	})
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}

	inb, err := New(core.InboundConfig{
		Tag:      "ss-shadowtls",
		Protocol: wire.ProtoSS2022,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settings,
		Users:    []core.User{{ID: 1, Name: "u1", Key: userKey}},
	}, core.Env{
		Handler: noopHandler{},
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("New ss2022: %v", err)
	}
	ssInb := inb.(*Inbound)

	blocker := ipblock.New("")
	if _, err := blocker.Apply(wire.IPBlockApply{Revision: 1, AutoWatch: true}); err != nil {
		t.Fatalf("apply ipblock: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = ipblock.WithBlocker(ctx, blocker)
	if err := ssInb.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer ssInb.Close()

	conn, err := net.DialTimeout("tcp", ssInb.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	realIP := netip.MustParseAddr("203.0.113.9")
	hdr := &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: proxyproto.TCPv4,
		SourceAddr:        &net.TCPAddr{IP: realIP.AsSlice(), Port: 55555},
		DestinationAddr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443},
	}
	if _, err := hdr.WriteTo(conn); err != nil {
		t.Fatalf("write proxyproto v2: %v", err)
	}
	// 发送足够长度的随机无效 SS2022 握手头触发认证失败
	if _, err := conn.Write(make([]byte, 80)); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var drain [16]byte
	_, _ = conn.Read(drain[:])

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rep, ok := blocker.DrainReport(); ok {
			for _, f := range rep.Failures {
				if f.IP == realIP.String() && f.Count > 0 {
					return
				}
			}
			t.Fatalf("CORE-04: unexpected failures report: %+v", rep.Failures)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("CORE-04: expected auth failure to be recorded for real client IP %s, got none", realIP)
}
