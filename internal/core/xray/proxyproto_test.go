package xray

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/pires/go-proxyproto"

	"zproxy/internal/wire"
)

type fakeAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *fakeAddrConn) RemoteAddr() net.Addr { return c.remote }

func makeProxyHeader(t *testing.T, ver byte, srcIP string, srcPort int) []byte {
	t.Helper()
	hdr := &proxyproto.Header{
		Version:           ver,
		Command:           proxyproto.PROXY,
		TransportProtocol: proxyproto.TCPv4,
		SourceAddr:        &net.TCPAddr{IP: net.ParseIP(srcIP), Port: srcPort},
		DestinationAddr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18321},
	}
	var buf bytes.Buffer
	if _, err := hdr.WriteTo(&buf); err != nil {
		t.Fatalf("write proxy header v%d: %v", ver, err)
	}
	return buf.Bytes()
}

func TestLoopbackProxyProtoConnTrustBoundary(t *testing.T) {
	loopbackPeer := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 50001}
	externalPeer := &net.TCPAddr{IP: net.ParseIP("198.51.100.99"), Port: 40000}
	h2Preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nhello")

	t.Run("loopback-with-proxy-v2", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srv := wrapLoopbackProxyProtoConn(&fakeAddrConn{Conn: c1, remote: loopbackPeer})
		hdr := makeProxyHeader(t, 2, "203.0.113.42", 54321)
		go func() {
			_, _ = c2.Write(append(hdr, h2Preface...))
			_ = c2.Close()
		}()

		if got := srv.RemoteAddr().String(); got != "203.0.113.42:54321" {
			t.Fatalf("expected parsed real client addr 203.0.113.42:54321, got %s", got)
		}
		gotPayload, err := io.ReadAll(srv)
		if err != nil {
			t.Fatalf("read payload: %v", err)
		}
		if !bytes.Equal(gotPayload, h2Preface) {
			t.Fatalf("payload mismatch: got %q want %q", gotPayload, h2Preface)
		}
	})

	t.Run("loopback-with-proxy-v1", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srv := wrapLoopbackProxyProtoConn(&fakeAddrConn{Conn: c1, remote: loopbackPeer})
		hdr := makeProxyHeader(t, 1, "198.51.100.7", 12345)
		go func() {
			_, _ = c2.Write(append(hdr, h2Preface...))
			_ = c2.Close()
		}()

		if got := srv.RemoteAddr().String(); got != "198.51.100.7:12345" {
			t.Fatalf("expected parsed real client addr 198.51.100.7:12345, got %s", got)
		}
		gotPayload, err := io.ReadAll(srv)
		if err != nil {
			t.Fatalf("read payload: %v", err)
		}
		if !bytes.Equal(gotPayload, h2Preface) {
			t.Fatalf("payload mismatch: got %q want %q", gotPayload, h2Preface)
		}
	})

	t.Run("loopback-without-proxy-header-compat", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srv := wrapLoopbackProxyProtoConn(&fakeAddrConn{Conn: c1, remote: loopbackPeer})
		go func() {
			_, _ = c2.Write(h2Preface)
			_ = c2.Close()
		}()

		if got := srv.RemoteAddr().String(); got != loopbackPeer.String() {
			t.Fatalf("expected loopback addr %s, got %s", loopbackPeer, got)
		}
		gotPayload, err := io.ReadAll(srv)
		if err != nil {
			t.Fatalf("read payload: %v", err)
		}
		if !bytes.Equal(gotPayload, h2Preface) {
			t.Fatalf("payload mismatch: got %q want %q", gotPayload, h2Preface)
		}
	})

	t.Run("external-forged-proxy-v2-rejected", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srv := wrapLoopbackProxyProtoConn(&fakeAddrConn{Conn: c1, remote: externalPeer})
		hdr := makeProxyHeader(t, 2, "8.8.8.8", 9999)
		go func() {
			_, _ = c2.Write(append(hdr, h2Preface...))
			_ = c2.Close()
		}()

		if got := srv.RemoteAddr().String(); got != externalPeer.String() {
			t.Fatalf("external RemoteAddr must never be spoofed: got %s want %s", got, externalPeer)
		}
		buf := make([]byte, 64)
		_, err := srv.Read(buf)
		if !errors.Is(err, ErrExternalProxyProtocolRejected) {
			t.Fatalf("expected ErrExternalProxyProtocolRejected, got %v", err)
		}
	})

	t.Run("external-forged-proxy-v1-rejected", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srv := wrapLoopbackProxyProtoConn(&fakeAddrConn{Conn: c1, remote: externalPeer})
		hdr := makeProxyHeader(t, 1, "8.8.8.8", 9999)
		go func() {
			_, _ = c2.Write(append(hdr, h2Preface...))
			_ = c2.Close()
		}()

		buf := make([]byte, 64)
		_, err := srv.Read(buf)
		if !errors.Is(err, ErrExternalProxyProtocolRejected) {
			t.Fatalf("expected ErrExternalProxyProtocolRejected, got %v", err)
		}
	})

	t.Run("external-normal-h2-fragmented-allowed", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srv := wrapLoopbackProxyProtoConn(&fakeAddrConn{Conn: c1, remote: externalPeer})
		go func() {
			// Fragment across "P", "R", "I ..." to exercise partial prefix matching.
			_, _ = c2.Write([]byte("P"))
			_, _ = c2.Write([]byte("R"))
			_, _ = c2.Write(h2Preface[2:])
			_ = c2.Close()
		}()

		if got := srv.RemoteAddr().String(); got != externalPeer.String() {
			t.Fatalf("expected external addr %s, got %s", externalPeer, got)
		}
		gotPayload, err := io.ReadAll(srv)
		if err != nil {
			t.Fatalf("read payload: %v", err)
		}
		if !bytes.Equal(gotPayload, h2Preface) {
			t.Fatalf("payload mismatch: got %q want %q", gotPayload, h2Preface)
		}
	})
}

func TestBuildVLESSFallbacksXver(t *testing.T) {
	for _, xver := range []int{0, 1, 2} {
		fbs, err := buildVLESSFallbacks([]wire.FallbackRule{{Dest: "127.0.0.1:18321", Xver: xver}})
		if err != nil {
			t.Fatalf("xver=%d should succeed, got %v", xver, err)
		}
		if len(fbs) != 1 || fbs[0].Xver != uint64(xver) {
			t.Fatalf("xver=%d mismatch: %+v", xver, fbs)
		}
	}
	for _, bad := range []int{-1, 3, 99} {
		if _, err := buildVLESSFallbacks([]wire.FallbackRule{{Dest: "127.0.0.1:18321", Xver: bad}}); err == nil {
			t.Fatalf("xver=%d should be rejected", bad)
		}
	}
}
