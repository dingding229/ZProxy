package httpproxy

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"

	"zproxy/internal/core"
)

func TestDialTCP_RejectsCRLFInjection_AGT06(t *testing.T) {
	ob, err := New(Config{Server: "127.0.0.1", Port: 8080})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	badHosts := []string{
		"example.com\r\nX-Injected: 1",
		"example.com\nHost: evil.com",
		"example.com HTTP/1.1",
		"example.com\x00evil",
		"example.com\x7f",
	}
	for _, h := range badHosts {
		_, err := ob.DialTCP(context.Background(), core.Destination{Host: h, Port: 443})
		if err == nil || !strings.Contains(err.Error(), "invalid character") {
			t.Fatalf("DialTCP(%q) = %v, want invalid character error", h, err)
		}
	}
}

type fakeCloseWriteConn struct {
	net.Conn
	called bool
}

func (f *fakeCloseWriteConn) CloseWrite() error {
	f.called = true
	return nil
}

func TestBufferedConn_CloseWriteForwards_AGT28(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	fc := &fakeCloseWriteConn{Conn: c1}
	bc := &bufferedConn{Conn: fc, br: bufio.NewReader(fc)}
	if err := bc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if !fc.called {
		t.Fatalf("expected CloseWrite to forward to underlying conn")
	}
}
