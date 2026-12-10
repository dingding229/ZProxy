package ss2022

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	shadowaead_2022 "github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"zproxy/internal/core"
)

func TestIsLoopbackRemote_AGT07(t *testing.T) {
	cases := []struct {
		addr net.Addr
		want bool
	}{
		{&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}, true},
		{&net.TCPAddr{IP: net.ParseIP("::1"), Port: 12345}, true},
		{&net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 12345}, false},
		{&net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 12345}, false},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 12345}, false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := isLoopbackRemote(tc.addr); got != tc.want {
			t.Errorf("isLoopbackRemote(%v) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestMultiService_MalformedPacketNoPanic_AGT01(t *testing.T) {
	pKey := make([]byte, 16)
	uKey := make([]byte, 16)
	_, _ = rand.Read(pKey)
	_, _ = rand.Read(uKey)

	svc, err := newMultiService("2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString(pKey), 500, noopSSHandler{}, time.Now)
	if err != nil {
		t.Fatalf("newMultiService: %v", err)
	}
	if err := svc.UpdateUsers([]core.User{{ID: 1, Password: base64.StdEncoding.EncodeToString(uKey)}}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}

	for _, size := range []int{0, 1, 15, 24, 32} {
		b := buf.NewSize(size)
		if size > 0 {
			_, _ = b.Write(make([]byte, size))
		}
		err := svc.NewPacket(context.Background(), noopPacketConn{}, b, metadata.Metadata{
			Source: metadata.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 1234),
		})
		if err == nil {
			t.Fatalf("expected error for malformed packet of size %d", size)
		}
	}
}

func TestMultiServerConn_LargeFirstWriteSplits_AGT30(t *testing.T) {
	uKey := make([]byte, 16)
	_, _ = rand.Read(uKey)
	reqSalt := make([]byte, 16)
	_, _ = rand.Read(reqSalt)

	svc, err := newMultiService("2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString(uKey), 500, noopSSHandler{}, time.Now)
	if err != nil {
		t.Fatalf("newMultiService: %v", err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	var readTotal int
	done := make(chan struct{})
	go func() {
		defer close(done)
		tmp := make([]byte, 32*1024)
		for {
			n, err := c2.Read(tmp)
			readTotal += n
			if err != nil {
				return
			}
		}
	}()

	msc := &multiServerConn{
		Conn:        c1,
		svc:         svc,
		uPSK:        uKey,
		requestSalt: reqSalt,
	}

	// 首次写入 70000 字节（> 65535），不应发生 uint16 截断，且完整返回写入字节数
	payload := bytes.Repeat([]byte("A"), 70000)
	n, err := msc.Write(payload)
	if err != nil {
		t.Fatalf("Write(70000) error: %v", err)
	}
	if n != len(payload) {
		t.Fatalf("Write(70000) = %d, want %d", n, len(payload))
	}
	if msc.requestSalt != nil {
		t.Fatalf("requestSalt should be cleared after successful first write")
	}
	if msc.broken {
		t.Fatalf("broken should be false after successful write")
	}
	_ = c1.Close()
	<-done
	if readTotal < len(payload) {
		t.Fatalf("encrypted output %d bytes unexpectedly smaller than payload %d", readTotal, len(payload))
	}

	// 验证首包写失败后连接标记为 broken，后续写入直接报错
	fc1, fc2 := net.Pipe()
	_ = fc2.Close()
	mscFail := &multiServerConn{
		Conn:        fc1,
		svc:         svc,
		uPSK:        uKey,
		requestSalt: append([]byte(nil), reqSalt...),
	}
	if _, err := mscFail.Write([]byte("hello")); err == nil {
		t.Fatalf("expected error writing to closed peer")
	}
	if !mscFail.broken {
		t.Fatalf("expected broken=true after failed first write")
	}
	if _, err := mscFail.Write([]byte("world")); !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected closed error on subsequent write, got %v", err)
	}
	_ = fc1.Close()
	_ = shadowaead_2022.MaxPacketSize
}

type noopSSHandler struct{}

func (noopSSHandler) NewConnection(context.Context, net.Conn, metadata.Metadata) error { return nil }
func (noopSSHandler) NewPacketConnection(context.Context, N.PacketConn, metadata.Metadata) error {
	return nil
}
func (noopSSHandler) NewError(context.Context, error) {}

type noopPacketConn struct{}

func (noopPacketConn) ReadPacket(*buf.Buffer) (metadata.Socksaddr, error) {
	return metadata.Socksaddr{}, io.EOF
}
func (noopPacketConn) WritePacket(*buf.Buffer, metadata.Socksaddr) error { return nil }
func (noopPacketConn) Close() error                                      { return nil }
func (noopPacketConn) LocalAddr() net.Addr                               { return &net.UDPAddr{} }
func (noopPacketConn) SetDeadline(time.Time) error                       { return nil }
func (noopPacketConn) SetReadDeadline(time.Time) error                   { return nil }
func (noopPacketConn) SetWriteDeadline(time.Time) error                  { return nil }
