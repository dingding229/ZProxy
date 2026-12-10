package xray

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

const proxyProtoReadHeaderTimeout = 5 * time.Second

var (
	// ErrExternalProxyProtocolRejected is returned when a non-loopback peer sends a PROXY protocol v1/v2 header.
	ErrExternalProxyProtocolRejected = errors.New("xray: proxy protocol header rejected from non-loopback peer")

	proxyV1Sig = []byte("PROXY ")
	proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

	loopbackProxyProtoMaskDesc protoreflect.MessageDescriptor
)

func init() {
	fdProto := &descriptorpb.FileDescriptorProto{
		Name:    proto.String("zproxy/xray/loopback_proxyproto.proto"),
		Package: proto.String("zproxy.xray"),
		Syntax:  proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{
			Name: proto.String("LoopbackProxyProtoMask"),
		}},
	}
	fd, err := protodesc.NewFile(fdProto, nil)
	if err != nil {
		panic("xray: build loopback_proxyproto descriptor: " + err.Error())
	}
	loopbackProxyProtoMaskDesc = fd.Messages().ByName("LoopbackProxyProtoMask")
	if err := protoregistry.GlobalTypes.RegisterMessage(loopbackProxyProtoMaskType{desc: loopbackProxyProtoMaskDesc}); err != nil {
		panic("xray: register loopback_proxyproto message: " + err.Error())
	}
}

func loopbackProxyProtoMaskTypedMsg() *serial.TypedMessage {
	m := &loopbackProxyProtoMask{Message: dynamicpb.NewMessage(loopbackProxyProtoMaskDesc)}
	return serial.ToTypedMessage(m)
}

type loopbackProxyProtoMaskType struct {
	desc protoreflect.MessageDescriptor
}

func (t loopbackProxyProtoMaskType) New() protoreflect.Message {
	m := &loopbackProxyProtoMask{Message: dynamicpb.NewMessage(t.desc)}
	return m.ProtoReflect()
}

func (t loopbackProxyProtoMaskType) Zero() protoreflect.Message {
	return t.New()
}

func (t loopbackProxyProtoMaskType) Descriptor() protoreflect.MessageDescriptor {
	return t.desc
}

// loopbackProxyProtoMask implements both proto.Message and finalmask.Tcpmask so Xray's
// splithttp listener wraps every accepted TCP connection through wrapLoopbackProxyProtoConn.
type loopbackProxyProtoMask struct {
	*dynamicpb.Message
}

var (
	_ proto.Message     = (*loopbackProxyProtoMask)(nil)
	_ finalmask.Tcpmask = (*loopbackProxyProtoMask)(nil)
)

func (m *loopbackProxyProtoMask) ProtoReflect() protoreflect.Message {
	return loopbackProxyProtoMaskReflect{Message: m.Message, owner: m}
}

func (*loopbackProxyProtoMask) TCP() {}

func (*loopbackProxyProtoMask) WrapConnClient(c net.Conn) (net.Conn, error) { return c, nil }

func (*loopbackProxyProtoMask) WrapConnServer(c net.Conn) (net.Conn, error) {
	return wrapLoopbackProxyProtoConn(c), nil
}

type loopbackProxyProtoMaskReflect struct {
	protoreflect.Message
	owner *loopbackProxyProtoMask
}

func (r loopbackProxyProtoMaskReflect) Interface() protoreflect.ProtoMessage { return r.owner }

func (r loopbackProxyProtoMaskReflect) New() protoreflect.Message {
	return loopbackProxyProtoMaskType{desc: r.Descriptor()}.New()
}

func (r loopbackProxyProtoMaskReflect) Type() protoreflect.MessageType {
	return loopbackProxyProtoMaskType{desc: r.Descriptor()}
}

func isLoopbackNetAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	if ta, ok := addr.(*net.TCPAddr); ok && ta.IP != nil {
		return ta.IP.IsLoopback()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// wrapLoopbackProxyProtoConn wraps a server-side TCP connection with loopback-only PROXY protocol trust:
//   - Loopback peers (127.0.0.1 / ::1): parse PROXY v1/v2 if present (proxyproto.USE), and stay
//     compatible with loopback connections that do not send a PROXY header (upgrade transition / local h2c).
//   - Non-loopback peers: never trust PROXY headers; actively reject connections whose leading bytes
//     carry a PROXY v1 or v2 signature while letting normal non-PROXY connections (e.g. nginx h2c) pass.
func wrapLoopbackProxyProtoConn(conn net.Conn) net.Conn {
	if isLoopbackNetAddr(conn.RemoteAddr()) {
		return proxyproto.NewConn(conn,
			proxyproto.WithPolicy(proxyproto.USE),
			proxyproto.SetReadHeaderTimeout(proxyProtoReadHeaderTimeout),
		)
	}
	return &externalRejectProxyProtoConn{Conn: conn}
}

type externalRejectProxyProtoConn struct {
	net.Conn

	mu      sync.Mutex
	checked bool
	buf     []byte
}

func (c *externalRejectProxyProtoConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if !c.checked {
		if err := c.checkPrefixLocked(); err != nil {
			c.mu.Unlock()
			_ = c.Conn.Close()
			return 0, err
		}
		c.checked = true
	}
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *externalRejectProxyProtoConn) checkPrefixLocked() error {
	_ = c.Conn.SetReadDeadline(time.Now().Add(proxyProtoReadHeaderTimeout))
	defer func() { _ = c.Conn.SetReadDeadline(time.Time{}) }()

	var tmp [12]byte
	for {
		n, err := c.Conn.Read(tmp[:12-len(c.buf)])
		if n > 0 {
			c.buf = append(c.buf, tmp[:n]...)
			if bytes.HasPrefix(c.buf, proxyV1Sig) || bytes.HasPrefix(c.buf, proxyV2Sig) {
				c.buf = nil
				return ErrExternalProxyProtocolRejected
			}
			couldV1 := len(c.buf) < len(proxyV1Sig) && bytes.HasPrefix(proxyV1Sig, c.buf)
			couldV2 := len(c.buf) < len(proxyV2Sig) && bytes.HasPrefix(proxyV2Sig, c.buf)
			if !couldV1 && !couldV2 {
				return nil
			}
		}
		if err != nil {
			if len(c.buf) > 0 {
				return nil
			}
			return err
		}
	}
}
