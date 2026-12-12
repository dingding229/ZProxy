package anytls

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"

	"zproxy/internal/core"
)

const (
	// UoTV2MagicAddress 是 sing-box UDP-over-TCP v2 的魔法目标地址。
	UoTV2MagicAddress = "sp.v2.udp-over-tcp.arpa"

	uotAddrIPv4   uint8 = 0x00
	uotAddrIPv6   uint8 = 0x01
	uotAddrDomain uint8 = 0x02
)

// IsUoTV2Destination 判断目标地址是否为 UoT v2 魔法地址。
func IsUoTV2Destination(dst core.Destination) bool {
	return strings.EqualFold(dst.Host, UoTV2MagicAddress)
}

// UoTV2Request 表示 UoT v2 流的初始请求头。
type UoTV2Request struct {
	IsConnect   bool
	Destination core.Destination
}

// ReadUoTV2Request 从流中读取 UoT v2 请求头（isConnect + RFC 1928 SocksAddr）。
func ReadUoTV2Request(r io.Reader) (UoTV2Request, error) {
	var flag [1]byte
	if _, err := io.ReadFull(r, flag[:]); err != nil {
		return UoTV2Request{}, err
	}
	dst, err := ReadSocksAddr(r)
	if err != nil {
		return UoTV2Request{}, err
	}
	return UoTV2Request{
		IsConnect:   flag[0] != 0,
		Destination: dst,
	}, nil
}

func readUoTAddr(r io.Reader) (core.Destination, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return core.Destination{}, err
	}
	var dst core.Destination
	switch atyp[0] {
	case uotAddrIPv4:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return core.Destination{}, err
		}
		dst.Addr = netip.AddrFrom4(b)
	case uotAddrIPv6:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return core.Destination{}, err
		}
		dst.Addr = netip.AddrFrom16(b).Unmap()
	case uotAddrDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return core.Destination{}, err
		}
		host := make([]byte, l[0])
		if len(host) > 0 {
			if _, err := io.ReadFull(r, host); err != nil {
				return core.Destination{}, err
			}
		}
		dst.Host = string(host)
	default:
		return core.Destination{}, fmt.Errorf("anytls/uot: unsupported atyp 0x%02x", atyp[0])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return core.Destination{}, err
	}
	dst.Port = binary.BigEndian.Uint16(portBuf[:])
	return dst, nil
}

func appendUoTAddr(buf []byte, dst core.Destination) ([]byte, error) {
	if dst.IsDomain() {
		if len(dst.Host) > 255 {
			return nil, fmt.Errorf("anytls/uot: domain too long (%d)", len(dst.Host))
		}
		buf = append(buf, uotAddrDomain, byte(len(dst.Host)))
		buf = append(buf, dst.Host...)
	} else if dst.Addr.IsValid() {
		a := dst.Addr.Unmap()
		if a.Is4() {
			buf = append(buf, uotAddrIPv4)
			b := a.As4()
			buf = append(buf, b[:]...)
		} else {
			buf = append(buf, uotAddrIPv6)
			b := a.As16()
			buf = append(buf, b[:]...)
		}
	} else {
		buf = append(buf, uotAddrIPv4, 0, 0, 0, 0)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], dst.Port)
	buf = append(buf, p[:]...)
	return buf, nil
}

// uotPacketConn 将一条 UoT v2 流适配为 core.PacketConn。
type uotPacketConn struct {
	stream    io.ReadWriteCloser
	isConnect bool
	fixedDest core.Destination
	readMu    sync.Mutex
	hasPeek   bool
	peekDst   core.Destination
	peekLen   int
	writeMu   sync.Mutex
}

func newUoTPacketConn(stream io.ReadWriteCloser, req UoTV2Request) *uotPacketConn {
	return &uotPacketConn{
		stream:    stream,
		isConnect: req.IsConnect,
		fixedDest: req.Destination,
	}
}

// WaitReadable 在不持有路由器 64 KiB 缓冲的情况下等待下一条 UoT 报文头到达（FA-C-04）。
func (c *uotPacketConn) WaitReadable() error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.hasPeek {
		return nil
	}
	dst := c.fixedDest
	if !c.isConnect {
		var err error
		dst, err = readUoTAddr(c.stream)
		if err != nil {
			return err
		}
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(c.stream, lenBuf[:]); err != nil {
		return err
	}
	c.peekDst = dst
	c.peekLen = int(binary.BigEndian.Uint16(lenBuf[:]))
	c.hasPeek = true
	return nil
}

func (c *uotPacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var (
		dst    core.Destination
		pktLen int
	)
	if c.hasPeek {
		dst = c.peekDst
		pktLen = c.peekLen
		c.hasPeek = false
	} else {
		dst = c.fixedDest
		if !c.isConnect {
			var err error
			dst, err = readUoTAddr(c.stream)
			if err != nil {
				return 0, core.Destination{}, err
			}
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(c.stream, lenBuf[:]); err != nil {
			return 0, core.Destination{}, err
		}
		pktLen = int(binary.BigEndian.Uint16(lenBuf[:]))
	}
	if pktLen <= len(b) {
		if pktLen > 0 {
			if _, err := io.ReadFull(c.stream, b[:pktLen]); err != nil {
				return 0, core.Destination{}, err
			}
		}
		return pktLen, dst, nil
	}
	// 缓冲区不足时读完丢弃剩余字节，保持流同步
	if _, err := io.ReadFull(c.stream, b); err != nil {
		return 0, core.Destination{}, err
	}
	if _, err := io.CopyN(io.Discard, c.stream, int64(pktLen-len(b))); err != nil {
		return 0, core.Destination{}, err
	}
	return len(b), dst, nil
}

var uotWritePool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 2048)
		return &b
	},
}

func (c *uotPacketConn) WritePacket(b []byte, src core.Destination) (int, error) {
	if len(b) > 65535 {
		return 0, fmt.Errorf("anytls/uot: packet too large (%d)", len(b))
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	bp := uotWritePool.Get().(*[]byte)
	frame := (*bp)[:0]
	if !c.isConnect {
		var err error
		frame, err = appendUoTAddr(frame, src)
		if err != nil {
			uotWritePool.Put(bp)
			return 0, err
		}
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(b)))
	frame = append(frame, lenBuf[:]...)
	frame = append(frame, b...)
	_, err := c.stream.Write(frame)
	if cap(frame) <= 8*1024 {
		*bp = frame[:0]
		uotWritePool.Put(bp)
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *uotPacketConn) Close() error {
	return c.stream.Close()
}
