// Package vless 自研实现 VLESS 协议与 Reality TLS 服务端入站。
package vless

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"

	"zproxy/internal/core"
)

const (
	Version byte = 0x00

	CmdTCP byte = 0x01
	CmdUDP byte = 0x02
	CmdMux byte = 0x03

	AddrTypeIPv4   byte = 0x01
	AddrTypeDomain byte = 0x02
	AddrTypeIPv6   byte = 0x03
)

var (
	ErrUnsupportedVersion = errors.New("vless: unsupported version")
	ErrUnsupportedCmd     = errors.New("vless: unsupported command")
	ErrUnsupportedAddr    = errors.New("vless: unsupported address type")
)

type Request struct {
	Version     byte
	UUID        [16]byte
	Cmd         byte
	Destination core.Destination
}

// ParseRequest 解析 VLESS 请求头（version, UUID, addons, cmd, port, address）。
func ParseRequest(r io.Reader) (Request, error) {
	var req Request

	// 1. version (1) + UUID (16) + addonsLen (1) = 18 字节
	var hdr [18]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return req, fmt.Errorf("vless: read header: %w", err)
	}
	req.Version = hdr[0]
	if req.Version != Version {
		return req, fmt.Errorf("%w: %d", ErrUnsupportedVersion, req.Version)
	}
	copy(req.UUID[:], hdr[1:17])

	addonsLen := int(hdr[17])
	if addonsLen > 0 {
		var discard [255]byte
		if _, err := io.ReadFull(r, discard[:addonsLen]); err != nil {
			return req, fmt.Errorf("vless: read addons: %w", err)
		}
	}

	// 2. cmd (1)
	var cmdBuf [1]byte
	if _, err := io.ReadFull(r, cmdBuf[:]); err != nil {
		return req, fmt.Errorf("vless: read cmd: %w", err)
	}
	req.Cmd = cmdBuf[0]
	switch req.Cmd {
	case CmdMux:
		// Mux/XUDP 本阶段不支持，直接返回让调用方打 debug 日志并断开。
		return req, nil
	case CmdTCP, CmdUDP:
	default:
		return req, fmt.Errorf("%w: %d", ErrUnsupportedCmd, req.Cmd)
	}

	// 3. port (2) + addrType (1)
	var pa [3]byte
	if _, err := io.ReadFull(r, pa[:]); err != nil {
		return req, fmt.Errorf("vless: read port/atyp: %w", err)
	}
	port := binary.BigEndian.Uint16(pa[0:2])
	atyp := pa[2]

	switch atyp {
	case AddrTypeIPv4:
		var ip4 [4]byte
		if _, err := io.ReadFull(r, ip4[:]); err != nil {
			return req, fmt.Errorf("vless: read ipv4: %w", err)
		}
		req.Destination = core.Destination{
			Addr: netip.AddrFrom4(ip4),
			Port: port,
		}
	case AddrTypeDomain:
		var lbuf [1]byte
		if _, err := io.ReadFull(r, lbuf[:]); err != nil {
			return req, fmt.Errorf("vless: read domain len: %w", err)
		}
		dlen := int(lbuf[0])
		if dlen == 0 {
			return req, fmt.Errorf("%w: empty domain", ErrUnsupportedAddr)
		}
		dbuf := make([]byte, dlen)
		if _, err := io.ReadFull(r, dbuf); err != nil {
			return req, fmt.Errorf("vless: read domain: %w", err)
		}
		req.Destination = core.Destination{
			Host: string(dbuf),
			Port: port,
		}
	case AddrTypeIPv6:
		var ip6 [16]byte
		if _, err := io.ReadFull(r, ip6[:]); err != nil {
			return req, fmt.Errorf("vless: read ipv6: %w", err)
		}
		req.Destination = core.Destination{
			Addr: netip.AddrFrom16(ip6),
			Port: port,
		}
	default:
		return req, fmt.Errorf("%w: %d", ErrUnsupportedAddr, atyp)
	}

	return req, nil
}

// ParseUUID 把标准 UUID 字符串（带或不带连字符）解析为 16 字节。
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("vless: invalid uuid length %d", len(clean))
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return out, fmt.Errorf("vless: invalid uuid hex: %w", err)
	}
	copy(out[:], b)
	return out, nil
}

// vlessTCPConn 在首次 Write 时自动写入 2 字节 VLESS 响应头（version=0, addonsLen=0）。
type vlessTCPConn struct {
	net.Conn
	writeMu     sync.Mutex
	wroteHeader bool
}

func (c *vlessTCPConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if !c.wroteHeader {
		c.wroteHeader = true
		buf := make([]byte, 2+len(p))
		buf[0] = Version
		buf[1] = 0x00
		copy(buf[2:], p)
		n, err := c.Conn.Write(buf)
		if n <= 2 {
			return 0, err
		}
		return n - 2, err
	}
	return c.Conn.Write(p)
}

// vlessUDPConn 实现 VLESS cmd=2 单一目标 UDP 封装（每个包带 2 字节大端长度前缀）。
type vlessUDPConn struct {
	conn        net.Conn
	dst         core.Destination
	writeMu     sync.Mutex
	wroteHeader bool
}

func (c *vlessUDPConn) ReadPacket(b []byte) (int, core.Destination, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(c.conn, lenBuf[:]); err != nil {
		return 0, core.Destination{}, err
	}
	pktLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if pktLen == 0 {
		return 0, c.dst, nil
	}
	if pktLen <= len(b) {
		if _, err := io.ReadFull(c.conn, b[:pktLen]); err != nil {
			return 0, core.Destination{}, err
		}
		return pktLen, c.dst, nil
	}
	tmp := make([]byte, pktLen)
	if _, err := io.ReadFull(c.conn, tmp); err != nil {
		return 0, core.Destination{}, err
	}
	n := copy(b, tmp)
	return n, c.dst, nil
}

func (c *vlessUDPConn) WritePacket(b []byte, _ core.Destination) (int, error) {
	if len(b) > 65535 {
		return 0, errors.New("vless: udp packet too large")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	headerLen := 2
	if !c.wroteHeader {
		headerLen = 4
	}
	frame := make([]byte, headerLen+len(b))
	off := 0
	if !c.wroteHeader {
		c.wroteHeader = true
		frame[0] = Version
		frame[1] = 0x00
		off = 2
	}
	binary.BigEndian.PutUint16(frame[off:off+2], uint16(len(b)))
	copy(frame[off+2:], b)
	if _, err := c.conn.Write(frame); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *vlessUDPConn) Close() error {
	return c.conn.Close()
}
