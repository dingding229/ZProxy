// Package socks5 使用标准库实现 Socks5 出站（TCP CONNECT + UDP ASSOCIATE）。
package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/bindlog"
)

const defaultDialTimeout = 10 * time.Second

var ErrUDPDisabled = errors.New("socks5 outbound: udp disabled")

type Config struct {
	Server        string
	Port          int
	Username      string
	Password      string
	UDP           bool
	SendThroughV4 string
	SendThroughV6 string
}

type Outbound struct {
	cfg               Config
	addr              string
	dialer            net.Dialer
	sendV4            netip.Addr
	sendV6            netip.Addr
	testAfterResponse func() // 仅单测用于确定性复现 dctx 超时竞态
}

var _ core.Outbound = (*Outbound)(nil)

func New(cfg Config) (*Outbound, error) {
	if cfg.Server == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("socks5 outbound: invalid server %s:%d", cfg.Server, cfg.Port)
	}
	var sendV4, sendV6 netip.Addr
	if s := strings.TrimSpace(cfg.SendThroughV4); s != "" {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.IsValid() || a.Zone() != "" || !a.Unmap().Is4() {
			return nil, fmt.Errorf("socks5 outbound: invalid send_through_v4 %q", cfg.SendThroughV4)
		}
		sendV4 = a.Unmap()
	}
	if s := strings.TrimSpace(cfg.SendThroughV6); s != "" {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.IsValid() || a.Zone() != "" || !a.Unmap().Is6() {
			return nil, fmt.Errorf("socks5 outbound: invalid send_through_v6 %q", cfg.SendThroughV6)
		}
		sendV6 = a.Unmap()
	}
	return &Outbound{
		cfg:    cfg,
		addr:   net.JoinHostPort(cfg.Server, strconv.Itoa(cfg.Port)),
		dialer: net.Dialer{Timeout: defaultDialTimeout},
		sendV4: sendV4,
		sendV6: sendV6,
	}, nil
}

func (o *Outbound) dialServer(ctx context.Context) (net.Conn, error) {
	if !o.sendV4.IsValid() && !o.sendV6.IsValid() {
		return o.dialer.DialContext(ctx, "tcp", o.addr)
	}
	var targetIP netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(o.cfg.Server, "[]")); err == nil && a.IsValid() {
		targetIP = a.Unmap()
	} else {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", o.cfg.Server)
		if err != nil || len(ips) == 0 {
			if err != nil {
				return nil, fmt.Errorf("resolve %s: %w", o.cfg.Server, err)
			}
			return nil, fmt.Errorf("resolve %s: no IP", o.cfg.Server)
		}
		targetIP = ips[0].Unmap()
	}
	d := o.dialer
	network := "tcp4"
	var bound netip.Addr
	if targetIP.Is4() {
		if o.sendV4.IsValid() {
			d.LocalAddr = &net.TCPAddr{IP: net.IP(o.sendV4.AsSlice())}
			bound = o.sendV4
		}
	} else {
		network = "tcp6"
		if o.sendV6.IsValid() {
			d.LocalAddr = &net.TCPAddr{IP: net.IP(o.sendV6.AsSlice())}
			bound = o.sendV6
		}
	}
	conn, err := d.DialContext(ctx, network, net.JoinHostPort(targetIP.String(), strconv.Itoa(o.cfg.Port)))
	if err != nil && bound.IsValid() {
		bindlog.WarnIfLocalBindError("socks5 outbound: bind local source failed", bound.String(), err, "server", o.addr)
		return nil, fmt.Errorf("via local %s: %w", bound.String(), err)
	}
	return conn, err
}

func (o *Outbound) Close() error { return nil }

func (o *Outbound) handshake(ctx context.Context) (net.Conn, error) {
	timeout := o.dialer.Timeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := o.dialServer(dctx)
	if err != nil {
		return nil, fmt.Errorf("socks5 outbound: dial %s: %w", o.addr, err)
	}
	if dl, ok := dctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// M19：握手期间监听 ctx 取消，立即关闭底层连接打断阻塞读写。
	stopCancel := context.AfterFunc(dctx, func() { _ = conn.Close() })
	defer stopCancel()

	var methods []byte
	if o.cfg.Username != "" || o.cfg.Password != "" {
		methods = []byte{0x00, 0x02}
	} else {
		methods = []byte{0x00}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 outbound: write greeting: %w", err)
	}

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 outbound: read greeting: %w", err)
	}
	if resp[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 outbound: unexpected version %d", resp[0])
	}

	switch resp[1] {
	case 0x00:
		// no auth
	case 0x02:
		u, p := o.cfg.Username, o.cfg.Password
		if len(u) > 255 || len(p) > 255 {
			_ = conn.Close()
			return nil, errors.New("socks5 outbound: credentials too long")
		}
		authReq := make([]byte, 0, 3+len(u)+len(p))
		authReq = append(authReq, 0x01, byte(len(u)))
		authReq = append(authReq, u...)
		authReq = append(authReq, byte(len(p)))
		authReq = append(authReq, p...)
		if _, err := conn.Write(authReq); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 outbound: write auth: %w", err)
		}
		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 outbound: read auth: %w", err)
		}
		if authResp[1] != 0x00 {
			_ = conn.Close()
			return nil, errors.New("socks5 outbound: auth failed")
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 outbound: unsupported auth method %d", resp[1])
	}
	if o.testAfterResponse != nil {
		o.testAfterResponse()
	}
	if !stopCancel() {
		_ = conn.Close()
		if err := dctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.DeadlineExceeded
	}
	return conn, nil
}

func appendSocksAddr(buf []byte, dst core.Destination) ([]byte, error) {
	if dst.IsDomain() {
		if len(dst.Host) > 255 {
			return nil, errors.New("socks5 outbound: domain too long")
		}
		buf = append(buf, 0x03, byte(len(dst.Host)))
		buf = append(buf, dst.Host...)
	} else {
		a := dst.Addr.Unmap()
		if a.Is4() {
			b4 := a.As4()
			buf = append(buf, 0x01)
			buf = append(buf, b4[:]...)
		} else {
			b16 := a.As16()
			buf = append(buf, 0x04)
			buf = append(buf, b16[:]...)
		}
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], dst.Port)
	buf = append(buf, portBuf[:]...)
	return buf, nil
}

func readSocksReply(r io.Reader) (netip.Addr, uint16, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return netip.Addr{}, 0, err
	}
	if hdr[0] != 0x05 {
		return netip.Addr{}, 0, fmt.Errorf("unexpected version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return netip.Addr{}, 0, fmt.Errorf("socks5 reply code %d", hdr[1])
	}
	var addr netip.Addr
	switch hdr[3] {
	case 0x01:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return netip.Addr{}, 0, err
		}
		addr = netip.AddrFrom4(b)
	case 0x04:
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return netip.Addr{}, 0, err
		}
		addr = netip.AddrFrom16(b)
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return netip.Addr{}, 0, err
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return netip.Addr{}, 0, err
		}
		if a, err := netip.ParseAddr(string(dom)); err == nil {
			addr = a.Unmap()
		}
	default:
		return netip.Addr{}, 0, fmt.Errorf("unsupported atyp %d", hdr[3])
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return netip.Addr{}, 0, err
	}
	return addr, binary.BigEndian.Uint16(p[:]), nil
}

func (o *Outbound) DialTCP(ctx context.Context, dst core.Destination) (net.Conn, error) {
	conn, err := o.handshake(ctx)
	if err != nil {
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	req, err := appendSocksAddr([]byte{0x05, 0x01, 0x00}, dst)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 outbound: write connect: %w", err)
	}
	if _, _, err := readSocksReply(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 outbound: connect reply: %w", err)
	}
	if !stopCancel() {
		_ = conn.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (o *Outbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	if !o.cfg.UDP {
		return nil, ErrUDPDisabled
	}
	ctrl, err := o.handshake(ctx)
	if err != nil {
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = ctrl.Close() })
	defer stopCancel()
	// CMD=0x03 UDP ASSOCIATE, 0.0.0.0:0
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := ctrl.Write(req); err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("socks5 outbound: write udp associate: %w", err)
	}
	bndIP, bndPort, err := readSocksReply(ctrl)
	if err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("socks5 outbound: udp associate reply: %w", err)
	}
	if !stopCancel() {
		_ = ctrl.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}
	_ = ctrl.SetDeadline(time.Time{})

	if bndPort == 0 {
		_ = ctrl.Close()
		return nil, errors.New("socks5 outbound: invalid udp relay port 0")
	}

	// 若服务端返回 0.0.0.0 或 ::，回退使用控制连接的远端 IP
	if !bndIP.IsValid() || bndIP.IsUnspecified() {
		if ta, ok := ctrl.RemoteAddr().(*net.TCPAddr); ok {
			if ip, ok := netip.AddrFromSlice(ta.IP); ok {
				bndIP = ip.Unmap()
			}
		}
	}
	relayAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(bndIP, bndPort))

	udpConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		_ = ctrl.Close()
		return nil, fmt.Errorf("socks5 outbound: dial udp relay %s: %w", relayAddr, err)
	}

	pc := &socks5PacketConn{
		ctrl:      ctrl,
		udp:       udpConn,
		relayAddr: relayAddr,
	}
	// 监控 TCP 控制连接关闭，按 RFC 1928 在控制连接断开/出错时同步关闭 UDP 会话（CORE-08）
	go func() {
		var tmp [64]byte
		for {
			if _, err := ctrl.Read(tmp[:]); err != nil {
				_ = pc.Close()
				return
			}
		}
	}()
	return pc, nil
}

type socks5PacketConn struct {
	ctrl      net.Conn
	udp       *net.UDPConn
	relayAddr *net.UDPAddr
	closeOnce sync.Once
}

const udpPoolBufSize = 65535 + 262

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpPoolBufSize)
		return &b
	},
}

func (c *socks5PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	uaddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("socks5 outbound: WriteTo requires *net.UDPAddr")
	}
	ip, ok := netip.AddrFromSlice(uaddr.IP)
	if !ok {
		return 0, errors.New("socks5 outbound: invalid UDP IP")
	}
	hdr, err := appendSocksAddr([]byte{0x00, 0x00, 0x00}, core.Destination{
		Addr: ip.Unmap(),
		Port: uint16(uaddr.Port),
	})
	if err != nil {
		return 0, err
	}
	need := len(hdr) + len(p)
	var pkt []byte
	if need <= udpPoolBufSize {
		bp := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bp)
		pkt = (*bp)[:need]
	} else {
		pkt = make([]byte, need)
	}
	copy(pkt, hdr)
	copy(pkt[len(hdr):], p)
	if _, err := c.udp.Write(pkt); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socks5PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	need := len(p) + 262
	var buf []byte
	if need <= udpPoolBufSize {
		bp := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bp)
		buf = (*bp)[:need]
	} else {
		buf = make([]byte, need)
	}
	for {
		n, err := c.udp.Read(buf)
		if err != nil {
			return 0, nil, err
		}
		if n < 10 || buf[2] != 0x00 {
			continue // 忽略分片或畸形包
		}
		var (
			off int
			ip  netip.Addr
		)
		switch buf[3] {
		case 0x01:
			if n < 10 {
				continue
			}
			ip = netip.AddrFrom4([4]byte(buf[4:8]))
			off = 8
		case 0x04:
			if n < 22 {
				continue
			}
			ip = netip.AddrFrom16([16]byte(buf[4:20]))
			off = 20
		case 0x03:
			dlen := int(buf[4])
			if n < 7+dlen {
				continue
			}
			host := string(buf[5 : 5+dlen])
			if a, err := netip.ParseAddr(host); err == nil {
				ip = a.Unmap()
			} else {
				ip = netip.AddrFrom4([4]byte{0, 0, 0, 0})
			}
			off = 5 + dlen
		default:
			continue
		}
		port := binary.BigEndian.Uint16(buf[off : off+2])
		payload := buf[off+2 : n]
		copied := copy(p, payload)
		return copied, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port)), nil
	}
}

func (c *socks5PacketConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.udp.Close()
		_ = c.ctrl.Close()
	})
	return nil
}

func (c *socks5PacketConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *socks5PacketConn) SetDeadline(t time.Time) error      { return c.udp.SetDeadline(t) }
func (c *socks5PacketConn) SetReadDeadline(t time.Time) error  { return c.udp.SetReadDeadline(t) }
func (c *socks5PacketConn) SetWriteDeadline(t time.Time) error { return c.udp.SetWriteDeadline(t) }
