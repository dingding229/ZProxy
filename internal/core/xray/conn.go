package xray

import (
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"

	"zproxy/internal/core"
)

// linkConn adapts an Xray transport.Link (TCP stream) into a standard net.Conn.
// When underlying is non-nil (DispatchLink path), Close also closes the underlying
// inbound net.Conn so blocked Readers (e.g. VisionReader) unblock immediately.
type linkConn struct {
	link       *transport.Link
	underlying net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr

	readMu           sync.Mutex
	readBuf          buf.MultiBuffer
	readDeadline     atomic.Int64 // unix nanos; 0 means no deadline
	readTimedOut     atomic.Bool
	idleTimerMu      sync.Mutex
	idleTimer        *time.Timer
	idleTimerArmedDL int64

	writeMu   sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
}

func newLinkConn(link *transport.Link, underlying net.Conn, localAddr, remoteAddr net.Addr) *linkConn {
	if localAddr == nil {
		localAddr = &net.TCPAddr{}
	}
	if remoteAddr == nil {
		remoteAddr = &net.TCPAddr{}
	}
	return &linkConn{
		link:       link,
		underlying: underlying,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}
}

func (c *linkConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for c.readBuf.IsEmpty() {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		mb, err := c.readMultiBuffer()
		if !mb.IsEmpty() {
			c.readBuf = mb
			break
		}
		if err != nil {
			if c.closed.Load() {
				return 0, net.ErrClosed
			}
			return 0, err
		}
	}

	var n int
	c.readBuf, n = buf.SplitBytes(c.readBuf, p)
	return n, nil
}

func (c *linkConn) readMultiBuffer() (buf.MultiBuffer, error) {
	if dl := c.readDeadline.Load(); dl > 0 && c.underlying == nil {
		d := time.Until(time.Unix(0, dl))
		if d <= 0 {
			return nil, errTimeout{}
		}
		// 短超时（如首包嗅探 150ms）使用 ReadMultiBufferTimeout，超时不中断底层 pipe，便于调用方清除超时后继续读。
		// 进入短超时分支前先停止可能残留的长空闲定时器，避免同一截止时间双路径竞争误 Interrupt pipe。
		// 长空闲超时（>2s，如 TCP 中继 5 分钟空闲截止）由连接级复用定时器守护，避免每次 4KB Read 都分配新 time.NewTimer。
		if d <= 2*time.Second {
			c.stopIdleTimer()
			if tr, ok := c.link.Reader.(buf.TimeoutReader); ok {
				mb, err := tr.ReadMultiBufferTimeout(d)
				if err == buf.ErrReadTimeout {
					return mb, errTimeout{}
				}
				return mb, err
			}
		}
		mb, err := c.link.Reader.ReadMultiBuffer()
		if err != nil && c.readTimedOut.Load() {
			return nil, errTimeout{}
		}
		return mb, err
	}
	return c.link.Reader.ReadMultiBuffer()
}

func (c *linkConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed.Load() {
		return 0, net.ErrClosed
	}

	nChunks := (len(p) + buf.Size - 1) / buf.Size
	mb := make(buf.MultiBuffer, 0, nChunks)
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > buf.Size {
			chunk = p[:buf.Size]
		}
		b := buf.New()
		n, _ := b.Write(chunk)
		mb = append(mb, b)
		written += n
		p = p[n:]
	}
	if err := c.link.Writer.WriteMultiBuffer(mb); err != nil {
		buf.ReleaseMulti(mb)
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, err
	}
	return written, nil
}

// CloseWrite half-closes the downlink writer so the client receives clean EOF.
func (c *linkConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return nil
	}
	return common.Close(c.link.Writer)
}

func (c *linkConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.stopIdleTimer()
		common.Interrupt(c.link.Reader)
		common.Interrupt(c.link.Writer)
		if c.underlying != nil {
			_ = c.underlying.Close()
		}
		// CORE-10：归还残留 MultiBuffer 到 Xray 缓冲池，避免异常断开时滞留到 GC。
		c.readMu.Lock()
		buf.ReleaseMulti(c.readBuf)
		c.readBuf = nil
		c.readMu.Unlock()
	})
	return nil
}

func (c *linkConn) stopIdleTimer() {
	c.idleTimerMu.Lock()
	if c.idleTimer != nil {
		c.idleTimer.Stop()
		c.idleTimerArmedDL = 0
	}
	c.idleTimerMu.Unlock()
}

func (c *linkConn) armIdleTimer(dl int64, d time.Duration) {
	c.idleTimerMu.Lock()
	defer c.idleTimerMu.Unlock()
	if c.closed.Load() {
		return
	}
	// 截止时间变化不足 1s 时跳过 Reset，避免高频小包读路径反复操作全局 timer 堆
	if c.idleTimer != nil && c.idleTimerArmedDL > 0 {
		diff := dl - c.idleTimerArmedDL
		if diff < 0 {
			diff = -diff
		}
		if diff < int64(time.Second) {
			return
		}
	}
	c.idleTimerArmedDL = dl
	if c.idleTimer == nil {
		c.idleTimer = time.AfterFunc(d, func() {
			curDL := c.readDeadline.Load()
			if curDL == 0 || c.closed.Load() {
				return
			}
			if rem := time.Until(time.Unix(0, curDL)); rem > 0 {
				c.idleTimerMu.Lock()
				if !c.closed.Load() && c.idleTimer != nil {
					c.idleTimerArmedDL = curDL
					c.idleTimer.Reset(rem)
				}
				c.idleTimerMu.Unlock()
				return
			}
			c.readTimedOut.Store(true)
			common.Interrupt(c.link.Reader)
		})
	} else {
		c.idleTimer.Reset(d)
	}
}

func (c *linkConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *linkConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *linkConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *linkConn) SetReadDeadline(t time.Time) error {
	c.readTimedOut.Store(false)
	if t.IsZero() {
		c.readDeadline.Store(0)
		if c.underlying == nil {
			c.stopIdleTimer()
		}
	} else {
		dl := t.UnixNano()
		c.readDeadline.Store(dl)
		if c.underlying == nil {
			if d := time.Until(t); d > 2*time.Second {
				c.armIdleTimer(dl, d)
			} else {
				c.stopIdleTimer()
			}
		}
	}
	if c.underlying != nil {
		return c.underlying.SetReadDeadline(t)
	}
	return nil
}

func (c *linkConn) SetWriteDeadline(t time.Time) error {
	if c.underlying != nil {
		return c.underlying.SetWriteDeadline(t)
	}
	return nil
}

type errTimeout struct{}

func (errTimeout) Error() string   { return "i/o timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

// linkPacketConn adapts an Xray UDP transport.Link into ZProxy's core.PacketConn.
// Each Xray buf.Buffer may carry a per-packet UDP destination (XUDP / Trojan UDP / SS UDP).
type linkPacketConn struct {
	link       *transport.Link
	underlying net.Conn
	defaultDst core.Destination

	readMu   sync.Mutex
	pending  buf.MultiBuffer
	writeMu  sync.Mutex
	// FA-C-16：缓存最近一次下行源地址对应的不可变 *xraynet.Destination，同源高 PPS 下消除每包 AsSlice/Destination 堆分配。
	lastWriteSrc  core.Destination
	lastWriteXDst *xraynet.Destination
	closed        atomic.Bool
	closeOnce     sync.Once
}

func newLinkPacketConn(link *transport.Link, underlying net.Conn, defaultDst core.Destination) *linkPacketConn {
	return &linkPacketConn{
		link:       link,
		underlying: underlying,
		defaultDst: defaultDst,
	}
}

// WaitReadable 在不持有路由器 64 KiB 缓冲的情况下等待下一批 Xray UDP 数据到来（FA-C-04）。
func (c *linkPacketConn) WaitReadable() error {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.pending) == 0 {
		if c.closed.Load() {
			return net.ErrClosed
		}
		mb, err := c.link.Reader.ReadMultiBuffer()
		if len(mb) == 0 {
			if err != nil {
				if c.closed.Load() {
					return net.ErrClosed
				}
				return err
			}
			continue
		}
		c.pending = mb
		return nil
	}
	return nil
}

func (c *linkPacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		if len(c.pending) == 0 {
			if c.closed.Load() {
				return 0, core.Destination{}, net.ErrClosed
			}
			mb, err := c.link.Reader.ReadMultiBuffer()
			if len(mb) == 0 {
				if err != nil {
					if c.closed.Load() {
						return 0, core.Destination{}, net.ErrClosed
					}
					return 0, core.Destination{}, err
				}
				continue
			}
			c.pending = mb
		}

		var pkt *buf.Buffer
		c.pending, pkt = buf.SplitFirst(c.pending)
		if pkt == nil {
			continue
		}

		dst := c.defaultDst
		if pkt.UDP != nil && pkt.UDP.IsValid() {
			if converted, ok := fromXrayDestination(*pkt.UDP); ok {
				dst = converted
			}
		}

		payload := pkt.Bytes()
		n := copy(b, payload)
		pkt.Release()
		if n < len(payload) {
			return n, dst, io.ErrShortBuffer
		}
		return n, dst, nil
	}
}

func (c *linkPacketConn) WritePacket(b []byte, src core.Destination) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.closed.Load() {
		return 0, net.ErrClosed
	}

	var pkt *buf.Buffer
	if len(b) <= buf.Size {
		pkt = buf.New()
		_, _ = pkt.Write(b)
	} else {
		cp := make([]byte, len(b))
		copy(cp, b)
		pkt = buf.FromBytes(cp)
	}

	var xdst *xraynet.Destination
	if c.lastWriteXDst != nil && c.lastWriteSrc == src {
		xdst = c.lastWriteXDst
	} else {
		d := toXrayUDPDestination(src)
		xdst = &d
		c.lastWriteSrc = src
		c.lastWriteXDst = xdst
	}
	pkt.UDP = xdst

	mb := buf.MultiBuffer{pkt}
	if err := c.link.Writer.WriteMultiBuffer(mb); err != nil {
		buf.ReleaseMulti(mb)
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, err
	}
	return len(b), nil
}

func (c *linkPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		common.Interrupt(c.link.Reader)
		common.Interrupt(c.link.Writer)
		if c.underlying != nil {
			_ = c.underlying.Close()
		}
		// CORE-10：归还残留 MultiBuffer 到 Xray 缓冲池。
		c.readMu.Lock()
		buf.ReleaseMulti(c.pending)
		c.pending = nil
		c.readMu.Unlock()
	})
	return nil
}

func fromXrayDestination(d xraynet.Destination) (core.Destination, bool) {
	if d.Address == nil {
		return core.Destination{}, false
	}
	port := uint16(d.Port)
	switch d.Address.Family() {
	case xraynet.AddressFamilyIPv4, xraynet.AddressFamilyIPv6:
		ip, ok := netip.AddrFromSlice(d.Address.IP())
		if !ok {
			return core.Destination{}, false
		}
		return core.Destination{Addr: ip.Unmap(), Port: port}, true
	case xraynet.AddressFamilyDomain:
		return core.Destination{Host: d.Address.Domain(), Port: port}, true
	default:
		return core.Destination{}, false
	}
}

func toXrayUDPDestination(d core.Destination) xraynet.Destination {
	var addr xraynet.Address
	if d.IsDomain() {
		addr = xraynet.DomainAddress(d.Host)
	} else {
		a := d.Addr.Unmap()
		if a.Is4() {
			a4 := a.As4()
			addr = xraynet.IPAddress(a4[:])
		} else {
			a16 := a.As16()
			addr = xraynet.IPAddress(a16[:])
		}
	}
	return xraynet.UDPDestination(addr, xraynet.Port(d.Port))
}

func xrayDestToTCPAddr(d xraynet.Destination) net.Addr {
	if !d.IsValid() || d.Address == nil {
		return &net.TCPAddr{}
	}
	if d.Address.Family().IsIP() {
		return &net.TCPAddr{
			IP:   d.Address.IP(),
			Port: int(d.Port),
		}
	}
	return &net.TCPAddr{Port: int(d.Port)}
}

func xrayDestToAddrPort(d xraynet.Destination) netip.AddrPort {
	if !d.IsValid() || d.Address == nil || !d.Address.Family().IsIP() {
		return netip.AddrPort{}
	}
	ip, ok := netip.AddrFromSlice(d.Address.IP())
	if !ok {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(d.Port))
}
