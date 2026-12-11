package xout

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// ---------- net.Conn 适配 ----------

type linkConn struct {
	link       *transport.Link
	cancel     context.CancelFunc
	remoteAddr net.Addr

	readMu        sync.Mutex
	readBuf       buf.MultiBuffer
	readDeadline  atomic.Int64
	writeDeadline atomic.Int64

	writeMu   sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
}

type strAddr struct{ s string }

func (a strAddr) Network() string { return "tcp" }
func (a strAddr) String() string  { return a.s }

func newLinkConn(link *transport.Link, cancel context.CancelFunc, remote string) *linkConn {
	return &linkConn{
		link:       link,
		cancel:     cancel,
		remoteAddr: strAddr{s: remote},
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
		var (
			mb  buf.MultiBuffer
			err error
		)
		if dl := c.readDeadline.Load(); dl > 0 {
			if tr, ok := c.link.Reader.(buf.TimeoutReader); ok {
				for {
					curDL := c.readDeadline.Load()
					if curDL == 0 {
						mb, err = c.link.Reader.ReadMultiBuffer()
						break
					}
					d := time.Until(time.Unix(0, curDL))
					if d <= 0 {
						return 0, timeoutErr{}
					}
					step := d
					if step > 50*time.Millisecond {
						step = 50 * time.Millisecond
					}
					mb, err = tr.ReadMultiBufferTimeout(step)
					if err == buf.ErrReadTimeout {
						if c.closed.Load() {
							return 0, net.ErrClosed
						}
						if curDL2 := c.readDeadline.Load(); curDL2 > 0 && time.Now().UnixNano() >= curDL2 {
							return 0, timeoutErr{}
						}
						continue
					}
					break
				}
			} else {
				mb, err = c.link.Reader.ReadMultiBuffer()
			}
		} else {
			mb, err = c.link.Reader.ReadMultiBuffer()
		}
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

func (c *linkConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	written := 0
	for len(p) > 0 {
		if dl := c.writeDeadline.Load(); dl > 0 && time.Now().UnixNano() >= dl {
			return written, timeoutErr{}
		}
		chunk := p
		if len(chunk) > buf.Size {
			chunk = p[:buf.Size]
		}
		b := buf.New()
		n, _ := b.Write(chunk)
		mb := buf.MultiBuffer{b}
		if err := c.link.Writer.WriteMultiBuffer(mb); err != nil {
			buf.ReleaseMulti(mb)
			if c.closed.Load() {
				return written, net.ErrClosed
			}
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *linkConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return common.Close(c.link.Writer)
}

func (c *linkConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		_ = common.Close(c.link.Writer)
		_ = common.Interrupt(c.link.Reader)
		if c.cancel != nil {
			c.cancel()
		}
		c.readMu.Lock()
		buf.ReleaseMulti(c.readBuf)
		c.readBuf = nil
		c.readMu.Unlock()
	})
	return nil
}

func (c *linkConn) LocalAddr() net.Addr  { return strAddr{s: "0.0.0.0:0"} }
func (c *linkConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *linkConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *linkConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDeadline.Store(0)
	} else {
		c.readDeadline.Store(t.UnixNano())
	}
	return nil
}
func (c *linkConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadline.Store(0)
	} else {
		c.writeDeadline.Store(t.UnixNano())
	}
	return nil
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// ---------- net.PacketConn 适配（含 VLESS XUDP 支持） ----------

type xoutPacketConn struct {
	ob         *Outbound
	ctx        context.Context
	cancel     context.CancelFunc
	stopParent func() bool

	startMu   sync.Mutex
	started   bool
	readyCh   chan struct{}
	firstAddr *net.UDPAddr
	link      *transport.Link

	readMu       sync.Mutex
	pending      buf.MultiBuffer
	readDeadline atomic.Int64

	closed    atomic.Bool
	closeOnce sync.Once
}

func (pc *xoutPacketConn) ensureStarted(uaddr *net.UDPAddr) error {
	pc.startMu.Lock()
	defer pc.startMu.Unlock()
	if pc.closed.Load() {
		return net.ErrClosed
	}
	if pc.started {
		return nil
	}

	pc.ob.mu.Lock()
	if pc.ob.closed {
		pc.ob.mu.Unlock()
		return net.ErrClosed
	}
	pc.ob.wg.Add(1)
	pc.ob.mu.Unlock()

	pc.firstAddr = uaddr
	upR, upW := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))
	dnR, dnW := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))
	obLink := &transport.Link{Reader: upR, Writer: dnW}
	pc.link = &transport.Link{Reader: dnR, Writer: upW}

	xdst := xraynet.UDPDestination(xraynet.IPAddress(uaddr.IP), xraynet.Port(uaddr.Port))
	dctx := session.ContextWithOutbounds(pc.ctx, []*session.Outbound{{Target: xdst}})
	if pc.ob.isVLESS {
		// 启用 VLESS XUDP：注入唯一 session.Inbound.Source 使 Xray vless/outbound 走 XUDP 多目标会话。
		var gid [2]byte
		_, _ = rand.Read(gid[:])
		srcPort := 10000 + int(gid[0])<<7 + int(gid[1])%128
		dctx = session.ContextWithInbound(dctx, &session.Inbound{
			Source: xraynet.UDPDestination(xraynet.LocalHostIP, xraynet.Port(srcPort)),
		})
	}

	pc.started = true
	go func() {
		defer pc.ob.wg.Done()
		pc.ob.handler.Dispatch(dctx, obLink)
		_ = common.Close(dnW)
		_ = common.Interrupt(upR)
	}()
	close(pc.readyCh)
	return nil
}

func (pc *xoutPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if pc.closed.Load() {
		return 0, net.ErrClosed
	}
	uaddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("xout: WriteTo requires *net.UDPAddr")
	}
	if err := pc.ensureStarted(uaddr); err != nil {
		return 0, err
	}

	var b *buf.Buffer
	if len(p) <= buf.Size {
		b = buf.New()
		_, _ = b.Write(p)
	} else {
		cp := make([]byte, len(p))
		copy(cp, p)
		b = buf.FromBytes(cp)
	}
	dst := xraynet.UDPDestination(xraynet.IPAddress(uaddr.IP), xraynet.Port(uaddr.Port))
	b.UDP = &dst
	if err := pc.link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		b.Release()
		if pc.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, err
	}
	return len(p), nil
}

func (pc *xoutPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-pc.readyCh:
	case <-pc.ctx.Done():
		return 0, nil, net.ErrClosed
	}

	pc.readMu.Lock()
	defer pc.readMu.Unlock()

	for len(pc.pending) == 0 {
		if pc.closed.Load() {
			return 0, nil, net.ErrClosed
		}
		var (
			mb  buf.MultiBuffer
			err error
		)
		if dl := pc.readDeadline.Load(); dl > 0 {
			if tr, ok := pc.link.Reader.(buf.TimeoutReader); ok {
				d := time.Until(time.Unix(0, dl))
				if d <= 0 {
					return 0, nil, timeoutErr{}
				}
				mb, err = tr.ReadMultiBufferTimeout(d)
				if err == buf.ErrReadTimeout {
					return 0, nil, timeoutErr{}
				}
			} else {
				mb, err = pc.link.Reader.ReadMultiBuffer()
			}
		} else {
			mb, err = pc.link.Reader.ReadMultiBuffer()
		}
		if len(mb) > 0 {
			pc.pending = mb
			break
		}
		if err != nil {
			if pc.closed.Load() {
				return 0, nil, net.ErrClosed
			}
			if errors.Is(err, io.EOF) {
				return 0, nil, io.EOF
			}
			return 0, nil, err
		}
	}

	b := pc.pending[0]
	pc.pending = pc.pending[1:]
	defer b.Release()

	n := copy(p, b.Bytes())
	from := pc.firstAddr
	if b.UDP != nil && b.UDP.Address != nil && b.UDP.Address.Family().IsIP() {
		if ip, ok := netip.AddrFromSlice(b.UDP.Address.IP()); ok {
			from = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(b.UDP.Port)))
		}
	}
	return n, from, nil
}

func (pc *xoutPacketConn) Close() error {
	pc.closeOnce.Do(func() {
		pc.startMu.Lock()
		pc.closed.Store(true)
		started := pc.started
		link := pc.link
		pc.startMu.Unlock()

		if pc.stopParent != nil {
			pc.stopParent()
		}
		pc.cancel()
		if started && link != nil {
			_ = common.Close(link.Writer)
			_ = common.Interrupt(link.Reader)
		}
		pc.readMu.Lock()
		buf.ReleaseMulti(pc.pending)
		pc.pending = nil
		pc.readMu.Unlock()
	})
	return nil
}

func (pc *xoutPacketConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero, Port: 0} }
func (pc *xoutPacketConn) SetDeadline(t time.Time) error {
	return pc.SetReadDeadline(t)
}
func (pc *xoutPacketConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		pc.readDeadline.Store(0)
	} else {
		pc.readDeadline.Store(t.UnixNano())
	}
	return nil
}
func (pc *xoutPacketConn) SetWriteDeadline(t time.Time) error { return nil }
