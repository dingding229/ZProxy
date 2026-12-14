package direct

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"zproxy/internal/core/outbound/bindlog"
)

type udpPacket struct {
	data []byte
	addr net.Addr
	err  error
}

// dualPacketConn 将 IPv4 与 IPv6 两个独立 UDP socket 封装为单个 net.PacketConn，
// 以便在双栈场景下按目标地址族分别绑定不同的本机出口源地址（EGRESSIP）。
type dualPacketConn struct {
	pc4 net.PacketConn
	pc6 net.PacketConn

	recvCh chan udpPacket
	done   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup

	dlMu     sync.Mutex
	readDL   time.Time
	writeDL  time.Time
	dlNotify chan struct{}
}

func newDualPacketConn(ctx context.Context, sendV4, sendV6 netip.Addr, disableV6, ipv6Only bool) (net.PacketConn, error) {
	var lc net.ListenConfig
	var pc4, pc6 net.PacketConn
	var err error

	if !ipv6Only {
		bind4 := "0.0.0.0:0"
		if sendV4.IsValid() {
			bind4 = net.JoinHostPort(sendV4.String(), "0")
		}
		pc4, err = lc.ListenPacket(ctx, "udp4", bind4)
		if err != nil {
			if sendV4.IsValid() {
				bindlog.WarnIfLocalBindError("direct: bind udp4 local source failed", sendV4.String(), err)
				return nil, fmt.Errorf("direct: listen udp4 on %s: %w", sendV4.String(), err)
			}
			// 若未显式指定 V4 源地址，仅当无 V6 可用时报错
			if disableV6 {
				return nil, fmt.Errorf("direct: listen udp4: %w", err)
			}
		}
	}

	if !disableV6 {
		bind6 := "[::]:0"
		if sendV6.IsValid() {
			bind6 = net.JoinHostPort(sendV6.String(), "0")
		}
		pc6, err = lc.ListenPacket(ctx, "udp6", bind6)
		if err != nil {
			if sendV6.IsValid() {
				if pc4 != nil {
					_ = pc4.Close()
				}
				bindlog.WarnIfLocalBindError("direct: bind udp6 local source failed", sendV6.String(), err)
				return nil, fmt.Errorf("direct: listen udp6 on %s: %w", sendV6.String(), err)
			}
			// 未显式指定 V6 源地址时，宿主机可能无 IPv6 协议栈，只要 pc4 成功即可继续
			if pc4 == nil {
				return nil, fmt.Errorf("direct: listen udp6: %w", err)
			}
		}
	}

	if pc4 == nil && pc6 == nil {
		return nil, errors.New("direct: listen packet: neither udp4 nor udp6 available")
	}
	if pc4 != nil && pc6 == nil {
		return pc4, nil
	}
	if pc6 != nil && pc4 == nil {
		return pc6, nil
	}

	d := &dualPacketConn{
		pc4:      pc4,
		pc6:      pc6,
		recvCh:   make(chan udpPacket, 32),
		done:     make(chan struct{}),
		dlNotify: make(chan struct{}, 1),
	}
	d.startReader(pc4)
	d.startReader(pc6)
	return d, nil
}

func (d *dualPacketConn) startReader(pc net.PacketConn) {
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				select {
				case <-d.done:
					return
				default:
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				select {
				case d.recvCh <- udpPacket{err: err}:
				case <-d.done:
				}
				return
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			select {
			case d.recvCh <- udpPacket{data: cp, addr: addr}:
			case <-d.done:
				return
			}
		}
	}()
}

func (d *dualPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		d.dlMu.Lock()
		dl := d.readDL
		d.dlMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, nil, osTimeoutErr{}
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case pkt := <-d.recvCh:
			if timer != nil {
				timer.Stop()
			}
			if pkt.err != nil {
				return 0, nil, pkt.err
			}
			n := copy(p, pkt.data)
			return n, pkt.addr, nil
		case <-timerCh:
			return 0, nil, osTimeoutErr{}
		case <-d.dlNotify:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-d.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		}
	}
}

func (d *dualPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("direct: dual udp unsupported addr %T", addr)
	}
	if ip := ua.IP; ip != nil && ip.To4() != nil {
		return d.pc4.WriteTo(p, addr)
	}
	return d.pc6.WriteTo(p, addr)
}

func (d *dualPacketConn) Close() error {
	var err4, err6 error
	d.once.Do(func() {
		close(d.done)
		err4 = d.pc4.Close()
		err6 = d.pc6.Close()
		d.wg.Wait()
	})
	if err4 != nil {
		return err4
	}
	return err6
}

func (d *dualPacketConn) LocalAddr() net.Addr {
	return d.pc4.LocalAddr()
}

func (d *dualPacketConn) SetDeadline(t time.Time) error {
	_ = d.SetReadDeadline(t)
	return d.SetWriteDeadline(t)
}

func (d *dualPacketConn) SetReadDeadline(t time.Time) error {
	d.dlMu.Lock()
	d.readDL = t
	d.dlMu.Unlock()
	select {
	case d.dlNotify <- struct{}{}:
	default:
	}
	return nil
}

func (d *dualPacketConn) SetWriteDeadline(t time.Time) error {
	d.dlMu.Lock()
	d.writeDL = t
	d.dlMu.Unlock()
	err4 := d.pc4.SetWriteDeadline(t)
	err6 := d.pc6.SetWriteDeadline(t)
	if err4 != nil {
		return err4
	}
	return err6
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }
