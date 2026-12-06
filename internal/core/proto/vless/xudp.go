package vless

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

const (
	XUDPStatusNew       byte = 0x01
	XUDPStatusKeep      byte = 0x02
	XUDPStatusEnd       byte = 0x03
	XUDPStatusKeepAlive byte = 0x04

	XUDPOptData  byte = 0x01
	XUDPOptError byte = 0x02

	XUDPNetworkTCP byte = 0x01
	XUDPNetworkUDP byte = 0x02

	maxXUDPMetadataLen = 512
)

type XUDPFrame struct {
	SessionID uint16
	Status    byte
	Option    byte
	Network   byte
	HasDest   bool
	Dest      core.Destination
	GlobalID  [8]byte
	HasGlobal bool
	Payload   []byte
}

// ParseXUDPFrame 从 r 解析一条 Mux.Cool / XUDP 帧。
func ParseXUDPFrame(r io.Reader) (XUDPFrame, error) {
	var f XUDPFrame

	var metaLenBuf [2]byte
	if _, err := io.ReadFull(r, metaLenBuf[:]); err != nil {
		return f, fmt.Errorf("xudp: read metadata len: %w", err)
	}
	metaLen := int(binary.BigEndian.Uint16(metaLenBuf[:]))
	if metaLen < 4 || metaLen > maxXUDPMetadataLen {
		return f, fmt.Errorf("xudp: invalid metadata len %d", metaLen)
	}

	meta := make([]byte, metaLen)
	if _, err := io.ReadFull(r, meta); err != nil {
		return f, fmt.Errorf("xudp: read metadata: %w", err)
	}

	f.SessionID = binary.BigEndian.Uint16(meta[0:2])
	f.Status = meta[2]
	f.Option = meta[3]

	rest := meta[4:]
	switch f.Status {
	case XUDPStatusNew:
		dst, netType, n, err := parseXUDPTarget(rest)
		if err != nil {
			return f, err
		}
		f.Network = netType
		f.Dest = dst
		f.HasDest = true
		rem := rest[n:]
		if len(rem) >= 8 {
			copy(f.GlobalID[:], rem[:8])
			f.HasGlobal = true
		}

	case XUDPStatusKeep:
		if len(rest) > 0 {
			dst, netType, _, err := parseXUDPTarget(rest)
			if err != nil {
				return f, err
			}
			f.Network = netType
			f.Dest = dst
			f.HasDest = true
		}

	case XUDPStatusEnd, XUDPStatusKeepAlive:
		// 无需解析附加元数据

	default:
		return f, fmt.Errorf("xudp: unsupported status %d", f.Status)
	}

	if f.Option&XUDPOptData != 0 {
		var dataLenBuf [2]byte
		if _, err := io.ReadFull(r, dataLenBuf[:]); err != nil {
			return f, fmt.Errorf("xudp: read data len: %w", err)
		}
		dataLen := int(binary.BigEndian.Uint16(dataLenBuf[:]))
		if dataLen > 0 {
			f.Payload = make([]byte, dataLen)
			if _, err := io.ReadFull(r, f.Payload); err != nil {
				return f, fmt.Errorf("xudp: read data: %w", err)
			}
		}
	}

	return f, nil
}

func parseXUDPTarget(b []byte) (core.Destination, byte, int, error) {
	// network(1) + port(2) + atyp(1) = 4 字节最小长度
	if len(b) < 4 {
		return core.Destination{}, 0, 0, errors.New("xudp: target metadata too short")
	}
	netType := b[0]
	if netType != XUDPNetworkTCP && netType != XUDPNetworkUDP {
		return core.Destination{}, 0, 0, fmt.Errorf("xudp: invalid network type %d", netType)
	}
	port := binary.BigEndian.Uint16(b[1:3])
	atyp := b[3]
	off := 4

	var dst core.Destination
	dst.Port = port
	switch atyp {
	case AddrTypeIPv4:
		if len(b) < off+4 {
			return core.Destination{}, 0, 0, errors.New("xudp: short ipv4")
		}
		dst.Addr = netip.AddrFrom4([4]byte(b[off : off+4]))
		off += 4
	case AddrTypeDomain:
		if len(b) < off+1 {
			return core.Destination{}, 0, 0, errors.New("xudp: short domain len")
		}
		dlen := int(b[off])
		off++
		if dlen == 0 || len(b) < off+dlen {
			return core.Destination{}, 0, 0, errors.New("xudp: short domain")
		}
		dst.Host = string(b[off : off+dlen])
		off += dlen
	case AddrTypeIPv6:
		if len(b) < off+16 {
			return core.Destination{}, 0, 0, errors.New("xudp: short ipv6")
		}
		dst.Addr = netip.AddrFrom16([16]byte(b[off : off+16]))
		off += 16
	default:
		return core.Destination{}, 0, 0, fmt.Errorf("xudp: invalid atyp %d", atyp)
	}
	return dst, netType, off, nil
}

// EncodeXUDPFrame 把一条 XUDP 帧编码为字节切片。
func EncodeXUDPFrame(f XUDPFrame) ([]byte, error) {
	if len(f.Payload) > 65535 {
		return nil, errors.New("xudp: payload too large")
	}
	var meta []byte
	meta = make([]byte, 4, 32)
	binary.BigEndian.PutUint16(meta[0:2], f.SessionID)
	meta[2] = f.Status
	opt := f.Option
	if len(f.Payload) > 0 {
		opt |= XUDPOptData
	}
	meta[3] = opt

	if f.HasDest {
		netType := f.Network
		if netType == 0 {
			netType = XUDPNetworkUDP
		}
		meta = append(meta, netType)
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], f.Dest.Port)
		meta = append(meta, p[:]...)
		if f.Dest.IsDomain() {
			if len(f.Dest.Host) > 255 {
				return nil, errors.New("xudp: domain too long")
			}
			meta = append(meta, AddrTypeDomain, byte(len(f.Dest.Host)))
			meta = append(meta, f.Dest.Host...)
		} else {
			a := f.Dest.Addr.Unmap()
			if a.Is6() {
				a16 := a.As16()
				meta = append(meta, AddrTypeIPv6)
				meta = append(meta, a16[:]...)
			} else {
				a4 := a.As4()
				meta = append(meta, AddrTypeIPv4)
				meta = append(meta, a4[:]...)
			}
		}
		if f.HasGlobal && f.Status == XUDPStatusNew {
			meta = append(meta, f.GlobalID[:]...)
		}
	}

	outCap := 2 + len(meta)
	if opt&XUDPOptData != 0 {
		outCap += 2 + len(f.Payload)
	}
	out := make([]byte, 0, outCap)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(meta)))
	out = append(out, lb[:]...)
	out = append(out, meta...)
	if opt&XUDPOptData != 0 {
		binary.BigEndian.PutUint16(lb[:], uint16(len(f.Payload)))
		out = append(out, lb[:]...)
		out = append(out, f.Payload...)
	}
	return out, nil
}

// ---------- XUDP 多路复用服务端 ----------

// MaxXUDPSessionsPerConn 是单条 VLESS XUDP 连接允许的最大并发 UDP 子会话数，
// 防止客户端通过不断开启新 SessionID 耗尽 Agent 文件描述符和 goroutine。
const MaxXUDPSessionsPerConn = 256

type xudpInboundPacket struct {
	data []byte
	dst  core.Destination
}

type xudpMux struct {
	inb    *Inbound
	conn   net.Conn
	userID int64
	srcAP  netip.AddrPort

	writeMu     sync.Mutex
	wroteHeader bool

	mu       sync.Mutex
	sessions map[uint16]*xudpSession
	closed   bool
}

func (i *Inbound) serveXUDP(ctx context.Context, conn net.Conn, userID int64, srcAP netip.AddrPort) {
	defer conn.Close()

	muxCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	mux := &xudpMux{
		inb:      i,
		conn:     conn,
		userID:   userID,
		srcAP:    srcAP,
		sessions: make(map[uint16]*xudpSession),
	}

	var wg sync.WaitGroup
	defer func() {
		cancel()
		mux.closeAll()
		wg.Wait()
	}()

	for {
		frame, err := ParseXUDPFrame(conn)
		if err != nil {
			if muxCtx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				i.env.Logger.Debug("vless xudp read frame ended",
					"inbound", i.tag,
					"user_id", userID,
					"err", err,
				)
			}
			return
		}

		switch frame.Status {
		case XUDPStatusNew:
			if frame.Network != XUDPNetworkUDP {
				i.env.Logger.Debug("vless mux tcp sub-connection not supported, closing sub-session",
					"inbound", i.tag,
					"user_id", userID,
					"session_id", frame.SessionID,
				)
				_ = mux.writeFrame(XUDPFrame{
					SessionID: frame.SessionID,
					Status:    XUDPStatusEnd,
					Option:    XUDPOptError,
				})
				continue
			}

			sess := newXUDPSession(mux, frame.SessionID, frame.Dest)
			old, ok := mux.tryPutSession(frame.SessionID, sess)
			if !ok {
				i.env.Logger.Debug("vless xudp session limit reached, rejecting new sub-session",
					"inbound", i.tag,
					"user_id", userID,
					"session_id", frame.SessionID,
					"limit", MaxXUDPSessionsPerConn,
				)
				_ = mux.writeFrame(XUDPFrame{
					SessionID: frame.SessionID,
					Status:    XUDPStatusEnd,
					Option:    XUDPOptError,
				})
				continue
			}
			if old != nil {
				_ = old.Close()
			}
			if len(frame.Payload) > 0 {
				sess.enqueue(frame.Payload, frame.Dest)
			}

			wg.Add(1)
			go func(s *xudpSession, initDst core.Destination) {
				defer wg.Done()
				meta := core.Metadata{
					Inbound:     i.tag,
					Protocol:    wire.ProtoVLESSReality,
					UserID:      userID,
					Network:     "udp",
					Source:      srcAP,
					Destination: initDst,
				}
				i.env.Handler.HandlePacket(muxCtx, meta, s)
				mux.removeSession(s.id, s)
				_ = mux.writeFrame(XUDPFrame{
					SessionID: s.id,
					Status:    XUDPStatusEnd,
				})
			}(sess, frame.Dest)

		case XUDPStatusKeep:
			sess := mux.getSession(frame.SessionID)
			if sess == nil {
				continue
			}
			if len(frame.Payload) > 0 {
				dst := sess.defaultDst
				if frame.HasDest {
					dst = frame.Dest
				}
				sess.enqueue(frame.Payload, dst)
			}

		case XUDPStatusEnd:
			if sess := mux.popSession(frame.SessionID); sess != nil {
				_ = sess.Close()
			}

		case XUDPStatusKeepAlive:
			// 保活帧，忽略
		}
	}
}

func (m *xudpMux) writeFrame(f XUDPFrame) error {
	raw, err := EncodeXUDPFrame(f)
	if err != nil {
		return err
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()

	if !m.wroteHeader {
		m.wroteHeader = true
		buf := make([]byte, 2+len(raw))
		buf[0] = Version
		buf[1] = 0x00
		copy(buf[2:], raw)
		_, err = m.conn.Write(buf)
		return err
	}
	_, err = m.conn.Write(raw)
	return err
}

func (m *xudpMux) tryPutSession(id uint16, s *xudpSession) (*xudpSession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		_ = s.Close()
		return nil, false
	}
	old, exists := m.sessions[id]
	if !exists && len(m.sessions) >= MaxXUDPSessionsPerConn {
		_ = s.Close()
		return nil, false
	}
	m.sessions[id] = s
	return old, true
}

func (m *xudpMux) getSession(id uint16) *xudpSession {
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	return s
}

func (m *xudpMux) popSession(id uint16) *xudpSession {
	m.mu.Lock()
	s := m.sessions[id]
	delete(m.sessions, id)
	m.mu.Unlock()
	return s
}

func (m *xudpMux) removeSession(id uint16, target *xudpSession) {
	m.mu.Lock()
	if m.sessions[id] == target {
		delete(m.sessions, id)
	}
	m.mu.Unlock()
}

func (m *xudpMux) closeAll() {
	m.mu.Lock()
	m.closed = true
	list := make([]*xudpSession, 0, len(m.sessions))
	for id, s := range m.sessions {
		list = append(list, s)
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	for _, s := range list {
		_ = s.Close()
	}
}

type xudpSession struct {
	mux        *xudpMux
	id         uint16
	defaultDst core.Destination
	inCh       chan xudpInboundPacket
	closeCh    chan struct{}
	closeOnce  sync.Once
}

func newXUDPSession(mux *xudpMux, id uint16, defaultDst core.Destination) *xudpSession {
	return &xudpSession{
		mux:        mux,
		id:         id,
		defaultDst: defaultDst,
		inCh:       make(chan xudpInboundPacket, 64),
		closeCh:    make(chan struct{}),
	}
}

func (s *xudpSession) enqueue(data []byte, dst core.Destination) {
	select {
	case <-s.closeCh:
		return
	case s.inCh <- xudpInboundPacket{data: data, dst: dst}:
	default:
		// 队列满时丢弃单个 UDP 包，不阻塞主连接读循环
	}
}

func (s *xudpSession) ReadPacket(b []byte) (int, core.Destination, error) {
	select {
	case pkt := <-s.inCh:
		n := copy(b, pkt.data)
		return n, pkt.dst, nil
	case <-s.closeCh:
		return 0, core.Destination{}, net.ErrClosed
	}
}

func (s *xudpSession) WritePacket(b []byte, src core.Destination) (int, error) {
	select {
	case <-s.closeCh:
		return 0, net.ErrClosed
	default:
	}
	err := s.mux.writeFrame(XUDPFrame{
		SessionID: s.id,
		Status:    XUDPStatusKeep,
		Option:    XUDPOptData,
		Network:   XUDPNetworkUDP,
		HasDest:   true,
		Dest:      src,
		Payload:   b,
	})
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (s *xudpSession) Close() error {
	s.closeOnce.Do(func() {
		close(s.closeCh)
	})
	return nil
}
