package anytls

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

const (
	serverProtocolVersion = 2
	maxStreamWriteChunk   = 32768
	sessionIdleTimeout    = 5 * time.Minute
	streamInitTimeout     = 15 * time.Second

	// MaxStreamRecvBuf 是单条 AnyTLS 流接收缓冲上限（512 KiB），满时对会话读循环形成反压。
	MaxStreamRecvBuf = 512 * 1024
	// MaxStreamsPerSession 是单个 AnyTLS 会话允许的最大并发流数。
	MaxStreamsPerSession = 1024
)

type anytlsSession struct {
	inbound  *Inbound
	conn     net.Conn
	userID   int64
	authHash [32]byte
	src      netip.AddrPort

	ctx    context.Context
	cancel context.CancelFunc

	writeMu sync.Mutex

	mu          sync.Mutex
	gotSettings bool
	peerVersion int
	streams     map[uint32]*anytlsStream
	closed      bool
}

func newSession(parentCtx context.Context, inb *Inbound, conn net.Conn, userID int64, authHash [32]byte, src netip.AddrPort) *anytlsSession {
	ctx, cancel := context.WithCancel(parentCtx)
	return &anytlsSession{
		inbound:  inb,
		conn:     conn,
		userID:   userID,
		authHash: authHash,
		src:      src,
		ctx:      ctx,
		cancel:   cancel,
		streams:  make(map[uint32]*anytlsStream),
	}
}

func (s *anytlsSession) run() {
	defer s.closeAll()

	// 上层上下文取消时关闭全部流与底层连接，唤醒可能阻塞在 deliver 的读循环
	go func() {
		<-s.ctx.Done()
		s.closeAll()
	}()

	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(sessionIdleTimeout))
		f, err := ReadFrame(s.conn)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				s.mu.Lock()
				idle := len(s.streams) == 0
				s.mu.Unlock()
				if !idle {
					continue
				}
			}
			return
		}

		if err := s.handleFrame(f); err != nil {
			s.inbound.log.Debug("anytls session ended with protocol error", "user_id", s.userID, "err", err)
			return
		}
	}
}

func (s *anytlsSession) handleFrame(f Frame) error {
	switch f.Command {
	case CmdWaste:
		// 协议要求：完整读出并无声丢弃
		return nil

	case CmdHeartRequest:
		return s.writeFrame(Frame{Command: CmdHeartResponse, StreamID: f.StreamID})

	case CmdHeartResponse:
		return nil

	case CmdSettings:
		kv := ParseSettings(f.Data)
		v := 1
		if rawV, ok := kv["v"]; ok {
			if parsed, err := strconv.Atoi(rawV); err == nil && parsed > 0 {
				v = parsed
			}
		}
		s.mu.Lock()
		s.gotSettings = true
		s.peerVersion = v
		s.mu.Unlock()

		if kv["padding-md5"] != s.inbound.paddingMD5 {
			if err := s.writeFrame(Frame{
				Command: CmdUpdatePaddingScheme,
				Data:    []byte(s.inbound.paddingRaw),
			}); err != nil {
				return err
			}
		}
		if v >= 2 {
			if err := s.writeFrame(Frame{
				Command: CmdServerSettings,
				Data:    []byte(fmt.Sprintf("v=%d", serverProtocolVersion)),
			}); err != nil {
				return err
			}
		}
		return nil

	case CmdSYN:
		s.mu.Lock()
		gotSettings := s.gotSettings
		peerV := s.peerVersion
		_, dup := s.streams[f.StreamID]
		streamCount := len(s.streams)
		s.mu.Unlock()

		if !gotSettings {
			_ = s.writeFrame(Frame{Command: CmdAlert, Data: []byte("cmdSettings must be sent before cmdSYN")})
			return errors.New("cmdSYN before cmdSettings")
		}
		if !s.inbound.isSessionAuthorized(s.userID, s.authHash) {
			_ = s.writeFrame(Frame{Command: CmdAlert, Data: []byte("user disabled or credentials changed")})
			return errors.New("user no longer authorized")
		}
		if dup {
			if peerV >= 2 {
				_ = s.writeFrame(Frame{Command: CmdSYNACK, StreamID: f.StreamID, Data: []byte("duplicate stream id")})
			}
			return nil
		}
		if streamCount >= MaxStreamsPerSession {
			s.inbound.log.Debug("anytls session stream limit reached",
				"user_id", s.userID,
				"stream_id", f.StreamID,
				"limit", MaxStreamsPerSession,
			)
			if peerV >= 2 {
				_ = s.writeFrame(Frame{Command: CmdSYNACK, StreamID: f.StreamID, Data: []byte("too many concurrent streams")})
			} else {
				_ = s.writeFrame(Frame{Command: CmdFIN, StreamID: f.StreamID})
			}
			return nil
		}

		st := newAnyTLSStream(s, f.StreamID)
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return io.EOF
		}
		if len(s.streams) >= MaxStreamsPerSession {
			s.mu.Unlock()
			if peerV >= 2 {
				_ = s.writeFrame(Frame{Command: CmdSYNACK, StreamID: f.StreamID, Data: []byte("too many concurrent streams")})
			} else {
				_ = s.writeFrame(Frame{Command: CmdFIN, StreamID: f.StreamID})
			}
			return nil
		}
		s.streams[f.StreamID] = st
		s.mu.Unlock()

		if peerV >= 2 {
			if err := s.writeFrame(Frame{Command: CmdSYNACK, StreamID: f.StreamID}); err != nil {
				s.removeStream(f.StreamID)
				st.closeFromRemote()
				return err
			}
		}

		go s.serveStream(st)
		return nil

	case CmdPSH:
		s.mu.Lock()
		st := s.streams[f.StreamID]
		s.mu.Unlock()
		if st == nil {
			return nil
		}
		st.deliver(f.Data)
		return nil

	case CmdFIN:
		st := s.removeStream(f.StreamID)
		if st != nil {
			// 协议要求：收到 cmdFIN 关闭本地流后不回发 cmdFIN
			st.closeFromRemote()
		}
		return nil

	default:
		s.inbound.log.Debug("anytls ignoring unknown command", "cmd", f.Command, "stream_id", f.StreamID)
		return nil
	}
}

func (s *anytlsSession) serveStream(st *anytlsStream) {
	defer func() {
		s.removeStream(st.id)
		_ = st.Close()
	}()

	_ = st.SetReadDeadline(time.Now().Add(streamInitTimeout))
	dst, err := ReadSocksAddr(st)
	if err != nil {
		return
	}
	_ = st.SetReadDeadline(time.Time{})

	if IsUoTV2Destination(dst) {
		_ = st.SetReadDeadline(time.Now().Add(streamInitTimeout))
		req, err := ReadUoTV2Request(st)
		if err != nil {
			return
		}
		_ = st.SetReadDeadline(time.Time{})

		meta := core.Metadata{
			Inbound:     s.inbound.tag,
			Protocol:    wire.ProtoAnyTLS,
			UserID:      s.userID,
			Network:     "udp",
			Source:      s.src,
			Destination: req.Destination,
		}
		pc := newUoTPacketConn(st, req)
		s.inbound.handler.HandlePacket(s.ctx, meta, pc)
		return
	}

	meta := core.Metadata{
		Inbound:     s.inbound.tag,
		Protocol:    wire.ProtoAnyTLS,
		UserID:      s.userID,
		Network:     "tcp",
		Source:      s.src,
		Destination: dst,
	}
	s.inbound.handler.HandleTCP(s.ctx, meta, st)
}

func (s *anytlsSession) writeFrame(f Frame) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return WriteFrame(s.conn, f)
}

func (s *anytlsSession) removeStream(id uint32) *anytlsStream {
	s.mu.Lock()
	st := s.streams[id]
	delete(s.streams, id)
	s.mu.Unlock()
	return st
}

func (s *anytlsSession) closeAll() {
	s.cancel()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	streams := make([]*anytlsStream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	s.streams = make(map[uint32]*anytlsStream)
	s.mu.Unlock()

	for _, st := range streams {
		// 协议要求：Session 关闭时不发送 cmdFIN
		st.closeFromRemote()
	}
	_ = s.conn.Close()
}

// ---------- anytlsStream (net.Conn) ----------

type anytlsStream struct {
	session *anytlsSession
	id      uint32

	mu           sync.Mutex
	cond         *sync.Cond
	buf          bytes.Buffer
	remoteClosed bool
	localClosed  bool
	readDeadline time.Time
	deadlineGen  uint64
	finOnce      sync.Once
	closed       atomic.Bool
}

func newAnyTLSStream(sess *anytlsSession, id uint32) *anytlsStream {
	st := &anytlsStream{
		session: sess,
		id:      id,
	}
	st.cond = sync.NewCond(&st.mu)
	return st
}

// deliver 将收到的流数据写入接收缓冲；当缓冲达到 MaxStreamRecvBuf 时阻塞等待消费者读出，
// 对会话读循环形成反压。若流已关闭（localClosed 或 remoteClosed），直接丢弃数据并立即返回。
func (st *anytlsStream) deliver(p []byte) {
	for len(p) > 0 {
		st.mu.Lock()
		for !st.localClosed && !st.remoteClosed && st.buf.Len() >= MaxStreamRecvBuf {
			st.cond.Wait()
		}
		if st.localClosed || st.remoteClosed {
			st.mu.Unlock()
			return
		}
		avail := MaxStreamRecvBuf - st.buf.Len()
		chunk := len(p)
		if chunk > avail {
			chunk = avail
		}
		_, _ = st.buf.Write(p[:chunk])
		p = p[chunk:]
		st.cond.Broadcast()
		st.mu.Unlock()
	}
}

// BufferedLen 返回当前接收缓冲中尚未被消费的字节数（供单元测试断言缓冲上限）。
func (st *anytlsStream) BufferedLen() int {
	st.mu.Lock()
	n := st.buf.Len()
	st.mu.Unlock()
	return n
}

func (st *anytlsStream) closeFromRemote() {
	st.closed.Store(true)
	st.mu.Lock()
	st.remoteClosed = true
	st.cond.Broadcast()
	st.mu.Unlock()
}

func (st *anytlsStream) Read(p []byte) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()

	for {
		if st.buf.Len() > 0 {
			n, err := st.buf.Read(p)
			if st.buf.Len() == 0 {
				st.buf.Reset()
			}
			st.cond.Broadcast()
			return n, err
		}
		if st.localClosed {
			return 0, net.ErrClosed
		}
		if st.remoteClosed {
			return 0, io.EOF
		}
		if !st.readDeadline.IsZero() && !time.Now().Before(st.readDeadline) {
			return 0, osTimeoutError{}
		}
		st.cond.Wait()
	}
}

func (st *anytlsStream) Write(p []byte) (int, error) {
	if st.closed.Load() {
		return 0, net.ErrClosed
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxStreamWriteChunk {
			n = maxStreamWriteChunk
		}
		if err := st.session.writeFrame(Frame{
			Command:  CmdPSH,
			StreamID: st.id,
			Data:     p[:n],
		}); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (st *anytlsStream) Close() error {
	st.closed.Store(true)
	st.mu.Lock()
	wasRemote := st.remoteClosed
	st.localClosed = true
	st.cond.Broadcast()
	st.mu.Unlock()

	st.session.removeStream(st.id)

	if !wasRemote {
		st.finOnce.Do(func() {
			st.session.mu.Lock()
			sessClosed := st.session.closed
			st.session.mu.Unlock()
			if !sessClosed {
				_ = st.session.writeFrame(Frame{Command: CmdFIN, StreamID: st.id})
			}
		})
	}
	return nil
}

func (st *anytlsStream) LocalAddr() net.Addr  { return st.session.conn.LocalAddr() }
func (st *anytlsStream) RemoteAddr() net.Addr { return st.session.conn.RemoteAddr() }

func (st *anytlsStream) SetDeadline(t time.Time) error {
	return st.SetReadDeadline(t)
}

func (st *anytlsStream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDeadline = t
	st.deadlineGen++
	gen := st.deadlineGen
	st.cond.Broadcast()
	st.mu.Unlock()

	if !t.IsZero() {
		if d := time.Until(t); d > 0 {
			time.AfterFunc(d, func() {
				st.mu.Lock()
				if st.deadlineGen == gen {
					st.cond.Broadcast()
				}
				st.mu.Unlock()
			})
		}
	}
	return nil
}

func (st *anytlsStream) SetWriteDeadline(t time.Time) error {
	return st.session.conn.SetWriteDeadline(t)
}

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }
