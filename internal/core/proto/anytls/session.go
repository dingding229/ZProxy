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
	frameReadTimeout      = 30 * time.Second
	streamInitTimeout     = 15 * time.Second

	// MaxStreamRecvBuf 是单条 AnyTLS 流接收缓冲上限（512 KiB），满时对会话读循环形成反压。
	MaxStreamRecvBuf = 512 * 1024
	// MaxStreamsPerSession 是单个 AnyTLS 会话允许的最大并发流数。
	MaxStreamsPerSession = 1024

	finQueueSize       = 256
	revokeAlertTimeout = 2 * time.Second
)

// MaxSessionRecvBuf 是单个 AnyTLS 会话所有流共享的接收缓冲总上限（默认 16 MiB），防止多流并发打满内存（M23）。
var MaxSessionRecvBuf int64 = 16 * 1024 * 1024

// frameWriteTimeout 是会话层每帧写入在拿到写锁后起算的统一写超时；超时视为会话已死并关闭整个会话。
var frameWriteTimeout = 60 * time.Second

// streamDeliverTimeout 是单条流接收缓冲满时，会话读循环等待消费者腾出空间的最长时间；
// 超时后仅关闭该卡死流，避免拖死同一会话内的其他正常流。
var streamDeliverTimeout = 30 * time.Second

type anytlsSession struct {
	inbound  *Inbound
	conn     net.Conn
	userID   int64
	authHash [32]byte
	src      netip.AddrPort

	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	closedFlag atomic.Bool

	writeSem           chan struct{}
	finCh              chan uint32
	writeTimeoutUsed   time.Duration
	writeDeadlineFresh int64 // unix nanos until which existing write deadline is fresh
	finDropped         atomic.Uint64

	mu          sync.Mutex
	gotSettings bool
	peerVersion int
	streams     map[uint32]*anytlsStream
	finStarted  bool
	closed      bool

	// M23：会话级接收缓冲总配额（所有流共享，避免 1024×512KiB=512MiB 单连接 OOM）
	recvBufMu    sync.Mutex
	recvBufCond  *sync.Cond
	recvBufBytes int64
}

func newSession(parentCtx context.Context, inb *Inbound, conn net.Conn, userID int64, authHash [32]byte, src netip.AddrPort) *anytlsSession {
	ctx, cancel := context.WithCancel(parentCtx)
	s := &anytlsSession{
		inbound:  inb,
		conn:     conn,
		userID:   userID,
		authHash: authHash,
		src:      src,
		ctx:      ctx,
		cancel:   cancel,
		writeSem: make(chan struct{}, 1),
		finCh:    make(chan uint32, finQueueSize),
		streams:  make(map[uint32]*anytlsStream),
	}
	s.recvBufCond = sync.NewCond(&s.recvBufMu)
	return s
}

// acquireSessionRecvBuf 为会话级接收缓冲申请至多 want 字节配额；满时等待消费者释放，
// 超时优先关闭会话内积压最重的流释放配额，避免无辜新流被慢流饿死（M23 / R-13）。
func (s *anytlsSession) acquireSessionRecvBuf(st *anytlsStream, want int) (int, bool) {
	if want <= 0 {
		return 0, true
	}
	limit := MaxSessionRecvBuf
	if limit <= 0 {
		return want, true
	}
	for attempt := 0; attempt < 2; attempt++ {
		s.recvBufMu.Lock()
		if !s.closedFlag.Load() && !st.closed.Load() && s.recvBufBytes >= limit {
			timedOut := false
			timer := time.AfterFunc(streamDeliverTimeout, func() {
				s.recvBufMu.Lock()
				timedOut = true
				s.recvBufCond.Broadcast()
				s.recvBufMu.Unlock()
			})
			for !s.closedFlag.Load() && !st.closed.Load() && s.recvBufBytes >= limit && !timedOut {
				s.recvBufCond.Wait()
			}
			timer.Stop()
			if timedOut && !s.closedFlag.Load() && !st.closed.Load() && s.recvBufBytes >= limit {
				s.recvBufMu.Unlock()
				victim := s.findMostBufferedStream()
				if victim != nil && victim != st && victim.BufferedLen() > 0 {
					_ = victim.Close()
					continue
				}
				_ = st.Close()
				return 0, false
			}
		}
		if s.closedFlag.Load() || st.closed.Load() {
			s.recvBufMu.Unlock()
			return 0, false
		}
		avail := int(limit - s.recvBufBytes)
		if avail <= 0 {
			s.recvBufMu.Unlock()
			return 0, false
		}
		grant := want
		if grant > avail {
			grant = avail
		}
		s.recvBufBytes += int64(grant)
		s.recvBufMu.Unlock()
		return grant, true
	}
	_ = st.Close()
	return 0, false
}

func (s *anytlsSession) findMostBufferedStream() *anytlsStream {
	s.mu.Lock()
	list := make([]*anytlsStream, 0, len(s.streams))
	for _, x := range s.streams {
		list = append(list, x)
	}
	s.mu.Unlock()

	var worst *anytlsStream
	maxBuf := 0
	for _, x := range list {
		if n := x.BufferedLen(); n > maxBuf {
			maxBuf = n
			worst = x
		}
	}
	return worst
}

func (s *anytlsSession) releaseSessionRecvBuf(n int64) {
	if n <= 0 {
		return
	}
	s.recvBufMu.Lock()
	s.recvBufBytes -= n
	if s.recvBufBytes < 0 {
		s.recvBufBytes = 0
	}
	s.recvBufCond.Broadcast()
	s.recvBufMu.Unlock()
}

// SessionBufferedBytes 返回会话当前已占用的总接收缓冲字节数（供测试断言 M23）。
func (s *anytlsSession) SessionBufferedBytes() int64 {
	s.recvBufMu.Lock()
	n := s.recvBufBytes
	s.recvBufMu.Unlock()
	return n
}

func (s *anytlsSession) run() {
	defer func() {
		s.closeAll()
		s.wg.Wait()
	}()

	// FA-C-12：用 context.AfterFunc 替代每会话常驻监听协程，上层上下文取消时立即关闭全部流与底层连接。
	stopClose := context.AfterFunc(s.ctx, s.closeAll)
	defer stopClose()

	for {
		f, pooled, idleTimeout, err := readFrameWithIdlePooled(s.conn, sessionIdleTimeout, frameReadTimeout)
		if err != nil {
			if idleTimeout {
				s.mu.Lock()
				idle := len(s.streams) == 0
				s.mu.Unlock()
				if !idle {
					continue
				}
			}
			return
		}

		err = s.handleFrame(f)
		pooled.Release()
		if err != nil {
			s.inbound.log.Debug("anytls session ended with protocol error",
				"inbound", s.inbound.tag,
				"user_id", s.userID,
				"remote", s.src.String(),
				"err", err,
			)
			return
		}
	}
}

// readFrameWithIdle 保持兼容签名（供单元测试直接调用），内部委托 readFrameWithIdlePooled 并拷贝出独立切片。
func readFrameWithIdle(conn net.Conn, idleTimeout, frameTimeout time.Duration) (Frame, bool, error) {
	f, pooled, idle, err := readFrameWithIdlePooled(conn, idleTimeout, frameTimeout)
	if pooled.bp != nil {
		cp := make([]byte, len(f.Data))
		copy(cp, f.Data)
		f.Data = cp
		pooled.Release()
	}
	return f, idle, err
}

// readFrameWithIdlePooled 先用 idleTimeout 一次读取帧头（最多 7 字节）；只有在 0 字节到达且触发超时时返回 idleTimeout=true，
// 一旦读到任意字节且仍有剩余帧头或负载未读完，再切换为 frameTimeout 补齐余下字节，避免半帧超时后帧错位，同时减少活跃期 Read/SetReadDeadline 次数（FA-C-03）。
// CORE-10：按负载大小从分级缓冲池（4K/16K/32K/64K）借用缓冲，空载会话零缓冲占用，热路径零堆分配。
func readFrameWithIdlePooled(conn net.Conn, idleTimeout, frameTimeout time.Duration) (Frame, pooledFrameBuf, bool, error) {
	if err := conn.SetReadDeadline(time.Now().Add(idleTimeout)); err != nil {
		return Frame{}, pooledFrameBuf{}, false, err
	}
	var hdr [frameHeaderSize]byte
	n, err := conn.Read(hdr[:])
	if n == 0 {
		if err == nil {
			return Frame{}, pooledFrameBuf{}, false, io.ErrNoProgress
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return Frame{}, pooledFrameBuf{}, true, err
		}
		return Frame{}, pooledFrameBuf{}, false, err
	}
	frameDeadlineSet := false
	if n < frameHeaderSize {
		if err != nil {
			return Frame{}, pooledFrameBuf{}, false, err
		}
		if derr := conn.SetReadDeadline(time.Now().Add(frameTimeout)); derr != nil {
			return Frame{}, pooledFrameBuf{}, false, derr
		}
		frameDeadlineSet = true
		if _, err := io.ReadFull(conn, hdr[n:]); err != nil {
			return Frame{}, pooledFrameBuf{}, false, err
		}
	}
	cmd := hdr[0]
	sid := uint32(hdr[1])<<24 | uint32(hdr[2])<<16 | uint32(hdr[3])<<8 | uint32(hdr[4])
	dlen := uint16(hdr[5])<<8 | uint16(hdr[6])
	var data []byte
	var pooled pooledFrameBuf
	if dlen > 0 {
		if !frameDeadlineSet {
			if derr := conn.SetReadDeadline(time.Now().Add(frameTimeout)); derr != nil {
				return Frame{}, pooledFrameBuf{}, false, derr
			}
		}
		data, pooled = borrowFrameBuf(int(dlen))
		if _, err := io.ReadFull(conn, data); err != nil {
			pooled.Release()
			return Frame{}, pooledFrameBuf{}, false, err
		}
	}
	return Frame{
		Command:  cmd,
		StreamID: sid,
		Data:     data,
	}, pooled, false, nil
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
		return s.handleSYN(f)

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

func (s *anytlsSession) handleSYN(f Frame) error {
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
		s.rejectStreamLimit(f.StreamID, peerV)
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
		s.rejectStreamLimit(f.StreamID, peerV)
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

	s.wg.Add(1)
	go s.serveStream(st)
	return nil
}

func (s *anytlsSession) rejectStreamLimit(streamID uint32, peerV int) {
	if peerV >= 2 {
		_ = s.writeFrame(Frame{Command: CmdSYNACK, StreamID: streamID, Data: []byte("too many concurrent streams")})
	} else {
		_ = s.writeFrame(Frame{Command: CmdFIN, StreamID: streamID})
	}
}

func (s *anytlsSession) serveStream(st *anytlsStream) {
	defer s.wg.Done()
	defer func() {
		s.removeStream(st.id)
		_ = st.Close()
	}()

	_ = st.SetReadDeadline(time.Now().Add(streamInitTimeout))
	dst, err := ReadSocksAddr(st)
	if err != nil {
		if s.inbound != nil && s.inbound.log != nil {
			s.inbound.log.Debug("anytls stream read target addr failed",
				"inbound", s.inbound.tag,
				"user_id", s.userID,
				"stream_id", st.id,
				"remote", s.src.String(),
				"err", err,
			)
		}
		return
	}
	_ = st.SetReadDeadline(time.Time{})

	if IsUoTV2Destination(dst) {
		_ = st.SetReadDeadline(time.Now().Add(streamInitTimeout))
		req, err := ReadUoTV2Request(st)
		if err != nil {
			if s.inbound != nil && s.inbound.log != nil {
				s.inbound.log.Debug("anytls stream read uot v2 request failed",
					"inbound", s.inbound.tag,
					"user_id", s.userID,
					"stream_id", st.id,
					"remote", s.src.String(),
					"err", err,
				)
			}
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

func (s *anytlsSession) acquireWriteLock(waitDeadline time.Time) error {
	if s.closedFlag.Load() {
		return net.ErrClosed
	}
	if !waitDeadline.IsZero() && !time.Now().Before(waitDeadline) {
		return osTimeoutError{}
	}
	select {
	case s.writeSem <- struct{}{}:
		if s.closedFlag.Load() {
			<-s.writeSem
			return net.ErrClosed
		}
		return nil
	default:
	}

	var timer *time.Timer
	var timerCh <-chan time.Time
	if !waitDeadline.IsZero() {
		d := time.Until(waitDeadline)
		if d <= 0 {
			return osTimeoutError{}
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		timerCh = timer.C
	}

	select {
	case s.writeSem <- struct{}{}:
		if s.closedFlag.Load() {
			<-s.writeSem
			return net.ErrClosed
		}
		return nil
	case <-timerCh:
		return osTimeoutError{}
	case <-s.ctx.Done():
		return net.ErrClosed
	}
}

func (s *anytlsSession) writeFrame(f Frame) error {
	return s.writeFrameWait(f, time.Time{})
}

func (s *anytlsSession) writeFrameWait(f Frame, waitDeadline time.Time) error {
	if err := s.acquireWriteLock(waitDeadline); err != nil {
		return err
	}
	timeout := frameWriteTimeout
	if timeout > 0 {
		// FA-C-10：在写锁保护下按时间窗口复用写截止时间（当剩余窗口不足 timeout/2 或 timeout 变更时刷新），
		// 避免高吞吐下每帧调用 2 次 SetWriteDeadline；短超时（<=1s，如测试场景）保持每次刷新保证精度。
		now := time.Now()
		nowNano := now.UnixNano()
		if timeout <= time.Second || s.writeTimeoutUsed != timeout || nowNano >= s.writeDeadlineFresh {
			if err := s.conn.SetWriteDeadline(now.Add(timeout)); err != nil {
				<-s.writeSem
				return err
			}
			s.writeTimeoutUsed = timeout
			s.writeDeadlineFresh = nowNano + int64(timeout/2)
		}
	} else if s.writeTimeoutUsed != 0 {
		_ = s.conn.SetWriteDeadline(time.Time{})
		s.writeTimeoutUsed = 0
		s.writeDeadlineFresh = 0
	}
	err := WriteFrame(s.conn, f)
	<-s.writeSem
	if err != nil {
		// FA-C-10：无论超时还是底层写断连，整条多路复用会话均已不可用，立即关闭会话唤醒其他流。
		s.closeAll()
	}
	return err
}

// revoke 撤权关闭会话：不等写锁，若写锁空闲则最多 2s 发送告警帧，之后必定 closeAll 打断任何阻塞写。
func (s *anytlsSession) revoke(reason string) {
	select {
	case s.writeSem <- struct{}{}:
		if !s.closedFlag.Load() {
			_ = s.conn.SetWriteDeadline(time.Now().Add(revokeAlertTimeout))
			s.writeTimeoutUsed = 0
			s.writeDeadlineFresh = 0
			_ = WriteFrame(s.conn, Frame{Command: CmdAlert, Data: []byte(reason)})
			_ = s.conn.SetWriteDeadline(time.Time{})
		}
		<-s.writeSem
	default:
	}
	s.closeAll()
}

func (s *anytlsSession) enqueueFIN(streamID uint32) {
	if s.closedFlag.Load() {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if !s.finStarted {
		s.finStarted = true
		s.wg.Add(1)
		go s.finLoop()
	}
	s.mu.Unlock()

	select {
	case s.finCh <- streamID:
	case <-s.ctx.Done():
	default:
		// FA-C-11：finCh 满时记速率受限的调试日志，便于定位慢客户端反压导致的 FIN 丢失。
		if n := s.finDropped.Add(1); n == 1 || n%64 == 0 {
			if s.inbound != nil && s.inbound.log != nil {
				s.inbound.log.Debug("anytls fin queue full, dropped CmdFIN",
					"inbound", s.inbound.tag,
					"user_id", s.userID,
					"stream_id", streamID,
					"remote", s.src.String(),
					"dropped_total", n,
				)
			}
		}
	}
}

func (s *anytlsSession) finLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.ctx.Done():
			return
		case sid := <-s.finCh:
			if s.closedFlag.Load() {
				return
			}
			if err := s.writeFrame(Frame{Command: CmdFIN, StreamID: sid}); err != nil {
				return
			}
		}
	}
}

func (s *anytlsSession) removeStream(id uint32) *anytlsStream {
	s.mu.Lock()
	st := s.streams[id]
	delete(s.streams, id)
	s.mu.Unlock()
	return st
}

func (s *anytlsSession) closeAll() {
	s.closedFlag.Store(true)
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
	s.recvBufMu.Lock()
	s.recvBufCond.Broadcast()
	s.recvBufMu.Unlock()
	_ = s.conn.Close()
}

// ---------- anytlsStream (net.Conn) ----------

type anytlsStream struct {
	session *anytlsSession
	id      uint32

	mu            sync.Mutex
	cond          *sync.Cond
	buf           bytes.Buffer
	remoteClosed  bool
	localClosed   bool
	readDeadline  time.Time
	writeDeadline time.Time
	deadlineGen   uint64
	readTimer     *time.Timer
	finOnce       sync.Once
	closed        atomic.Bool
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
// 对会话读循环形成反压。若超过 streamDeliverTimeout 仍无消费，则关闭该卡死流以免拖死整个会话。
func (st *anytlsStream) deliver(p []byte) {
	for len(p) > 0 {
		st.mu.Lock()
		if !st.localClosed && !st.remoteClosed && st.buf.Len() >= MaxStreamRecvBuf {
			timedOut := false
			timer := time.AfterFunc(streamDeliverTimeout, func() {
				st.mu.Lock()
				timedOut = true
				st.cond.Broadcast()
				st.mu.Unlock()
			})
			for !st.localClosed && !st.remoteClosed && st.buf.Len() >= MaxStreamRecvBuf && !timedOut {
				st.cond.Wait()
			}
			timer.Stop()
			if timedOut && !st.localClosed && !st.remoteClosed && st.buf.Len() >= MaxStreamRecvBuf {
				st.mu.Unlock()
				_ = st.Close()
				return
			}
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
		st.mu.Unlock()

		grant, ok := st.session.acquireSessionRecvBuf(st, chunk)
		if !ok || grant <= 0 {
			return
		}
		st.mu.Lock()
		if st.localClosed || st.remoteClosed {
			st.mu.Unlock()
			st.session.releaseSessionRecvBuf(int64(grant))
			return
		}
		_, _ = st.buf.Write(p[:grant])
		p = p[grant:]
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
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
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
				if st.buf.Cap() > 32*1024 {
					st.buf = bytes.Buffer{}
				} else {
					st.buf.Reset()
				}
			}
			st.cond.Broadcast()
			if n > 0 {
				st.session.releaseSessionRecvBuf(int64(n))
			}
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
		if st.closed.Load() {
			return total, net.ErrClosed
		}
		st.mu.Lock()
		wd := st.writeDeadline
		st.mu.Unlock()
		if !wd.IsZero() && !time.Now().Before(wd) {
			return total, osTimeoutError{}
		}
		n := len(p)
		if n > maxStreamWriteChunk {
			n = maxStreamWriteChunk
		}
		if err := st.session.writeFrameWait(Frame{
			Command:  CmdPSH,
			StreamID: st.id,
			Data:     p[:n],
		}, wd); err != nil {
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
	dropped := st.buf.Len()
	st.buf.Reset()
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
	st.cond.Broadcast()
	st.mu.Unlock()
	if dropped > 0 {
		st.session.releaseSessionRecvBuf(int64(dropped))
	} else {
		st.session.recvBufMu.Lock()
		st.session.recvBufCond.Broadcast()
		st.session.recvBufMu.Unlock()
	}

	st.session.removeStream(st.id)

	if !wasRemote {
		st.finOnce.Do(func() {
			st.session.enqueueFIN(st.id)
		})
	}
	return nil
}

func (st *anytlsStream) LocalAddr() net.Addr  { return st.session.conn.LocalAddr() }
func (st *anytlsStream) RemoteAddr() net.Addr { return st.session.conn.RemoteAddr() }

func (st *anytlsStream) SetDeadline(t time.Time) error {
	_ = st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *anytlsStream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDeadline = t
	st.deadlineGen++
	gen := st.deadlineGen
	if st.readTimer != nil {
		st.readTimer.Stop()
		st.readTimer = nil
	}
	if !t.IsZero() && !st.localClosed && !st.remoteClosed {
		if d := time.Until(t); d > 0 {
			st.readTimer = time.AfterFunc(d, func() {
				st.mu.Lock()
				if st.deadlineGen == gen {
					st.cond.Broadcast()
				}
				st.mu.Unlock()
			})
		}
	}
	st.cond.Broadcast()
	st.mu.Unlock()
	return nil
}

func (st *anytlsStream) SetWriteDeadline(t time.Time) error {
	st.mu.Lock()
	st.writeDeadline = t
	st.mu.Unlock()
	return nil
}

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }
