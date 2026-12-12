package hysteria2

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/apernet/hysteria/core/v2/server"

	"zproxy/internal/core"
)

// pipeConn 基于两条单向 net.Pipe 构成的双向 net.Conn，支持半关闭（CloseWrite/CloseRead）
// 与完整的 Read/Write Deadline，同时保持无缓冲同步背压。
type pipeConn struct {
	r          net.Conn
	w          net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
	closeOnce  sync.Once
}

func newPipePair(localAddr, remoteAddr net.Addr) (hysteriaSide, routerSide net.Conn) {
	c2sR, c2sW := net.Pipe()
	s2cR, s2cW := net.Pipe()
	hysteriaSide = &pipeConn{
		r:          s2cR,
		w:          c2sW,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}
	routerSide = &pipeConn{
		r:          c2sR,
		w:          s2cW,
		localAddr:  localAddr,
		remoteAddr: remoteAddr,
	}
	return hysteriaSide, routerSide
}

func (c *pipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *pipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }

func (c *pipeConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.r.Close()
		_ = c.w.Close()
	})
	return nil
}

func (c *pipeConn) CloseRead() error  { return c.r.Close() }
func (c *pipeConn) CloseWrite() error { return c.w.Close() }

func (c *pipeConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *pipeConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *pipeConn) SetDeadline(t time.Time) error {
	err1 := c.r.SetReadDeadline(t)
	err2 := c.w.SetWriteDeadline(t)
	if err1 != nil {
		return err1
	}
	return err2
}

func (c *pipeConn) SetReadDeadline(t time.Time) error  { return c.r.SetReadDeadline(t) }
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return c.w.SetWriteDeadline(t) }

// ---------- UDP 桥接 ----------

const (
	udpBridgeQueueSize = 128
	udpPoolMaxSize     = 2048
)

var hy2UDPPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpPoolMaxSize)
		return &b
	},
}

func borrowUDPBuf(n int) ([]byte, *[]byte) {
	if n <= udpPoolMaxSize {
		bp := hy2UDPPool.Get().(*[]byte)
		return (*bp)[:n], bp
	}
	return make([]byte, n), nil
}

func releaseUDPBuf(bp *[]byte) {
	if bp != nil {
		hy2UDPPool.Put(bp)
	}
}

type udpPacket struct {
	data []byte
	pool *[]byte          // 非空时消费/丢弃后归还 hy2UDPPool（CORE-10）
	dst  core.Destination // 上行目标地址（WriteTo -> ReadPacket）
	src  core.Destination // 下行源地址（WritePacket -> ReadFrom，FA-C-16 推迟/缓存字符串格式化）
}

type udpBridge struct {
	txCh      chan udpPacket // hysteria -> router
	rxCh      chan udpPacket // router -> hysteria
	closed    chan struct{}
	closeOnce sync.Once
}

func newUDPBridge() (*udpServerConn, *udpRouterConn) {
	b := &udpBridge{
		txCh:   make(chan udpPacket, udpBridgeQueueSize),
		rxCh:   make(chan udpPacket, udpBridgeQueueSize),
		closed: make(chan struct{}),
	}
	return &udpServerConn{b: b}, &udpRouterConn{b: b}
}

func (b *udpBridge) close() error {
	b.closeOnce.Do(func() {
		close(b.closed)
	})
	return nil
}

// udpServerConn 实现 server.UDPConn，交给 hysteria udpSessionManager。
type udpServerConn struct {
	b          *udpBridge
	lastSrc    core.Destination
	lastSrcStr string
}

var _ server.UDPConn = (*udpServerConn)(nil)

func (c *udpServerConn) formatSrc(src core.Destination) string {
	if c.lastSrcStr != "" && c.lastSrc == src {
		return c.lastSrcStr
	}
	s := src.String()
	c.lastSrc = src
	c.lastSrcStr = s
	return s
}

func (c *udpServerConn) ReadFrom(p []byte) (int, string, error) {
	select {
	case pkt := <-c.b.rxCh:
		n := copy(p, pkt.data)
		releaseUDPBuf(pkt.pool)
		return n, c.formatSrc(pkt.src), nil
	case <-c.b.closed:
		// FA-C-18：消费端退出前排空残余队列归还池缓冲。
		for {
			select {
			case pkt := <-c.b.rxCh:
				releaseUDPBuf(pkt.pool)
			default:
				return 0, "", net.ErrClosed
			}
		}
	}
}

func (c *udpServerConn) WriteTo(p []byte, addr string) (int, error) {
	dst, err := parseDestination(addr)
	if err != nil {
		return 0, err
	}
	select {
	case <-c.b.closed:
		return 0, net.ErrClosed
	default:
	}
	cp, bp := borrowUDPBuf(len(p))
	copy(cp, p)
	pkt := udpPacket{data: cp, pool: bp, dst: dst}
	select {
	case <-c.b.closed:
		releaseUDPBuf(bp)
		return 0, net.ErrClosed
	case c.b.txCh <- pkt:
		return len(p), nil
	default:
		// 队列满时按 UDP 语义丢包，避免阻塞 QUIC 连接读循环。
		releaseUDPBuf(bp)
		return len(p), nil
	}
}

func (c *udpServerConn) Close() error { return c.b.close() }

// udpRouterConn 实现 core.PacketConn，交给 core.Handler.HandlePacket。
type udpRouterConn struct {
	b       *udpBridge
	peek    udpPacket
	hasPeek bool
}

var _ core.PacketConn = (*udpRouterConn)(nil)

func (c *udpRouterConn) drainOnClose() {
	if c.hasPeek {
		releaseUDPBuf(c.peek.pool)
		c.peek = udpPacket{}
		c.hasPeek = false
	}
	for {
		select {
		case pkt := <-c.b.txCh:
			releaseUDPBuf(pkt.pool)
		default:
			return
		}
	}
}

// WaitReadable 在不持有路由器 64 KiB 缓冲的情况下等待下一个上行 UDP 报文到达（FA-C-04）。
func (c *udpRouterConn) WaitReadable() error {
	if c.hasPeek {
		return nil
	}
	select {
	case pkt := <-c.b.txCh:
		c.peek = pkt
		c.hasPeek = true
		return nil
	case <-c.b.closed:
		c.drainOnClose()
		return net.ErrClosed
	}
}

func (c *udpRouterConn) ReadPacket(p []byte) (int, core.Destination, error) {
	var pkt udpPacket
	if c.hasPeek {
		pkt = c.peek
		c.peek = udpPacket{}
		c.hasPeek = false
	} else {
		select {
		case pkt = <-c.b.txCh:
		case <-c.b.closed:
			c.drainOnClose()
			return 0, core.Destination{}, net.ErrClosed
		}
	}
	n := copy(p, pkt.data)
	releaseUDPBuf(pkt.pool)
	return n, pkt.dst, nil
}

func (c *udpRouterConn) WritePacket(p []byte, src core.Destination) (int, error) {
	select {
	case <-c.b.closed:
		return 0, net.ErrClosed
	default:
	}
	cp, bp := borrowUDPBuf(len(p))
	copy(cp, p)
	pkt := udpPacket{data: cp, pool: bp, src: src}
	select {
	case <-c.b.closed:
		releaseUDPBuf(bp)
		return 0, net.ErrClosed
	case c.b.rxCh <- pkt:
		return len(p), nil
	default:
		// 队列满时按 UDP 语义丢包，避免阻塞上游回包读循环。
		releaseUDPBuf(bp)
		return len(p), nil
	}
}

func (c *udpRouterConn) Close() error { return c.b.close() }

// ---------- 活跃连接登记表（按用户撤销与入站关闭时回收） ----------

type activeRegistry struct {
	mu       sync.Mutex
	byUser   map[int64]map[io.Closer]struct{}
	byCloser map[io.Closer]int64
}

func newActiveRegistry() *activeRegistry {
	return &activeRegistry{
		byUser:   make(map[int64]map[io.Closer]struct{}),
		byCloser: make(map[io.Closer]int64),
	}
}

func (r *activeRegistry) add(userID int64, c io.Closer) {
	r.mu.Lock()
	m := r.byUser[userID]
	if m == nil {
		m = make(map[io.Closer]struct{})
		r.byUser[userID] = m
	}
	m[c] = struct{}{}
	r.byCloser[c] = userID
	r.mu.Unlock()
}

func (r *activeRegistry) remove(userID int64, c io.Closer) {
	r.mu.Lock()
	if m := r.byUser[userID]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(r.byUser, userID)
		}
	}
	delete(r.byCloser, c)
	r.mu.Unlock()
}

func (r *activeRegistry) removeCloser(c io.Closer) {
	r.mu.Lock()
	if uid, ok := r.byCloser[c]; ok {
		delete(r.byCloser, c)
		if m := r.byUser[uid]; m != nil {
			delete(m, c)
			if len(m) == 0 {
				delete(r.byUser, uid)
			}
		}
	}
	r.mu.Unlock()
}

func (r *activeRegistry) closeUser(userID int64) {
	r.mu.Lock()
	m := r.byUser[userID]
	delete(r.byUser, userID)
	for c := range m {
		delete(r.byCloser, c)
	}
	r.mu.Unlock()
	for c := range m {
		_ = c.Close()
	}
}

func (r *activeRegistry) closeAll() {
	r.mu.Lock()
	all := r.byUser
	r.byUser = make(map[int64]map[io.Closer]struct{})
	r.byCloser = make(map[io.Closer]int64)
	r.mu.Unlock()
	for _, m := range all {
		for c := range m {
			_ = c.Close()
		}
	}
}

// ---------- 地址解析辅助 ----------

func parseDestination(addr string) (core.Destination, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return core.Destination{}, fmt.Errorf("hysteria2: invalid target addr %q: %w", addr, err)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return core.Destination{}, fmt.Errorf("hysteria2: invalid target port in %q", addr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return core.Destination{Addr: ip.Unmap(), Port: uint16(p)}, nil
	}
	return core.Destination{Host: host, Port: uint16(p)}, nil
}

func parseSourceAddr(addr net.Addr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}
