// Package socks5 实现 RFC 1928 / RFC 1929 SOCKS5 服务端（用户名密码认证、CONNECT、UDP ASSOCIATE）。
package socks5

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/acceptbackoff"
	"zproxy/internal/core/fdpass"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/router"
	"zproxy/internal/wire"
)

const (
	socksVersion       = 0x05
	methodUserPass     = 0x02
	methodNoAccept     = 0xFF
	authVersion        = 0x01
	cmdConnect         = 0x01
	cmdUDPAssociate    = 0x03
	atypIPv4           = 0x01
	atypDomain         = 0x03
	atypIPv6           = 0x04
	repSuccess         = 0x00
	repGeneralFailure  = 0x01
	repNotAllowed      = 0x02
	repNetUnreach      = 0x03
	repHostUnreach     = 0x04
	repConnRefused     = 0x05
	repCmdNotSupport   = 0x07
	repAddrNotSupp     = 0x08

	handshakeTimeout = 10 * time.Second

	// udpMuxSessionQueueCap 是单端口复用模式下每个 SOCKS5 UDP 关联的接收队列容量，
	// 队列满时丢弃最新包以防单个慢会话阻塞同端口上的其他关联。
	udpMuxSessionQueueCap = 32
)

// ResolveUDPRelayPort 解析并校验 SOCKS5 入站的单个 UDP 中继端口（未开启 UDP 返回 0, nil）。
// 默认复用与该入站 TCP 监听端口相同的端口号；也可通过可选字段 udp_port 指定单个独立端口。
func ResolveUDPRelayPort(tcpPort int, rawSettings json.RawMessage) (int, error) {
	var settings wire.Socks5Settings
	var ext struct {
		UDPPort int `json:"udp_port"`
	}
	if len(rawSettings) > 0 {
		if err := json.Unmarshal(rawSettings, &settings); err != nil {
			return 0, fmt.Errorf("socks5: parse settings: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &ext)
	}
	if !settings.UDP {
		return 0, nil
	}
	if ext.UDPPort != 0 {
		if ext.UDPPort < 1 || ext.UDPPort > 65535 {
			return 0, fmt.Errorf("socks5: invalid udp_port %d", ext.UDPPort)
		}
		return ext.UDPPort, nil
	}
	return tcpPort, nil
}

func init() {
	core.Register(wire.ProtoSocks5, New)
}

type Inbound struct {
	tag      string
	listen   string
	port     int
	udpPort  int // 0 表示默认与 TCP 端口相同
	settings wire.Socks5Settings
	env      core.Env

	users     atomic.Pointer[map[string]core.User]
	ipBlocker atomic.Pointer[ipblock.Blocker]

	mu     sync.Mutex
	ln     net.Listener
	udpHub *udpRelayHub
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func New(cfg core.InboundConfig, env core.Env) (core.Inbound, error) {
	var settings wire.Socks5Settings
	if len(cfg.Settings) > 0 {
		if err := json.Unmarshal(cfg.Settings, &settings); err != nil {
			return nil, fmt.Errorf("socks5: parse settings: %w", err)
		}
	}
	udpPort, err := ResolveUDPRelayPort(cfg.Port, cfg.Settings)
	if err != nil {
		return nil, err
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "::"
	}
	inb := &Inbound{
		tag:      cfg.Tag,
		listen:   listen,
		port:     cfg.Port,
		udpPort:  udpPort,
		settings: settings,
		env:      env,
	}
	_ = inb.UpdateUsers(cfg.Users)
	return inb, nil
}

// UDPRelayPort 返回当前 SOCKS5 入站的单个 UDP 中继端口（未开启 UDP 时返回 0）。
func (i *Inbound) UDPRelayPort() int {
	if !i.settings.UDP {
		return 0
	}
	i.mu.Lock()
	hub := i.udpHub
	i.mu.Unlock()
	if hub != nil {
		return int(hub.port)
	}
	if i.udpPort > 0 {
		return i.udpPort
	}
	return i.port
}

func (i *Inbound) Tag() string { return i.tag }

func (i *Inbound) UpdateUsers(users []core.User) error {
	m := make(map[string]core.User, len(users))
	for _, u := range users {
		if u.Username != "" {
			m[u.Username] = u
		}
	}
	i.users.Store(&m)
	return nil
}

func (i *Inbound) Start(ctx context.Context) error {
	if b := ipblock.FromContext(ctx); b != nil {
		i.ipBlocker.Store(b)
	}
	var ln net.Listener
	if prov := fdpass.FromContext(ctx); prov != nil {
		if inherited, ok := prov.TakeTCP(i.tag, i.listen, i.port); ok {
			ln = inherited
			if i.env.Logger != nil {
				i.env.Logger.Info("socks5 adopted inherited tcp listener", "inbound", i.tag, "port", i.port)
			}
		}
	}
	if ln == nil {
		addr := net.JoinHostPort(i.listen, strconv.Itoa(i.port))
		var err error
		ln, err = net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("socks5: listen %s: %w", addr, err)
		}
	}

	var hub *udpRelayHub
	if i.settings.UDP {
		targetUDPPort := i.udpPort
		if targetUDPPort == 0 {
			if ta, ok := ln.Addr().(*net.TCPAddr); ok && ta.Port > 0 {
				targetUDPPort = ta.Port
			} else {
				targetUDPPort = i.port
			}
		}
		var udpConn *net.UDPConn
		if prov := fdpass.FromContext(ctx); prov != nil {
			if inherited, ok := prov.TakeUDP(i.tag, i.listen, targetUDPPort); ok {
				udpConn = inherited
				if i.env.Logger != nil {
					i.env.Logger.Info("socks5 adopted inherited udp relay listener", "inbound", i.tag, "port", targetUDPPort)
				}
			}
		}
		if udpConn == nil {
			udpAddr := net.JoinHostPort(i.listen, strconv.Itoa(targetUDPPort))
			pc, err := net.ListenPacket("udp", udpAddr)
			if err != nil {
				_ = ln.Close()
				return fmt.Errorf("socks5: listen udp %s: %w", udpAddr, err)
			}
			var ok bool
			udpConn, ok = pc.(*net.UDPConn)
			if !ok {
				_ = pc.Close()
				_ = ln.Close()
				return fmt.Errorf("socks5: listen udp %s returned non-UDPConn", udpAddr)
			}
		}
		hub = newUDPRelayHub(udpConn, i.env.Logger)
	}

	runCtx, cancel := context.WithCancel(ctx)
	i.mu.Lock()
	i.ln = ln
	i.udpHub = hub
	i.cancel = cancel
	i.mu.Unlock()

	if hub != nil {
		i.wg.Add(1)
		go func() {
			defer i.wg.Done()
			hub.readLoop()
		}()
	}

	i.wg.Add(1)
	go func() {
		defer i.wg.Done()
		i.acceptLoop(runCtx, ln)
	}()
	return nil
}

// ExportListeners 导出 TCP 监听及可选单端口 UDP 中继 socket 副本供平滑升级传递给新进程。
func (i *Inbound) ExportListeners() ([]fdpass.ExportedFD, error) {
	i.mu.Lock()
	ln := i.ln
	hub := i.udpHub
	i.mu.Unlock()
	var out []fdpass.ExportedFD
	if tcpLn, ok := ln.(*net.TCPListener); ok && tcpLn != nil {
		f, err := tcpLn.File()
		if err != nil {
			return nil, fmt.Errorf("socks5: dup tcp listener: %w", err)
		}
		out = append(out, fdpass.ExportedFD{
			Tag:     i.tag,
			Network: "tcp",
			Listen:  i.listen,
			Port:    i.port,
			File:    f,
		})
	}
	if hub != nil && hub.conn != nil {
		uf, err := hub.conn.File()
		if err != nil {
			for _, item := range out {
				_ = item.File.Close()
			}
			return nil, fmt.Errorf("socks5: dup udp relay listener: %w", err)
		}
		out = append(out, fdpass.ExportedFD{
			Tag:     i.tag,
			Network: "udp",
			Listen:  i.listen,
			Port:    int(hub.port),
			File:    uf,
		})
	}
	return out, nil
}

// StopAccepting 在平滑升级切换后停止接受新连接，但不取消已建立的 TCP/UDP 会话。
func (i *Inbound) StopAccepting() error {
	i.mu.Lock()
	ln := i.ln
	i.ln = nil
	i.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// Addr 返回实际监听地址（测试时 port=0 可获取随机端口）。
func (i *Inbound) Addr() net.Addr {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.ln == nil {
		return nil
	}
	return i.ln.Addr()
}

func (i *Inbound) Close() error {
	i.mu.Lock()
	ln := i.ln
	hub := i.udpHub
	cancel := i.cancel
	i.ln = nil
	i.udpHub = nil
	i.cancel = nil
	i.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if ln != nil {
		err = ln.Close()
	}
	if hub != nil {
		if herr := hub.Close(); herr != nil && err == nil {
			err = herr
		}
	}
	i.wg.Wait()
	return err
}

func (i *Inbound) acceptLoop(ctx context.Context, ln net.Listener) {
	var backoff acceptbackoff.Backoff
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !backoff.Wait(ctx, i.env.Logger, "socks5 accept failed", "inbound", i.tag, "err", err) {
				return
			}
			continue
		}
		backoff.Reset()
		if b := i.ipBlocker.Load(); b != nil && b.CheckAddr(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		i.wg.Add(1)
		go func(c net.Conn) {
			defer i.wg.Done()
			i.handleConn(ctx, c)
		}(conn)
	}
}

func (i *Inbound) handleConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))

	// 1. 方法协商（仅接受 0x02 用户名/密码认证）
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		_ = conn.Close()
		return
	}
	if hdr[0] != socksVersion || hdr[1] == 0 {
		_ = conn.Close()
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		_ = conn.Close()
		return
	}
	hasUserPass := false
	for _, m := range methods {
		if m == methodUserPass {
			hasUserPass = true
			break
		}
	}
	if !hasUserPass {
		_, _ = conn.Write([]byte{socksVersion, methodNoAccept})
		_ = conn.Close()
		return
	}
	if _, err := conn.Write([]byte{socksVersion, methodUserPass}); err != nil {
		_ = conn.Close()
		return
	}

	// 2. RFC 1929 用户名/密码子协商
	user, ok := i.authenticate(conn)
	if !ok {
		_ = conn.Close()
		return
	}
	// L10：认证成功后记录 RecordAuthOK，享受主控防误封保护。
	if b := i.ipBlocker.Load(); b != nil {
		if ip, ok := ipblock.ExtractAddr(conn.RemoteAddr()); ok {
			b.RecordAuthOK(ip)
		}
	}

	// 3. 请求头
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHdr); err != nil {
		_ = conn.Close()
		return
	}
	if reqHdr[0] != socksVersion || reqHdr[2] != 0x00 {
		_ = conn.Close()
		return
	}
	cmd := reqHdr[1]
	dst, err := readAddress(conn, reqHdr[3])
	if err != nil {
		_ = writeReply(conn, repAddrNotSupp, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		_ = conn.Close()
		return
	}

	// 清除握手超时
	_ = conn.SetDeadline(time.Time{})

	srcAP, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	if srcAP.IsValid() {
		srcAP = netip.AddrPortFrom(srcAP.Addr().Unmap(), srcAP.Port())
	}
	switch cmd {
	case cmdConnect:
		// M25：不提前回发 repSuccess，通过 socks5ConnectConn 在路由/策略校验与目标拨号出结果后再回发对应应答码
		// （若路由需要读取首包嗅探，则通过 OnBeforeSniff 提前放行应答避免死锁）。
		meta := core.Metadata{
			Inbound:     i.tag,
			Protocol:    wire.ProtoSocks5,
			UserID:      user.ID,
			Network:     "tcp",
			Source:      srcAP,
			Destination: dst,
		}
		i.env.Handler.HandleTCP(ctx, meta, &socks5ConnectConn{Conn: conn})

	case cmdUDPAssociate:
		if !i.settings.UDP {
			_ = writeReply(conn, repCmdNotSupport, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
			_ = conn.Close()
			return
		}
		i.handleUDPAssociate(ctx, conn, user, srcAP, dst)

	default:
		_ = writeReply(conn, repCmdNotSupport, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		_ = conn.Close()
	}
}

func (i *Inbound) authenticate(conn net.Conn) (core.User, bool) {
	verLen := make([]byte, 2)
	if _, err := io.ReadFull(conn, verLen); err != nil {
		return core.User{}, false
	}
	if verLen[0] != authVersion {
		_, _ = conn.Write([]byte{authVersion, 0x01})
		return core.User{}, false
	}
	uBuf := make([]byte, verLen[1])
	if _, err := io.ReadFull(conn, uBuf); err != nil {
		return core.User{}, false
	}
	pLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, pLen); err != nil {
		return core.User{}, false
	}
	pBuf := make([]byte, pLen[0])
	if _, err := io.ReadFull(conn, pBuf); err != nil {
		return core.User{}, false
	}

	username := string(uBuf)
	usersPtr := i.users.Load()
	var (
		user core.User
		ok   bool
	)
	if usersPtr != nil {
		user, ok = (*usersPtr)[username]
	}
	if !ok || subtle.ConstantTimeCompare([]byte(user.Password), pBuf) != 1 {
		if b := i.ipBlocker.Load(); b != nil {
			b.RecordAuthFailAddr(conn.RemoteAddr(), i.port)
		}
		i.env.Logger.Debug("socks5 auth failed",
			"inbound", i.tag,
			"username", username,
			"remote", conn.RemoteAddr().String(),
		)
		_, _ = conn.Write([]byte{authVersion, 0x01})
		return core.User{}, false
	}

	if _, err := conn.Write([]byte{authVersion, 0x00}); err != nil {
		return core.User{}, false
	}
	return user, true
}

func (i *Inbound) handleUDPAssociate(ctx context.Context, tcpConn net.Conn, user core.User, clientAP netip.AddrPort, initDst core.Destination) {
	defer tcpConn.Close()

	i.mu.Lock()
	hub := i.udpHub
	i.mu.Unlock()
	if hub == nil {
		_ = writeReply(tcpConn, repCmdNotSupport, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		return
	}

	// 中继地址使用与客户端相连的本地 IP + 入站共享的单个 UDP 中继端口
	localAP, err := netip.ParseAddrPort(tcpConn.LocalAddr().String())
	if err != nil {
		_ = writeReply(tcpConn, repCmdNotSupport, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		return
	}
	localIP := localAP.Addr().Unmap()

	pc, err := hub.register(clientAP.Addr().Unmap(), initDst.Port)
	if err != nil {
		_ = writeReply(tcpConn, repGeneralFailure, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		return
	}

	_ = tcpConn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	werr := writeReply(tcpConn, repSuccess, netip.AddrPortFrom(localIP, hub.port))
	_ = tcpConn.SetWriteDeadline(time.Time{})
	if werr != nil {
		_ = pc.Close()
		return
	}

	// H07：Inbound.Close() 取消 ctx 时主动关闭 pc 与 tcpConn，避免 HandlePacket / ctrlDone 永久阻塞。
	stopClose := context.AfterFunc(ctx, func() {
		_ = pc.Close()
		_ = tcpConn.Close()
	})
	defer stopClose()

	// TCP 控制连接断开时，必须释放 UDP 会话
	ctrlDone := make(chan struct{})
	go func() {
		defer close(ctrlDone)
		var b [1]byte
		for {
			if _, err := tcpConn.Read(b[:]); err != nil {
				_ = pc.Close()
				return
			}
		}
	}()

	meta := core.Metadata{
		Inbound:     i.tag,
		Protocol:    wire.ProtoSocks5,
		UserID:      user.ID,
		Network:     "udp",
		Source:      clientAP,
		Destination: initDst,
	}
	i.env.Handler.HandlePacket(ctx, meta, pc)
	_ = pc.Close()
	_ = tcpConn.Close()
	<-ctrlDone
}

type muxUDPPacket struct {
	dst  core.Destination
	data []byte
}

// udpRelayHub 为单个 SOCKS5 入站复用一个共享 UDP 中继端口，按客户端源端点（netip.AddrPort）
// 分发所有并发 UDP ASSOCIATE 会话（M22 / M23 / C-05）。
type udpRelayHub struct {
	conn   *net.UDPConn
	port   uint16
	logger *slog.Logger

	mu      sync.Mutex
	closed  bool
	pinned  map[netip.AddrPort]*socks5MuxPacketConn
	pending map[netip.Addr][]*socks5MuxPacketConn
}

func newUDPRelayHub(conn *net.UDPConn, logger *slog.Logger) *udpRelayHub {
	// 单端口承载多并发 UDP ASSOCIATE 时，放大内核收发缓冲（受 rmem_max/wmem_max 限制，尽力而为）以减少突发丢包。
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)
	var port uint16
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		port = uint16(ua.Port)
	}
	return &udpRelayHub{
		conn:    conn,
		port:    port,
		logger:  logger,
		pinned:  make(map[netip.AddrPort]*socks5MuxPacketConn),
		pending: make(map[netip.Addr][]*socks5MuxPacketConn),
	}
}

func (h *udpRelayHub) register(clientIP netip.Addr, hintPort uint16) (*socks5MuxPacketConn, error) {
	ip := clientIP.Unmap()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, net.ErrClosed
	}
	sess := &socks5MuxPacketConn{
		hub:      h,
		clientIP: ip,
		hintPort: hintPort,
		rxCh:     make(chan muxUDPPacket, udpMuxSessionQueueCap),
		closed:   make(chan struct{}),
	}
	h.pending[ip] = append(h.pending[ip], sess)
	return sess, nil
}

func (h *udpRelayHub) unregister(sess *socks5MuxPacketConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sess.pinned {
		if h.pinned[sess.clientAP] == sess {
			delete(h.pinned, sess.clientAP)
		}
		return
	}
	q := h.pending[sess.clientIP]
	for idx, s := range q {
		if s == sess {
			q = append(q[:idx], q[idx+1:]...)
			if len(q) == 0 {
				delete(h.pending, sess.clientIP)
			} else {
				h.pending[sess.clientIP] = q
			}
			break
		}
	}
}

func (h *udpRelayHub) isClosed() bool {
	h.mu.Lock()
	c := h.closed
	h.mu.Unlock()
	return c
}

func (h *udpRelayHub) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	sessions := make([]*socks5MuxPacketConn, 0, len(h.pinned))
	for _, s := range h.pinned {
		sessions = append(sessions, s)
	}
	for _, q := range h.pending {
		sessions = append(sessions, q...)
	}
	clear(h.pinned)
	clear(h.pending)
	h.mu.Unlock()

	for _, s := range sessions {
		s.closeLocal()
	}
	return h.conn.Close()
}

func (h *udpRelayHub) readLoop() {
	raw := make([]byte, 65535)
	for {
		n, rawAP, err := h.conn.ReadFromUDPAddrPort(raw)
		if err != nil {
			if h.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		// M23：先完整校验并解码 SOCKS5 UDP 报文头，畸形或分片报文直接丢弃，不触发任何会话锁定。
		dst, payload, err := decodeUDPPacket(raw[:n])
		if err != nil {
			continue
		}
		srcAP := netip.AddrPortFrom(rawAP.Addr().Unmap(), rawAP.Port())

		h.mu.Lock()
		sess := h.pinned[srcAP]
		if sess == nil {
			q := h.pending[srcAP.Addr()]
			if len(q) == 0 {
				h.mu.Unlock()
				continue // 未关联或伪造源地址，零分配丢弃
			}
			// 同一客户端 IP 存在多个待锁定关联时：
			// 1. 优先匹配在 UDP ASSOCIATE 中声明了相同源端口（hintPort）的关联；
			// 2. 否则优先匹配未指定端口（hintPort == 0）的最早关联（FIFO）；
			// 3. 若均带 NAT 前私网端口提示，退回 FIFO 取最早待锁定关联。
			pick := -1
			if srcAP.Port() != 0 {
				for idx, s := range q {
					if s.hintPort == srcAP.Port() {
						pick = idx
						break
					}
				}
			}
			if pick < 0 {
				for idx, s := range q {
					if s.hintPort == 0 {
						pick = idx
						break
					}
				}
			}
			if pick < 0 {
				pick = 0
			}
			sess = q[pick]
			q = append(q[:pick], q[pick+1:]...)
			if len(q) == 0 {
				delete(h.pending, srcAP.Addr())
			} else {
				h.pending[srcAP.Addr()] = q
			}
			sess.pinned = true
			sess.clientAP = srcAP
			sess.setRawClientAP(rawAP)
			h.pinned[srcAP] = sess
		}
		h.mu.Unlock()

		data := make([]byte, len(payload))
		copy(data, payload)
		select {
		case <-sess.closed:
		case sess.rxCh <- muxUDPPacket{dst: dst, data: data}:
		default:
			// 队列满时丢弃最新包，避免慢会话反压阻塞整个共享端口
		}
	}
}

type socks5MuxPacketConn struct {
	hub      *udpRelayHub
	clientIP netip.Addr
	hintPort uint16

	// 仅由 hub.mu 保护
	pinned   bool
	clientAP netip.AddrPort

	// 供 WritePacket 与测试读取已锁定的客户端端点
	addrMu      sync.RWMutex
	rawClientAP netip.AddrPort
	hasClientAP bool

	rxCh    chan muxUDPPacket
	peek    muxUDPPacket
	hasPeek bool

	closed    chan struct{}
	closeOnce sync.Once
}

func (p *socks5MuxPacketConn) setRawClientAP(ap netip.AddrPort) {
	p.addrMu.Lock()
	p.rawClientAP = ap
	p.hasClientAP = true
	p.addrMu.Unlock()
}

func (p *socks5MuxPacketConn) getRawClientAP() (netip.AddrPort, bool) {
	p.addrMu.RLock()
	ap, ok := p.rawClientAP, p.hasClientAP
	p.addrMu.RUnlock()
	return ap, ok
}

// WaitReadable 在不持有 64KB 路由器缓冲的情况下等待下一个已解包 UDP 数据报到来，
// 降低空闲 UDP 会话常驻堆内存。
func (p *socks5MuxPacketConn) WaitReadable() error {
	if p.hasPeek {
		return nil
	}
	select {
	case pkt := <-p.rxCh:
		p.peek = pkt
		p.hasPeek = true
		return nil
	case <-p.closed:
		return net.ErrClosed
	}
}

func (p *socks5MuxPacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	if p.hasPeek {
		pkt := p.peek
		p.peek = muxUDPPacket{}
		p.hasPeek = false
		return copy(b, pkt.data), pkt.dst, nil
	}
	select {
	case pkt := <-p.rxCh:
		return copy(b, pkt.data), pkt.dst, nil
	case <-p.closed:
		return 0, core.Destination{}, net.ErrClosed
	}
}

func (p *socks5MuxPacketConn) WritePacket(b []byte, src core.Destination) (int, error) {
	rawAP, ok := p.getRawClientAP()
	if !ok {
		return 0, nil
	}
	pkt, err := encodeUDPPacket(src, b)
	if err != nil {
		return 0, err
	}
	if _, err := p.hub.conn.WriteToUDPAddrPort(pkt, rawAP); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *socks5MuxPacketConn) closeLocal() {
	p.closeOnce.Do(func() {
		close(p.closed)
	})
}

func (p *socks5MuxPacketConn) Close() error {
	p.closeOnce.Do(func() {
		p.hub.unregister(p)
		close(p.closed)
	})
	return nil
}

func readAddress(r io.Reader, atyp byte) (core.Destination, error) {
	var dst core.Destination
	switch atyp {
	case atypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return dst, err
		}
		dst.Addr = netip.AddrFrom4([4]byte(buf[:4]))
		dst.Port = binary.BigEndian.Uint16(buf[4:6])
		return dst, nil
	case atypIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return dst, err
		}
		dst.Addr = netip.AddrFrom16([16]byte(buf[:16]))
		dst.Port = binary.BigEndian.Uint16(buf[16:18])
		return dst, nil
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return dst, err
		}
		if l[0] == 0 {
			return dst, errors.New("socks5: empty domain")
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return dst, err
		}
		dst.Host = string(buf[:l[0]])
		dst.Port = binary.BigEndian.Uint16(buf[l[0]:])
		return dst, nil
	default:
		return dst, fmt.Errorf("socks5: unsupported atyp %d", atyp)
	}
}

func writeReply(w io.Writer, rep byte, bind netip.AddrPort) error {
	addr := bind.Addr().Unmap()
	var buf []byte
	if addr.Is6() {
		a16 := addr.As16()
		buf = make([]byte, 0, 22)
		buf = append(buf, socksVersion, rep, 0x00, atypIPv6)
		buf = append(buf, a16[:]...)
	} else {
		a4 := addr.As4()
		buf = make([]byte, 0, 10)
		buf = append(buf, socksVersion, rep, 0x00, atypIPv4)
		buf = append(buf, a4[:]...)
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], bind.Port())
	buf = append(buf, port[:]...)
	_, err := w.Write(buf)
	return err
}

func decodeUDPPacket(pkt []byte) (core.Destination, []byte, error) {
	if len(pkt) < 7 {
		return core.Destination{}, nil, errors.New("short udp packet")
	}
	if pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		// 不支持分片 (FRAG != 0)
		return core.Destination{}, nil, errors.New("unsupported udp frag")
	}
	atyp := pkt[3]
	off := 4
	var dst core.Destination
	switch atyp {
	case atypIPv4:
		if len(pkt) < off+6 {
			return dst, nil, errors.New("short ipv4")
		}
		dst.Addr = netip.AddrFrom4([4]byte(pkt[off : off+4]))
		off += 4
	case atypIPv6:
		if len(pkt) < off+18 {
			return dst, nil, errors.New("short ipv6")
		}
		dst.Addr = netip.AddrFrom16([16]byte(pkt[off : off+16]))
		off += 16
	case atypDomain:
		if len(pkt) < off+1 {
			return dst, nil, errors.New("short domain len")
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return dst, nil, errors.New("short domain")
		}
		dst.Host = string(pkt[off : off+dlen])
		off += dlen
	default:
		return dst, nil, errors.New("unsupported atyp")
	}
	dst.Port = binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return dst, pkt[off:], nil
}

func encodeUDPPacket(src core.Destination, payload []byte) ([]byte, error) {
	var hdr []byte
	if src.IsDomain() {
		if len(src.Host) > 255 {
			return nil, errors.New("domain too long")
		}
		hdr = make([]byte, 0, 7+len(src.Host)+len(payload))
		hdr = append(hdr, 0, 0, 0, atypDomain, byte(len(src.Host)))
		hdr = append(hdr, src.Host...)
	} else {
		a := src.Addr.Unmap()
		if a.Is6() {
			a16 := a.As16()
			hdr = make([]byte, 0, 22+len(payload))
			hdr = append(hdr, 0, 0, 0, atypIPv6)
			hdr = append(hdr, a16[:]...)
		} else {
			a4 := a.As4()
			hdr = make([]byte, 0, 10+len(payload))
			hdr = append(hdr, 0, 0, 0, atypIPv4)
			hdr = append(hdr, a4[:]...)
		}
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], src.Port)
	hdr = append(hdr, port[:]...)
	hdr = append(hdr, payload...)
	return hdr, nil
}

// socks5ConnectConn 在路由/策略校验与目标拨号出结果后再回发 SOCKS5 CONNECT 应答（M25）。
// 仅在路由需要读取客户端首包嗅探时通过 OnBeforeSniff 提前回发 repSuccess，避免双向互等死锁。
type socks5ConnectConn struct {
	net.Conn
	mu      sync.Mutex
	replied bool
}

var _ router.DialResultNotifier = (*socks5ConnectConn)(nil)

func (c *socks5ConnectConn) OnBeforeSniff() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.replied {
		return nil
	}
	c.replied = true
	// C-03：写应答加握手写超时并清零，防止客户端停读导致握手协程卡死。
	_ = c.Conn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	err := writeReply(c.Conn, repSuccess, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	_ = c.Conn.SetWriteDeadline(time.Time{})
	return err
}

func (c *socks5ConnectConn) OnDialResult(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.replied {
		return nil
	}
	c.replied = true
	rep := mapDialErrToSocksReply(err)
	_ = c.Conn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	werr := writeReply(c.Conn, rep, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	_ = c.Conn.SetWriteDeadline(time.Time{})
	return werr
}

func (c *socks5ConnectConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// SyscallConn 透传底层 syscall.Conn，保证 PERF2 零缓冲快路径可用（C-03）。
func (c *socks5ConnectConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, errors.ErrUnsupported
}

// UnwrapNetConn 在握手应答完成后允许路由器解包回原始 *net.TCPConn（C-03）。
func (c *socks5ConnectConn) UnwrapNetConn() net.Conn {
	return c.Conn
}

func mapDialErrToSocksReply(err error) byte {
	if err == nil {
		return repSuccess
	}
	if errors.Is(err, router.ErrPolicyRejected) {
		return repNotAllowed
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return repConnRefused
	}
	if errors.Is(err, syscall.ENETUNREACH) {
		return repNetUnreach
	}
	if errors.Is(err, syscall.EHOSTUNREACH) {
		return repHostUnreach
	}
	return repGeneralFailure
}
