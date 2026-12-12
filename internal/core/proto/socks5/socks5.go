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
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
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

	// DefaultUDPRelayPortStart / DefaultUDPRelayPortEnd 是 SOCKS5 UDP ASSOCIATE 默认受控中继端口池（16 个端口），
	// PortGuard 开启时仅对实际启用 SOCKS5 UDP 的入站放行其对应受控范围（M22 / C-05）。
	DefaultUDPRelayPortStart = 40000
	DefaultUDPRelayPortEnd   = 40015
	// MaxUDPRelayPortSpan 是自定义 SOCKS5 UDP 中继端口池允许的最大跨度，防止过宽范围架空 PortGuard（C-05）。
	MaxUDPRelayPortSpan = 1024
)

// DefaultUDPRelayPortRange 返回默认 SOCKS5 UDP 中继端口池（可通过环境变量 ZPROXY_SOCKS5_UDP_PORT_RANGE=start-end 覆盖，受 MaxUDPRelayPortSpan 限制）。
func DefaultUDPRelayPortRange() (int, int) {
	if raw := strings.TrimSpace(os.Getenv("ZPROXY_SOCKS5_UDP_PORT_RANGE")); raw != "" {
		if a, b, ok := parsePortRange(raw); ok && (b-a+1) <= MaxUDPRelayPortSpan {
			return a, b
		}
	}
	return DefaultUDPRelayPortStart, DefaultUDPRelayPortEnd
}

// ResolveUDPRelayPortRange 解析并校验 SOCKS5 入站的 UDP 中继端口池范围（未开启 UDP 返回 0, 0, nil）。
func ResolveUDPRelayPortRange(rawSettings json.RawMessage) (int, int, error) {
	var settings wire.Socks5Settings
	var ext struct {
		UDPRelayPortStart int `json:"udp_relay_port_start"`
		UDPRelayPortEnd   int `json:"udp_relay_port_end"`
	}
	if len(rawSettings) > 0 {
		if err := json.Unmarshal(rawSettings, &settings); err != nil {
			return 0, 0, fmt.Errorf("socks5: parse settings: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &ext)
	}
	if !settings.UDP {
		return 0, 0, nil
	}
	if ext.UDPRelayPortStart != 0 || ext.UDPRelayPortEnd != 0 {
		if ext.UDPRelayPortStart < 1024 || ext.UDPRelayPortEnd > 65535 || ext.UDPRelayPortEnd < ext.UDPRelayPortStart {
			return 0, 0, fmt.Errorf("socks5: invalid udp_relay_port range [%d-%d]", ext.UDPRelayPortStart, ext.UDPRelayPortEnd)
		}
		if span := ext.UDPRelayPortEnd - ext.UDPRelayPortStart + 1; span > MaxUDPRelayPortSpan {
			return 0, 0, fmt.Errorf("socks5: udp_relay_port range [%d-%d] span %d exceeds max %d", ext.UDPRelayPortStart, ext.UDPRelayPortEnd, span, MaxUDPRelayPortSpan)
		}
		return ext.UDPRelayPortStart, ext.UDPRelayPortEnd, nil
	}
	a, b := DefaultUDPRelayPortRange()
	return a, b, nil
}

func parsePortRange(raw string) (int, int, bool) {
	parts := strings.SplitN(strings.TrimSpace(raw), "-", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	a, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	b, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || a < 1024 || b > 65535 || b < a {
		return 0, 0, false
	}
	return a, b, true
}

func init() {
	core.Register(wire.ProtoSocks5, New)
}

type Inbound struct {
	tag          string
	listen       string
	port         int
	settings     wire.Socks5Settings
	udpPoolStart int
	udpPoolEnd   int
	udpPoolCur   atomic.Uint64
	env          core.Env

	users     atomic.Pointer[map[string]core.User]
	ipBlocker atomic.Pointer[ipblock.Blocker]

	mu     sync.Mutex
	ln     net.Listener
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
	poolStart, poolEnd, err := ResolveUDPRelayPortRange(cfg.Settings)
	if err != nil {
		return nil, err
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "::"
	}
	inb := &Inbound{
		tag:          cfg.Tag,
		listen:       listen,
		port:         cfg.Port,
		settings:     settings,
		udpPoolStart: poolStart,
		udpPoolEnd:   poolEnd,
		env:          env,
	}
	_ = inb.UpdateUsers(cfg.Users)
	return inb, nil
}

// UDPRelayPortRange 返回当前 SOCKS5 入站的受控 UDP 中继端口池范围（未开启 UDP 时返回 0, 0）。
func (i *Inbound) UDPRelayPortRange() (int, int) {
	if !i.settings.UDP {
		return 0, 0
	}
	return i.udpPoolStart, i.udpPoolEnd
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
	runCtx, cancel := context.WithCancel(ctx)
	i.mu.Lock()
	i.ln = ln
	i.cancel = cancel
	i.mu.Unlock()

	i.wg.Add(1)
	go func() {
		defer i.wg.Done()
		i.acceptLoop(runCtx, ln)
	}()
	return nil
}

// ExportListeners 导出 TCP 监听 socket 副本供平滑升级传递给新进程。
func (i *Inbound) ExportListeners() ([]fdpass.ExportedFD, error) {
	i.mu.Lock()
	ln := i.ln
	i.mu.Unlock()
	tcpLn, ok := ln.(*net.TCPListener)
	if !ok || tcpLn == nil {
		return nil, nil
	}
	f, err := tcpLn.File()
	if err != nil {
		return nil, fmt.Errorf("socks5: dup tcp listener: %w", err)
	}
	return []fdpass.ExportedFD{{
		Tag:     i.tag,
		Network: "tcp",
		Listen:  i.listen,
		Port:    i.port,
		File:    f,
	}}, nil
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
	cancel := i.cancel
	i.ln = nil
	i.cancel = nil
	i.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if ln != nil {
		err = ln.Close()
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

	// 中继地址使用与客户端相连的本地 IP
	localAP, err := netip.ParseAddrPort(tcpConn.LocalAddr().String())
	if err != nil {
		_ = writeReply(tcpConn, repCmdNotSupport, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		return
	}
	localIP := localAP.Addr().Unmap()
	network := "udp4"
	if localIP.Is6() {
		network = "udp6"
	}
	udpLn, err := i.listenUDPRelay(network, localIP)
	if err != nil {
		i.env.Logger.Warn("socks5 udp associate listen failed", "inbound", i.tag, "err", err)
		_ = writeReply(tcpConn, repGeneralFailure, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		return
	}

	boundAP, err := netip.ParseAddrPort(udpLn.LocalAddr().String())
	if err != nil {
		_ = udpLn.Close()
		return
	}
	if err := writeReply(tcpConn, repSuccess, netip.AddrPortFrom(localIP, boundAP.Port())); err != nil {
		_ = udpLn.Close()
		return
	}

	pc := &socks5PacketConn{
		conn:     udpLn,
		clientIP: clientAP.Addr().Unmap(),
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
	_ = tcpConn.Close()
	<-ctrlDone
}

type socks5PacketConn struct {
	conn     *net.UDPConn
	clientIP netip.Addr
	readBuf  []byte // 单读者复用的 UDP 接收缓冲，避免每包分配 ~64KB

	mu         sync.RWMutex
	clientAddr *net.UDPAddr
}

func (p *socks5PacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	need := len(b) + 300
	if cap(p.readBuf) < need {
		p.readBuf = make([]byte, need)
	}
	raw := p.readBuf[:need]
	for {
		n, addr, err := p.conn.ReadFromUDP(raw)
		if err != nil {
			return 0, core.Destination{}, err
		}
		fromIP, ok := netip.AddrFromSlice(addr.IP)
		if !ok || fromIP.Unmap() != p.clientIP {
			// 只接受来自 TCP 控制连接客户端 IP 的包
			continue
		}
		// M23：若已锁定客户端 UDP 端点，拒绝同 IP 不同端口的数据报（防共享 NAT 串包/劫持）；
		// 未锁定时也必须先完整校验并解码报文，仅在首个合法数据报后才锁定来源端点。
		p.mu.RLock()
		locked := p.clientAddr
		p.mu.RUnlock()
		if locked != nil && (locked.Port != addr.Port || !locked.IP.Equal(addr.IP)) {
			continue
		}

		dst, payload, err := decodeUDPPacket(raw[:n])
		if err != nil {
			continue
		}
		if locked == nil {
			p.mu.Lock()
			if p.clientAddr == nil {
				p.clientAddr = &net.UDPAddr{
					IP:   append(net.IP(nil), addr.IP...),
					Port: addr.Port,
					Zone: addr.Zone,
				}
			} else if p.clientAddr.Port != addr.Port || !p.clientAddr.IP.Equal(addr.IP) {
				p.mu.Unlock()
				continue
			}
			p.mu.Unlock()
		}
		copied := copy(b, payload)
		return copied, dst, nil
	}
}

func (p *socks5PacketConn) WritePacket(b []byte, src core.Destination) (int, error) {
	p.mu.RLock()
	clientAddr := p.clientAddr
	p.mu.RUnlock()
	if clientAddr == nil {
		return 0, nil
	}
	pkt, err := encodeUDPPacket(src, b)
	if err != nil {
		return 0, err
	}
	if _, err := p.conn.WriteToUDP(pkt, clientAddr); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *socks5PacketConn) Close() error {
	return p.conn.Close()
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

// listenUDPRelay 从受控端口池 [udpPoolStart, udpPoolEnd] 中轮询分配一个可用 UDP 中继端口（M22），
// 确保 PortGuard 只需放行受控范围而不会丢弃 SOCKS5 UDP ASSOCIATE 流量。
func (i *Inbound) listenUDPRelay(network string, localIP netip.Addr) (*net.UDPConn, error) {
	start, end := i.udpPoolStart, i.udpPoolEnd
	if start < 1024 || end > 65535 || end < start {
		start, end = DefaultUDPRelayPortRange()
	}
	span := end - start + 1
	base := int(i.udpPoolCur.Add(1)-1) % span
	var lastErr error
	for offset := 0; offset < span; offset++ {
		port := start + (base+offset)%span
		ln, err := net.ListenUDP(network, &net.UDPAddr{IP: localIP.AsSlice(), Port: port})
		if err == nil {
			return ln, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("socks5 udp relay pool [%d-%d] exhausted: %w", start, end, lastErr)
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
