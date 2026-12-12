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

	// MaxUDPFallbackPortSpan 是同 IP 并发未锁定歧义场景下，可选独立临时 UDP 端口池的最大跨度（供 PortGuard 放行）。
	MaxUDPFallbackPortSpan = 256

	defaultPendingTimeout       = 30 * time.Second
	defaultMaxPendingPerIP      = 64
	defaultClosedCooldown       = 30 * time.Second
	maxRecentlyClosedEntries    = 4096
	defaultRebindIdleThreshold  = 2 * time.Second
	dropLogRateLimitInterval    = 5 * time.Second
	smallUDPPacketPoolBufSize   = 2048
	stackUDPEncodeMaxPayloadLen = 1800
)

var (
	// ADV-04：包级哨兵错误，避免畸形 UDP 报文路径每包调用 errors.New 触发堆分配。
	errShortUDPPacket     = errors.New("short udp packet")
	errUnsupportedUDPFrag = errors.New("unsupported udp frag")
	errShortIPv4          = errors.New("short ipv4")
	errShortIPv6          = errors.New("short ipv6")
	errShortDomainLen     = errors.New("short domain len")
	errShortDomain        = errors.New("short domain")
	errUnsupportedATYP    = errors.New("unsupported atyp")
	errDomainTooLong      = errors.New("domain too long")
	errTooManyPending        = errors.New("too many pending udp associations for client ip")
	errAmbiguousPending        = errors.New("ambiguous pending udp association for client ip")
	errFallbackRangeRequired   = errors.New("socks5: ambiguous udp association requires configured udp_fallback_port range while portguard is active")
	errFallbackPortQuarantined = errors.New("socks5: fallback udp port quarantined for cross-user cooldown")

	monoBase = time.Now()

	// ADV-05：小包接收池，避免 10k+ pps 热路径上行每包分配 payload 切片。
	smallPktPool = sync.Pool{
		New: func() any {
			b := make([]byte, smallUDPPacketPoolBufSize)
			return &b
		},
	}
	// 独占临时 UDP 端口（歧义回退路径）按需借还的 64KB 读缓冲，保持空闲零常驻。
	rawUDPBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 65535)
			return &b
		},
	}
)

func monoNowNano() int64 {
	return time.Since(monoBase).Nanoseconds()
}

// ResolveUDPRelayPort 解析并校验 SOCKS5 入站的单个主 UDP 中继端口（未开启 UDP 返回 0, nil）。
// 默认复用与该入站 TCP 监听端口相同的端口号；也可通过可选字段 udp_port 指定单个独立端口。
func ResolveUDPRelayPort(tcpPort int, rawSettings json.RawMessage) (int, error) {
	p, _, _, err := ResolveUDPRelayPorts(tcpPort, rawSettings)
	return p, err
}

// ResolveUDPRelayPorts 解析并校验 SOCKS5 入站的主 UDP 中继端口与可选歧义回退临时端口范围（供 PortGuard 放行与冲突校验）。
// 未开启 UDP 返回 0, 0, 0, nil；未配置回退范围时 fbStart=0, fbEnd=0（由内核分配临时端口）。
func ResolveUDPRelayPorts(tcpPort int, rawSettings json.RawMessage) (primary, fbStart, fbEnd int, err error) {
	var settings wire.Socks5Settings
	var ext struct {
		UDPPort              int `json:"udp_port"`
		UDPFallbackPortStart int `json:"udp_fallback_port_start"`
		UDPFallbackPortEnd   int `json:"udp_fallback_port_end"`
	}
	if len(rawSettings) > 0 {
		if err := json.Unmarshal(rawSettings, &settings); err != nil {
			return 0, 0, 0, fmt.Errorf("socks5: parse settings: %w", err)
		}
		_ = json.Unmarshal(rawSettings, &ext)
	}
	if !settings.UDP {
		return 0, 0, 0, nil
	}
	primary = tcpPort
	if ext.UDPPort != 0 {
		if ext.UDPPort < 1 || ext.UDPPort > 65535 {
			return 0, 0, 0, fmt.Errorf("socks5: invalid udp_port %d", ext.UDPPort)
		}
		primary = ext.UDPPort
	}
	if ext.UDPFallbackPortStart != 0 || ext.UDPFallbackPortEnd != 0 {
		if ext.UDPFallbackPortStart < 1024 || ext.UDPFallbackPortEnd > 65535 || ext.UDPFallbackPortEnd < ext.UDPFallbackPortStart {
			return 0, 0, 0, fmt.Errorf("socks5: invalid udp_fallback_port range [%d-%d]", ext.UDPFallbackPortStart, ext.UDPFallbackPortEnd)
		}
		if span := ext.UDPFallbackPortEnd - ext.UDPFallbackPortStart + 1; span > MaxUDPFallbackPortSpan {
			return 0, 0, 0, fmt.Errorf("socks5: udp_fallback_port range [%d-%d] span %d exceeds max %d", ext.UDPFallbackPortStart, ext.UDPFallbackPortEnd, span, MaxUDPFallbackPortSpan)
		}
		if primary > 0 && primary >= ext.UDPFallbackPortStart && primary <= ext.UDPFallbackPortEnd {
			return 0, 0, 0, fmt.Errorf("socks5: udp_fallback_port range [%d-%d] overlaps primary udp port %d", ext.UDPFallbackPortStart, ext.UDPFallbackPortEnd, primary)
		}
		fbStart = ext.UDPFallbackPortStart
		fbEnd = ext.UDPFallbackPortEnd
	}
	return primary, fbStart, fbEnd, nil
}

func init() {
	core.Register(wire.ProtoSocks5, New)
}

type Inbound struct {
	tag              string
	listen           string
	port             int
	udpPort          int // 0 表示默认与 TCP 端口相同
	udpFallbackStart     int // 可选歧义回退端口池起点（0 表示由内核分配临时端口）
	udpFallbackEnd       int
	udpFallbackCur       atomic.Uint64
	requireFallbackRange atomic.Bool // PortGuard 生效时禁止回退到未放行的内核 :0 临时端口
	settings             wire.Socks5Settings
	env              core.Env

	users     atomic.Pointer[map[string]core.User]
	ipBlocker atomic.Pointer[ipblock.Blocker]

	mu          sync.Mutex
	ln          net.Listener
	udpHub      *udpRelayHub
	udpReadDone chan struct{}
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

func New(cfg core.InboundConfig, env core.Env) (core.Inbound, error) {
	var settings wire.Socks5Settings
	if len(cfg.Settings) > 0 {
		if err := json.Unmarshal(cfg.Settings, &settings); err != nil {
			return nil, fmt.Errorf("socks5: parse settings: %w", err)
		}
	}
	udpPort, fbStart, fbEnd, err := ResolveUDPRelayPorts(cfg.Port, cfg.Settings)
	if err != nil {
		return nil, err
	}
	listen := cfg.Listen
	if listen == "" {
		listen = "::"
	}
	inb := &Inbound{
		tag:              cfg.Tag,
		listen:           listen,
		port:             cfg.Port,
		udpPort:          udpPort,
		udpFallbackStart: fbStart,
		udpFallbackEnd:   fbEnd,
		settings:         settings,
		env:              env,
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

// SetRequireAllowedFallbackRange 告知入站当前是否开启 PortGuard：
// 开启时，同 IP 歧义未锁定关联只能使用已配置并由 PortGuard 放行的 udp_fallback_port 范围，
// 未配置时直接拒绝并回 RFC 1928 repGeneralFailure，避免返回被 PortGuard 拦截的内核 :0 端口。
func (i *Inbound) SetRequireAllowedFallbackRange(require bool) {
	i.requireFallbackRange.Store(require)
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
		adoptedUDP := false
		if prov := fdpass.FromContext(ctx); prov != nil {
			if inherited, ok := prov.TakeUDP(i.tag, i.listen, targetUDPPort); ok {
				udpConn = inherited
				adoptedUDP = true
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
		if adoptedUDP {
			// H13：继承父进程共享 UDP FD 时恢复 O_NONBLOCK 并排空内核接收队列中滞留的上一代旧报文。
			if raw, err := udpConn.SyscallConn(); err == nil {
				_ = raw.Control(func(fd uintptr) {
					_ = syscall.SetNonblock(int(fd), true)
				})
			}
			drainStaleUDPPackets(udpConn)
		}
		hub = newUDPRelayHub(udpConn, i.env.Logger)
		if adoptedUDP {
			// H13：跨代切换后在冷却期内隔离继承的共享端口，无法唯一确认归属的新关联一律走独立回退端口（或无范围时拒绝）。
			hub.markAdoptedQuarantine()
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	var udpReadDone chan struct{}
	if hub != nil {
		udpReadDone = make(chan struct{})
	}
	i.mu.Lock()
	i.ln = ln
	i.udpHub = hub
	i.udpReadDone = udpReadDone
	i.cancel = cancel
	i.mu.Unlock()

	if hub != nil {
		i.wg.Add(1)
		go func(h *udpRelayHub, done chan struct{}) {
			defer close(done)
			defer i.wg.Done()
			h.readLoop()
		}(hub, udpReadDone)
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

// PauseSharedUDPForSwitchover 在平滑升级 PrepareSwitchover 阶段（ExportListeners 之前）立刻停止父进程
// 对共享 UDP socket 的读取并结束共享端口上的关联（关闭对应 TCP 控制连接，促客户端重建到子进程），
// 消除父子进程同时读同一共享 UDP socket 的双读窗口（N25）；不关闭底层 UDP FD 以便 ExportListeners 导出，
// 且保留独占回退端口上的关联在父进程继续排空。若切换失败可调用 ResumeSharedUDPAfterSwitchover 恢复。
func (i *Inbound) PauseSharedUDPForSwitchover() {
	i.mu.Lock()
	hub := i.udpHub
	udpReadDone := i.udpReadDone
	i.mu.Unlock()
	if hub == nil {
		return
	}
	hub.pause()
	if udpReadDone != nil {
		<-udpReadDone
	}
}

// ResumeSharedUDPAfterSwitchover 在平滑升级失败回退（RecoverSwitchover）时恢复父进程对共享 UDP socket 的读取。
func (i *Inbound) ResumeSharedUDPAfterSwitchover() {
	i.mu.Lock()
	hub := i.udpHub
	if hub == nil || !hub.resume() {
		i.mu.Unlock()
		return
	}
	readDone := make(chan struct{})
	i.udpReadDone = readDone
	i.mu.Unlock()

	i.wg.Add(1)
	go func(h *udpRelayHub, done chan struct{}) {
		defer close(done)
		defer i.wg.Done()
		h.readLoop()
	}(hub, readDone)
}

// StopAccepting 在平滑升级切换后停止接受新连接（N25）：
// 1. 关闭 TCP 监听 socket；
// 2. 立刻关闭共享 UDP 中继 hub 并等待读循环退出，确保交接后只有子进程一个分发者读取共享 UDP socket，
//    同时结束父进程共享端口上的 UDP 关联（关闭对应 TCP 控制连接，让客户端重建到子进程）；
// 3. 独占回退端口上的 UDP 关联与已建立 TCP 连接保留在父进程继续排空。
func (i *Inbound) StopAccepting() error {
	i.mu.Lock()
	ln := i.ln
	hub := i.udpHub
	udpReadDone := i.udpReadDone
	i.ln = nil
	i.udpHub = nil
	i.udpReadDone = nil
	i.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	if hub != nil {
		if herr := hub.Close(); herr != nil && err == nil {
			err = herr
		}
		if udpReadDone != nil {
			<-udpReadDone
		}
	}
	return err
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
		if i.env.Logger != nil {
			i.env.Logger.Debug("socks5 auth failed",
				"inbound", i.tag,
				"username", username,
				"remote", conn.RemoteAddr().String(),
			)
		}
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

	// 中继地址使用与客户端相连的本地 IP
	localAP, err := netip.ParseAddrPort(tcpConn.LocalAddr().String())
	if err != nil {
		_ = writeReply(tcpConn, repCmdNotSupport, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		return
	}
	localIP := localAP.Addr().Unmap()
	clientIP := clientAP.Addr().Unmap()

	var (
		pc        core.PacketConn
		relayPort uint16
	)
	muxPC, err := hub.register(clientIP, initDst.Port, user.ID)
	switch {
	case err == nil:
		pc = muxPC
		relayPort = hub.port
	case errors.Is(err, errAmbiguousPending):
		// ADV-01：同 IP 已有待锁定关联或显式端口冲突时，不得猜测；为该歧义关联分配独立临时 UDP 端口。
		if !hub.reserveDedicatedPending(clientIP) {
			if i.env.Logger != nil {
				i.env.Logger.Debug("socks5 udp associate rejected: pending limit reached",
					"inbound", i.tag, "user_id", user.ID, "remote", clientAP.String())
			}
			_ = writeReply(tcpConn, repGeneralFailure, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
			return
		}
		fbConn, ferr := i.listenFallbackUDP(hub, localIP, clientIP, initDst.Port, user.ID)
		if ferr != nil {
			hub.releaseDedicated(clientIP, true)
			if i.env.Logger != nil {
				i.env.Logger.Warn("socks5 udp fallback listen failed",
					"inbound", i.tag, "user_id", user.ID, "remote", clientAP.String(), "err", ferr)
			}
			_ = writeReply(tcpConn, repGeneralFailure, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
			return
		}
		relayPort = uint16(fbConn.LocalAddr().(*net.UDPAddr).Port)
		if hub.inAdoptedQuarantine() && i.env.Logger != nil {
			// R5-12 已知限制：平滑升级跨代继承共享 UDP FD 后未同步旧进程独占回退租约表，
			// 在跨代保护期内分配回退端口时输出 ERROR 日志以便运维定位潜在跨用户迟到包风险。
			i.env.Logger.Error("socks5 cross-generation udp fallback port allocated without inherited dedicated lease table",
				"inbound", i.tag,
				"user_id", user.ID,
				"remote", clientAP.String(),
				"relay_port", relayPort,
				"explicit_dst_port", initDst.Port,
				"fallback_range_start", i.udpFallbackStart,
				"fallback_range_end", i.udpFallbackEnd,
			)
		}
		pc = newDedicatedUDPPacketConn(fbConn, relayPort, clientIP, initDst.Port, user.ID, hub, hub.pendingTimeout)
	default:
		if i.env.Logger != nil {
			i.env.Logger.Debug("socks5 udp associate register failed",
				"inbound", i.tag, "user_id", user.ID, "remote", clientAP.String(), "err", err)
		}
		_ = writeReply(tcpConn, repGeneralFailure, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
		return
	}

	_ = tcpConn.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	werr := writeReply(tcpConn, repSuccess, netip.AddrPortFrom(localIP, relayPort))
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

// listenFallbackUDP 为同 IP 并发未锁定歧义或跨代隔离场景分配独占临时 UDP 端口：
// 若配置了 udp_fallback_port_start/end 则在该受控小范围内轮询绑定（跳过仍处于跨用户退役隔离期的端口，H13）；
// 否则在未开启 PortGuard 时由内核分配临时端口（:0），同样避开跨用户隔离期端口，无法唯一确认时拒绝复用。
func (i *Inbound) listenFallbackUDP(hub *udpRelayHub, localIP, clientIP netip.Addr, explicitPort uint16, userID int64) (*net.UDPConn, error) {
	network := "udp4"
	if localIP.Is6() {
		network = "udp6"
	}
	if i.udpFallbackStart > 0 && i.udpFallbackEnd >= i.udpFallbackStart {
		span := i.udpFallbackEnd - i.udpFallbackStart + 1
		base := int(i.udpFallbackCur.Add(1)-1) % span
		var lastErr error
		quarantinedCount := 0
		for offset := 0; offset < span; offset++ {
			port := i.udpFallbackStart + (base+offset)%span
			if hub != nil && !hub.canReuseFallbackPort(uint16(port), clientIP, explicitPort, userID) {
				quarantinedCount++
				continue
			}
			ln, err := net.ListenUDP(network, &net.UDPAddr{IP: localIP.AsSlice(), Port: port})
			if err == nil {
				return ln, nil
			}
			lastErr = err
		}
		if lastErr == nil && quarantinedCount > 0 {
			return nil, fmt.Errorf("socks5 udp fallback range [%d-%d]: %w", i.udpFallbackStart, i.udpFallbackEnd, errFallbackPortQuarantined)
		}
		return nil, fmt.Errorf("socks5 udp fallback range [%d-%d] exhausted: %w", i.udpFallbackStart, i.udpFallbackEnd, lastErr)
	}
	if i.requireFallbackRange.Load() {
		return nil, errFallbackRangeRequired
	}
	const maxKernelAttempts = 16
	var rejected []*net.UDPConn
	defer func() {
		for _, c := range rejected {
			_ = c.Close()
		}
	}()
	for attempt := 0; attempt < maxKernelAttempts; attempt++ {
		ln, err := net.ListenUDP(network, &net.UDPAddr{IP: localIP.AsSlice(), Port: 0})
		if err != nil {
			return nil, err
		}
		port := uint16(ln.LocalAddr().(*net.UDPAddr).Port)
		if hub == nil || hub.canReuseFallbackPort(port, clientIP, explicitPort, userID) {
			return ln, nil
		}
		// 暂保持占用以促使内核在下一次 :0 分配时挑选不同端口
		rejected = append(rejected, ln)
	}
	return nil, errFallbackPortQuarantined
}

// drainStaleUDPPackets 在继承父进程共享 UDP FD 或从暂停恢复前非阻塞排空内核接收队列中的旧报文（H13）。
func drainStaleUDPPackets(conn *net.UDPConn) {
	if conn == nil {
		return
	}
	var scratch [2048]byte
	_ = conn.SetReadDeadline(time.Unix(1, 0))
	for i := 0; i < 4096; i++ {
		if _, _, err := conn.ReadFromUDPAddrPort(scratch[:]); err != nil {
			break
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
}

type muxUDPPacket struct {
	dst  core.Destination
	data []byte
	buf  *[]byte // 非 nil 时归还给 smallPktPool（ADV-05）
}

type closedCooldownEntry struct {
	expiresNano int64
	userID      int64
}

// fallbackPortLease 记录独占回退 UDP 端口关闭后的退役隔离条目（H13），
// 在冷却期内禁止同 NAT IP 的其他用户在无法唯一确认来源时复用该本地中继端口。
type fallbackPortLease struct {
	clientIP    netip.Addr
	userID      int64
	pinnedAP    netip.AddrPort
	expiresNano int64
}

// udpRelayHub 为单个 SOCKS5 入站复用一个共享 UDP 中继端口，按客户端源端点（netip.AddrPort）
// 精确分发所有无歧义 UDP ASSOCIATE 会话，并确保任何情况下不把数据报归给错误用户/关联（ADV-01~05 / N11 / N25 / H13）。
type udpRelayHub struct {
	conn   *net.UDPConn
	port   uint16
	logger *slog.Logger

	pendingTimeout      time.Duration
	closedCooldown      time.Duration
	rebindIdleThreshold time.Duration
	maxPendingPerIP     int

	mu                     sync.RWMutex
	closed                 bool
	paused                 bool
	adoptedQuarantineUntil int64 // 平滑升级继承共享 UDP FD 后的跨代隔离截止单调时间（H13）
	pinned                 map[netip.AddrPort]*socks5MuxPacketConn
	pinnedByIP             map[netip.Addr]map[netip.AddrPort]*socks5MuxPacketConn
	pending                map[netip.Addr]*socks5MuxPacketConn // 每 IP 最多 1 个共享待锁定槽位，杜绝猜测歧义
	pendingCount           map[netip.Addr]int                  // 含共享待锁定槽位与独占回退未锁定关联的总数
	dedicatedByIP          map[netip.Addr]int                  // 同 IP 活跃的独占回退关联数（用于 NAT 重绑定无歧义判定）
	recentlyClosed         map[netip.AddrPort]closedCooldownEntry
	closedByIP             map[netip.Addr]map[netip.AddrPort]closedCooldownEntry
	ipQuarantine           map[netip.Addr]closedCooldownEntry // pause 时未锁定 pending 关联的 IP 级跨用户隔离（H13）
	fallbackQuarantine     map[uint16][]fallbackPortLease     // 独占回退端口退役隔离表（按本地中继端口索引，H13）

	droppedCount    atomic.Uint64
	lastDropLogNano atomic.Int64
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
		conn:                conn,
		port:                port,
		logger:              logger,
		pendingTimeout:      defaultPendingTimeout,
		closedCooldown:      defaultClosedCooldown,
		rebindIdleThreshold: defaultRebindIdleThreshold,
		maxPendingPerIP:     defaultMaxPendingPerIP,
		pinned:              make(map[netip.AddrPort]*socks5MuxPacketConn),
		pinnedByIP:          make(map[netip.Addr]map[netip.AddrPort]*socks5MuxPacketConn),
		pending:             make(map[netip.Addr]*socks5MuxPacketConn),
		pendingCount:        make(map[netip.Addr]int),
		dedicatedByIP:       make(map[netip.Addr]int),
		recentlyClosed:      make(map[netip.AddrPort]closedCooldownEntry),
		closedByIP:          make(map[netip.Addr]map[netip.AddrPort]closedCooldownEntry),
		ipQuarantine:        make(map[netip.Addr]closedCooldownEntry),
		fallbackQuarantine:  make(map[uint16][]fallbackPortLease),
	}
}

func (h *udpRelayHub) markAdoptedQuarantine() {
	h.mu.Lock()
	if h.closedCooldown > 0 {
		h.adoptedQuarantineUntil = monoNowNano() + int64(h.closedCooldown)
	}
	h.mu.Unlock()
}

func (h *udpRelayHub) inAdoptedQuarantine() bool {
	now := monoNowNano()
	h.mu.RLock()
	active := h.adoptedQuarantineUntil > 0 && now < h.adoptedQuarantineUntil
	h.mu.RUnlock()
	return active
}

func (h *udpRelayHub) register(clientIP netip.Addr, explicitPort uint16, userID int64) (*socks5MuxPacketConn, error) {
	ip := clientIP.Unmap()
	now := monoNowNano()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, net.ErrClosed
	}
	if h.paused {
		// 平滑升级交接窗口内父进程已暂停读取共享 UDP socket，但 TCP 监听仍在接新连接；
		// 此时新关联走独占临时 UDP 端口（在父进程排空），既不与子进程抢读共享 socket，也不中断 50 req/s 零停机探测。
		return nil, errAmbiguousPending
	}
	if h.adoptedQuarantineUntil > 0 && now < h.adoptedQuarantineUntil {
		// H13：子进程继承共享 UDP socket 后在跨代冷却期内无法唯一确认共享端口上的迟到报文归属，
		// 统一走独立回退端口（或在 PortGuard 无回退范围时回 0x01 拒绝复用）。
		return nil, errAmbiguousPending
	}
	if iq, ok := h.ipQuarantine[ip]; ok {
		if now >= iq.expiresNano {
			delete(h.ipQuarantine, ip)
		} else if iq.userID != userID {
			return nil, errAmbiguousPending
		}
	}

	// N11：共享端口上一个客户端 IP 只能对应一个关联；若该 IP 已有任何其他关联
	// （pinned、pending 或独占回退），新关联一律走独占临时 UDP 端口（或在 PortGuard 无回退范围时回 0x01）。
	if h.pending[ip] != nil || len(h.pinnedByIP[ip]) > 0 || h.dedicatedByIP[ip] > 0 {
		return nil, errAmbiguousPending
	}

	// 冷却表按用户隔离：若该 IP 上存在属于其他用户的未过期冷却端点，新关联直接走独占回退，
	// 防止首包被冷却表丢弃或被旧用户迟到包劫持；同一用户的冷却端点允许复用。
	if byIP := h.closedByIP[ip]; len(byIP) > 0 {
		for ap, entry := range byIP {
			if now >= entry.expiresNano {
				delete(byIP, ap)
				delete(h.recentlyClosed, ap)
				continue
			}
			if entry.userID != userID {
				return nil, errAmbiguousPending
			}
		}
		if len(byIP) == 0 {
			delete(h.closedByIP, ip)
		}
	}

	// 1. 显式端点优先：客户端在 UDP ASSOCIATE 中给出非零端口时，直接按 IP:port 绑定，不进入 pending（ADV-01）。
	//    N11：显式端口注册不得清除该端点的冷却记录；不同用户的冷却端点已在上方拦截。
	if explicitPort != 0 {
		ap := netip.AddrPortFrom(ip, explicitPort)
		sess := &socks5MuxPacketConn{
			hub:      h,
			clientIP: ip,
			userID:   userID,
			pinned:   true,
			clientAP: ap,
			rxCh:     make(chan muxUDPPacket, udpMuxSessionQueueCap),
			closed:   make(chan struct{}),
		}
		sess.setRawClientAP(ap)
		sess.lastRxNano.Store(now)
		h.pinned[ap] = sess
		if h.pinnedByIP[ip] == nil {
			h.pinnedByIP[ip] = make(map[netip.AddrPort]*socks5MuxPacketConn)
		}
		h.pinnedByIP[ip][ap] = sess
		return sess, nil
	}

	// 2. 未指定端口：检查每 IP pending 上限。
	if h.pendingCount[ip] >= h.maxPendingPerIP {
		return nil, errTooManyPending
	}

	sess := &socks5MuxPacketConn{
		hub:      h,
		clientIP: ip,
		userID:   userID,
		rxCh:     make(chan muxUDPPacket, udpMuxSessionQueueCap),
		closed:   make(chan struct{}),
	}
	h.pending[ip] = sess
	h.pendingCount[ip]++
	if h.pendingTimeout > 0 {
		sess.armPendingTimer(h.pendingTimeout)
	}
	return sess, nil
}

func (h *udpRelayHub) reserveDedicatedPending(clientIP netip.Addr) bool {
	ip := clientIP.Unmap()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.pendingCount[ip] >= h.maxPendingPerIP {
		return false
	}
	h.pendingCount[ip]++
	h.dedicatedByIP[ip]++
	return true
}

func (h *udpRelayHub) markDedicatedPinned(clientIP netip.Addr) {
	ip := clientIP.Unmap()
	h.mu.Lock()
	if h.pendingCount[ip] > 1 {
		h.pendingCount[ip]--
	} else {
		delete(h.pendingCount, ip)
	}
	h.mu.Unlock()
}

func (h *udpRelayHub) releaseDedicated(clientIP netip.Addr, wasUnpinned bool) {
	h.releaseDedicatedWithCooldown(0, clientIP, 0, netip.AddrPort{}, wasUnpinned)
}

// releaseDedicatedWithCooldown 在独占回退关联关闭时释放计数并将该本地中继端口记入退役隔离表（H13）。
func (h *udpRelayHub) releaseDedicatedWithCooldown(relayPort uint16, clientIP netip.Addr, userID int64, pinnedAP netip.AddrPort, wasUnpinned bool) {
	ip := clientIP.Unmap()
	now := monoNowNano()
	h.mu.Lock()
	if wasUnpinned {
		if h.pendingCount[ip] > 1 {
			h.pendingCount[ip]--
		} else {
			delete(h.pendingCount, ip)
		}
	}
	if h.dedicatedByIP[ip] > 1 {
		h.dedicatedByIP[ip]--
	} else {
		delete(h.dedicatedByIP, ip)
	}
	if relayPort > 0 && userID > 0 && h.closedCooldown > 0 && !h.closed {
		leases := h.pruneFallbackLeasesLocked(relayPort, now)
		if len(h.fallbackQuarantine) >= maxRecentlyClosedEntries && len(leases) == 0 {
			for p := range h.fallbackQuarantine {
				if len(h.pruneFallbackLeasesLocked(p, now)) == 0 {
					delete(h.fallbackQuarantine, p)
				}
				if len(h.fallbackQuarantine) < maxRecentlyClosedEntries {
					break
				}
			}
		}
		leases = append(leases, fallbackPortLease{
			clientIP:    ip,
			userID:      userID,
			pinnedAP:    pinnedAP,
			expiresNano: now + int64(h.closedCooldown),
		})
		h.fallbackQuarantine[relayPort] = leases
		if pinnedAP.IsValid() {
			h.recordClosedLocked(pinnedAP, userID, now)
		}
	}
	h.mu.Unlock()
}

func (h *udpRelayHub) pruneFallbackLeasesLocked(port uint16, now int64) []fallbackPortLease {
	leases := h.fallbackQuarantine[port]
	if len(leases) == 0 {
		return nil
	}
	dst := leases[:0]
	for _, l := range leases {
		if now < l.expiresNano {
			dst = append(dst, l)
		}
	}
	if len(dst) == 0 {
		delete(h.fallbackQuarantine, port)
		return nil
	}
	h.fallbackQuarantine[port] = dst
	return dst
}

// canReuseFallbackPort 检查本地回退中继端口在当前时刻能否安全分配给 (clientIP, explicitPort, userID)（H13）：
// 若同 NAT IP 上存在其他用户尚未过期的退役隔离记录，且无法唯一确认新关联不会收到旧用户迟到包，则拒绝复用。
func (h *udpRelayHub) canReuseFallbackPort(port uint16, clientIP netip.Addr, explicitPort uint16, userID int64) bool {
	ip := clientIP.Unmap()
	now := monoNowNano()
	h.mu.Lock()
	defer h.mu.Unlock()
	leases := h.pruneFallbackLeasesLocked(port, now)
	for _, l := range leases {
		if l.clientIP != ip || l.userID == userID {
			continue
		}
		// 跨用户同 NAT IP 命中该端口冷却：
		// - 未指定显式端口（explicitPort==0）：无法唯一确认首包归属，拒绝复用；
		// - 旧关联关闭前未锁定（!l.pinnedAP.IsValid()）：旧端点未知，拒绝复用；
		// - 显式端口与旧关联端点重合：拒绝复用。
		if explicitPort == 0 || !l.pinnedAP.IsValid() || l.pinnedAP.Port() == explicitPort {
			return false
		}
	}
	return true
}

// isFallbackEndpointCrossUserCooldown 作为独占回退端口读路径的纵深防御，拦截属于其他用户冷却期的迟到源端点。
func (h *udpRelayHub) isFallbackEndpointCrossUserCooldown(port uint16, srcAP netip.AddrPort, userID int64) bool {
	now := monoNowNano()
	h.mu.RLock()
	defer h.mu.RUnlock()
	if entry, ok := h.recentlyClosed[srcAP]; ok && now < entry.expiresNano && entry.userID != userID {
		return true
	}
	ip := srcAP.Addr()
	for _, l := range h.fallbackQuarantine[port] {
		if now >= l.expiresNano || l.clientIP != ip || l.userID == userID {
			continue
		}
		if !l.pinnedAP.IsValid() || l.pinnedAP == srcAP {
			return true
		}
	}
	return false
}

func (h *udpRelayHub) deleteClosedLocked(ap netip.AddrPort) {
	delete(h.recentlyClosed, ap)
	ip := ap.Addr()
	if m := h.closedByIP[ip]; m != nil {
		delete(m, ap)
		if len(m) == 0 {
			delete(h.closedByIP, ip)
		}
	}
}

// recordClosedLocked 记录近期关闭的客户端端点及原属用户 ID 至冷却表（需持有 h.mu 写锁）。
func (h *udpRelayHub) recordClosedLocked(ap netip.AddrPort, userID int64, now int64) {
	if !ap.IsValid() || h.closedCooldown <= 0 {
		return
	}
	if len(h.recentlyClosed) >= maxRecentlyClosedEntries {
		for k, entry := range h.recentlyClosed {
			if now >= entry.expiresNano {
				h.deleteClosedLocked(k)
			}
		}
		if len(h.recentlyClosed) >= maxRecentlyClosedEntries {
			for k := range h.recentlyClosed {
				h.deleteClosedLocked(k)
				if len(h.recentlyClosed) < maxRecentlyClosedEntries {
					break
				}
			}
		}
	}
	entry := closedCooldownEntry{
		expiresNano: now + int64(h.closedCooldown),
		userID:      userID,
	}
	h.recentlyClosed[ap] = entry
	ip := ap.Addr()
	if h.closedByIP[ip] == nil {
		h.closedByIP[ip] = make(map[netip.AddrPort]closedCooldownEntry)
	}
	h.closedByIP[ip][ap] = entry
}

func (h *udpRelayHub) unregister(sess *socks5MuxPacketConn) {
	sess.stopPendingTimer()
	h.mu.Lock()
	defer h.mu.Unlock()
	if sess.pinned {
		if h.pinned[sess.clientAP] == sess {
			delete(h.pinned, sess.clientAP)
			if m := h.pinnedByIP[sess.clientIP]; m != nil {
				delete(m, sess.clientAP)
				if len(m) == 0 {
					delete(h.pinnedByIP, sess.clientIP)
				}
			}
			h.recordClosedLocked(sess.clientAP, sess.userID, monoNowNano())
		}
		return
	}
	if h.pending[sess.clientIP] == sess {
		delete(h.pending, sess.clientIP)
		if h.pendingCount[sess.clientIP] > 1 {
			h.pendingCount[sess.clientIP]--
		} else {
			delete(h.pendingCount, sess.clientIP)
		}
	}
}

func (h *udpRelayHub) isStopped() bool {
	h.mu.RLock()
	stopped := h.closed || h.paused
	h.mu.RUnlock()
	return stopped
}

// pause 在平滑升级 PrepareSwitchover 阶段暂停共享 UDP socket 读取并结束共享端口关联，
// 但不关闭 h.conn（以便 ExportListeners 导出及失败时 resume 恢复）。
// H13：暂停时将所有已绑定端点记入冷却表、将未锁定 pending 关联记入 IP 级隔离表，避免切换失败恢复后丢失跨用户冷却。
func (h *udpRelayHub) pause() {
	now := monoNowNano()
	h.mu.Lock()
	if h.closed || h.paused {
		h.mu.Unlock()
		return
	}
	h.paused = true
	sessions := make([]*socks5MuxPacketConn, 0, len(h.pinned)+len(h.pending))
	for _, s := range h.pinned {
		sessions = append(sessions, s)
		h.recordClosedLocked(s.clientAP, s.userID, now)
	}
	for ip, s := range h.pending {
		sessions = append(sessions, s)
		if h.closedCooldown > 0 {
			h.ipQuarantine[ip] = closedCooldownEntry{
				expiresNano: now + int64(h.closedCooldown),
				userID:      s.userID,
			}
		}
		if h.pendingCount[ip] > 1 {
			h.pendingCount[ip]--
		} else {
			delete(h.pendingCount, ip)
		}
	}
	clear(h.pinned)
	clear(h.pinnedByIP)
	clear(h.pending)
	h.mu.Unlock()

	for _, s := range sessions {
		s.closeLocal()
	}
	// 设置过期读截止，立刻唤醒阻塞在 ReadFromUDPAddrPort 中的 readLoop 退出，而不关闭底层 socket。
	_ = h.conn.SetReadDeadline(time.Now().Add(-time.Second))
}

// resume 在平滑升级失败回退（RecoverSwitchover）时恢复非阻塞标志、排空暂停期间滞留旧报文、清除读截止并允许重启 readLoop。
func (h *udpRelayHub) resume() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || !h.paused {
		return false
	}
	// ExportListeners 中 conn.File() 会在共享文件描述上清除 O_NONBLOCK，
	// 恢复读循环前必须重新置回非阻塞模式，否则后续 SetReadDeadline 无法唤醒阻塞在 recvfrom 的协程。
	if raw, err := h.conn.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = syscall.SetNonblock(int(fd), true)
		})
	}
	// H13：排空暂停期间滞留在内核接收队列中的旧报文，再允许新读循环启动。
	drainStaleUDPPackets(h.conn)
	h.paused = false
	_ = h.conn.SetReadDeadline(time.Time{})
	return true
}

func (h *udpRelayHub) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	h.paused = false
	sessions := make([]*socks5MuxPacketConn, 0, len(h.pinned)+len(h.pending))
	for _, s := range h.pinned {
		sessions = append(sessions, s)
	}
	for _, s := range h.pending {
		sessions = append(sessions, s)
	}
	clear(h.pinned)
	clear(h.pinnedByIP)
	clear(h.pending)
	clear(h.pendingCount)
	clear(h.dedicatedByIP)
	clear(h.recentlyClosed)
	clear(h.closedByIP)
	clear(h.ipQuarantine)
	clear(h.fallbackQuarantine)
	h.mu.Unlock()

	for _, s := range sessions {
		s.closeLocal()
	}
	return h.conn.Close()
}

// noteDropped 对丢弃的伪造/未匹配/冷却期数据报做速率受限的调试日志计数（零热路径分配，ADV-04）。
func (h *udpRelayHub) noteDropped(reason string, srcAP netip.AddrPort) {
	cnt := h.droppedCount.Add(1)
	if h.logger == nil {
		return
	}
	now := monoNowNano()
	last := h.lastDropLogNano.Load()
	if now-last < int64(dropLogRateLimitInterval) {
		return
	}
	if h.lastDropLogNano.CompareAndSwap(last, now) {
		n := h.droppedCount.Swap(0)
		if n == 0 {
			n = cnt
		}
		h.logger.Debug("socks5 udp relay dropped datagrams",
			"count", n,
			"last_reason", reason,
			"last_src", srcAP.String(),
		)
	}
}

func (h *udpRelayHub) readLoop() {
	raw := make([]byte, 65535)
	for {
		n, rawAP, err := h.conn.ReadFromUDPAddrPort(raw)
		if err != nil {
			if h.isStopped() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		srcAP := netip.AddrPortFrom(rawAP.Addr().Unmap(), rawAP.Port())
		srcIP := srcAP.Addr()

		// ADV-04：先只读查表再解码，未关联/伪造源零分配、零解码直接丢弃。
		h.mu.RLock()
		sess := h.pinned[srcAP]
		canBindOrRebind := false
		if sess == nil {
			if h.pending[srcIP] != nil {
				canBindOrRebind = true
			} else if len(h.pinnedByIP[srcIP]) == 1 && h.dedicatedByIP[srcIP] == 0 {
				canBindOrRebind = true
			}
		}
		h.mu.RUnlock()

		if sess == nil && !canBindOrRebind {
			h.noteDropped("unassociated", srcAP)
			continue
		}

		// M23：先完整校验并解码 SOCKS5 UDP 报文头，畸形或分片报文直接丢弃，不触发锁定或重绑定。
		dst, payload, err := decodeUDPPacket(raw[:n])
		if err != nil {
			h.noteDropped("malformed", srcAP)
			continue
		}

		now := monoNowNano()
		if sess != nil {
			// 已锁定快路径：仅更新活跃时间戳与原始返回地址（兼容显式绑定首次收包）
			sess.setRawClientAP(rawAP)
			sess.lastRxNano.Store(now)
		} else {
			// 慢路径：尝试锁定唯一 pending 关联或执行无歧义单会话 NAT 重绑定
			h.mu.Lock()
			sess = h.pinned[srcAP]
			if sess != nil {
				sess.setRawClientAP(rawAP)
				sess.lastRxNano.Store(now)
				h.mu.Unlock()
			} else {
				if ps := h.pending[srcIP]; ps != nil {
					// ADV-02 / f2：冷却表仅拦截跨用户认领；同一用户复用内核临时端口时允许认领。
					if entry, ok := h.recentlyClosed[srcAP]; ok {
						if now < entry.expiresNano {
							if entry.userID != ps.userID {
								h.mu.Unlock()
								h.noteDropped("closed_cooldown", srcAP)
								continue
							}
						} else {
							h.deleteClosedLocked(srcAP)
						}
					}
					delete(h.pending, srcIP)
					if h.pendingCount[srcIP] > 1 {
						h.pendingCount[srcIP]--
					} else {
						delete(h.pendingCount, srcIP)
					}
					ps.stopPendingTimer()
					ps.pinned = true
					ps.clientAP = srcAP
					ps.setRawClientAP(rawAP)
					ps.lastRxNano.Store(now)
					h.pinned[srcAP] = ps
					if h.pinnedByIP[srcIP] == nil {
						h.pinnedByIP[srcIP] = make(map[netip.AddrPort]*socks5MuxPacketConn)
					}
					h.pinnedByIP[srcIP][srcAP] = ps
					sess = ps
					h.mu.Unlock()
				} else if m := h.pinnedByIP[srcIP]; len(m) == 1 && h.dedicatedByIP[srcIP] == 0 {
					// ADV-03：仅当该 IP 无其他关联（唯一 pinned、无 pending、无独占回退）且原端点已静默超过阈值时允许 NAT 重绑定
					var oldAP netip.AddrPort
					var singleSess *socks5MuxPacketConn
					for k, v := range m {
						oldAP, singleSess = k, v
					}
					if entry, ok := h.recentlyClosed[srcAP]; ok {
						if now < entry.expiresNano {
							if entry.userID != singleSess.userID {
								h.mu.Unlock()
								h.noteDropped("closed_cooldown", srcAP)
								continue
							}
						} else {
							h.deleteClosedLocked(srcAP)
						}
					}
					if now-singleSess.lastRxNano.Load() < int64(h.rebindIdleThreshold) {
						h.mu.Unlock()
						h.noteDropped("rebind_active_reject", srcAP)
						continue
					}
					delete(h.pinned, oldAP)
					delete(m, oldAP)
					h.recordClosedLocked(oldAP, singleSess.userID, now)
					singleSess.clientAP = srcAP
					singleSess.setRawClientAP(rawAP)
					singleSess.lastRxNano.Store(now)
					h.pinned[srcAP] = singleSess
					m[srcAP] = singleSess
					sess = singleSess
					h.mu.Unlock()
				} else {
					h.mu.Unlock()
					h.noteDropped("unassociated", srcAP)
					continue
				}
			}
		}

		// ADV-05：小包（<=2048B）从 sync.Pool 借缓冲，消除高 PPS 上行每包堆分配
		var pkt muxUDPPacket
		pkt.dst = dst
		if len(payload) <= smallUDPPacketPoolBufSize {
			bp := smallPktPool.Get().(*[]byte)
			buf := (*bp)[:len(payload)]
			copy(buf, payload)
			pkt.data = buf
			pkt.buf = bp
		} else {
			data := make([]byte, len(payload))
			copy(data, payload)
			pkt.data = data
		}
		select {
		case <-sess.closed:
			if pkt.buf != nil {
				smallPktPool.Put(pkt.buf)
			}
		case sess.rxCh <- pkt:
		default:
			// 队列满时归还缓冲并丢弃最新包，避免慢会话反压阻塞整个共享端口
			if pkt.buf != nil {
				smallPktPool.Put(pkt.buf)
			}
		}
	}
}

type socks5MuxPacketConn struct {
	hub      *udpRelayHub
	clientIP netip.Addr
	userID   int64

	// 仅由 hub.mu 保护
	pinned   bool
	clientAP netip.AddrPort

	// 供 WritePacket 与测试读取已锁定的客户端端点
	addrMu      sync.RWMutex
	rawClientAP netip.AddrPort
	hasClientAP bool

	lastRxNano atomic.Int64

	pendingTimerMu sync.Mutex
	pendingTimer   *time.Timer

	rxCh    chan muxUDPPacket
	peek    muxUDPPacket
	hasPeek bool

	closed    chan struct{}
	closeOnce sync.Once
}

func (p *socks5MuxPacketConn) armPendingTimer(d time.Duration) {
	p.pendingTimerMu.Lock()
	p.pendingTimer = time.AfterFunc(d, func() {
		_ = p.Close()
	})
	p.pendingTimerMu.Unlock()
}

func (p *socks5MuxPacketConn) stopPendingTimer() {
	p.pendingTimerMu.Lock()
	if p.pendingTimer != nil {
		p.pendingTimer.Stop()
		p.pendingTimer = nil
	}
	p.pendingTimerMu.Unlock()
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

func (p *socks5MuxPacketConn) drainOnClose() {
	if p.hasPeek {
		if p.peek.buf != nil {
			smallPktPool.Put(p.peek.buf)
		}
		p.peek = muxUDPPacket{}
		p.hasPeek = false
	}
	for {
		select {
		case pkt := <-p.rxCh:
			if pkt.buf != nil {
				smallPktPool.Put(pkt.buf)
			}
		default:
			return
		}
	}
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
		p.drainOnClose()
		return net.ErrClosed
	}
}

func (p *socks5MuxPacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	var pkt muxUDPPacket
	if p.hasPeek {
		pkt = p.peek
		p.peek = muxUDPPacket{}
		p.hasPeek = false
	} else {
		select {
		case pkt = <-p.rxCh:
		case <-p.closed:
			p.drainOnClose()
			return 0, core.Destination{}, net.ErrClosed
		}
	}
	n := copy(b, pkt.data)
	if pkt.buf != nil {
		smallPktPool.Put(pkt.buf)
	}
	return n, pkt.dst, nil
}

func (p *socks5MuxPacketConn) WritePacket(b []byte, src core.Destination) (int, error) {
	rawAP, ok := p.getRawClientAP()
	if !ok {
		return 0, nil
	}
	// ADV-05：常规包（<=1800B）使用栈上缓冲编码，零堆分配
	if len(b) <= stackUDPEncodeMaxPayloadLen {
		var stackBuf [smallUDPPacketPoolBufSize]byte
		pkt, err := encodeUDPPacketInto(stackBuf[:0], src, b)
		if err != nil {
			return 0, err
		}
		if _, err := p.hub.conn.WriteToUDPAddrPort(pkt, rawAP); err != nil {
			return 0, err
		}
		return len(b), nil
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
	p.stopPendingTimer()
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

// dedicatedUDPPacketConn 仅用于同 IP 并发未锁定歧义或跨代隔离场景的独占临时 UDP 端口（ADV-01 / H13），
// 实现 SyscallConn() 以便 router/udp.go 在空闲时保持零 64KB 缓冲。
type dedicatedUDPPacketConn struct {
	conn      *net.UDPConn
	relayPort uint16
	clientIP  netip.Addr
	userID    int64
	hub       *udpRelayHub

	mu           sync.RWMutex
	rawClientAP  netip.AddrPort
	pinned       bool
	pendingTimer *time.Timer
	closeOnce    sync.Once
}

func newDedicatedUDPPacketConn(conn *net.UDPConn, relayPort uint16, clientIP netip.Addr, explicitPort uint16, userID int64, hub *udpRelayHub, pendingTimeout time.Duration) *dedicatedUDPPacketConn {
	p := &dedicatedUDPPacketConn{
		conn:      conn,
		relayPort: relayPort,
		clientIP:  clientIP.Unmap(),
		userID:    userID,
		hub:       hub,
	}
	if explicitPort != 0 {
		p.rawClientAP = netip.AddrPortFrom(p.clientIP, explicitPort)
		p.pinned = true
		hub.markDedicatedPinned(p.clientIP)
	} else if pendingTimeout > 0 {
		p.pendingTimer = time.AfterFunc(pendingTimeout, func() {
			p.mu.RLock()
			alreadyPinned := p.pinned
			p.mu.RUnlock()
			if !alreadyPinned {
				_ = p.Close()
			}
		})
	}
	return p
}

func (p *dedicatedUDPPacketConn) SyscallConn() (syscall.RawConn, error) {
	return p.conn.SyscallConn()
}

func (p *dedicatedUDPPacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	bp := rawUDPBufPool.Get().(*[]byte)
	defer rawUDPBufPool.Put(bp)
	raw := *bp
	for {
		n, rawAP, err := p.conn.ReadFromUDPAddrPort(raw)
		if err != nil {
			return 0, core.Destination{}, err
		}
		srcAP := netip.AddrPortFrom(rawAP.Addr().Unmap(), rawAP.Port())
		if srcAP.Addr() != p.clientIP {
			continue
		}
		p.mu.RLock()
		pinned := p.pinned
		lockedAP := p.rawClientAP
		p.mu.RUnlock()
		if pinned && (lockedAP.Port() != srcAP.Port() || lockedAP.Addr().Unmap() != srcAP.Addr()) {
			continue
		}
		dst, payload, err := decodeUDPPacket(raw[:n])
		if err != nil {
			continue
		}
		if !pinned {
			if p.hub != nil && p.hub.isFallbackEndpointCrossUserCooldown(p.relayPort, srcAP, p.userID) {
				p.hub.noteDropped("fallback_closed_cooldown", srcAP)
				continue
			}
			p.mu.Lock()
			if !p.pinned {
				p.rawClientAP = rawAP
				p.pinned = true
				if p.pendingTimer != nil {
					p.pendingTimer.Stop()
					p.pendingTimer = nil
				}
				p.mu.Unlock()
				p.hub.markDedicatedPinned(p.clientIP)
			} else {
				alreadySame := p.rawClientAP.Port() == srcAP.Port() && p.rawClientAP.Addr().Unmap() == srcAP.Addr()
				p.mu.Unlock()
				if !alreadySame {
					continue
				}
			}
		} else if lockedAP != rawAP {
			p.mu.Lock()
			p.rawClientAP = rawAP
			p.mu.Unlock()
		}
		return copy(b, payload), dst, nil
	}
}

func (p *dedicatedUDPPacketConn) WritePacket(b []byte, src core.Destination) (int, error) {
	p.mu.RLock()
	pinned := p.pinned
	rawAP := p.rawClientAP
	p.mu.RUnlock()
	if !pinned {
		return 0, nil
	}
	if len(b) <= stackUDPEncodeMaxPayloadLen {
		var stackBuf [smallUDPPacketPoolBufSize]byte
		pkt, err := encodeUDPPacketInto(stackBuf[:0], src, b)
		if err != nil {
			return 0, err
		}
		if _, err := p.conn.WriteToUDPAddrPort(pkt, rawAP); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	pkt, err := encodeUDPPacket(src, b)
	if err != nil {
		return 0, err
	}
	if _, err := p.conn.WriteToUDPAddrPort(pkt, rawAP); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *dedicatedUDPPacketConn) Close() error {
	var err error
	p.closeOnce.Do(func() {
		p.mu.Lock()
		wasUnpinned := !p.pinned
		var pinnedAP netip.AddrPort
		if p.pinned && p.rawClientAP.IsValid() {
			pinnedAP = netip.AddrPortFrom(p.rawClientAP.Addr().Unmap(), p.rawClientAP.Port())
		}
		if p.pendingTimer != nil {
			p.pendingTimer.Stop()
			p.pendingTimer = nil
		}
		p.mu.Unlock()
		p.hub.releaseDedicatedWithCooldown(p.relayPort, p.clientIP, p.userID, pinnedAP, wasUnpinned)
		err = p.conn.Close()
	})
	return err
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
		return core.Destination{}, nil, errShortUDPPacket
	}
	if pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		// 不支持分片 (FRAG != 0)
		return core.Destination{}, nil, errUnsupportedUDPFrag
	}
	atyp := pkt[3]
	off := 4
	var dst core.Destination
	switch atyp {
	case atypIPv4:
		if len(pkt) < off+6 {
			return dst, nil, errShortIPv4
		}
		dst.Addr = netip.AddrFrom4([4]byte(pkt[off : off+4]))
		off += 4
	case atypIPv6:
		if len(pkt) < off+18 {
			return dst, nil, errShortIPv6
		}
		dst.Addr = netip.AddrFrom16([16]byte(pkt[off : off+16]))
		off += 16
	case atypDomain:
		if len(pkt) < off+1 {
			return dst, nil, errShortDomainLen
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return dst, nil, errShortDomain
		}
		dst.Host = string(pkt[off : off+dlen])
		off += dlen
	default:
		return dst, nil, errUnsupportedATYP
	}
	dst.Port = binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return dst, pkt[off:], nil
}

func encodeUDPPacket(src core.Destination, payload []byte) ([]byte, error) {
	need := 22 + len(payload)
	if src.IsDomain() {
		if len(src.Host) > 255 {
			return nil, errDomainTooLong
		}
		need = 7 + len(src.Host) + len(payload)
	}
	return encodeUDPPacketInto(make([]byte, 0, need), src, payload)
}

func encodeUDPPacketInto(hdr []byte, src core.Destination, payload []byte) ([]byte, error) {
	if src.IsDomain() {
		if len(src.Host) > 255 {
			return nil, errDomainTooLong
		}
		hdr = append(hdr, 0, 0, 0, atypDomain, byte(len(src.Host)))
		hdr = append(hdr, src.Host...)
	} else {
		a := src.Addr.Unmap()
		if a.Is6() {
			a16 := a.As16()
			hdr = append(hdr, 0, 0, 0, atypIPv6)
			hdr = append(hdr, a16[:]...)
		} else {
			a4 := a.As4()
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
