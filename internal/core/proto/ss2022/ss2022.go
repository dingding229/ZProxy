// Package ss2022 基于 github.com/sagernet/sing-shadowsocks 的 shadowaead_2022 多用户服务实现 SS2022 入站。
package ss2022

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	shadowsocks "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"zproxy/internal/core"
	"zproxy/internal/core/acceptbackoff"
	"zproxy/internal/core/fdpass"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

const (
	handshakeTimeout = 10 * time.Second
	udpTimeoutSec    = 60
	packetHeadroom   = 1280
)

func init() {
	core.Register(wire.ProtoSS2022, New)
}

type Inbound struct {
	tag         string
	listen      string
	port        int
	settings    wire.SS2022Settings
	perUserMode bool
	env         core.Env

	// 单个持久 multiService：内部用 atomic.Pointer[userTable] 做 copy-on-write 无锁热替换，
	// 保持 replayFilter、udpSessions 与 udpNat 跨 UpdateUsers 持续有效。
	service   *multiService
	ipBlocker atomic.Pointer[ipblock.Blocker]
	stopUDP   atomic.Bool

	mu             sync.Mutex
	chachaUpdateMu sync.Mutex
	tcpLn          net.Listener
	udpConn       *net.UDPConn
	runCtx        context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	pendingUsers  map[int64]core.User
	userListeners map[int64]*userListener
	acceptStopped bool
}

func New(cfg core.InboundConfig, env core.Env) (core.Inbound, error) {
	var settings wire.SS2022Settings
	if len(cfg.Settings) > 0 {
		if err := json.Unmarshal(cfg.Settings, &settings); err != nil {
			return nil, fmt.Errorf("ss2022: parse settings: %w", err)
		}
	}
	perUser := settings.Method == methodChacha20
	if !perUser && settings.Method != "2022-blake3-aes-128-gcm" && settings.Method != "2022-blake3-aes-256-gcm" {
		return nil, fmt.Errorf("ss2022: unsupported method %q", settings.Method)
	}
	if !perUser && settings.ServerKey == "" {
		return nil, errors.New("ss2022: server_key is required")
	}

	listen := cfg.Listen
	if listen == "" {
		listen = "::"
	}

	inb := &Inbound{
		tag:           cfg.Tag,
		listen:        listen,
		port:          cfg.Port,
		settings:      settings,
		perUserMode:   perUser,
		env:           env,
		userListeners: make(map[int64]*userListener),
	}

	if !perUser {
		// timeFunc 传 nil 使用默认的 time.Now，保持防重放保护和 ±30s 时间戳窗口校验开启。
		svc, err := newMultiService(
			settings.Method,
			settings.ServerKey,
			udpTimeoutSec,
			&serviceHandler{inb: inb},
			nil,
		)
		if err != nil {
			return nil, fmt.Errorf("ss2022: init multi service: %w", err)
		}
		inb.service = svc
	}

	if err := inb.UpdateUsers(cfg.Users); err != nil {
		return nil, err
	}
	return inb, nil
}

func (i *Inbound) Tag() string { return i.tag }

// UpdateUsers 通过 copy-on-write 原子替换用户表实现无锁热更新：
// 单个 multiService 持久保留防重放过滤器、UDP 会话映射与 NAT 绑定，
// 增删用户时不中断其他用户的在途 TCP 连接（含握手中）与 UDP 会话；被删用户的新连接立即被拒绝。
func (i *Inbound) UpdateUsers(users []core.User) error {
	if i.perUserMode {
		return i.updateChacha20Users(users)
	}
	if err := i.service.UpdateUsers(users); err != nil {
		return fmt.Errorf("ss2022: update users: %w", err)
	}
	return nil
}

func (i *Inbound) Start(ctx context.Context) error {
	if b := ipblock.FromContext(ctx); b != nil {
		i.ipBlocker.Store(b)
	}
	if i.perUserMode {
		runCtx, cancel := context.WithCancel(ctx)
		i.mu.Lock()
		i.runCtx = runCtx
		i.cancel = cancel
		users := make([]core.User, 0, len(i.pendingUsers))
		for _, u := range i.pendingUsers {
			users = append(users, u)
		}
		i.mu.Unlock()
		return i.updateChacha20Users(users)
	}

	addr := net.JoinHostPort(i.listen, strconv.Itoa(i.port))
	prov := fdpass.FromContext(ctx)

	var tcpLn net.Listener
	if prov != nil {
		if inherited, ok := prov.TakeTCP(i.tag, i.listen, i.port); ok {
			tcpLn = inherited
			if i.env.Logger != nil {
				i.env.Logger.Info("ss2022 adopted inherited tcp listener", "inbound", i.tag, "port", i.port)
			}
		}
	}
	if tcpLn == nil {
		var err error
		tcpLn, err = net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("ss2022: listen tcp %s: %w", addr, err)
		}
	}

	var udpConn *net.UDPConn
	if i.settings.UDP {
		if prov != nil {
			if inherited, ok := prov.TakeUDP(i.tag, i.listen, i.port); ok {
				udpConn = inherited
				if i.env.Logger != nil {
					i.env.Logger.Info("ss2022 adopted inherited udp listener", "inbound", i.tag, "port", i.port)
				}
			}
		}
		if udpConn == nil {
			// 若 port==0（测试场景），UDP 绑定与 TCP 相同的随机端口。
			udpAddrStr := addr
			if i.port == 0 {
				udpAddrStr = tcpLn.Addr().String()
			}
			uaddr, err := net.ResolveUDPAddr("udp", udpAddrStr)
			if err != nil {
				_ = tcpLn.Close()
				return fmt.Errorf("ss2022: resolve udp %s: %w", udpAddrStr, err)
			}
			udpConn, err = net.ListenUDP("udp", uaddr)
			if err != nil {
				_ = tcpLn.Close()
				return fmt.Errorf("ss2022: listen udp %s: %w", udpAddrStr, err)
			}
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	i.mu.Lock()
	i.tcpLn = tcpLn
	i.udpConn = udpConn
	i.cancel = cancel
	i.mu.Unlock()

	i.wg.Add(1)
	go func() {
		defer i.wg.Done()
		i.acceptLoop(runCtx, tcpLn)
	}()

	if udpConn != nil {
		i.wg.Add(1)
		go func() {
			defer i.wg.Done()
			i.udpLoop(runCtx, udpConn)
		}()
	}
	return nil
}

// Addr 返回实际 TCP 监听地址（测试时 port=0 可获取随机端口）。
func (i *Inbound) Addr() net.Addr {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.tcpLn == nil {
		return nil
	}
	return i.tcpLn.Addr()
}

// UDPAddr 返回实际 UDP 监听地址；未开启 UDP 时为 nil。
func (i *Inbound) UDPAddr() net.Addr {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.udpConn == nil {
		return nil
	}
	return i.udpConn.LocalAddr()
}

func (i *Inbound) Close() error {
	i.mu.Lock()
	i.acceptStopped = true
	tcpLn := i.tcpLn
	udpConn := i.udpConn
	cancel := i.cancel
	i.tcpLn = nil
	i.udpConn = nil
	i.runCtx = nil
	i.cancel = nil
	uls := make([]*userListener, 0, len(i.userListeners))
	for _, ul := range i.userListeners {
		uls = append(uls, ul)
	}
	i.userListeners = make(map[int64]*userListener)
	i.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, ul := range uls {
		ul.close()
	}
	var firstErr error
	if tcpLn != nil {
		if err := tcpLn.Close(); err != nil {
			firstErr = err
		}
	}
	if udpConn != nil {
		if err := udpConn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	i.wg.Wait()
	return firstErr
}

// ExportListeners 导出 TCP/UDP 监听 socket 副本供平滑升级传递给新进程（同时支持 AES 多用户与 chacha20 按用户端口模式）。
func (i *Inbound) ExportListeners() ([]fdpass.ExportedFD, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	var out []fdpass.ExportedFD
	closeExported := func() {
		for _, item := range out {
			_ = item.File.Close()
		}
	}
	if i.perUserMode {
		for _, ul := range i.userListeners {
			tag := fmt.Sprintf("%s:u%d", i.tag, ul.userID)
			if tcpLn, ok := ul.tcpLn.(*net.TCPListener); ok && tcpLn != nil {
				f, err := tcpLn.File()
				if err != nil {
					closeExported()
					return nil, fmt.Errorf("ss2022: dup tcp listener (inbound=%s user=%d port=%d): %w", i.tag, ul.userID, ul.port, err)
				}
				out = append(out, fdpass.ExportedFD{
					Tag: tag, Network: "tcp", Listen: i.listen, Port: ul.port, File: f,
				})
			}
			if ul.udpConn != nil {
				f, err := ul.udpConn.File()
				if err != nil {
					closeExported()
					return nil, fmt.Errorf("ss2022: dup udp listener (inbound=%s user=%d port=%d): %w", i.tag, ul.userID, ul.port, err)
				}
				out = append(out, fdpass.ExportedFD{
					Tag: tag, Network: "udp", Listen: i.listen, Port: ul.port, File: f,
				})
			}
		}
		return out, nil
	}

	if tcpLn, ok := i.tcpLn.(*net.TCPListener); ok && tcpLn != nil {
		f, err := tcpLn.File()
		if err != nil {
			closeExported()
			return nil, fmt.Errorf("ss2022: dup tcp listener (inbound=%s port=%d): %w", i.tag, i.port, err)
		}
		out = append(out, fdpass.ExportedFD{
			Tag: i.tag, Network: "tcp", Listen: i.listen, Port: i.port, File: f,
		})
	}
	if i.udpConn != nil {
		f, err := i.udpConn.File()
		if err != nil {
			closeExported()
			return nil, fmt.Errorf("ss2022: dup udp listener (inbound=%s port=%d): %w", i.tag, i.port, err)
		}
		out = append(out, fdpass.ExportedFD{
			Tag: i.tag, Network: "udp", Listen: i.listen, Port: i.port, File: f,
		})
	}
	return out, nil
}

// StopAccepting 在平滑升级切换后关闭 TCP 监听 socket 并停止 UDP 读循环（停止接收新连接与新 UDP 包），
// 但保留 udpConn 可写直至 Close()，确保切换瞬间已读入、正在等待上游回包的在途 UDP 报文能正常回写客户端；
// 同时不取消已有 TCP/UDP 连接的上下文，让存量流在 drain_timeout 内自然完成。
func (i *Inbound) StopAccepting() error {
	i.stopUDP.Store(true)
	i.mu.Lock()
	i.acceptStopped = true
	tcpLn := i.tcpLn
	udpConn := i.udpConn
	i.tcpLn = nil
	uls := make([]*userListener, 0, len(i.userListeners))
	for _, ul := range i.userListeners {
		uls = append(uls, ul)
	}
	i.mu.Unlock()

	var firstErr error
	if tcpLn != nil {
		if err := tcpLn.Close(); err != nil {
			firstErr = err
		}
	}
	if udpConn != nil {
		// 仅通过过期读超时立即唤醒并退出 udpLoop，不关闭底层 FD，避免在途 UDP 回包 WriteToUDP 报 net.ErrClosed。
		_ = udpConn.SetReadDeadline(time.Unix(1, 0))
	}
	for _, ul := range uls {
		ul.stopAccepting()
	}
	return firstErr
}

func (i *Inbound) acceptLoop(ctx context.Context, ln net.Listener) {
	var backoff acceptbackoff.Backoff
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !backoff.Wait(ctx, i.env.Logger, "ss2022 accept failed", "inbound", i.tag, "err", err) {
				return
			}
			continue
		}
		backoff.Reset()
		if b := i.ipBlocker.Load(); b != nil && !isLoopbackRemote(conn.RemoteAddr()) && b.CheckAddr(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		i.wg.Add(1)
		go func(c net.Conn) {
			defer i.wg.Done()
			i.handleTCPConn(ctx, c)
		}(conn)
	}
}

type (
	rawConnCtxKey struct{}
	authOKCtxKey  struct{}
)

func isLoopbackRemote(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			host = addr.String()
		}
		ip = net.ParseIP(host)
	}
	return ip != nil && ip.IsLoopback()
}

func (i *Inbound) handleTCPConn(ctx context.Context, conn net.Conn) {
	// M21：取消回调与 panic 兜底只捕获永不重赋值的原始 rawConn，避免与 proxyproto 包装并发读写接口变量。
	rawConn := conn
	defer func() {
		if r := recover(); r != nil {
			_ = rawConn.Close()
			safego.LogPanic(i.env.Logger, "ss2022.tcp_conn", r, "inbound", i.tag)
		}
	}()
	stopClose := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	defer stopClose()

	activeConn := rawConn
	usedProxyProto := false
	if i.settings.ShadowTLS != nil && i.settings.ShadowTLS.Enabled && isLoopbackRemote(rawConn.RemoteAddr()) {
		activeConn = proxyproto.NewConn(rawConn,
			proxyproto.WithPolicy(proxyproto.USE),
			proxyproto.SetReadHeaderTimeout(handshakeTimeout),
		)
		usedProxyProto = true
	}
	// H08：先触发 RemoteAddr() 完成 PROXY v2 头解析，再设置 SS2022 握手读超时，避免 go-proxyproto 清零读超时。
	remote := activeConn.RemoteAddr()
	if usedProxyProto {
		// M20：对 PROXY protocol 解析出的真实客户端 IP 执行 ipBlocker 二次校验。
		if b := i.ipBlocker.Load(); b != nil && b.CheckAddr(remote) {
			_ = rawConn.Close()
			return
		}
	}
	// 握手阶段设置 10 秒读超时，防慢连接占用资源；握手成功后在 NewConnection 内清除。
	_ = activeConn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	svc := i.service
	if svc == nil {
		_ = rawConn.Close()
		return
	}
	rc := &readCountConn{Conn: activeConn}
	var authed atomic.Bool
	connCtx := context.WithValue(ctx, rawConnCtxKey{}, rawConn)
	connCtx = context.WithValue(connCtx, authOKCtxKey{}, &authed)
	meta := M.Metadata{
		Source: M.SocksaddrFromNet(remote),
	}
	if err := svc.NewConnection(connCtx, rc, meta); err != nil {
		// 仅在认证/解密阶段失败且客户端已发送数据时计入，排除认证通过后的转发错误及健康检查/空断连。
		// CORE-04：使用已解包 PROXY protocol 的真实客户端地址 remote，避免 ShadowTLS 场景误记 127.0.0.1。
		if rc.bytesRead.Load() > 0 && !authed.Load() {
			if b := i.ipBlocker.Load(); b != nil {
				b.RecordAuthFailAddr(remote, i.port)
			}
		}
		i.env.Logger.Debug("ss2022 tcp handshake failed",
			"inbound", i.tag,
			"remote", remote.String(),
			"err", err,
		)
		_ = conn.Close()
	}
}

type readCountConn struct {
	net.Conn
	bytesRead atomic.Int64
}

func (c *readCountConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.bytesRead.Add(int64(n))
	}
	return n, err
}

func (i *Inbound) udpLoop(ctx context.Context, udpConn *net.UDPConn) {
	singPC := bufio.NewPacketConn(udpConn)
	var errBackoff time.Duration
	for {
		buffer := buf.NewPacket()
		dest, err := singPC.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			if i.stopUDP.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			i.env.Logger.Debug("ss2022 udp read failed", "inbound", i.tag, "err", err)
			if errBackoff == 0 {
				errBackoff = 5 * time.Millisecond
			} else if errBackoff < time.Second {
				errBackoff *= 2
				if errBackoff > time.Second {
					errBackoff = time.Second
				}
			}
			timer := time.NewTimer(errBackoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		errBackoff = 0
		if b := i.ipBlocker.Load(); b != nil && dest.Addr.IsValid() && b.CheckAndHit(dest.Addr.Unmap()) {
			buffer.Release()
			continue
		}
		svc := i.service
		if svc == nil {
			buffer.Release()
			continue
		}
		if err := svc.NewPacket(ctx, singPC, buffer, M.Metadata{Source: dest}); err != nil {
			i.env.Logger.Debug("ss2022 udp packet rejected",
				"inbound", i.tag,
				"remote", dest.String(),
				"err", err,
			)
		}
	}
}

// ---------- shadowsocks.Handler 适配 ----------

type serviceHandler struct {
	inb *Inbound
}

var _ shadowsocks.Handler = (*serviceHandler)(nil)

func (h *serviceHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	// 握手已通过，清除握手读超时，后续超时由 router 管理。
	_ = conn.SetReadDeadline(time.Time{})

	userID, ok := auth.UserFromContext[int64](ctx)
	if !ok {
		_ = conn.Close()
		return errors.New("ss2022: missing authenticated user")
	}
	if authed, ok := ctx.Value(authOKCtxKey{}).(*atomic.Bool); ok && authed != nil {
		authed.Store(true)
	}

	raw, _ := ctx.Value(rawConnCtxKey{}).(net.Conn)
	wrapped := &safeServerConn{Conn: conn, raw: raw}

	meta := core.Metadata{
		Inbound:     h.inb.tag,
		Protocol:    wire.ProtoSS2022,
		UserID:      userID,
		Network:     "tcp",
		Source:      socksaddrToAddrPort(metadata.Source),
		Destination: socksaddrToDest(metadata.Destination),
	}
	h.inb.env.Handler.HandleTCP(ctx, meta, wrapped)
	return nil
}

// safeServerConn 避免 shadowaead_2022.serverConn.Close() 与首次 Write() 延迟初始化 writer 之间的数据竞争。
type safeServerConn struct {
	net.Conn
	raw       net.Conn
	writeMu   sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

func (c *safeServerConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.Conn.Write(p)
}

// CloseWrite 透传半关闭写端（M24）：在持 writeMu 下优先调用封装连接、否则调用底层 TCP 连接的 CloseWrite。
func (c *safeServerConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	if cw, ok := c.raw.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *safeServerConn) Close() error {
	c.closeOnce.Do(func() {
		// 先关闭底层 TCP 连接，确保即使 Write 阻塞也能立刻返回
		if c.raw != nil {
			_ = c.raw.Close()
		}
		c.writeMu.Lock()
		c.closeErr = c.Conn.Close()
		c.writeMu.Unlock()
	})
	return c.closeErr
}

func (h *serviceHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	userID, ok := auth.UserFromContext[int64](ctx)
	if !ok {
		_ = conn.Close()
		return errors.New("ss2022: missing authenticated user")
	}
	if authed, ok := ctx.Value(authOKCtxKey{}).(*atomic.Bool); ok && authed != nil {
		authed.Store(true)
	}

	meta := core.Metadata{
		Inbound:     h.inb.tag,
		Protocol:    wire.ProtoSS2022,
		UserID:      userID,
		Network:     "udp",
		Source:      socksaddrToAddrPort(metadata.Source),
		Destination: socksaddrToDest(metadata.Destination),
	}
	h.inb.env.Handler.HandlePacket(ctx, meta, &singPacketConnAdapter{pc: conn})
	return nil
}

func (h *serviceHandler) NewError(_ context.Context, _ error) {
	// 不打印底层错误里可能包含的敏感信息，握手失败已在调用点以 debug 级别记录。
}

type singPacketConnAdapter struct {
	pc      N.PacketConn
	peekMu  sync.Mutex
	peekBuf *buf.Buffer
	peekDst core.Destination
	hasPeek bool
}

// WaitReadable 在不持有路由器 64 KiB 缓冲的情况下等待下一条 SS2022 UDP 报文到达（FA-C-04），
// 将空闲 SS2022 UDP 会话的常驻缓冲从双份 128 KiB 减半为单份。
func (a *singPacketConnAdapter) WaitReadable() error {
	a.peekMu.Lock()
	if a.hasPeek {
		a.peekMu.Unlock()
		return nil
	}
	a.peekMu.Unlock()

	buffer := buf.NewPacket()
	dest, err := a.pc.ReadPacket(buffer)
	if err != nil {
		buffer.Release()
		return err
	}
	a.peekMu.Lock()
	if a.hasPeek {
		// 并发兜底（正常仅由单条 runUplink 调用）
		a.peekMu.Unlock()
		buffer.Release()
		return nil
	}
	a.peekBuf = buffer
	a.peekDst = socksaddrToDest(dest)
	a.hasPeek = true
	a.peekMu.Unlock()
	return nil
}

func (a *singPacketConnAdapter) ReadPacket(b []byte) (int, core.Destination, error) {
	a.peekMu.Lock()
	if a.hasPeek {
		buffer := a.peekBuf
		dst := a.peekDst
		a.peekBuf = nil
		a.hasPeek = false
		a.peekMu.Unlock()
		n := copy(b, buffer.Bytes())
		buffer.Release()
		return n, dst, nil
	}
	a.peekMu.Unlock()

	buffer := buf.NewPacket()
	defer buffer.Release()
	dest, err := a.pc.ReadPacket(buffer)
	if err != nil {
		return 0, core.Destination{}, err
	}
	n := copy(b, buffer.Bytes())
	return n, socksaddrToDest(dest), nil
}

func (a *singPacketConnAdapter) WritePacket(b []byte, src core.Destination) (int, error) {
	buffer := buf.NewSize(packetHeadroom + len(b) + packetHeadroom)
	buffer.Resize(packetHeadroom, 0)
	if _, err := buffer.Write(b); err != nil {
		buffer.Release()
		return 0, err
	}
	if err := a.pc.WritePacket(buffer, destToSocksaddr(src)); err != nil {
		buffer.Release()
		return 0, err
	}
	return len(b), nil
}

func (a *singPacketConnAdapter) Close() error {
	err := a.pc.Close()
	a.peekMu.Lock()
	if a.peekBuf != nil {
		a.peekBuf.Release()
		a.peekBuf = nil
		a.hasPeek = false
	}
	a.peekMu.Unlock()
	return err
}

func socksaddrToAddrPort(sa M.Socksaddr) netip.AddrPort {
	if sa.Addr.IsValid() {
		return netip.AddrPortFrom(sa.Addr.Unmap(), sa.Port)
	}
	return netip.AddrPort{}
}

func socksaddrToDest(sa M.Socksaddr) core.Destination {
	if sa.IsFqdn() {
		return core.Destination{Host: sa.Fqdn, Port: sa.Port}
	}
	return core.Destination{Addr: sa.Addr.Unmap(), Port: sa.Port}
}

func destToSocksaddr(d core.Destination) M.Socksaddr {
	if d.IsDomain() {
		return M.Socksaddr{Fqdn: d.Host, Port: d.Port}
	}
	return M.Socksaddr{Addr: d.Addr.Unmap(), Port: d.Port}
}
