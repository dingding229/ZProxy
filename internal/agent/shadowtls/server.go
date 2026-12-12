// Package shadowtls 基于 github.com/sagernet/sing-shadowtls 实现 ShadowTLS v3 外层封装服务端。
package shadowtls

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	shadowtls "github.com/sagernet/sing-shadowtls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"zproxy/internal/core/acceptbackoff"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

const (
	defaultHandshake = "www.microsoft.com:443"
	dialTimeout      = 10 * time.Second
	smallRelayBuf    = 4 * 1024
	relayBufSize     = 32 * 1024
)

var (
	smallBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, smallRelayBuf)
			return &b
		},
	}
	bufPool = sync.Pool{
		New: func() any {
			b := make([]byte, relayBufSize)
			return &b
		},
	}
)

// OnConnFunc 在 ShadowTLS v3 鉴权通过并建立到后端的转发连接时回调。
// 返回 onBytes（累计客户端上行/下行字节）和 onClose（连接关闭时调用）。
type OnConnFunc func(remote net.Addr, closeConn func()) (onBytes func(up, down uint64), onClose func())

// Config 描述一个 ShadowTLS v3 监听封装实例的参数。
type Config struct {
	Tag            string
	Listen         string
	Port           int
	Settings       wire.ShadowTLSSettings
	TargetAddr     string // 后端回环地址，例如 127.0.0.1:45678
	SendProxyProto bool   // 为 true 时向后端发送 PROXY protocol v2 头以传递真实客户端 IP
	Users          []shadowtls.User
	Logger         *slog.Logger
	OnConn         OnConnFunc
	IPBlocker      *ipblock.Blocker
}

// Server 监听对外 TCP 端口，完成 ShadowTLS v3 握手后将明文流转发到 TargetAddr；
// 密码错误或普通 TLS 探测流量由 sing-shadowtls 透明转发至 Settings.Handshake。
type Server struct {
	cfg Config
	log *slog.Logger
	svc atomic.Pointer[shadowtls.Service]

	mu         sync.Mutex
	ln         net.Listener
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	activeConn map[net.Conn]struct{}
	closed     bool
}

// New 构造 ShadowTLS v3 封装服务端（不启动监听）。
func New(cfg Config) (*Server, error) {
	if cfg.Listen == "" {
		cfg.Listen = "::"
	}
	if cfg.TargetAddr == "" {
		return nil, errors.New("shadowtls: target_addr is required")
	}
	if cfg.Settings.Version == 0 {
		cfg.Settings.Version = 3
	}
	if cfg.Settings.Version != 3 {
		return nil, fmt.Errorf("shadowtls: unsupported version %d", cfg.Settings.Version)
	}
	if strings.TrimSpace(cfg.Settings.Handshake) == "" {
		cfg.Settings.Handshake = defaultHandshake
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}

	s := &Server{
		cfg:        cfg,
		log:        log.With("component", "shadowtls", "inbound", cfg.Tag),
		activeConn: make(map[net.Conn]struct{}),
	}
	svc, err := s.buildService(cfg.Users)
	if err != nil {
		return nil, err
	}
	s.svc.Store(svc)
	return s, nil
}

func (s *Server) buildService(users []shadowtls.User) (*shadowtls.Service, error) {
	hsAddr := M.ParseSocksaddr(s.cfg.Settings.Handshake)
	if !hsAddr.IsValid() || hsAddr.Port == 0 {
		return nil, fmt.Errorf("shadowtls: invalid handshake server %q", s.cfg.Settings.Handshake)
	}
	cleanUsers := make([]shadowtls.User, 0, len(users))
	for _, u := range users {
		if u.Password == "" {
			continue
		}
		cleanUsers = append(cleanUsers, u)
	}
	return shadowtls.NewService(shadowtls.ServiceConfig{
		Version: 3,
		Users:   cleanUsers,
		Handshake: shadowtls.HandshakeConfig{
			Server: hsAddr,
			Dialer: &stdDialer{},
		},
		StrictMode: s.cfg.Settings.StrictMode,
		Handler:    &tcpHandler{srv: s},
		Logger:     &slogAdapter{log: s.log},
	})
}

// Start 开始监听 TCP 端口（非阻塞）。
func (s *Server) Start(ctx context.Context) error {
	addr := net.JoinHostPort(s.cfg.Listen, strconv.Itoa(s.cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("shadowtls: listen tcp %s: %w", addr, err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		_ = ln.Close()
		return errors.New("shadowtls: already closed")
	}
	s.ln = ln
	s.cancel = cancel
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		s.acceptLoop(runCtx, ln)
	}()
	return nil
}

// Addr 返回实际监听地址（测试时 Port=0 可获取随机端口）。
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// UpdateUsers 原子热替换 ShadowTLS v3 用户表，不断开已有连接。
func (s *Server) UpdateUsers(users []shadowtls.User) error {
	svc, err := s.buildService(users)
	if err != nil {
		return err
	}
	s.svc.Store(svc)
	return nil
}

// StopAccepting 仅关闭监听 socket，不中断存量连接。
func (s *Server) StopAccepting() error {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// KillByIP 立即关闭来源 IP 命中 match 的活跃 ShadowTLS 客户端连接。
func (s *Server) KillByIP(match func(netip.Addr) bool) {
	if s == nil || match == nil {
		return
	}
	s.mu.Lock()
	var targets []net.Conn
	for c := range s.activeConn {
		if ip, ok := ipblock.ExtractAddr(c.RemoteAddr()); ok && match(ip) {
			targets = append(targets, c)
		}
	}
	s.mu.Unlock()
	for _, c := range targets {
		_ = c.Close()
	}
}

// Close 停止监听并关闭所有活跃连接。
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	cancel := s.cancel
	s.ln = nil
	s.cancel = nil
	conns := make([]net.Conn, 0, len(s.activeConn))
	for c := range s.activeConn {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var firstErr error
	if ln != nil {
		firstErr = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	return firstErr
}

func (s *Server) trackConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.activeConn[c] = struct{}{}
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.activeConn, c)
	s.mu.Unlock()
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener) {
	var backoff acceptbackoff.Backoff
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !backoff.Wait(ctx, s.log, "shadowtls accept failed", "err", err) {
				return
			}
			continue
		}
		backoff.Reset()
		if s.cfg.IPBlocker != nil && s.cfg.IPBlocker.CheckAddr(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		if !s.trackConn(conn) {
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrackConn(c)
			defer c.Close()
			defer safego.Recover(s.log, "shadowtls.conn")

			svc := s.svc.Load()
			if svc == nil {
				return
			}
			src := M.SocksaddrFromNet(c.RemoteAddr())
			dst := M.SocksaddrFromNet(c.LocalAddr())
			connCtx := context.WithValue(ctx, rawConnCtxKey{}, c)
			if err := svc.NewConnection(connCtx, c, src, dst, nil); err != nil {
				if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
					s.log.Debug("shadowtls connection ended", "remote", c.RemoteAddr().String(), "err", err)
				}
			}
		}(conn)
	}
}

type rawConnCtxKey struct{}

// unwrapRawConn 获取最底层的原始 net.Conn（优先从 ctx 获取，其次沿 Upstream() 解包），
// 避免并发取消回调直接调用 sing bufio.CachedConn.Close() 与 CachedConn.Read() 产生数据竞争。
func unwrapRawConn(ctx context.Context, conn net.Conn) net.Conn {
	if ctx != nil {
		if raw, ok := ctx.Value(rawConnCtxKey{}).(net.Conn); ok && raw != nil {
			return raw
		}
	}
	cur := conn
	for cur != nil {
		u, ok := cur.(interface{ Upstream() any })
		if !ok {
			break
		}
		next, ok := u.Upstream().(net.Conn)
		if !ok || next == nil || next == cur {
			break
		}
		cur = next
	}
	return cur
}

type tcpHandler struct {
	srv *Server
}

func (h *tcpHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, _ M.Socksaddr, onClose N.CloseHandlerFunc) {
	var relayErr error
	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(relayErr)
		}
	}()

	rawClient := unwrapRawConn(ctx, conn)

	dialer := &net.Dialer{Timeout: dialTimeout}
	targetConn, err := dialer.DialContext(ctx, "tcp", h.srv.cfg.TargetAddr)
	if err != nil {
		relayErr = err
		h.srv.log.Debug("shadowtls dial backend failed", "target", h.srv.cfg.TargetAddr, "err", err)
		return
	}
	defer targetConn.Close()
	// 当服务端 Close 取消 ctx 时只关闭原始底层 socket 与后端连接，绝不并发碰 bufio.CachedConn.Close()。
	stopAfter := context.AfterFunc(ctx, func() {
		_ = rawClient.Close()
		_ = targetConn.Close()
	})
	defer stopAfter()

	if h.srv.cfg.SendProxyProto {
		hdr := proxyproto.HeaderProxyFromAddrs(2, conn.RemoteAddr(), conn.LocalAddr())
		if hdr != nil {
			if _, err := hdr.WriteTo(targetConn); err != nil {
				relayErr = err
				h.srv.log.Debug("shadowtls write proxy protocol failed", "err", err)
				return
			}
		}
	}

	var onBytes func(up, down uint64)
	var onHookClose func()
	if h.srv.cfg.OnConn != nil {
		var closeOnce sync.Once
		closeBoth := func() {
			closeOnce.Do(func() {
				_ = rawClient.Close()
				_ = targetConn.Close()
			})
		}
		onBytes, onHookClose = h.srv.cfg.OnConn(conn.RemoteAddr(), closeBoth)
		if onHookClose != nil {
			defer onHookClose()
		}
	}

	relayBidirectional(conn, rawClient, targetConn, onBytes)
}

// halfCloseDrainTimeout 是 ShadowTLS 包装连接不支持 CloseWrite 时，一侧正常 EOF 后的空闲排空超时（M24 / C-06）。
var halfCloseDrainTimeout = 5 * time.Second

var shadowMonoEpoch = time.Now()

func shadowMonoNowNano() int64 {
	return int64(time.Since(shadowMonoEpoch))
}

func relayBidirectional(clientConn, rawClientConn, targetConn net.Conn, onBytes func(up, down uint64)) {
	if rawClientConn == nil {
		rawClientConn = clientConn
	}
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = rawClientConn.Close()
			_ = targetConn.Close()
		})
	}

	var lastActive atomic.Int64
	lastActive.Store(shadowMonoNowNano())
	touch := func() {
		lastActive.Store(shadowMonoNowNano())
	}

	var (
		drainMu     sync.Mutex
		drainTimer  *time.Timer
		drainClosed bool
	)
	startDrain := func() {
		d := halfCloseDrainTimeout
		if d <= 0 {
			closeBoth()
			return
		}
		lastActive.Store(shadowMonoNowNano())
		drainMu.Lock()
		if !drainClosed && drainTimer == nil {
			var checkDrain func()
			checkDrain = func() {
				drainMu.Lock()
				if drainClosed {
					drainMu.Unlock()
					return
				}
				elapsed := time.Duration(shadowMonoNowNano() - lastActive.Load())
				if elapsed >= d {
					drainClosed = true
					drainMu.Unlock()
					closeBoth()
					return
				}
				rem := d - elapsed
				if rem < time.Millisecond {
					rem = time.Millisecond
				}
				if drainTimer != nil {
					drainTimer.Reset(rem)
				}
				drainMu.Unlock()
			}
			drainTimer = time.AfterFunc(d, checkDrain)
		}
		drainMu.Unlock()
	}
	defer func() {
		drainMu.Lock()
		drainClosed = true
		if drainTimer != nil {
			drainTimer.Stop()
		}
		drainMu.Unlock()
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := copyWithHook(targetConn, clientConn, func(n uint64) {
			touch()
			if onBytes != nil {
				onBytes(n, 0)
			}
		})
		if err != nil {
			closeBoth()
		} else if !closeWrite(targetConn) {
			startDrain()
		}
	}()

	err := copyWithHook(clientConn, targetConn, func(n uint64) {
		touch()
		if onBytes != nil {
			onBytes(0, n)
		}
	})
	if err != nil {
		closeBoth()
	} else if !closeWrite(clientConn) {
		startDrain()
	}
	wg.Wait()
}

func copyWithHook(dst io.Writer, src io.Reader, onChunk func(uint64)) error {
	// FA-C-06：对真实 *net.TCPConn（ShadowTLS 后端回环连接）走 SyscallConn().Read 零缓冲静默路径；
	// 对其他包装连接从 4 KiB 起步、连续读满后升档 32 KiB，大幅降低静默连接常驻内存。
	if tc, ok := src.(*net.TCPConn); ok {
		return copyFromTCPConn(dst, tc, onChunk)
	}
	return copyAdaptive(dst, src, onChunk)
}

func copyAdaptive(dst io.Writer, src io.Reader, onChunk func(uint64)) error {
	var (
		smallBP   = smallBufPool.Get().(*[]byte)
		largeBP   *[]byte
		fullReads int
	)
	defer func() {
		if smallBP != nil {
			smallBufPool.Put(smallBP)
		}
		if largeBP != nil {
			bufPool.Put(largeBP)
		}
	}()

	for {
		var buf []byte
		if largeBP != nil {
			buf = *largeBP
		} else {
			buf = *smallBP
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 && onChunk != nil {
				onChunk(uint64(nw))
			}
			if werr != nil {
				return werr
			}
			if nw != nr {
				return io.ErrShortWrite
			}
			if largeBP == nil {
				if nr == len(buf) {
					fullReads++
					if fullReads >= 2 {
						largeBP = bufPool.Get().(*[]byte)
						smallBufPool.Put(smallBP)
						smallBP = nil
					}
				} else {
					fullReads = 0
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

func closeWrite(c net.Conn) bool {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite() == nil
	}
	return false
}

// AllocLoopbackPort 在 127.0.0.1 上分配一个当前空闲的临时 TCP 端口供内部回环监听使用。
func AllocLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("shadowtls: alloc loopback port: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

// UsersFromWire 从 wire.UserCred 切片构造 sing-shadowtls v3 用户列表。
func UsersFromWire(creds []wire.UserCred) []shadowtls.User {
	users := make([]shadowtls.User, 0, len(creds))
	for _, c := range creds {
		if c.ShadowTLSPass == "" {
			continue
		}
		name := c.Name
		if name == "" {
			name = strconv.FormatInt(c.ID, 10)
		}
		users = append(users, shadowtls.User{
			Name:     name,
			Password: c.ShadowTLSPass,
		})
	}
	return users
}

// ---------- sing 适配器 ----------

type stdDialer struct{}

func (d *stdDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	nd := &net.Dialer{Timeout: dialTimeout}
	return nd.DialContext(ctx, network, destination.String())
}

func (d *stdDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("shadowtls: udp not supported")
}

type slogAdapter struct {
	log *slog.Logger
}

var _ logger.ContextLogger = (*slogAdapter)(nil)

func (a *slogAdapter) Trace(args ...any) {}
func (a *slogAdapter) Debug(args ...any) {
	if a.log.Enabled(context.Background(), slog.LevelDebug) {
		a.log.Debug(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) Info(args ...any) {
	if a.log.Enabled(context.Background(), slog.LevelDebug) {
		a.log.Debug(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) Warn(args ...any) {
	if a.log.Enabled(context.Background(), slog.LevelDebug) {
		a.log.Debug(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) Error(args ...any) {
	if a.log.Enabled(context.Background(), slog.LevelDebug) {
		a.log.Debug(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) Fatal(args ...any) {
	if a.log.Enabled(context.Background(), slog.LevelWarn) {
		a.log.Warn(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) Panic(args ...any) {
	if a.log.Enabled(context.Background(), slog.LevelWarn) {
		a.log.Warn(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) TraceContext(_ context.Context, _ ...any) {}
func (a *slogAdapter) DebugContext(ctx context.Context, args ...any) {
	if a.log.Enabled(ctx, slog.LevelDebug) {
		a.log.Debug(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) InfoContext(ctx context.Context, args ...any) {
	if a.log.Enabled(ctx, slog.LevelDebug) {
		a.log.Debug(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) WarnContext(ctx context.Context, args ...any) {
	if a.log.Enabled(ctx, slog.LevelDebug) {
		a.log.Debug(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) ErrorContext(ctx context.Context, args ...any) {
	if a.log.Enabled(ctx, slog.LevelDebug) {
		a.log.Debug(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) FatalContext(ctx context.Context, args ...any) {
	if a.log.Enabled(ctx, slog.LevelWarn) {
		a.log.Warn(fmt.Sprint(args...))
	}
}
func (a *slogAdapter) PanicContext(ctx context.Context, args ...any) {
	if a.log.Enabled(ctx, slog.LevelWarn) {
		a.log.Warn(fmt.Sprint(args...))
	}
}
