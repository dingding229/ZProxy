// Package anytls 实现 AnyTLS 协议入站（依据 anytls/anytls-go 的 docs/protocol.md 自研）。
package anytls

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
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
	"time"

	"github.com/xtls/reality"

	"zproxy/internal/core"
	"zproxy/internal/core/acceptbackoff"
	"zproxy/internal/core/fdpass"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/realitysrv"
	"zproxy/internal/wire"
)

const (
	authReadTimeout = 15 * time.Second
	authFailDrain   = 3 * time.Second
)

func init() {
	core.Register(wire.ProtoAnyTLS, New)
}

type userEntry struct {
	id   int64
	name string
	hash [32]byte
}

type userTable struct {
	entries []userEntry
	byID    map[int64][32]byte
}

type Inbound struct {
	tag        string
	listen     string
	port       int
	listenAddr string
	tlsConfig  *tls.Config
	realityCfg *reality.Config
	paddingRaw string
	paddingMD5 string
	handler    core.Handler
	log        *slog.Logger

	users     atomic.Pointer[userTable]
	ipBlocker atomic.Pointer[ipblock.Blocker]

	sessMu   sync.Mutex
	sessions map[*anytlsSession]struct{}

	mu       sync.Mutex
	rawLn    *net.TCPListener
	ln       net.Listener
	closed   bool
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func New(cfg core.InboundConfig, env core.Env) (core.Inbound, error) {
	if env.Handler == nil {
		return nil, errors.New("anytls: handler is required")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("anytls: invalid port %d", cfg.Port)
	}
	var settings wire.AnyTLSSettings
	if len(cfg.Settings) == 0 {
		return nil, errors.New("anytls: settings are required")
	}
	if err := json.Unmarshal(cfg.Settings, &settings); err != nil {
		return nil, fmt.Errorf("anytls: parse settings: %w", err)
	}

	var tlsCfg *tls.Config
	var realityCfg *reality.Config
	sec := settings.Security
	if sec == "" {
		sec = "tls"
	}
	switch sec {
	case "tls":
		if settings.CertPEM == "" || settings.KeyPEM == "" {
			return nil, errors.New("anytls: cert_pem and key_pem are required")
		}
		cert, err := tls.X509KeyPair([]byte(settings.CertPEM), []byte(settings.KeyPEM))
		if err != nil {
			return nil, fmt.Errorf("anytls: load x509 keypair: %w", err)
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
	case "reality":
		if settings.Reality == nil {
			return nil, errors.New("anytls: reality settings are required when security=reality")
		}
		var err error
		realityCfg, err = realitysrv.NewServerConfig(*settings.Reality)
		if err != nil {
			return nil, fmt.Errorf("anytls: %w", err)
		}
	default:
		return nil, fmt.Errorf("anytls: unsupported security %q", settings.Security)
	}

	paddingRaw, paddingMD5, err := ValidatePaddingScheme(settings.PaddingScheme)
	if err != nil {
		return nil, fmt.Errorf("anytls: %w", err)
	}

	listen := cfg.Listen
	if listen == "" {
		listen = "::"
	}
	log := env.Logger
	if log == nil {
		log = slog.Default()
	}

	inb := &Inbound{
		tag:        cfg.Tag,
		listen:     listen,
		port:       cfg.Port,
		listenAddr: net.JoinHostPort(listen, strconv.Itoa(cfg.Port)),
		tlsConfig:  tlsCfg,
		realityCfg: realityCfg,
		paddingRaw: paddingRaw,
		paddingMD5: paddingMD5,
		handler:    env.Handler,
		log:        log.With("inbound", cfg.Tag, "protocol", wire.ProtoAnyTLS),
		sessions:   make(map[*anytlsSession]struct{}),
	}
	_ = inb.UpdateUsers(cfg.Users)
	return inb, nil
}

func (inb *Inbound) Tag() string { return inb.tag }

// KillByIP 立即关闭来自命中来源 IP 的外层 AnyTLS 会话（含空闲会话与多路复用流）。
func (inb *Inbound) KillByIP(match func(netip.Addr) bool) {
	if match == nil {
		return
	}
	inb.sessMu.Lock()
	var targets []*anytlsSession
	for s := range inb.sessions {
		if s.src.IsValid() && match(s.src.Addr().Unmap()) {
			targets = append(targets, s)
		}
	}
	inb.sessMu.Unlock()
	for _, s := range targets {
		s.closeAll()
	}
}

func (inb *Inbound) UpdateUsers(users []core.User) error {
	entries := make([]userEntry, 0, len(users))
	byID := make(map[int64][32]byte, len(users))
	for _, u := range users {
		if u.Password == "" {
			continue
		}
		h := sha256.Sum256([]byte(u.Password))
		entries = append(entries, userEntry{
			id:   u.ID,
			name: u.Name,
			hash: h,
		})
		byID[u.ID] = h
	}
	inb.users.Store(&userTable{entries: entries, byID: byID})

	// 立即断开已被移除或凭据变更用户的外层 AnyTLS 会话（包括空闲会话与多路复用流）。
	inb.sessMu.Lock()
	var revoked []*anytlsSession
	for s := range inb.sessions {
		if !inb.isSessionAuthorized(s.userID, s.authHash) {
			revoked = append(revoked, s)
		}
	}
	inb.sessMu.Unlock()
	for _, s := range revoked {
		go s.revoke("user disabled or credentials changed")
	}
	return nil
}

func (inb *Inbound) authenticate(gotHash []byte) (int64, [32]byte, bool) {
	tbl := inb.users.Load()
	if tbl == nil || len(gotHash) != 32 {
		return 0, [32]byte{}, false
	}
	// 全量常量时间比较，避免通过耗时推断用户存在性或位置
	var matchedID int64
	var matchedHash [32]byte
	var matched int
	for _, e := range tbl.entries {
		eq := subtle.ConstantTimeCompare(e.hash[:], gotHash)
		if eq == 1 {
			matchedID = e.id
			matchedHash = e.hash
			matched = 1
		}
	}
	return matchedID, matchedHash, matched == 1
}

func (inb *Inbound) isSessionAuthorized(userID int64, authHash [32]byte) bool {
	tbl := inb.users.Load()
	if tbl == nil {
		return false
	}
	cur, ok := tbl.byID[userID]
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare(cur[:], authHash[:]) == 1
}

func (inb *Inbound) Start(ctx context.Context) error {
	if b := ipblock.FromContext(ctx); b != nil {
		inb.ipBlocker.Store(b)
	}
	var rawLn net.Listener
	if prov := fdpass.FromContext(ctx); prov != nil {
		if inherited, ok := prov.TakeTCP(inb.tag, inb.listen, inb.port); ok {
			rawLn = inherited
			inb.log.Info("anytls adopted inherited tcp listener", "port", inb.port)
		}
	}
	if rawLn == nil {
		var err error
		rawLn, err = net.Listen("tcp", inb.listenAddr)
		if err != nil {
			return fmt.Errorf("anytls: listen %s: %w", inb.listenAddr, err)
		}
	}
	tcpLn, _ := rawLn.(*net.TCPListener)
	var ln net.Listener = rawLn
	if inb.realityCfg != nil {
		realitysrv.Prepare(inb.realityCfg)
	} else {
		ln = tls.NewListener(rawLn, inb.tlsConfig)
	}

	runCtx, cancel := context.WithCancel(ctx)
	inb.mu.Lock()
	if inb.closed {
		inb.mu.Unlock()
		cancel()
		_ = ln.Close()
		return errors.New("anytls: inbound already closed")
	}
	inb.rawLn = tcpLn
	inb.ln = ln
	inb.cancel = cancel
	inb.wg.Add(1)
	inb.mu.Unlock()

	go inb.acceptLoop(runCtx, ln)
	return nil
}

// ExportListeners 导出底层 TCP 监听 socket 副本供平滑升级传递给新进程。
func (inb *Inbound) ExportListeners() ([]fdpass.ExportedFD, error) {
	inb.mu.Lock()
	rawLn := inb.rawLn
	inb.mu.Unlock()
	if rawLn == nil {
		return nil, nil
	}
	f, err := rawLn.File()
	if err != nil {
		return nil, fmt.Errorf("anytls: dup tcp listener: %w", err)
	}
	return []fdpass.ExportedFD{{
		Tag:     inb.tag,
		Network: "tcp",
		Listen:  inb.listen,
		Port:    inb.port,
		File:    f,
	}}, nil
}

// StopAccepting 在平滑升级切换后停止接受新连接，但保留存量 AnyTLS 会话与多路复用流自然排空。
func (inb *Inbound) StopAccepting() error {
	inb.mu.Lock()
	ln := inb.ln
	inb.ln = nil
	inb.rawLn = nil
	inb.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// Addr 返回实际监听地址（供测试使用）。
func (inb *Inbound) Addr() net.Addr {
	inb.mu.Lock()
	defer inb.mu.Unlock()
	if inb.ln == nil {
		return nil
	}
	return inb.ln.Addr()
}

func (inb *Inbound) Close() error {
	inb.mu.Lock()
	inb.closed = true
	ln := inb.ln
	cancel := inb.cancel
	inb.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if ln != nil {
		err = ln.Close()
	}
	inb.wg.Wait()
	return err
}

func (inb *Inbound) acceptLoop(ctx context.Context, ln net.Listener) {
	defer inb.wg.Done()
	var backoff acceptbackoff.Backoff
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !backoff.Wait(ctx, inb.log, "anytls accept failed", "err", err) {
				return
			}
			continue
		}
		backoff.Reset()
		if b := inb.ipBlocker.Load(); b != nil && b.CheckAddr(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		inb.wg.Add(1)
		go func(c net.Conn) {
			defer inb.wg.Done()
			inb.handleConn(ctx, c)
		}(conn)
	}
}

func (inb *Inbound) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	if inb.realityCfg != nil {
		rConn, err := realitysrv.Handshake(ctx, conn, inb.realityCfg)
		if err != nil {
			// REALITY 握手失败或已回落至 dest，直接返回且不计流量
			inb.log.Debug("anytls reality handshake/fallback ended", "remote", conn.RemoteAddr(), "err", err)
			return
		}
		conn = rConn
		defer rConn.Close()
	}

	// 1. 认证首包：32B sha256(password) + 2B padding0Len + padding0
	// M22：同时约束读写 deadline 并绑定 ctx 取消，防止零窗口客户端在 TLS 握手写 ServerHello/证书时永久卡死。
	stopHandshakeClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(authReadTimeout))
	var authHdr [34]byte
	if _, err := io.ReadFull(conn, authHdr[:]); err != nil {
		stopHandshakeClose()
		inb.log.Debug("anytls auth header read failed", "remote", conn.RemoteAddr(), "err", err)
		return
	}

	userID, authHash, ok := inb.authenticate(authHdr[:32])
	if !ok {
		if b := inb.ipBlocker.Load(); b != nil {
			b.RecordAuthFailAddr(conn.RemoteAddr(), inb.port)
		}
		// 认证失败：不立即 RST 或返回明显错误，静默读尽/短超时后正常关闭 TLS 连接（close_notify + FIN）
		inb.log.Debug("anytls auth failed", "remote", conn.RemoteAddr())
		_ = conn.SetDeadline(time.Now().Add(authFailDrain))
		_, _ = io.CopyN(io.Discard, conn, 64*1024)
		stopHandshakeClose()
		return
	}

	padLen := int64(binary.BigEndian.Uint16(authHdr[32:34]))
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, conn, padLen); err != nil {
			stopHandshakeClose()
			inb.log.Debug("anytls auth padding0 read failed", "user_id", userID, "err", err)
			return
		}
	}
	stopHandshakeClose()
	_ = conn.SetDeadline(time.Time{})

	var src netip.AddrPort
	if ap, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
		src = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if b := inb.ipBlocker.Load(); b != nil {
			b.RecordAuthOK(src.Addr())
		}
	}

	sess := newSession(ctx, inb, conn, userID, authHash, src)
	inb.sessMu.Lock()
	inb.sessions[sess] = struct{}{}
	inb.sessMu.Unlock()
	defer func() {
		inb.sessMu.Lock()
		delete(inb.sessions, sess)
		inb.sessMu.Unlock()
	}()
	// 注册后再次确认未被并发 UpdateUsers 移除，避免竞态窗口
	if !inb.isSessionAuthorized(userID, authHash) {
		return
	}
	sess.run()
}
