// Package hysteria2 实现基于 github.com/apernet/hysteria/core/v2 的 Hysteria2 协议入站。
//
// 所有解出的 TCP 流与 UDP 会话都交回 core.Handler（由 Router 统一做流量统计、Tracker 登记与出站拨号）；
// 不使用 hysteria 自带的 outbound / ACL / 流量统计。
package hysteria2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/obfs"
	"github.com/apernet/quic-go"

	"zproxy/internal/core"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/wire"
)

const Protocol = wire.ProtoHysteria2

const bytesPerMbps = 125_000 // 1 Mbps = 1,000,000 bits/s = 125,000 bytes/s

var (
	errInboundClosed = errors.New("hysteria2: inbound closed")
	errUserRevoked   = errors.New("hysteria2: user revoked")
	errUDPDisabled   = errors.New("hysteria2: udp is disabled")
)

func init() {
	core.Register(wire.ProtoHysteria2, func(cfg core.InboundConfig, env core.Env) (core.Inbound, error) {
		return New(cfg, env)
	})
}

type userEntry struct {
	id      int64
	hash    [32]byte
	authTag string // "<id>:<hash前8字节hex>"，用于密码变更时失效旧会话
}

type userTable struct {
	entries   []userEntry
	byID      map[int64][32]byte
	byAuthTag map[string]int64
}

// Inbound 实现 core.Inbound，内部托管 hysteria/core/v2/server。
type Inbound struct {
	tag        string
	listenAddr string
	port       int
	settings   wire.Hysteria2Settings
	udpEnabled bool
	handler    core.Handler
	log        *slog.Logger

	cert             atomic.Pointer[tls.Certificate]
	users            atomic.Pointer[userTable]
	ipBlocker        atomic.Pointer[ipblock.Blocker]
	active           *activeRegistry
	closingForSwitch atomic.Bool

	mu        sync.Mutex
	started   bool
	closed    bool
	srv       server.Server
	localAddr net.Addr
	runCtx    context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

var _ core.Inbound = (*Inbound)(nil)

// New 构造 Hysteria2 入站（不启动监听）。
func New(cfg core.InboundConfig, env core.Env) (*Inbound, error) {
	if env.Handler == nil {
		return nil, errors.New("hysteria2: handler is required")
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("hysteria2: invalid port %d", cfg.Port)
	}
	if len(cfg.Settings) == 0 {
		return nil, errors.New("hysteria2: settings are required")
	}
	var settings wire.Hysteria2Settings
	if err := json.Unmarshal(cfg.Settings, &settings); err != nil {
		return nil, fmt.Errorf("hysteria2: parse settings: %w", err)
	}
	if settings.CertPEM == "" || settings.KeyPEM == "" {
		return nil, errors.New("hysteria2: cert_pem and key_pem are required")
	}
	cert, err := tls.X509KeyPair([]byte(settings.CertPEM), []byte(settings.KeyPEM))
	if err != nil {
		return nil, fmt.Errorf("hysteria2: load x509 keypair: %w", err)
	}
	if settings.ObfsPassword != "" && len(settings.ObfsPassword) < 4 {
		return nil, errors.New("hysteria2: obfs_password must be at least 4 bytes")
	}
	if settings.UpMbps < 0 || settings.DownMbps < 0 {
		return nil, errors.New("hysteria2: up_mbps and down_mbps must be >= 0")
	}

	udpEnabled := settings.UDP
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
		listenAddr: net.JoinHostPort(listen, strconv.Itoa(cfg.Port)),
		port:       cfg.Port,
		settings:   settings,
		udpEnabled: udpEnabled,
		handler:    env.Handler,
		log:        log.With("inbound", cfg.Tag, "protocol", Protocol),
		active:     newActiveRegistry(),
	}
	inb.cert.Store(&cert)
	_ = inb.UpdateUsers(cfg.Users)
	return inb, nil
}

func (inb *Inbound) Tag() string { return inb.tag }

// Addr 返回 Start 后实际绑定的 UDP 地址（用于测试中 Port=0 获取随机端口）。
func (inb *Inbound) Addr() net.Addr {
	inb.mu.Lock()
	defer inb.mu.Unlock()
	return inb.localAddr
}

// UpdateCertificate 原子热替换 TLS 证书，无需重启 QUIC listener。
func (inb *Inbound) UpdateCertificate(certPEM, keyPEM string) error {
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return fmt.Errorf("hysteria2: load x509 keypair: %w", err)
	}
	inb.cert.Store(&cert)
	return nil
}

func (inb *Inbound) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := inb.cert.Load()
	if c == nil {
		return nil, errors.New("hysteria2: no certificate loaded")
	}
	return c, nil
}

// UpdateUsers 原子替换用户表；未变更用户的已有连接不受影响，
// 被移除或密码变更的用户的已有连接会被立即断开。
func (inb *Inbound) UpdateUsers(users []core.User) error {
	entries := make([]userEntry, 0, len(users))
	byID := make(map[int64][32]byte, len(users))
	byAuthTag := make(map[string]int64, len(users))

	for _, u := range users {
		if u.Password == "" {
			continue
		}
		h := sha256.Sum256([]byte(u.Password))
		tag := formatAuthTag(u.ID, h)
		entries = append(entries, userEntry{
			id:      u.ID,
			hash:    h,
			authTag: tag,
		})
		byID[u.ID] = h
		byAuthTag[tag] = u.ID
	}

	newTbl := &userTable{
		entries:   entries,
		byID:      byID,
		byAuthTag: byAuthTag,
	}
	oldTbl := inb.users.Swap(newTbl)

	if oldTbl != nil {
		for uid, oldHash := range oldTbl.byID {
			newHash, ok := newTbl.byID[uid]
			if !ok || subtle.ConstantTimeCompare(oldHash[:], newHash[:]) != 1 {
				inb.active.closeUser(uid)
			}
		}
	}
	return nil
}

func (inb *Inbound) Start(ctx context.Context) error {
	if b := ipblock.FromContext(ctx); b != nil {
		inb.ipBlocker.Store(b)
	}
	inb.mu.Lock()
	defer inb.mu.Unlock()
	if inb.closed {
		return errInboundClosed
	}
	if inb.started {
		return errors.New("hysteria2: already started")
	}

	rawConn, err := net.ListenPacket("udp", inb.listenAddr)
	if err != nil {
		return fmt.Errorf("hysteria2: listen udp %s: %w", inb.listenAddr, err)
	}
	localAddr := rawConn.LocalAddr()

	pktConn := rawConn
	if inb.settings.ObfsPassword != "" {
		pktConn, err = obfs.WrapPacketConnSalamander(rawConn, []byte(inb.settings.ObfsPassword))
		if err != nil {
			_ = rawConn.Close()
			return fmt.Errorf("hysteria2: wrap salamander obfs: %w", err)
		}
	}

	srkRaw := sha256.Sum256([]byte("zproxy-hy2-srk\x00" + inb.settings.KeyPEM + "\x00" + inb.tag + "\x00" + inb.listenAddr))
	srk := quic.StatelessResetKey(srkRaw)

	srvCfg := &server.Config{
		TLSConfig: server.TLSConfig{
			GetCertificate: inb.getCertificate,
		},
		Conn:              pktConn,
		StatelessResetKey: &srk,
		Outbound: &routerOutbound{
			inb: inb,
		},
		BandwidthConfig: server.BandwidthConfig{
			MaxTx: uint64(inb.settings.UpMbps) * bytesPerMbps,
			MaxRx: uint64(inb.settings.DownMbps) * bytesPerMbps,
		},
		IgnoreClientBandwidth: inb.settings.IgnoreClientBandwidth,
		DisableUDP:            !inb.udpEnabled,
		Authenticator: &userAuthenticator{
			inb: inb,
		},
		TrafficLogger: &sessionController{
			inb: inb,
		},
	}

	srv, err := server.NewServer(srvCfg)
	if err != nil {
		_ = pktConn.Close()
		return fmt.Errorf("hysteria2: new server: %w", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	inb.srv = srv
	inb.localAddr = localAddr
	inb.runCtx = runCtx
	inb.cancel = cancel
	inb.started = true

	inb.wg.Add(2)
	go func() {
		defer inb.wg.Done()
		<-runCtx.Done()
		_ = srv.Close()
		inb.active.closeAll()
	}()
	go func() {
		defer inb.wg.Done()
		if err := srv.Serve(); err != nil {
			inb.mu.Lock()
			closed := inb.closed
			inb.mu.Unlock()
			if !closed && runCtx.Err() == nil {
				inb.log.Warn("hysteria2 serve stopped", "err", err)
			}
		}
	}()
	return nil
}

// PrepareSwitchover 在 Agent 平滑升级切换前调用：
// 1. 标记 closingForSwitch，使 TrafficLogger.LogTraffic 立即返回 false，触发 hysteria/core
//    向活跃 QUIC 连接发送 CONNECTION_CLOSE（应用错误码 0x107）；
// 2. 等待 50ms 让内核 UDP 发送队列将 CONNECTION_CLOSE 帧发出，再关闭底层 UDP socket；
// 3. 配合与新进程一致的确定性 StatelessResetKey，即便静默连接未在 50ms 内收发包，
//    新进程收到其下一个包时也会立即回发 QUIC Stateless Reset，促使客户端毫秒级重连。
func (inb *Inbound) PrepareSwitchover() error {
	inb.closingForSwitch.Store(true)
	inb.active.closeAll()
	time.Sleep(50 * time.Millisecond)
	return inb.Close()
}

func (inb *Inbound) Close() error {
	inb.mu.Lock()
	if inb.closed {
		inb.mu.Unlock()
		return nil
	}
	inb.closed = true
	cancel := inb.cancel
	srv := inb.srv
	inb.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if srv != nil {
		err = srv.Close()
	}
	inb.active.closeAll()
	inb.wg.Wait()
	if err != nil {
		return fmt.Errorf("hysteria2 inbound %s: close: %w", inb.tag, err)
	}
	return nil
}

func (inb *Inbound) authenticate(password string) (bool, string) {
	tbl := inb.users.Load()
	if tbl == nil || password == "" {
		return false, ""
	}
	gotHash := sha256.Sum256([]byte(password))
	var matchedTag string
	var matched int
	// 全量常量时间比较，避免通过耗时推断用户是否存在或位置。
	for _, e := range tbl.entries {
		if subtle.ConstantTimeCompare(e.hash[:], gotHash[:]) == 1 {
			matchedTag = e.authTag
			matched = 1
		}
	}
	if matched != 1 {
		return false, ""
	}
	return true, matchedTag
}

func (inb *Inbound) lookupAuthTag(authTag string) (int64, bool) {
	tbl := inb.users.Load()
	if tbl == nil {
		return 0, false
	}
	uid, ok := tbl.byAuthTag[authTag]
	return uid, ok
}

func formatAuthTag(uid int64, hash [32]byte) string {
	return strconv.FormatInt(uid, 10) + ":" + hex.EncodeToString(hash[:8])
}

// ---------- server.Authenticator ----------

type userAuthenticator struct {
	inb *Inbound
}

func (a *userAuthenticator) Authenticate(addr net.Addr, auth string, _ uint64) (bool, string) {
	b := a.inb.ipBlocker.Load()
	if b != nil && b.CheckAddr(addr) {
		return false, ""
	}
	ok, tag := a.inb.authenticate(auth)
	if b != nil {
		if ok {
			if ip, valid := ipblock.ExtractAddr(addr); valid {
				b.RecordAuthOK(ip)
			}
		} else {
			// Hysteria2 仅在 QUIC 握手完成后的 HTTP/3 /auth 阶段调用 Authenticate，不存在 UDP 源地址伪造问题。
			b.RecordAuthFailAddr(addr, a.inb.port)
		}
	}
	if !ok {
		a.inb.log.Debug("hysteria2 auth failed", "remote", addr)
	}
	return ok, tag
}

// ---------- server.Outbound ----------

type routerOutbound struct {
	inb *Inbound
}

var _ server.Outbound = (*routerOutbound)(nil)

func (o *routerOutbound) TCP(info *server.RequestInfo, reqAddr string) (net.Conn, error) {
	if info == nil {
		return nil, errUserRevoked
	}
	uid, ok := o.inb.lookupAuthTag(info.AuthID)
	if !ok {
		return nil, errUserRevoked
	}
	dst, err := parseDestination(reqAddr)
	if err != nil {
		return nil, err
	}

	o.inb.mu.Lock()
	if o.inb.closed {
		o.inb.mu.Unlock()
		return nil, errInboundClosed
	}
	ctx := o.inb.runCtx
	localAddr := o.inb.localAddr
	o.inb.wg.Add(1)
	o.inb.mu.Unlock()

	hysteriaSide, routerSide := newPipePair(localAddr, info.ClientAddr)
	o.inb.active.add(uid, routerSide)
	if _, stillOK := o.inb.lookupAuthTag(info.AuthID); !stillOK {
		o.inb.active.remove(uid, routerSide)
		_ = routerSide.Close()
		_ = hysteriaSide.Close()
		o.inb.wg.Done()
		return nil, errUserRevoked
	}
	if ctx.Err() != nil {
		_ = routerSide.Close()
	}

	meta := core.Metadata{
		Inbound:     o.inb.tag,
		Protocol:    Protocol,
		UserID:      uid,
		Network:     "tcp",
		Source:      parseSourceAddr(info.ClientAddr),
		Destination: dst,
	}

	go func() {
		defer o.inb.wg.Done()
		defer o.inb.active.remove(uid, routerSide)
		o.inb.handler.HandleTCP(ctx, meta, routerSide)
	}()

	return hysteriaSide, nil
}

func (o *routerOutbound) UDP(info *server.RequestInfo, reqAddr string) (server.UDPConn, error) {
	if !o.inb.udpEnabled {
		return nil, errUDPDisabled
	}
	if info == nil {
		return nil, errUserRevoked
	}
	uid, ok := o.inb.lookupAuthTag(info.AuthID)
	if !ok {
		return nil, errUserRevoked
	}
	dst, err := parseDestination(reqAddr)
	if err != nil {
		return nil, err
	}

	o.inb.mu.Lock()
	if o.inb.closed {
		o.inb.mu.Unlock()
		return nil, errInboundClosed
	}
	ctx := o.inb.runCtx
	o.inb.wg.Add(1)
	o.inb.mu.Unlock()

	serverSide, routerSide := newUDPBridge()
	o.inb.active.add(uid, routerSide)
	if _, stillOK := o.inb.lookupAuthTag(info.AuthID); !stillOK {
		o.inb.active.remove(uid, routerSide)
		_ = routerSide.Close()
		o.inb.wg.Done()
		return nil, errUserRevoked
	}
	if ctx.Err() != nil {
		_ = routerSide.Close()
	}

	meta := core.Metadata{
		Inbound:     o.inb.tag,
		Protocol:    Protocol,
		UserID:      uid,
		Network:     "udp",
		Source:      parseSourceAddr(info.ClientAddr),
		Destination: dst,
	}

	go func() {
		defer o.inb.wg.Done()
		defer o.inb.active.remove(uid, routerSide)
		o.inb.handler.HandlePacket(ctx, meta, routerSide)
	}()

	return serverSide, nil
}

func (o *routerOutbound) CheckUDP(info *server.RequestInfo, _ string) error {
	if !o.inb.udpEnabled {
		return errUDPDisabled
	}
	if info == nil {
		return errUserRevoked
	}
	if _, ok := o.inb.lookupAuthTag(info.AuthID); !ok {
		return errUserRevoked
	}
	return nil
}

// ---------- server.TrafficLogger（仅用于用户撤销断连，不做流量计数） ----------

type sessionController struct {
	inb *Inbound
}

var _ server.TrafficLogger = (*sessionController)(nil)

func (c *sessionController) LogTraffic(authTag string, _, _ uint64) bool {
	if c.inb.closingForSwitch.Load() {
		return false
	}
	_, ok := c.inb.lookupAuthTag(authTag)
	return ok
}

func (c *sessionController) LogOnlineState(_ string, _ bool) {}

func (c *sessionController) TraceStream(stream server.HyStream, stats *server.StreamStats) {
	if stats == nil {
		return
	}
	uid, ok := c.inb.lookupAuthTag(stats.AuthID)
	if !ok {
		_ = stream.Close()
		return
	}
	c.inb.active.add(uid, stream)
	if _, stillOK := c.inb.lookupAuthTag(stats.AuthID); !stillOK {
		c.inb.active.removeCloser(stream)
		_ = stream.Close()
	}
}

func (c *sessionController) UntraceStream(stream server.HyStream) {
	c.inb.active.removeCloser(stream)
}
