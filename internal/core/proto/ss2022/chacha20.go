package ss2022

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	shadowsocks "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"zproxy/internal/core"
	"zproxy/internal/core/acceptbackoff"
	"zproxy/internal/core/fdpass"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

const methodChacha20 = "2022-blake3-chacha20-poly1305"

// userListener 管理单个 chacha20 用户的独立 TCP/UDP 监听与单用户 SS2022 Service。
type userListener struct {
	inb     *Inbound
	userID  int64
	port    int
	key     string
	svc     shadowsocks.Service
	tcpLn   net.Listener
	udpConn *net.UDPConn
	stopUDP atomic.Bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func (i *Inbound) startUserListener(parentCtx context.Context, u core.User) (*userListener, error) {
	svc, err := shadowaead_2022.NewServiceWithPassword(
		i.settings.Method,
		u.Key,
		udpTimeoutSec,
		&singleUserHandler{inb: i, userID: u.ID},
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("ss2022 chacha20: init service user %d: %w", u.ID, err)
	}

	addr := net.JoinHostPort(i.listen, strconv.Itoa(u.Port))
	prov := fdpass.FromContext(parentCtx)
	fdTag := fmt.Sprintf("%s:u%d", i.tag, u.ID)

	var tcpLn net.Listener
	if prov != nil {
		if inherited, ok := prov.TakeTCP(fdTag, i.listen, u.Port); ok {
			tcpLn = inherited
		}
	}
	if tcpLn == nil {
		var err error
		tcpLn, err = net.Listen("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("ss2022 chacha20: listen tcp %s (user %d): %w", addr, u.ID, err)
		}
	}

	var udpConn *net.UDPConn
	if i.settings.UDP {
		if prov != nil {
			if inherited, ok := prov.TakeUDP(fdTag, i.listen, u.Port); ok {
				udpConn = inherited
			}
		}
		if udpConn == nil {
			udpAddrStr := addr
			if u.Port == 0 {
				udpAddrStr = tcpLn.Addr().String()
			}
			uaddr, err := net.ResolveUDPAddr("udp", udpAddrStr)
			if err != nil {
				_ = tcpLn.Close()
				return nil, fmt.Errorf("ss2022 chacha20: resolve udp %s: %w", udpAddrStr, err)
			}
			udpConn, err = net.ListenUDP("udp", uaddr)
			if err != nil {
				_ = tcpLn.Close()
				return nil, fmt.Errorf("ss2022 chacha20: listen udp %s: %w", udpAddrStr, err)
			}
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	ul := &userListener{
		inb:     i,
		userID:  u.ID,
		port:    u.Port,
		key:     u.Key,
		svc:     svc,
		tcpLn:   tcpLn,
		udpConn: udpConn,
		cancel:  cancel,
	}

	ul.wg.Add(1)
	go func() {
		defer ul.wg.Done()
		ul.acceptLoop(ctx)
	}()
	if udpConn != nil {
		ul.wg.Add(1)
		go func() {
			defer ul.wg.Done()
			ul.udpLoop(ctx)
		}()
	}
	return ul, nil
}

func (ul *userListener) close() {
	if ul.cancel != nil {
		ul.cancel()
	}
	if ul.tcpLn != nil {
		_ = ul.tcpLn.Close()
	}
	if ul.udpConn != nil {
		_ = ul.udpConn.Close()
	}
	ul.wg.Wait()
}

func (ul *userListener) stopAccepting() {
	ul.stopUDP.Store(true)
	if ul.tcpLn != nil {
		_ = ul.tcpLn.Close()
	}
	if ul.udpConn != nil {
		// 仅中断读循环，保留 udpConn 可写直至 close()，确保切换瞬间在途 UDP 回包不丢失。
		_ = ul.udpConn.SetReadDeadline(time.Unix(1, 0))
	}
}

func (ul *userListener) acceptLoop(ctx context.Context) {
	var backoff acceptbackoff.Backoff
	for {
		conn, err := ul.tcpLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if !backoff.Wait(ctx, ul.inb.env.Logger, "ss2022 chacha20 accept failed", "inbound", ul.inb.tag, "user_id", ul.userID, "err", err) {
				return
			}
			continue
		}
		backoff.Reset()
		if b := ul.inb.ipBlocker.Load(); b != nil && !isLoopbackRemote(conn.RemoteAddr()) && b.CheckAddr(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		ul.wg.Add(1)
		go func(c net.Conn) {
			defer ul.wg.Done()
			ul.handleTCPConn(ctx, c)
		}(conn)
	}
}

func (ul *userListener) handleTCPConn(ctx context.Context, c net.Conn) {
	// M21 / FA-C-01：取消回调与 panic 兜底只捕获永不重赋值的 rawConn，避免与 proxyproto 包装并发读写接口变量或单条异常连接拖垮进程。
	rawConn := c
	defer func() {
		if r := recover(); r != nil {
			_ = rawConn.Close()
			safego.LogPanic(ul.inb.env.Logger, "ss2022.chacha20_tcp_conn", r, "inbound", ul.inb.tag, "user_id", ul.userID)
		}
	}()
	stopClose := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	defer stopClose()

	activeConn := rawConn
	usedProxyProto := false
	if ul.inb.settings.ShadowTLS != nil && ul.inb.settings.ShadowTLS.Enabled && isLoopbackRemote(rawConn.RemoteAddr()) {
		activeConn = proxyproto.NewConn(rawConn,
			proxyproto.WithPolicy(proxyproto.USE),
			proxyproto.SetReadHeaderTimeout(handshakeTimeout),
		)
		usedProxyProto = true
	}
	remote := activeConn.RemoteAddr()
	if usedProxyProto {
		if b := ul.inb.ipBlocker.Load(); b != nil && b.CheckAddr(remote) {
			_ = rawConn.Close()
			return
		}
	}
	_ = activeConn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	rc := &readCountConn{Conn: activeConn}
	var authed atomic.Bool
	connCtx := context.WithValue(ctx, rawConnCtxKey{}, rawConn)
	connCtx = context.WithValue(connCtx, authOKCtxKey{}, &authed)
	meta := M.Metadata{Source: M.SocksaddrFromNet(remote)}
	if err := ul.svc.NewConnection(connCtx, &fullHeaderReadConn{Conn: rc}, meta); err != nil {
		if rc.bytesRead.Load() > 0 && !authed.Load() {
			if b := ul.inb.ipBlocker.Load(); b != nil {
				b.RecordAuthFailAddr(remote, ul.port)
			}
		}
		ul.inb.env.Logger.Debug("ss2022 chacha20 tcp handshake failed",
			"inbound", ul.inb.tag,
			"user_id", ul.userID,
			"remote", remote.String(),
			"err", err,
		)
		_ = c.Close()
	}
}

func (ul *userListener) udpLoop(ctx context.Context) {
	singPC := bufio.NewPacketConn(ul.udpConn)
	var errBackoff time.Duration
	for {
		buffer := buf.NewPacket()
		dest, err := singPC.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			if ul.stopUDP.Load() || ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			ul.inb.env.Logger.Debug("ss2022 chacha20 udp read failed", "inbound", ul.inb.tag, "user_id", ul.userID, "err", err)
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
		if b := ul.inb.ipBlocker.Load(); b != nil && dest.Addr.IsValid() && b.CheckAndHit(dest.Addr.Unmap()) {
			buffer.Release()
			continue
		}
		if err := ul.svc.NewPacket(ctx, singPC, buffer, M.Metadata{Source: dest}); err != nil {
			ul.inb.env.Logger.Debug("ss2022 chacha20 udp packet rejected",
				"inbound", ul.inb.tag,
				"user_id", ul.userID,
				"remote", dest.String(),
				"err", err,
			)
		}
	}
}

// updateChacha20Users 增量增删单用户监听：端口和密钥均未变化的用户保持原监听不断开。
func (i *Inbound) updateChacha20Users(users []core.User) error {
	i.chachaUpdateMu.Lock()
	defer i.chachaUpdateMu.Unlock()

	desired := make(map[int64]core.User, len(users))
	for _, u := range users {
		if u.Key == "" || u.Port <= 0 {
			continue
		}
		desired[u.ID] = u
	}

	i.mu.Lock()
	i.pendingUsers = desired
	runCtx := i.runCtx
	if runCtx == nil || i.acceptStopped {
		i.mu.Unlock()
		return nil
	}

	// 1. 找出需要停掉的旧监听（已删除，或端口/密钥发生变化）
	var toClose []*userListener
	for uid, ul := range i.userListeners {
		u, ok := desired[uid]
		if !ok || u.Port != ul.port || u.Key != ul.key {
			toClose = append(toClose, ul)
			delete(i.userListeners, uid)
		}
	}
	i.mu.Unlock()

	for _, ul := range toClose {
		ul.close()
	}

	// 2. 启动新增或已变更的用户监听
	var firstErr error
	for uid, u := range desired {
		i.mu.Lock()
		_, already := i.userListeners[uid]
		ctx := i.runCtx
		i.mu.Unlock()
		if already || ctx == nil {
			continue
		}
		ul, err := i.startUserListener(ctx, u)
		if err != nil {
			i.env.Logger.Error("ss2022 chacha20 start user listener failed", "inbound", i.tag, "user_id", uid, "port", u.Port, "err", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		i.mu.Lock()
		want, stillDesired := i.pendingUsers[uid]
		if i.runCtx == nil || i.acceptStopped || !stillDesired || want.Port != ul.port || want.Key != ul.key {
			i.mu.Unlock()
			ul.close()
			continue
		}
		if prev := i.userListeners[uid]; prev != nil {
			i.userListeners[uid] = ul
			i.mu.Unlock()
			prev.close()
			continue
		}
		i.userListeners[uid] = ul
		i.mu.Unlock()
	}
	return firstErr
}

// UserAddr 返回 chacha20 模式下指定用户的 TCP 监听地址（供测试使用）。
func (i *Inbound) UserAddr(userID int64) net.Addr {
	i.mu.Lock()
	defer i.mu.Unlock()
	if ul := i.userListeners[userID]; ul != nil && ul.tcpLn != nil {
		return ul.tcpLn.Addr()
	}
	return nil
}

type singleUserHandler struct {
	inb    *Inbound
	userID int64
}

var _ shadowsocks.Handler = (*singleUserHandler)(nil)

func (h *singleUserHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	_ = conn.SetReadDeadline(time.Time{})
	if authed, ok := ctx.Value(authOKCtxKey{}).(*atomic.Bool); ok && authed != nil {
		authed.Store(true)
	}
	raw, _ := ctx.Value(rawConnCtxKey{}).(net.Conn)
	wrapped := &safeServerConn{Conn: conn, raw: raw}
	meta := core.Metadata{
		Inbound:     h.inb.tag,
		Protocol:    wire.ProtoSS2022,
		UserID:      h.userID,
		Network:     "tcp",
		Source:      socksaddrToAddrPort(metadata.Source),
		Destination: socksaddrToDest(metadata.Destination),
	}
	h.inb.env.Handler.HandleTCP(ctx, meta, wrapped)
	return nil
}

func (h *singleUserHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	meta := core.Metadata{
		Inbound:     h.inb.tag,
		Protocol:    wire.ProtoSS2022,
		UserID:      h.userID,
		Network:     "udp",
		Source:      socksaddrToAddrPort(metadata.Source),
		Destination: socksaddrToDest(metadata.Destination),
	}
	h.inb.env.Handler.HandlePacket(ctx, meta, &singPacketConnAdapter{pc: conn})
	return nil
}

func (h *singleUserHandler) NewError(_ context.Context, _ error) {}
