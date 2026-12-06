package vless

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/reality"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

const (
	handshakeTimeout = 10 * time.Second
	realityDialTime  = 10 * time.Second
)

func init() {
	core.Register(wire.ProtoVLESSReality, New)
}

type userEntry struct {
	id   int64
	uuid [16]byte
}

type Inbound struct {
	tag        string
	listen     string
	port       int
	settings   wire.VLESSRealitySettings
	realityCfg *reality.Config
	env        core.Env

	users atomic.Pointer[[]userEntry]

	mu     sync.Mutex
	ln     net.Listener
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func New(cfg core.InboundConfig, env core.Env) (core.Inbound, error) {
	var settings wire.VLESSRealitySettings
	if len(cfg.Settings) > 0 {
		if err := json.Unmarshal(cfg.Settings, &settings); err != nil {
			return nil, fmt.Errorf("vless: parse settings: %w", err)
		}
	}
	if settings.Flow != "" {
		return nil, fmt.Errorf("vless: unsupported flow %q", settings.Flow)
	}
	if settings.Dest == "" {
		return nil, errors.New("vless: dest is required")
	}
	if len(settings.ServerNames) == 0 {
		return nil, errors.New("vless: server_names is required")
	}

	privBytes, err := base64.RawURLEncoding.DecodeString(settings.PrivateKey)
	if err != nil || len(privBytes) != 32 {
		return nil, errors.New("vless: invalid reality private_key")
	}

	serverNames := make(map[string]bool, len(settings.ServerNames))
	for _, sn := range settings.ServerNames {
		serverNames[sn] = true
	}

	shortIDs := make(map[[8]byte]bool, len(settings.ShortIDs))
	if len(settings.ShortIDs) == 0 {
		shortIDs[[8]byte{}] = true
	} else {
		for _, sid := range settings.ShortIDs {
			b, err := hex.DecodeString(sid)
			if err != nil || len(b) > 8 {
				return nil, fmt.Errorf("vless: invalid short_id %q", sid)
			}
			var fixed [8]byte
			copy(fixed[:], b)
			shortIDs[fixed] = true
		}
	}

	dialer := &net.Dialer{Timeout: realityDialTime}
	rCfg := &reality.Config{
		DialContext:            dialer.DialContext,
		Type:                   "tcp",
		Dest:                   settings.Dest,
		ServerNames:            serverNames,
		PrivateKey:             privBytes,
		MaxTimeDiff:            time.Minute,
		ShortIds:               shortIDs,
		SessionTicketsDisabled: true,
	}

	listen := cfg.Listen
	if listen == "" {
		listen = "::"
	}

	inb := &Inbound{
		tag:        cfg.Tag,
		listen:     listen,
		port:       cfg.Port,
		settings:   settings,
		realityCfg: rCfg,
		env:        env,
	}
	_ = inb.UpdateUsers(cfg.Users)
	return inb, nil
}

func (i *Inbound) Tag() string { return i.tag }

func (i *Inbound) UpdateUsers(users []core.User) error {
	list := make([]userEntry, 0, len(users))
	for _, u := range users {
		parsed, err := ParseUUID(u.UUID)
		if err != nil {
			continue
		}
		list = append(list, userEntry{id: u.ID, uuid: parsed})
	}
	i.users.Store(&list)
	return nil
}

func (i *Inbound) matchUser(uuid [16]byte) (int64, bool) {
	listPtr := i.users.Load()
	if listPtr == nil {
		return 0, false
	}
	for _, u := range *listPtr {
		if subtle.ConstantTimeCompare(u.uuid[:], uuid[:]) == 1 {
			return u.id, true
		}
	}
	return 0, false
}

func (i *Inbound) Start(ctx context.Context) error {
	addr := net.JoinHostPort(i.listen, strconv.Itoa(i.port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("vless: listen %s: %w", addr, err)
	}

	// xtls/reality 文档要求在使用 reality.Server 前手动调用 DetectPostHandshakeRecordsLens。
	reality.DetectPostHandshakeRecordsLens(i.realityCfg)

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
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			i.env.Logger.Warn("vless accept failed", "inbound", i.tag, "err", err)
			continue
		}
		i.wg.Add(1)
		go func(c net.Conn) {
			defer i.wg.Done()
			i.handleConn(ctx, c)
		}(conn)
	}
}

func (i *Inbound) handleConn(ctx context.Context, raw net.Conn) {
	// 1. Reality 握手；非 Reality 客户端/错 shortId/SNI 不匹配时由库透明转发到 dest（不计流量、不进 tracker）。
	rConn, err := reality.Server(ctx, raw, i.realityCfg)
	if err != nil {
		i.env.Logger.Debug("vless reality handshake/fallback ended",
			"inbound", i.tag,
			"remote", raw.RemoteAddr().String(),
			"err", err,
		)
		_ = raw.Close()
		return
	}

	// 2. VLESS 协议头解析与鉴权
	i.ServeVLESSConn(ctx, rConn)
}

// ServeVLESSConn 在已建立传输层的连接上执行 VLESS 解析、UUID 鉴权并转交 router（也供单元测试直接复用）。
func (i *Inbound) ServeVLESSConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	req, err := ParseRequest(conn)
	if err != nil {
		i.env.Logger.Debug("vless parse request failed",
			"inbound", i.tag,
			"remote", conn.RemoteAddr().String(),
			"err", err,
		)
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	userID, ok := i.matchUser(req.UUID)
	if !ok {
		i.env.Logger.Debug("vless auth failed",
			"inbound", i.tag,
			"remote", conn.RemoteAddr().String(),
		)
		_ = conn.Close()
		return
	}

	srcAP, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	switch req.Cmd {
	case CmdTCP:
		meta := core.Metadata{
			Inbound:     i.tag,
			Protocol:    wire.ProtoVLESSReality,
			UserID:      userID,
			Network:     "tcp",
			Source:      srcAP,
			Destination: req.Destination,
		}
		i.env.Handler.HandleTCP(ctx, meta, &vlessTCPConn{Conn: conn})

	case CmdUDP:
		if !i.settings.UDP {
			i.env.Logger.Debug("vless udp disabled", "inbound", i.tag, "user_id", userID)
			_ = conn.Close()
			return
		}
		meta := core.Metadata{
			Inbound:     i.tag,
			Protocol:    wire.ProtoVLESSReality,
			UserID:      userID,
			Network:     "udp",
			Source:      srcAP,
			Destination: req.Destination,
		}
		i.env.Handler.HandlePacket(ctx, meta, &vlessUDPConn{conn: conn, dst: req.Destination})

	case CmdMux:
		if !i.settings.UDP {
			i.env.Logger.Debug("vless xudp disabled because udp=false", "inbound", i.tag, "user_id", userID)
			_ = conn.Close()
			return
		}
		i.serveXUDP(ctx, conn, userID, srcAP)

	default:
		_ = conn.Close()
	}
}
