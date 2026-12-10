// Package xout 管理 Agent 共享的最小 Xray-core 出站实例（仅 proxyman/outbound + app/policy），
// 为 node（VLESS/Trojan/VMess/Shadowsocks/SS2022）和 wireguard 出站提供 core.Outbound 拨号器。
package xout

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/vmess"
	vmessoutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	xraygrpc "github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
	xrayws "github.com/xtls/xray-core/transport/internet/websocket"
	"github.com/xtls/xray-core/transport/pipe"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

const pipeSizeLimit = 64 * 1024

// Pool 持有整个 Agent 共用的最小 Xray-core 出站 Instance，支持按 handler 热增删。
type Pool struct {
	mu       sync.Mutex
	instance *xraycore.Instance
	om       outbound.Manager
	seq      atomic.Uint64
	closed   bool
}

func NewPool() (*Pool, error) {
	pol := &policy.Config{
		Level: map[uint32]*policy.Policy{
			0: {
				Timeout: &policy.Policy_Timeout{
					Handshake:      &policy.Second{Value: 10},
					ConnectionIdle: &policy.Second{Value: 300},
					UplinkOnly:     &policy.Second{Value: 5},
					DownlinkOnly:   &policy.Second{Value: 5},
				},
			},
		},
	}
	inst, err := xraycore.New(&xraycore.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(pol),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("xout: create shared xray instance: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return nil, fmt.Errorf("xout: start shared xray instance: %w", err)
	}
	om, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || om == nil {
		_ = inst.Close()
		return nil, errors.New("xout: missing outbound.Manager feature")
	}
	return &Pool{
		instance: inst,
		om:       om,
	}, nil
}

func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	inst := p.instance
	p.mu.Unlock()
	if inst != nil {
		return inst.Close()
	}
	return nil
}

// Outbound 表示共享 Pool 中注册的一个 Xray 出站处理器，实现 core.Outbound。
type Outbound struct {
	pool        *Pool
	internalTag string
	handler     outbound.Handler
	isVLESS     bool

	baseCtx   context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	closed    bool
	wg        sync.WaitGroup
	closeOnce sync.Once
}

var _ core.Outbound = (*Outbound)(nil)

func (p *Pool) addHandler(tagPrefix string, proxySettings *serial.TypedMessage, streamSettings *internet.StreamConfig, isVLESS bool) (*Outbound, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errors.New("xout: pool is closed")
	}

	internalTag := fmt.Sprintf("%s#%d", tagPrefix, p.seq.Add(1))
	senderSettings := &proxyman.SenderConfig{
		StreamSettings: streamSettings,
	}
	obCfg := &xraycore.OutboundHandlerConfig{
		Tag:            internalTag,
		SenderSettings: serial.ToTypedMessage(senderSettings),
		ProxySettings:  proxySettings,
	}
	h, err := xraycore.CreateObject(p.instance, obCfg)
	if err != nil {
		return nil, fmt.Errorf("xout: create outbound %s: %w", tagPrefix, err)
	}
	oh, ok := h.(outbound.Handler)
	if !ok {
		return nil, fmt.Errorf("xout: created object is not outbound.Handler")
	}
	if err := p.om.AddHandler(context.Background(), oh); err != nil {
		return nil, fmt.Errorf("xout: add handler %s: %w", tagPrefix, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	return &Outbound{
		pool:        p,
		internalTag: internalTag,
		handler:     oh,
		isVLESS:     isVLESS,
		baseCtx:     ctx,
		cancel:      cancel,
	}, nil
}

// Close 取消该出站全部活跃连接、等待协程退出，并从共享 Instance 移除 handler。
func (o *Outbound) Close() error {
	var retErr error
	o.closeOnce.Do(func() {
		o.mu.Lock()
		o.closed = true
		o.mu.Unlock()
		o.cancel()
		o.wg.Wait()
		o.pool.mu.Lock()
		closed := o.pool.closed
		om := o.pool.om
		o.pool.mu.Unlock()
		if !closed && om != nil {
			retErr = om.RemoveHandler(context.Background(), o.internalTag)
		}
	})
	return retErr
}

// AddNode 注册一个链式节点出站（VLESS / Trojan / VMess / Shadowsocks / SS2022）。
func (p *Pool) AddNode(tag string, cfg wire.NodeOutboundSettings) (*Outbound, error) {
	if strings.TrimSpace(cfg.Server) == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("xout: node %s invalid server %s:%d", tag, cfg.Server, cfg.Port)
	}

	var (
		proxyMsg *serial.TypedMessage
		isVLESS  bool
		err      error
	)

	switch cfg.Protocol {
	case wire.ProtoVLESS:
		if cfg.UUID == "" {
			return nil, fmt.Errorf("xout: node %s vless uuid is required", tag)
		}
		isVLESS = true
		proxyMsg = serial.ToTypedMessage(&vlessoutbound.Config{
			Vnext: &protocol.ServerEndpoint{
				Address: xraynet.NewIPOrDomain(xraynet.ParseAddress(cfg.Server)),
				Port:    uint32(cfg.Port),
				User: &protocol.User{
					Account: serial.ToTypedMessage(&vless.Account{
						Id:         cfg.UUID,
						Flow:       cfg.Flow,
						Encryption: "none",
					}),
				},
			},
		})

	case wire.ProtoTrojan:
		if cfg.Password == "" {
			return nil, fmt.Errorf("xout: node %s trojan password is required", tag)
		}
		proxyMsg = serial.ToTypedMessage(&trojan.ClientConfig{
			Server: &protocol.ServerEndpoint{
				Address: xraynet.NewIPOrDomain(xraynet.ParseAddress(cfg.Server)),
				Port:    uint32(cfg.Port),
				User: &protocol.User{
					Account: serial.ToTypedMessage(&trojan.Account{
						Password: cfg.Password,
					}),
				},
			},
		})

	case wire.ProtoVMess:
		if cfg.UUID == "" {
			return nil, fmt.Errorf("xout: node %s vmess uuid is required", tag)
		}
		proxyMsg = serial.ToTypedMessage(&vmessoutbound.Config{
			Receiver: &protocol.ServerEndpoint{
				Address: xraynet.NewIPOrDomain(xraynet.ParseAddress(cfg.Server)),
				Port:    uint32(cfg.Port),
				User: &protocol.User{
					Account: serial.ToTypedMessage(&vmess.Account{
						Id: cfg.UUID,
						SecuritySettings: &protocol.SecurityConfig{
							Type: protocol.SecurityType_AUTO,
						},
					}),
				},
			},
		})

	case wire.ProtoShadowsocks:
		cipher, cerr := parseSSCipher(cfg.Method)
		if cerr != nil {
			return nil, fmt.Errorf("xout: node %s: %w", tag, cerr)
		}
		if cfg.Password == "" {
			return nil, fmt.Errorf("xout: node %s shadowsocks password is required", tag)
		}
		proxyMsg = serial.ToTypedMessage(&shadowsocks.ClientConfig{
			Server: &protocol.ServerEndpoint{
				Address: xraynet.NewIPOrDomain(xraynet.ParseAddress(cfg.Server)),
				Port:    uint32(cfg.Port),
				User: &protocol.User{
					Account: serial.ToTypedMessage(&shadowsocks.Account{
						Password:   cfg.Password,
						CipherType: cipher,
					}),
				},
			},
		})

	case wire.ProtoSS2022:
		if cfg.Method == "" || cfg.Password == "" {
			return nil, fmt.Errorf("xout: node %s ss2022 method and password are required", tag)
		}
		proxyMsg = serial.ToTypedMessage(&shadowsocks_2022.ClientConfig{
			Address: xraynet.NewIPOrDomain(xraynet.ParseAddress(cfg.Server)),
			Port:    uint32(cfg.Port),
			Method:  cfg.Method,
			Key:     cfg.Password,
		})

	default:
		return nil, fmt.Errorf("xout: node %s unsupported protocol %q", tag, cfg.Protocol)
	}

	var streamCfg *internet.StreamConfig
	if cfg.Protocol != wire.ProtoShadowsocks && cfg.Protocol != wire.ProtoSS2022 {
		streamCfg, err = buildClientStreamConfig(cfg.Transport, cfg.Security, cfg.Server)
		if err != nil {
			return nil, fmt.Errorf("xout: node %s stream config: %w", tag, err)
		}
	}

	return p.addHandler(tag, proxyMsg, streamCfg, isVLESS)
}

// AddWireGuard 注册一个用户态（NoKernelTun=true）WireGuard 出站。
// 构造前严格校验密钥与参数，绝不把非法密钥传入 Xray 以避免 netBind.Close panic。
func (p *Pool) AddWireGuard(tag string, cfg wire.WireGuardOutboundSettings) (*Outbound, error) {
	skHex, err := validateWGKeyToHex(cfg.SecretKey)
	if err != nil {
		return nil, fmt.Errorf("xout: wireguard %s invalid secret_key: %w", tag, err)
	}
	pkHex, err := validateWGKeyToHex(cfg.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("xout: wireguard %s invalid peer_public_key: %w", tag, err)
	}
	var pskHex string
	if strings.TrimSpace(cfg.PreSharedKey) != "" {
		pskHex, err = validateWGKeyToHex(cfg.PreSharedKey)
		if err != nil {
			return nil, fmt.Errorf("xout: wireguard %s invalid pre_shared_key: %w", tag, err)
		}
	}
	if len(cfg.Address) == 0 {
		return nil, fmt.Errorf("xout: wireguard %s address is required", tag)
	}
	for _, a := range cfg.Address {
		if _, err := netip.ParsePrefix(strings.TrimSpace(a)); err != nil {
			if _, aerr := netip.ParseAddr(strings.TrimSpace(a)); aerr != nil {
				return nil, fmt.Errorf("xout: wireguard %s invalid address %q", tag, a)
			}
		}
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(cfg.Endpoint))
	if err != nil || host == "" {
		return nil, fmt.Errorf("xout: wireguard %s invalid endpoint %q", tag, cfg.Endpoint)
	}
	if portNum, perr := strconv.Atoi(portStr); perr != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("xout: wireguard %s invalid endpoint port %q", tag, portStr)
	}

	var reserved []byte
	if len(cfg.Reserved) != 0 {
		if len(cfg.Reserved) != 3 {
			return nil, fmt.Errorf("xout: wireguard %s reserved must have 0 or 3 integers, got %d", tag, len(cfg.Reserved))
		}
		reserved = make([]byte, 3)
		for i, v := range cfg.Reserved {
			if v < 0 || v > 255 {
				return nil, fmt.Errorf("xout: wireguard %s reserved[%d]=%d out of 0..255", tag, i, v)
			}
			reserved[i] = byte(v)
		}
	}

	mtu := int32(cfg.MTU)
	if mtu <= 0 {
		mtu = 1280
	}
	ds := mapWGDomainStrategy(cfg.DomainStrategy)

	peer := &wireguard.PeerConfig{
		PublicKey:    pkHex,
		PreSharedKey: pskHex,
		Endpoint:     strings.TrimSpace(cfg.Endpoint),
		AllowedIps:   []string{"0.0.0.0/0", "::/0"},
	}
	if cfg.KeepAliveSec > 0 {
		peer.KeepAlive = strconv.Itoa(cfg.KeepAliveSec)
	}

	proxyMsg := serial.ToTypedMessage(&wireguard.DeviceConfig{
		SecretKey:      skHex,
		Endpoint:       cfg.Address,
		Peers:          []*wireguard.PeerConfig{peer},
		Mtu:            mtu,
		Reserved:       reserved,
		DomainStrategy: ds,
		IsClient:       true,
		NoKernelTun:    true,
	})
	return p.addHandler(tag, proxyMsg, nil, false)
}

func validateWGKeyToHex(b64 string) (string, error) {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		return "", errors.New("empty key")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", fmt.Errorf("invalid base64: %w", err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32 bytes, got %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func mapWGDomainStrategy(s string) wireguard.DeviceConfig_DomainStrategy {
	switch s {
	case wire.DomainStrategyIPv4Only:
		return wireguard.DeviceConfig_FORCE_IP4
	case wire.DomainStrategyIPv6Only:
		return wireguard.DeviceConfig_FORCE_IP6
	case wire.DomainStrategyPreferV6:
		return wireguard.DeviceConfig_FORCE_IP64
	default: // prefer_v4 或空
		return wireguard.DeviceConfig_FORCE_IP46
	}
}

func parseSSCipher(method string) (shadowsocks.CipherType, error) {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "aes-128-gcm":
		return shadowsocks.CipherType_AES_128_GCM, nil
	case "aes-256-gcm":
		return shadowsocks.CipherType_AES_256_GCM, nil
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305, nil
	default:
		return shadowsocks.CipherType_UNKNOWN, fmt.Errorf("unsupported shadowsocks method %q", method)
	}
}

func buildClientStreamConfig(tr wire.TransportSettings, sec wire.ClientSecurity, defaultServer string) (*internet.StreamConfig, error) {
	protoName := tr.Type
	if protoName == "" {
		protoName = "tcp"
	}
	sc := &internet.StreamConfig{
		ProtocolName: protoName,
	}

	switch protoName {
	case "tcp":
		// default
	case "ws":
		wsCfg := &xrayws.Config{
			Path: tr.Path,
			Host: tr.Host,
		}
		sc.TransportSettings = []*internet.TransportConfig{
			{ProtocolName: "websocket", Settings: serial.ToTypedMessage(wsCfg)},
		}
	case "grpc":
		grpcCfg := &xraygrpc.Config{
			ServiceName: tr.ServiceName,
		}
		sc.TransportSettings = []*internet.TransportConfig{
			{ProtocolName: "grpc", Settings: serial.ToTypedMessage(grpcCfg)},
		}
	default:
		return nil, fmt.Errorf("unsupported client transport %q", protoName)
	}

	secType := sec.Type
	if secType == "" {
		secType = "none"
	}
	switch secType {
	case "none":
		// plain
	case "tls":
		sni := sec.ServerName
		if sni == "" {
			sni = defaultServer
		}
		tlsCfg := &xraytls.Config{
			ServerName:   sni,
			NextProtocol: sec.ALPN,
			Fingerprint:  sec.Fingerprint,
		}
		if pin := strings.TrimSpace(sec.PinnedCertSHA256); pin != "" {
			pinBytes, err := hex.DecodeString(pin)
			if err != nil || len(pinBytes) != 32 {
				return nil, fmt.Errorf("invalid pinned_cert_sha256: expected 32-byte hex")
			}
			tlsCfg.PinnedPeerCertSha256 = [][]byte{pinBytes}
		}
		sc.SecurityType = serial.GetMessageType(tlsCfg)
		sc.SecuritySettings = []*serial.TypedMessage{serial.ToTypedMessage(tlsCfg)}
	case "reality":
		pubKey, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sec.PublicKey))
		if err != nil || len(pubKey) != 32 {
			return nil, fmt.Errorf("invalid reality public_key")
		}
		var shortID []byte
		if sec.ShortID != "" {
			rawSID, err := hex.DecodeString(strings.TrimSpace(sec.ShortID))
			if err != nil {
				return nil, fmt.Errorf("invalid reality short_id: %w", err)
			}
			if len(rawSID) > 8 {
				return nil, fmt.Errorf("reality short_id length %d exceeds 8 bytes", len(rawSID))
			}
			shortID = make([]byte, 8)
			copy(shortID, rawSID)
		} else {
			shortID = make([]byte, 8)
		}
		fp := sec.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		rCfg := &reality.Config{
			ServerName:  sec.ServerName,
			PublicKey:   pubKey,
			ShortId:     shortID,
			Fingerprint: fp,
		}
		sc.SecurityType = serial.GetMessageType(rCfg)
		sc.SecuritySettings = []*serial.TypedMessage{serial.ToTypedMessage(rCfg)}
	default:
		return nil, fmt.Errorf("unsupported client security %q", secType)
	}

	return sc, nil
}

// ---------- core.Outbound 实现 ----------

func (o *Outbound) DialTCP(ctx context.Context, dst core.Destination) (net.Conn, error) {
	xdst := toXrayDestination(xraynet.Network_TCP, dst)
	upR, upW := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))
	dnR, dnW := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))

	obLink := &transport.Link{Reader: upR, Writer: dnW}
	cliLink := &transport.Link{Reader: dnR, Writer: upW}

	dctx, dcancel := context.WithCancel(o.baseCtx)
	stopParent := context.AfterFunc(ctx, dcancel)
	dctx = session.ContextWithOutbounds(dctx, []*session.Outbound{{Target: xdst}})

	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		stopParent()
		dcancel()
		return nil, net.ErrClosed
	}
	o.wg.Add(1)
	o.mu.Unlock()
	go func() {
		defer o.wg.Done()
		defer stopParent()
		defer dcancel()
		o.handler.Dispatch(dctx, obLink)
		_ = common.Close(dnW)
		_ = common.Interrupt(upR)
	}()

	return newLinkConn(cliLink, dcancel, dst.String()), nil
}

func (o *Outbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	pctx, pcancel := context.WithCancel(o.baseCtx)
	stopParent := context.AfterFunc(ctx, pcancel)
	return &xoutPacketConn{
		ob:         o,
		ctx:        pctx,
		cancel:     pcancel,
		stopParent: stopParent,
		readyCh:    make(chan struct{}),
	}, nil
}

func toXrayDestination(netw xraynet.Network, dst core.Destination) xraynet.Destination {
	var addr xraynet.Address
	if dst.IsDomain() {
		addr = xraynet.DomainAddress(dst.Host)
	} else {
		addr = xraynet.IPAddress(dst.Addr.Unmap().AsSlice())
	}
	return xraynet.Destination{
		Network: netw,
		Address: addr,
		Port:    xraynet.Port(dst.Port),
	}
}

// ---------- net.Conn 适配 ----------

type linkConn struct {
	link       *transport.Link
	cancel     context.CancelFunc
	remoteAddr net.Addr

	readMu       sync.Mutex
	readBuf      buf.MultiBuffer
	readDeadline atomic.Int64

	writeMu   sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
}

type strAddr struct{ s string }

func (a strAddr) Network() string { return "tcp" }
func (a strAddr) String() string  { return a.s }

func newLinkConn(link *transport.Link, cancel context.CancelFunc, remote string) *linkConn {
	return &linkConn{
		link:       link,
		cancel:     cancel,
		remoteAddr: strAddr{s: remote},
	}
}

func (c *linkConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for c.readBuf.IsEmpty() {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		var (
			mb  buf.MultiBuffer
			err error
		)
		if dl := c.readDeadline.Load(); dl > 0 {
			if tr, ok := c.link.Reader.(buf.TimeoutReader); ok {
				d := time.Until(time.Unix(0, dl))
				if d <= 0 {
					return 0, timeoutErr{}
				}
				mb, err = tr.ReadMultiBufferTimeout(d)
				if err == buf.ErrReadTimeout {
					return 0, timeoutErr{}
				}
			} else {
				mb, err = c.link.Reader.ReadMultiBuffer()
			}
		} else {
			mb, err = c.link.Reader.ReadMultiBuffer()
		}
		if !mb.IsEmpty() {
			c.readBuf = mb
			break
		}
		if err != nil {
			if c.closed.Load() {
				return 0, net.ErrClosed
			}
			return 0, err
		}
	}
	var n int
	c.readBuf, n = buf.SplitBytes(c.readBuf, p)
	return n, nil
}

func (c *linkConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > buf.Size {
			chunk = p[:buf.Size]
		}
		b := buf.New()
		n, _ := b.Write(chunk)
		mb := buf.MultiBuffer{b}
		if err := c.link.Writer.WriteMultiBuffer(mb); err != nil {
			buf.ReleaseMulti(mb)
			if c.closed.Load() {
				return written, net.ErrClosed
			}
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (c *linkConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return common.Close(c.link.Writer)
}

func (c *linkConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		_ = common.Close(c.link.Writer)
		_ = common.Interrupt(c.link.Reader)
		if c.cancel != nil {
			c.cancel()
		}
		c.readMu.Lock()
		buf.ReleaseMulti(c.readBuf)
		c.readBuf = nil
		c.readMu.Unlock()
	})
	return nil
}

func (c *linkConn) LocalAddr() net.Addr  { return strAddr{s: "0.0.0.0:0"} }
func (c *linkConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *linkConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}
func (c *linkConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDeadline.Store(0)
	} else {
		c.readDeadline.Store(t.UnixNano())
	}
	return nil
}
func (c *linkConn) SetWriteDeadline(t time.Time) error { return nil }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// ---------- net.PacketConn 适配（含 VLESS XUDP 支持） ----------

type xoutPacketConn struct {
	ob         *Outbound
	ctx        context.Context
	cancel     context.CancelFunc
	stopParent func() bool

	startMu   sync.Mutex
	started   bool
	readyCh   chan struct{}
	firstAddr *net.UDPAddr
	link      *transport.Link

	readMu       sync.Mutex
	pending      buf.MultiBuffer
	readDeadline atomic.Int64

	closed    atomic.Bool
	closeOnce sync.Once
}

func (pc *xoutPacketConn) ensureStarted(uaddr *net.UDPAddr) error {
	pc.startMu.Lock()
	defer pc.startMu.Unlock()
	if pc.closed.Load() {
		return net.ErrClosed
	}
	if pc.started {
		return nil
	}

	pc.ob.mu.Lock()
	if pc.ob.closed {
		pc.ob.mu.Unlock()
		return net.ErrClosed
	}
	pc.ob.wg.Add(1)
	pc.ob.mu.Unlock()

	pc.firstAddr = uaddr
	upR, upW := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))
	dnR, dnW := pipe.New(pipe.WithSizeLimit(pipeSizeLimit))
	obLink := &transport.Link{Reader: upR, Writer: dnW}
	pc.link = &transport.Link{Reader: dnR, Writer: upW}

	xdst := xraynet.UDPDestination(xraynet.IPAddress(uaddr.IP), xraynet.Port(uaddr.Port))
	dctx := session.ContextWithOutbounds(pc.ctx, []*session.Outbound{{Target: xdst}})
	if pc.ob.isVLESS {
		// 启用 VLESS XUDP：注入唯一 session.Inbound.Source 使 Xray vless/outbound 走 XUDP 多目标会话。
		var gid [2]byte
		_, _ = rand.Read(gid[:])
		srcPort := 10000 + int(gid[0])<<7 + int(gid[1])%128
		dctx = session.ContextWithInbound(dctx, &session.Inbound{
			Source: xraynet.UDPDestination(xraynet.LocalHostIP, xraynet.Port(srcPort)),
		})
	}

	pc.started = true
	go func() {
		defer pc.ob.wg.Done()
		pc.ob.handler.Dispatch(dctx, obLink)
		_ = common.Close(dnW)
		_ = common.Interrupt(upR)
	}()
	close(pc.readyCh)
	return nil
}

func (pc *xoutPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if pc.closed.Load() {
		return 0, net.ErrClosed
	}
	uaddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("xout: WriteTo requires *net.UDPAddr")
	}
	if err := pc.ensureStarted(uaddr); err != nil {
		return 0, err
	}

	var b *buf.Buffer
	if len(p) <= buf.Size {
		b = buf.New()
		_, _ = b.Write(p)
	} else {
		cp := make([]byte, len(p))
		copy(cp, p)
		b = buf.FromBytes(cp)
	}
	dst := xraynet.UDPDestination(xraynet.IPAddress(uaddr.IP), xraynet.Port(uaddr.Port))
	b.UDP = &dst
	if err := pc.link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		b.Release()
		if pc.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, err
	}
	return len(p), nil
}

func (pc *xoutPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-pc.readyCh:
	case <-pc.ctx.Done():
		return 0, nil, net.ErrClosed
	}

	pc.readMu.Lock()
	defer pc.readMu.Unlock()

	for len(pc.pending) == 0 {
		if pc.closed.Load() {
			return 0, nil, net.ErrClosed
		}
		var (
			mb  buf.MultiBuffer
			err error
		)
		if dl := pc.readDeadline.Load(); dl > 0 {
			if tr, ok := pc.link.Reader.(buf.TimeoutReader); ok {
				d := time.Until(time.Unix(0, dl))
				if d <= 0 {
					return 0, nil, timeoutErr{}
				}
				mb, err = tr.ReadMultiBufferTimeout(d)
				if err == buf.ErrReadTimeout {
					return 0, nil, timeoutErr{}
				}
			} else {
				mb, err = pc.link.Reader.ReadMultiBuffer()
			}
		} else {
			mb, err = pc.link.Reader.ReadMultiBuffer()
		}
		if len(mb) > 0 {
			pc.pending = mb
			break
		}
		if err != nil {
			if pc.closed.Load() {
				return 0, nil, net.ErrClosed
			}
			if errors.Is(err, io.EOF) {
				return 0, nil, io.EOF
			}
			return 0, nil, err
		}
	}

	b := pc.pending[0]
	pc.pending = pc.pending[1:]
	defer b.Release()

	n := copy(p, b.Bytes())
	from := pc.firstAddr
	if b.UDP != nil && b.UDP.Address != nil && b.UDP.Address.Family().IsIP() {
		if ip, ok := netip.AddrFromSlice(b.UDP.Address.IP()); ok {
			from = net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), uint16(b.UDP.Port)))
		}
	}
	return n, from, nil
}

func (pc *xoutPacketConn) Close() error {
	pc.closeOnce.Do(func() {
		pc.startMu.Lock()
		pc.closed.Store(true)
		started := pc.started
		link := pc.link
		pc.startMu.Unlock()

		if pc.stopParent != nil {
			pc.stopParent()
		}
		pc.cancel()
		if started && link != nil {
			_ = common.Close(link.Writer)
			_ = common.Interrupt(link.Reader)
		}
		pc.readMu.Lock()
		buf.ReleaseMulti(pc.pending)
		pc.pending = nil
		pc.readMu.Unlock()
	})
	return nil
}

func (pc *xoutPacketConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero, Port: 0} }
func (pc *xoutPacketConn) SetDeadline(t time.Time) error {
	return pc.SetReadDeadline(t)
}
func (pc *xoutPacketConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		pc.readDeadline.Store(0)
	} else {
		pc.readDeadline.Store(t.UnixNano())
	}
	return nil
}
func (pc *xoutPacketConn) SetWriteDeadline(t time.Time) error { return nil }
