// Package xray embeds Xray-core as an inbound protocol & transport library,
// handing every decoded TCP/UDP connection back to ZProxy's core.Handler.
package xray

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vmess"
	vmessinbound "github.com/xtls/xray-core/proxy/vmess/inbound"
	"github.com/xtls/xray-core/transport/internet"
	xraygrpc "github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/tls"
	xrayws "github.com/xtls/xray-core/transport/internet/websocket"

	"zproxy/internal/core"
	"zproxy/internal/wire"
)

func init() {
	core.Register(wire.ProtoVLESS, NewInboundFromCoreConfig)
	core.Register(wire.ProtoTrojan, NewInboundFromCoreConfig)
	core.Register(wire.ProtoVMess, NewInboundFromCoreConfig)
	core.Register(wire.ProtoShadowsocks, NewInboundFromCoreConfig)
}

// Inbound implements core.Inbound backed by a minimal embedded Xray-core instance.
type Inbound struct {
	cfg core.InboundConfig
	env core.Env

	// Parsed settings
	allowUDP   bool
	vlessCfg   wire.VLESSSettings
	trojanCfg  wire.TrojanSettings
	vmessCfg   wire.VMessSettings
	ssCfg      wire.ShadowsocksSettings
	ssCipher   shadowsocks.CipherType
	transport  wire.TransportSettings
	security   wire.SecuritySettings

	mu         sync.Mutex
	started    bool
	closed     bool
	cancel     context.CancelFunc
	instance   *xraycore.Instance
	dispatcher *Dispatcher
	userMgr    proxy.UserManager
	userCreds  map[int64]string // userID -> credential (UUID or Password)
}

var _ core.Inbound = (*Inbound)(nil)

// NewInboundFromCoreConfig is the core.InboundFactory for all Xray-hosted protocols.
func NewInboundFromCoreConfig(cfg core.InboundConfig, env core.Env) (core.Inbound, error) {
	if cfg.Tag == "" {
		return nil, fmt.Errorf("xray inbound: tag is required")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("xray inbound: invalid port %d", cfg.Port)
	}
	if env.Handler == nil {
		return nil, fmt.Errorf("xray inbound: env.Handler is required")
	}
	if cfg.Listen == "" {
		cfg.Listen = "::"
	}

	in := &Inbound{
		cfg:       cfg,
		env:       env,
		userCreds: make(map[int64]string),
	}

	switch cfg.Protocol {
	case wire.ProtoVLESS:
		if err := json.Unmarshal(cfg.Settings, &in.vlessCfg); err != nil {
			return nil, fmt.Errorf("xray inbound %s: decode vless settings: %w", cfg.Tag, err)
		}
		if in.vlessCfg.Decryption == "" {
			in.vlessCfg.Decryption = "none"
		}
		if in.vlessCfg.Decryption != "none" {
			if _, err := parseVLESSDecryption(in.vlessCfg.Decryption); err != nil {
				return nil, fmt.Errorf("xray inbound %s: %w", cfg.Tag, err)
			}
		}
		if in.vlessCfg.Flow != "" && in.vlessCfg.Flow != vless.XRV {
			return nil, fmt.Errorf("xray inbound %s: unsupported vless flow %q", cfg.Tag, in.vlessCfg.Flow)
		}
		if in.vlessCfg.Transport.Type == "" {
			in.vlessCfg.Transport.Type = "tcp"
		}
		if in.vlessCfg.Security.Type == "" {
			in.vlessCfg.Security.Type = "none"
		}
		in.allowUDP = in.vlessCfg.UDP
		in.transport = in.vlessCfg.Transport
		in.security = in.vlessCfg.Security

	case wire.ProtoTrojan:
		if err := json.Unmarshal(cfg.Settings, &in.trojanCfg); err != nil {
			return nil, fmt.Errorf("xray inbound %s: decode trojan settings: %w", cfg.Tag, err)
		}
		if in.trojanCfg.Transport.Type == "" {
			in.trojanCfg.Transport.Type = "tcp"
		}
		in.allowUDP = in.trojanCfg.UDP
		in.transport = in.trojanCfg.Transport
		in.security = in.trojanCfg.Security

	case wire.ProtoVMess:
		if err := json.Unmarshal(cfg.Settings, &in.vmessCfg); err != nil {
			return nil, fmt.Errorf("xray inbound %s: decode vmess settings: %w", cfg.Tag, err)
		}
		if in.vmessCfg.Transport.Type == "" {
			in.vmessCfg.Transport.Type = "tcp"
		}
		if in.vmessCfg.Security.Type == "" {
			in.vmessCfg.Security.Type = "none"
		}
		in.allowUDP = in.vmessCfg.UDP
		in.transport = in.vmessCfg.Transport
		in.security = in.vmessCfg.Security

	case wire.ProtoShadowsocks:
		if err := json.Unmarshal(cfg.Settings, &in.ssCfg); err != nil {
			return nil, fmt.Errorf("xray inbound %s: decode shadowsocks settings: %w", cfg.Tag, err)
		}
		cipher, err := parseSSCipher(in.ssCfg.Method)
		if err != nil {
			return nil, fmt.Errorf("xray inbound %s: %w", cfg.Tag, err)
		}
		in.ssCipher = cipher
		in.allowUDP = in.ssCfg.UDP
		in.transport = wire.TransportSettings{Type: "tcp"}
		in.security = wire.SecuritySettings{Type: "none"}

	default:
		return nil, fmt.Errorf("xray inbound %s: unsupported protocol %q", cfg.Tag, cfg.Protocol)
	}

	return in, nil
}

func (in *Inbound) Tag() string { return in.cfg.Tag }

func (in *Inbound) Start(ctx context.Context) error {
	in.mu.Lock()
	defer in.mu.Unlock()

	if in.started {
		return fmt.Errorf("xray inbound %s: already started", in.cfg.Tag)
	}
	if in.closed {
		return fmt.Errorf("xray inbound %s: already closed", in.cfg.Tag)
	}

	initLogBridge(in.env.Logger)

	baseCtx, cancel := context.WithCancel(ctx)
	disp := newDispatcher(baseCtx, in.cfg.Tag, in.cfg.Protocol, in.allowUDP, in.env.Handler)

	inst, err := xraycore.NewWithContext(baseCtx, &xraycore.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
		},
	})
	if err != nil {
		cancel()
		return fmt.Errorf("xray inbound %s: create instance: %w", in.cfg.Tag, err)
	}

	if err := inst.AddFeature(disp); err != nil {
		cancel()
		_ = inst.Close()
		return fmt.Errorf("xray inbound %s: add dispatcher: %w", in.cfg.Tag, err)
	}
	if err := inst.AddFeature(noopOutboundManager{}); err != nil {
		cancel()
		_ = inst.Close()
		return fmt.Errorf("xray inbound %s: add noop outbound manager: %w", in.cfg.Tag, err)
	}

	handlerCfg, initialCreds, err := in.buildInboundHandlerConfig()
	if err != nil {
		cancel()
		_ = inst.Close()
		return fmt.Errorf("xray inbound %s: build config: %w", in.cfg.Tag, err)
	}

	if err := xraycore.AddInboundHandler(inst, handlerCfg); err != nil {
		cancel()
		_ = inst.Close()
		return fmt.Errorf("xray inbound %s: add handler: %w", in.cfg.Tag, err)
	}

	inbMgr := inst.GetFeature(inbound.ManagerType()).(inbound.Manager)
	rawHandler, err := inbMgr.GetHandler(baseCtx, in.cfg.Tag)
	if err != nil {
		cancel()
		_ = inst.Close()
		return fmt.Errorf("xray inbound %s: get handler: %w", in.cfg.Tag, err)
	}
	getter, ok := rawHandler.(proxy.GetInbound)
	if !ok {
		cancel()
		_ = inst.Close()
		return fmt.Errorf("xray inbound %s: handler does not implement proxy.GetInbound", in.cfg.Tag)
	}
	userMgr, ok := getter.GetInbound().(proxy.UserManager)
	if !ok {
		cancel()
		_ = inst.Close()
		return fmt.Errorf("xray inbound %s: proxy does not implement proxy.UserManager", in.cfg.Tag)
	}

	if err := inst.Start(); err != nil {
		cancel()
		_ = inst.Close()
		return fmt.Errorf("xray inbound %s: start: %w", in.cfg.Tag, err)
	}

	in.cancel = cancel
	in.instance = inst
	in.dispatcher = disp
	in.userMgr = userMgr
	in.userCreds = initialCreds
	in.started = true
	return nil
}

func (in *Inbound) UpdateUsers(users []core.User) error {
	in.mu.Lock()
	defer in.mu.Unlock()

	if !in.started || in.closed {
		return fmt.Errorf("xray inbound %s: not running", in.cfg.Tag)
	}

	nextCreds := make(map[int64]string, len(users))
	nextUsers := make(map[int64]core.User, len(users))
	for _, u := range users {
		cred := in.userCredential(u)
		if u.ID <= 0 || cred == "" {
			continue
		}
		nextCreds[u.ID] = cred
		nextUsers[u.ID] = u
	}

	// Pre-build all new/changed users before mutating userMgr so a malformed
	// credential fails atomically without removing existing users.
	toAdd := make(map[int64]*protocol.MemoryUser)
	for id, u := range nextUsers {
		if oldCred, exists := in.userCreds[id]; exists && oldCred == nextCreds[id] {
			continue
		}
		memUser, err := in.toMemoryUser(u)
		if err != nil {
			return fmt.Errorf("xray inbound %s: build user %d: %w", in.cfg.Tag, id, err)
		}
		toAdd[id] = memUser
	}

	ctx := context.Background()

	// Remove deleted users or users whose credential changed.
	for id, oldCred := range in.userCreds {
		newCred, exists := nextCreds[id]
		if !exists || newCred != oldCred {
			email := strconv.FormatInt(id, 10)
			if err := in.userMgr.RemoveUser(ctx, email); err != nil {
				return fmt.Errorf("xray inbound %s: remove user %d: %w", in.cfg.Tag, id, err)
			}
			delete(in.userCreds, id)
		}
	}

	// Add new users or users whose credential changed.
	for id, memUser := range toAdd {
		if err := in.userMgr.AddUser(ctx, memUser); err != nil {
			return fmt.Errorf("xray inbound %s: add user %d: %w", in.cfg.Tag, id, err)
		}
		in.userCreds[id] = nextCreds[id]
	}

	return nil
}

func (in *Inbound) Close() error {
	in.mu.Lock()
	if in.closed {
		in.mu.Unlock()
		return nil
	}
	in.closed = true
	cancel := in.cancel
	inst := in.instance
	disp := in.dispatcher
	in.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if inst != nil {
		err = inst.Close()
	}
	if disp != nil {
		disp.Wait()
	}
	if err != nil {
		return fmt.Errorf("xray inbound %s: close: %w", in.cfg.Tag, err)
	}
	return nil
}

// StopAccepting 在平滑升级切换期间关闭 Xray 监听 socket（不取消已有连接上下文），
// 使新连接由新进程接管，同时让存量流自然排空。
func (in *Inbound) StopAccepting() error {
	in.mu.Lock()
	if in.closed {
		in.mu.Unlock()
		return nil
	}
	inst := in.instance
	in.instance = nil
	in.mu.Unlock()

	if inst != nil {
		if err := inst.Close(); err != nil {
			return fmt.Errorf("xray inbound %s: stop accepting: %w", in.cfg.Tag, err)
		}
	}
	return nil
}

func (in *Inbound) buildInboundHandlerConfig() (*xraycore.InboundHandlerConfig, map[int64]string, error) {
	streamCfg, err := in.buildStreamConfig()
	if err != nil {
		return nil, nil, err
	}

	receiver := &proxyman.ReceiverConfig{
		PortList: &xraynet.PortList{
			Range: []*xraynet.PortRange{
				xraynet.SinglePortRange(xraynet.Port(in.cfg.Port)),
			},
		},
		Listen:         xraynet.NewIPOrDomain(xraynet.ParseAddress(in.cfg.Listen)),
		StreamSettings: streamCfg,
	}

	initialCreds := make(map[int64]string, len(in.cfg.Users))
	protoUsers := make([]*protocol.User, 0, len(in.cfg.Users))
	for _, u := range in.cfg.Users {
		cred := in.userCredential(u)
		if u.ID <= 0 || cred == "" {
			continue
		}
		pu, err := in.toProtoUser(u)
		if err != nil {
			return nil, nil, err
		}
		protoUsers = append(protoUsers, pu)
		initialCreds[u.ID] = cred
	}

	var proxySettings *serial.TypedMessage
	switch in.cfg.Protocol {
	case wire.ProtoVLESS:
		vCfg := &vlessinbound.Config{
			Users:      protoUsers,
			Decryption: "none",
		}
		if in.vlessCfg.Decryption != "" && in.vlessCfg.Decryption != "none" {
			parsed, err := parseVLESSDecryption(in.vlessCfg.Decryption)
			if err != nil {
				return nil, nil, err
			}
			vCfg.Decryption = parsed.keys
			vCfg.XorMode = parsed.xorMode
			vCfg.SecondsFrom = parsed.secondsFrom
			vCfg.SecondsTo = parsed.secondsTo
			vCfg.Padding = parsed.padding
		} else if len(in.vlessCfg.Fallbacks) > 0 {
			fbs, err := buildVLESSFallbacks(in.vlessCfg.Fallbacks)
			if err != nil {
				return nil, nil, err
			}
			vCfg.Fallbacks = fbs
		}
		proxySettings = serial.ToTypedMessage(vCfg)
	case wire.ProtoTrojan:
		proxySettings = serial.ToTypedMessage(&trojan.ServerConfig{
			Users: protoUsers,
		})
	case wire.ProtoVMess:
		proxySettings = serial.ToTypedMessage(&vmessinbound.Config{
			User: protoUsers,
		})
	case wire.ProtoShadowsocks:
		nets := []xraynet.Network{xraynet.Network_TCP}
		if in.allowUDP {
			nets = append(nets, xraynet.Network_UDP)
		}
		proxySettings = serial.ToTypedMessage(&shadowsocks.ServerConfig{
			Users:   protoUsers,
			Network: nets,
		})
	default:
		return nil, nil, fmt.Errorf("unsupported protocol %q", in.cfg.Protocol)
	}

	return &xraycore.InboundHandlerConfig{
		Tag:              in.cfg.Tag,
		ReceiverSettings: serial.ToTypedMessage(receiver),
		ProxySettings:    proxySettings,
	}, initialCreds, nil
}

func (in *Inbound) buildStreamConfig() (*internet.StreamConfig, error) {
	sc := &internet.StreamConfig{}

	switch in.transport.Type {
	case "", "tcp":
		sc.ProtocolName = "tcp"
		if in.cfg.Protocol == wire.ProtoShadowsocks && in.ssCfg.ShadowTLS != nil && in.ssCfg.ShadowTLS.Enabled {
			sc.Tcpmasks = []*serial.TypedMessage{loopbackProxyProtoMaskTypedMsg()}
		}
	case "ws":
		sc.ProtocolName = "websocket"
		wsCfg := &xrayws.Config{
			Path: in.transport.Path,
			Host: in.transport.Host,
		}
		if wsCfg.Path == "" {
			wsCfg.Path = "/"
		}
		sc.TransportSettings = []*internet.TransportConfig{
			{
				ProtocolName: "websocket",
				Settings:     serial.ToTypedMessage(wsCfg),
			},
		}
	case "grpc":
		sc.ProtocolName = "grpc"
		grpcCfg := &xraygrpc.Config{
			ServiceName: in.transport.ServiceName,
		}
		sc.TransportSettings = []*internet.TransportConfig{
			{
				ProtocolName: "grpc",
				Settings:     serial.ToTypedMessage(grpcCfg),
			},
		}
	case "xhttp":
		sc.ProtocolName = "splithttp"
		xhttpCfg, acceptPP, err := buildSplitHTTPConfig(in.transport)
		if err != nil {
			return nil, err
		}
		sc.TransportSettings = []*internet.TransportConfig{
			{
				ProtocolName: "splithttp",
				Settings:     serial.ToTypedMessage(xhttpCfg),
			},
		}
		if acceptPP {
			sc.Tcpmasks = []*serial.TypedMessage{loopbackProxyProtoMaskTypedMsg()}
		}
	default:
		return nil, fmt.Errorf("unsupported transport %q", in.transport.Type)
	}

	switch in.security.Type {
	case "", "none":
		// Plaintext transport (e.g. behind reverse proxy or VMess/SS).
	case "tls":
		if in.security.CertPEM == "" || in.security.KeyPEM == "" {
			return nil, fmt.Errorf("tls cert_pem and key_pem are required")
		}
		tc := &tls.Config{
			Certificate: []*tls.Certificate{
				{
					Certificate:    []byte(in.security.CertPEM),
					Key:            []byte(in.security.KeyPEM),
					OneTimeLoading: true,
				},
			},
			NextProtocol: in.security.ALPN,
		}
		sc.SecurityType = serial.GetMessageType(tc)
		sc.SecuritySettings = []*serial.TypedMessage{serial.ToTypedMessage(tc)}
	case "reality":
		r := in.security.Reality
		if r == nil {
			return nil, fmt.Errorf("reality settings are required")
		}
		if r.Dest == "" {
			return nil, fmt.Errorf("reality.dest is required")
		}
		privRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(r.PrivateKey))
		if err != nil || len(privRaw) != 32 {
			return nil, fmt.Errorf("reality.private_key must be 32-byte raw url base64")
		}
		shortIDs := make([][]byte, 0, max(1, len(r.ShortIDs)))
		if len(r.ShortIDs) == 0 {
			shortIDs = append(shortIDs, make([]byte, 8))
		} else {
			for _, hexSID := range r.ShortIDs {
				rawSID, err := hex.DecodeString(strings.TrimSpace(hexSID))
				if err != nil {
					return nil, fmt.Errorf("invalid reality.short_id %q: %w", hexSID, err)
				}
				if len(rawSID) > 8 {
					return nil, fmt.Errorf("reality.short_id length %d exceeds 8 bytes", len(rawSID))
				}
				padded := make([]byte, 8)
				copy(padded, rawSID)
				shortIDs = append(shortIDs, padded)
			}
		}
		rc := &reality.Config{
			Type:        "tcp",
			Dest:        r.Dest,
			ServerNames: r.ServerNames,
			PrivateKey:  privRaw,
			ShortIds:    shortIDs,
		}
		sc.SecurityType = serial.GetMessageType(rc)
		sc.SecuritySettings = []*serial.TypedMessage{serial.ToTypedMessage(rc)}
	default:
		return nil, fmt.Errorf("unsupported security %q", in.security.Type)
	}

	return sc, nil
}

func (in *Inbound) userCredential(u core.User) string {
	switch in.cfg.Protocol {
	case wire.ProtoVLESS, wire.ProtoVMess:
		return u.UUID
	case wire.ProtoTrojan, wire.ProtoShadowsocks:
		return u.Password
	default:
		return ""
	}
}

func (in *Inbound) toProtoUser(u core.User) (*protocol.User, error) {
	email := strconv.FormatInt(u.ID, 10)
	switch in.cfg.Protocol {
	case wire.ProtoVLESS:
		return &protocol.User{
			Email: email,
			Account: serial.ToTypedMessage(&vless.Account{
				Id:   u.UUID,
				Flow: in.vlessCfg.Flow,
			}),
		}, nil
	case wire.ProtoTrojan:
		return &protocol.User{
			Email: email,
			Account: serial.ToTypedMessage(&trojan.Account{
				Password: u.Password,
			}),
		}, nil
	case wire.ProtoVMess:
		return &protocol.User{
			Email: email,
			Account: serial.ToTypedMessage(&vmess.Account{
				Id: u.UUID,
			}),
		}, nil
	case wire.ProtoShadowsocks:
		return &protocol.User{
			Email: email,
			Account: serial.ToTypedMessage(&shadowsocks.Account{
				Password:   u.Password,
				CipherType: in.ssCipher,
			}),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported protocol %q", in.cfg.Protocol)
	}
}

func (in *Inbound) toMemoryUser(u core.User) (*protocol.MemoryUser, error) {
	pu, err := in.toProtoUser(u)
	if err != nil {
		return nil, err
	}
	return pu.ToMemoryUser()
}

func parseSSCipher(method string) (shadowsocks.CipherType, error) {
	switch method {
	case "aes-128-gcm":
		return shadowsocks.CipherType_AES_128_GCM, nil
	case "aes-256-gcm":
		return shadowsocks.CipherType_AES_256_GCM, nil
	case "chacha20-ietf-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305, nil
	default:
		return shadowsocks.CipherType_UNKNOWN, fmt.Errorf("unsupported shadowsocks method %q", method)
	}
}

// SetLogger updates the slog logger used by the Xray log bridge (useful in tests).
func SetLogger(l *slog.Logger) {
	initLogBridge(l)
}

// noopOutboundManager satisfies Xray inbound handlers (e.g. VLESS reverse proxy
// lookup) without registering Xray's own outbound manager or dialers.
type noopOutboundManager struct{}

var _ outbound.Manager = noopOutboundManager{}

func (noopOutboundManager) Type() any                                          { return outbound.ManagerType() }
func (noopOutboundManager) Start() error                                       { return nil }
func (noopOutboundManager) Close() error                                       { return nil }
func (noopOutboundManager) GetHandler(string) outbound.Handler                 { return nil }
func (noopOutboundManager) GetDefaultHandler() outbound.Handler                { return nil }
func (noopOutboundManager) AddHandler(context.Context, outbound.Handler) error { return nil }
func (noopOutboundManager) RemoveHandler(context.Context, string) error        { return nil }
func (noopOutboundManager) ListHandlers(context.Context) []outbound.Handler    { return nil }
