package xout

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/vmess"
	vmessoutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/proxy/wireguard"
	"github.com/xtls/xray-core/transport/internet"
	xraygrpc "github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
	xrayws "github.com/xtls/xray-core/transport/internet/websocket"

	"zproxy/internal/wire"
)

// AddNode 注册一个链式节点出站（VLESS / Trojan / VMess / Shadowsocks / SS2022）。
func (p *Pool) AddNode(tag string, cfg wire.NodeOutboundSettings) (*Outbound, error) {
	if strings.TrimSpace(cfg.Server) == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("xout: node %s invalid server %s:%d", tag, cfg.Server, cfg.Port)
	}

	proxyMsg, isVLESS, err := buildNodeProxyMessage(tag, cfg)
	if err != nil {
		return nil, err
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

func buildNodeProxyMessage(tag string, cfg wire.NodeOutboundSettings) (*serial.TypedMessage, bool, error) {
	switch cfg.Protocol {
	case wire.ProtoVLESS:
		if cfg.UUID == "" {
			return nil, false, fmt.Errorf("xout: node %s vless uuid is required", tag)
		}
		return serial.ToTypedMessage(&vlessoutbound.Config{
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
		}), true, nil

	case wire.ProtoTrojan:
		if cfg.Password == "" {
			return nil, false, fmt.Errorf("xout: node %s trojan password is required", tag)
		}
		return serial.ToTypedMessage(&trojan.ClientConfig{
			Server: &protocol.ServerEndpoint{
				Address: xraynet.NewIPOrDomain(xraynet.ParseAddress(cfg.Server)),
				Port:    uint32(cfg.Port),
				User: &protocol.User{
					Account: serial.ToTypedMessage(&trojan.Account{
						Password: cfg.Password,
					}),
				},
			},
		}), false, nil

	case wire.ProtoVMess:
		if cfg.UUID == "" {
			return nil, false, fmt.Errorf("xout: node %s vmess uuid is required", tag)
		}
		return serial.ToTypedMessage(&vmessoutbound.Config{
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
		}), false, nil

	case wire.ProtoShadowsocks:
		cipher, cerr := parseSSCipher(cfg.Method)
		if cerr != nil {
			return nil, false, fmt.Errorf("xout: node %s: %w", tag, cerr)
		}
		if cfg.Password == "" {
			return nil, false, fmt.Errorf("xout: node %s shadowsocks password is required", tag)
		}
		return serial.ToTypedMessage(&shadowsocks.ClientConfig{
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
		}), false, nil

	case wire.ProtoSS2022:
		if cfg.Method == "" || cfg.Password == "" {
			return nil, false, fmt.Errorf("xout: node %s ss2022 method and password are required", tag)
		}
		return serial.ToTypedMessage(&shadowsocks_2022.ClientConfig{
			Address: xraynet.NewIPOrDomain(xraynet.ParseAddress(cfg.Server)),
			Port:    uint32(cfg.Port),
			Method:  cfg.Method,
			Key:     cfg.Password,
		}), false, nil

	default:
		return nil, false, fmt.Errorf("xout: node %s unsupported protocol %q", tag, cfg.Protocol)
	}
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
		sc.ProtocolName = "websocket"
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
