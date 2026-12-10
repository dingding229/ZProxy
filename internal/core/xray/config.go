package xray

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/app/proxyman"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	xraycore "github.com/xtls/xray-core/core"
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

	proxySettings, err := in.buildProxySettings(protoUsers)
	if err != nil {
		return nil, nil, err
	}

	return &xraycore.InboundHandlerConfig{
		Tag:              in.cfg.Tag,
		ReceiverSettings: serial.ToTypedMessage(receiver),
		ProxySettings:    proxySettings,
	}, initialCreds, nil
}

func (in *Inbound) buildProxySettings(protoUsers []*protocol.User) (*serial.TypedMessage, error) {
	switch in.cfg.Protocol {
	case wire.ProtoVLESS:
		vCfg := &vlessinbound.Config{
			Users:      protoUsers,
			Decryption: "none",
		}
		if in.vlessCfg.Decryption != "" && in.vlessCfg.Decryption != "none" {
			parsed, err := parseVLESSDecryption(in.vlessCfg.Decryption)
			if err != nil {
				return nil, err
			}
			vCfg.Decryption = parsed.keys
			vCfg.XorMode = parsed.xorMode
			vCfg.SecondsFrom = parsed.secondsFrom
			vCfg.SecondsTo = parsed.secondsTo
			vCfg.Padding = parsed.padding
		} else if len(in.vlessCfg.Fallbacks) > 0 {
			fbs, err := buildVLESSFallbacks(in.vlessCfg.Fallbacks)
			if err != nil {
				return nil, err
			}
			vCfg.Fallbacks = fbs
		}
		return serial.ToTypedMessage(vCfg), nil
	case wire.ProtoTrojan:
		return serial.ToTypedMessage(&trojan.ServerConfig{
			Users: protoUsers,
		}), nil
	case wire.ProtoVMess:
		return serial.ToTypedMessage(&vmessinbound.Config{
			User: protoUsers,
		}), nil
	case wire.ProtoShadowsocks:
		nets := []xraynet.Network{xraynet.Network_TCP}
		if in.allowUDP {
			nets = append(nets, xraynet.Network_UDP)
		}
		return serial.ToTypedMessage(&shadowsocks.ServerConfig{
			Users:   protoUsers,
			Network: nets,
		}), nil
	default:
		return nil, fmt.Errorf("unsupported protocol %q", in.cfg.Protocol)
	}
}

func (in *Inbound) buildStreamConfig() (*internet.StreamConfig, error) {
	sc := &internet.StreamConfig{}
	if err := in.applyTransportConfig(sc); err != nil {
		return nil, err
	}
	if err := in.applySecurityConfig(sc); err != nil {
		return nil, err
	}
	return sc, nil
}

func (in *Inbound) applyTransportConfig(sc *internet.StreamConfig) error {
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
			return err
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
		return fmt.Errorf("unsupported transport %q", in.transport.Type)
	}
	return nil
}

func (in *Inbound) applySecurityConfig(sc *internet.StreamConfig) error {
	switch in.security.Type {
	case "", "none":
		// Plaintext transport (e.g. behind reverse proxy or VMess/SS).
	case "tls":
		if in.security.CertPEM == "" || in.security.KeyPEM == "" {
			return fmt.Errorf("tls cert_pem and key_pem are required")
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
			return fmt.Errorf("reality settings are required")
		}
		if r.Dest == "" {
			return fmt.Errorf("reality.dest is required")
		}
		privRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(r.PrivateKey))
		if err != nil || len(privRaw) != 32 {
			return fmt.Errorf("reality.private_key must be 32-byte raw url base64")
		}
		shortIDs := make([][]byte, 0, max(1, len(r.ShortIDs)))
		if len(r.ShortIDs) == 0 {
			shortIDs = append(shortIDs, make([]byte, 8))
		} else {
			for _, hexSID := range r.ShortIDs {
				rawSID, err := hex.DecodeString(strings.TrimSpace(hexSID))
				if err != nil {
					return fmt.Errorf("invalid reality.short_id %q: %w", hexSID, err)
				}
				if len(rawSID) > 8 {
					return fmt.Errorf("reality.short_id length %d exceeds 8 bytes", len(rawSID))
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
		return fmt.Errorf("unsupported security %q", in.security.Type)
	}
	return nil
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
