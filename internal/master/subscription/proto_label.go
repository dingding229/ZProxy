package subscription

import (
	"encoding/json"
	"strings"

	"zproxy/internal/wire"
)

// ProtocolDisplayName 返回入站协议的统一显示名称，供入站自动命名与订阅 {protocol} 标签共用。
func ProtocolDisplayName(protocol, settingsJSON string) string {
	switch protocol {
	case wire.ProtoVLESS:
		var vs wire.VLESSSettings
		if json.Unmarshal([]byte(settingsJSON), &vs) == nil &&
			strings.EqualFold(strings.TrimSpace(vs.Security.Type), "reality") {
			return "VLESS Reality"
		}
		return "VLESS"
	case wire.ProtoVLESSReality:
		return "VLESS Reality"
	case wire.ProtoTrojan:
		return "Trojan"
	case wire.ProtoVMess:
		return "VMess"
	case wire.ProtoAnyTLS:
		return "AnyTLS"
	case wire.ProtoHysteria2:
		return "Hysteria2"
	case wire.ProtoShadowsocks:
		var ss wire.ShadowsocksSettings
		if json.Unmarshal([]byte(settingsJSON), &ss) == nil && ss.ShadowTLS != nil && ss.ShadowTLS.Enabled {
			return "Shadowsocks + ShadowTLS"
		}
		return "Shadowsocks"
	case wire.ProtoSS2022:
		var ss wire.SS2022Settings
		if json.Unmarshal([]byte(settingsJSON), &ss) == nil && ss.ShadowTLS != nil && ss.ShadowTLS.Enabled {
			return "SS2022 + ShadowTLS"
		}
		return "SS2022"
	case wire.ProtoSocks5:
		return "Socks5"
	case wire.ProtoSnell:
		var ss wire.SnellSettings
		if json.Unmarshal([]byte(settingsJSON), &ss) == nil && ss.ShadowTLS != nil && ss.ShadowTLS.Enabled {
			return "Snell + ShadowTLS"
		}
		return "Snell"
	default:
		if s := strings.TrimSpace(protocol); s != "" {
			return s
		}
		return "Proxy"
	}
}
