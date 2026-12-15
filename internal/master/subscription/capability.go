package subscription

import (
	"fmt"
	"strings"
)

// ClientProfile 归类到 client-matrix.md §1 中对应的客户端列。
type ClientProfile string

const (
	ClientMihomo       ClientProfile = "mihomo"
	ClientSingBox      ClientProfile = "singbox"
	ClientXray         ClientProfile = "xray"         // uri / v2ray
	ClientShadowrocket ClientProfile = "shadowrocket" // shadowrocket
	ClientSurge        ClientProfile = "surge"        // surge
	ClientStash        ClientProfile = "stash"        // stash
	ClientQX           ClientProfile = "qx"           // qx (Quantumult X)
	ClientLoon         ClientProfile = "loon"         // loon
	ClientEgern        ClientProfile = "egern"        // egern
)

// ProfileForTarget 将已实现 Target 映射到对应的客户端能力列。
func ProfileForTarget(t Target) ClientProfile {
	switch t {
	case TargetClash, TargetMihomo:
		return ClientMihomo
	case TargetStash:
		return ClientStash
	case TargetSingBox:
		return ClientSingBox
	case TargetSurge:
		return ClientSurge
	case TargetQX:
		return ClientQX
	case TargetLoon:
		return ClientLoon
	case TargetEgern:
		return ClientEgern
	case TargetShadowrocket:
		return ClientShadowrocket
	case TargetURI, TargetV2Ray:
		return ClientXray
	default:
		return ClientXray
	}
}

type capEntry struct {
	supported bool
	reason    string
}

// capabilityMatrix 严格按 docs/design/client-matrix.md §1 逐格定义。
// 约定：「未确认」一律当不支持；仅在表里显式声明 supported: true 的组合才会下发。
var capabilityMatrix = map[ProtoCombo]map[ClientProfile]capEntry{
	// #1 VLESS TCP + TLS
	ComboVLESSTCPTLS: allSupported(),
	// #2 VLESS TCP + TLS + Vision
	ComboVLESSTCPTLSVision: allSupported(),
	// #3 VLESS TCP + REALITY
	ComboVLESSTCPReality: allSupported(),
	// #4 VLESS TCP + REALITY + Vision
	ComboVLESSTCPRealityVis: allSupported(),
	// #5 VLESS TCP + Encryption
	ComboVLESSTCPENC: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientSingBox: {supported: false, reason: "sing-box 不支持 VLESS Encryption"},
		ClientStash:   {supported: false, reason: "Stash 对 VLESS Encryption 支持未确认"},
		ClientQX:      {supported: false, reason: "Quantumult X 不支持 VLESS Encryption"},
		ClientEgern:   {supported: false, reason: "Egern 不支持 VLESS Encryption"},
	}),
	// VLESS TCP + None（兜底）
	ComboVLESSTCPNone: allSupported(),
	// #6 VLESS WS + TLS
	ComboVLESSWSTLS: allSupported(),
	// VLESS WS + None
	ComboVLESSWSNone: allSupported(),
	// #7 VLESS gRPC + REALITY
	ComboVLESSGRPCReality: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientQX: {supported: false, reason: "Quantumult X 不支持 VLESS gRPC 传输"},
	}),
	// VLESS gRPC + TLS
	ComboVLESSGRPCTLS: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientQX: {supported: false, reason: "Quantumult X 不支持 VLESS gRPC 传输"},
	}),
	// #8 VLESS XHTTP + REALITY
	ComboVLESSXHTTPReality: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientSingBox: {supported: false, reason: "sing-box 不支持 XHTTP 传输"},
		ClientQX:      {supported: false, reason: "Quantumult X 不支持 XHTTP 传输"},
		ClientEgern:   {supported: false, reason: "Egern 不支持 XHTTP 传输"},
	}),
	// #9 VLESS XHTTP + TLS
	ComboVLESSXHTTPTLS: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientSingBox: {supported: false, reason: "sing-box 不支持 XHTTP 传输"},
		ClientQX:      {supported: false, reason: "Quantumult X 不支持 XHTTP 传输"},
		ClientEgern:   {supported: false, reason: "Egern 不支持 XHTTP 传输"},
	}),
	// #10 VLESS XHTTP + None
	ComboVLESSXHTTPNone: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientSingBox: {supported: false, reason: "sing-box 不支持 XHTTP 传输"},
		ClientQX:      {supported: false, reason: "Quantumult X 不支持 XHTTP 传输"},
		ClientEgern:   {supported: false, reason: "Egern 不支持 XHTTP 传输"},
	}),
	// #11 VLESS XHTTP + Encryption
	ComboVLESSXHTTPENC: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientSingBox: {supported: false, reason: "sing-box 不支持 VLESS XHTTP 与 VLESS Encryption"},
		ClientStash:   {supported: false, reason: "Stash 对 VLESS Encryption 支持未确认"},
		ClientQX:      {supported: false, reason: "Quantumult X 不支持 VLESS XHTTP 与 VLESS Encryption"},
		ClientEgern:   {supported: false, reason: "Egern 不支持 VLESS XHTTP 与 VLESS Encryption"},
	}),
	// #12 VLESS XHTTP 上下行分离（Xray-core 26.x / mihomo v1.19.34+ / Stash / Loon 支持；其余不支持或未确认）
	ComboVLESSXHTTPSplit: {
		ClientMihomo:       {supported: true},
		ClientStash:        {supported: true},
		ClientXray:         {supported: true},
		ClientLoon:         {supported: true},
		ClientSingBox:      {supported: false, reason: "sing-box 不支持 XHTTP 上下行分离"},
		ClientShadowrocket: {supported: false, reason: "Shadowrocket 对 XHTTP 上下行分离支持未确认"},
		ClientSurge:        {supported: false, reason: "Surge 6 对 XHTTP 上下行分离支持未确认"},
		ClientQX:           {supported: false, reason: "Quantumult X 不支持 XHTTP 上下行分离"},
		ClientEgern:        {supported: false, reason: "Egern 不支持 XHTTP 上下行分离"},
	},

	// #13 Trojan TCP + TLS
	ComboTrojanTCPTLS: allSupported(),
	// #14 Trojan TCP + REALITY（Surge 6 为未确认 → 不支持）
	ComboTrojanTCPReality: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientSurge: {supported: false, reason: "Surge 6 对 Trojan + REALITY 支持未确认"},
	}),
	// #15 Trojan gRPC + REALITY（Surge 6 / Quantumult X / Egern 不支持 Trojan gRPC）
	ComboTrojanGRPCReality: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientSurge: {supported: false, reason: "Surge 6 不支持 Trojan gRPC 传输"},
		ClientQX:    {supported: false, reason: "Quantumult X 不支持 Trojan gRPC 传输"},
		ClientEgern: {supported: false, reason: "Egern 不支持 Trojan gRPC 传输"},
	}),
	// Trojan gRPC + TLS（Surge 6 / Quantumult X / Egern 不支持 Trojan gRPC）
	ComboTrojanGRPCTLS: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientSurge: {supported: false, reason: "Surge 6 不支持 Trojan gRPC 传输"},
		ClientQX:    {supported: false, reason: "Quantumult X 不支持 Trojan gRPC 传输"},
		ClientEgern: {supported: false, reason: "Egern 不支持 Trojan gRPC 传输"},
	}),

	// #16 VMess TCP + None
	ComboVMessTCPNone: allSupported(),
	// #17 VMess TCP + TLS
	ComboVMessTCPTLS: allSupported(),
	// #18 VMess WS + None
	ComboVMessWSNone: allSupported(),
	// #19 VMess WS + TLS
	ComboVMessWSTLS: allSupported(),

	// #20 Shadowsocks AEAD
	ComboShadowsocksAEAD: allSupported(),

	// #21a SS2022 aes-128/256-gcm（EIH 多用户）
	ComboSS2022AES: allSupported(),

	// #21b SS2022 chacha20-poly1305（Surge 6 / Quantumult X / Loon 未列入支持列表 → 保守过滤）
	ComboSS2022ChaCha20: withOverrides(allSupported(), map[ClientProfile]capEntry{
		ClientSurge: {supported: false, reason: "Surge 6 对 SS2022 chacha20-poly1305 支持未确认"},
		ClientQX:    {supported: false, reason: "Quantumult X 不支持 SS2022 chacha20-poly1305"},
		ClientLoon:  {supported: false, reason: "Loon 不支持 SS2022 chacha20-poly1305"},
	}),

	// #22a Hysteria2（基础 TLS/QUIC）
	ComboHysteria2: allSupported(),
	// #22b Hysteria2 + Salamander
	ComboHysteria2Salamander: allSupported(),
	// #22c Hysteria2 端口跳跃
	ComboHysteria2PortHopping: allSupported(),

	// #23 AnyTLS + TLS
	ComboAnyTLSTLS: allSupported(),

	// #24 AnyTLS + REALITY（Quantumult X / Loon / Egern 官方文档支持，其余不支持）
	ComboAnyTLSReality: {
		ClientMihomo:       {supported: false, reason: "mihomo 不支持 AnyTLS + REALITY"},
		ClientSingBox:      {supported: false, reason: "sing-box 不支持 AnyTLS + REALITY"},
		ClientXray:         {supported: false, reason: "通用 URI / Xray 客户端默认不支持 AnyTLS + REALITY"},
		ClientShadowrocket: {supported: false, reason: "Shadowrocket 不支持 AnyTLS + REALITY"},
		ClientSurge:        {supported: false, reason: "Surge 6 不支持 AnyTLS + REALITY"},
		ClientStash:        {supported: false, reason: "Stash 不支持 AnyTLS + REALITY"},
		ClientQX:           {supported: true},
		ClientLoon:         {supported: true},
		ClientEgern:        {supported: true},
	},

	// Socks5（TCP + UDP）
	ComboSocks5: allSupported(),

	// HTTP / HTTPS 代理（外部订阅节点）
	ComboHTTP:  allSupported(),
	ComboHTTPS: allSupported(),

	// Snell v4（无通用 URI 标准；Surge / mihomo / Stash / sing-box / Loon / Egern 支持；QX 不支持）
	ComboSnellV4: {
		ClientMihomo:       {supported: true},
		ClientSingBox:      {supported: true},
		ClientXray:         {supported: false, reason: "Snell 无通用 URI 标准且 Xray 不支持 Snell"},
		ClientShadowrocket: {supported: false, reason: "Snell 无通用 URI 标准，不输出到 URI 订阅"},
		ClientSurge:        {supported: true},
		ClientStash:        {supported: true},
		ClientQX:           {supported: false, reason: "Quantumult X 不支持 Snell"},
		ClientLoon:         {supported: true},
		ClientEgern:        {supported: true},
	},
	// Snell v5（Surge / mihomo / sing-box / Loon / Egern 支持；Stash 未确认；QX 不支持）
	ComboSnellV5: {
		ClientMihomo:       {supported: true},
		ClientSingBox:      {supported: true},
		ClientXray:         {supported: false, reason: "Snell 无通用 URI 标准且 Xray 不支持 Snell"},
		ClientShadowrocket: {supported: false, reason: "Snell 无通用 URI 标准，不输出到 URI 订阅"},
		ClientSurge:        {supported: true},
		ClientStash:        {supported: false, reason: "Stash 对 Snell v5 支持未确认"},
		ClientQX:           {supported: false, reason: "Quantumult X 不支持 Snell"},
		ClientLoon:         {supported: true},
		ClientEgern:        {supported: true},
	},
	// Snell v6（Surge 6 / mihomo v1.19.34+ / sing-box 1.14+ 支持；其余不支持或未确认）
	ComboSnellV6: {
		ClientMihomo:       {supported: true},
		ClientSingBox:      {supported: true},
		ClientXray:         {supported: false, reason: "Snell 无通用 URI 标准且 Xray 不支持 Snell"},
		ClientShadowrocket: {supported: false, reason: "Snell 无通用 URI 标准，不输出到 URI 订阅"},
		ClientSurge:        {supported: true},
		ClientStash:        {supported: false, reason: "Stash 对 Snell v6 支持未确认"},
		ClientQX:           {supported: false, reason: "Quantumult X 不支持 Snell"},
		ClientLoon:         {supported: false, reason: "Loon 仅支持 Snell v4/v5，不支持 Snell v6"},
		ClientEgern:        {supported: false, reason: "Egern 仅支持 Snell v4/v5，不支持 Snell v6"},
	},
}

func allSupported() map[ClientProfile]capEntry {
	return map[ClientProfile]capEntry{
		ClientMihomo:       {supported: true},
		ClientSingBox:      {supported: true},
		ClientXray:         {supported: true},
		ClientShadowrocket: {supported: true},
		ClientSurge:        {supported: true},
		ClientStash:        {supported: true},
		ClientQX:           {supported: true},
		ClientLoon:         {supported: true},
		ClientEgern:        {supported: true},
	}
}

func withOverrides(base map[ClientProfile]capEntry, overrides map[ClientProfile]capEntry) map[ClientProfile]capEntry {
	for k, v := range overrides {
		base[k] = v
	}
	return base
}

// CheckSupport 判断指定目标客户端是否支持该协议组合；不支持时返回可读原因。
func CheckSupport(target Target, combo ProtoCombo) (bool, string) {
	eff, _ := ResolveEffectiveTarget(target)
	profile := ProfileForTarget(eff)
	row, ok := capabilityMatrix[combo]
	if !ok {
		return false, fmt.Sprintf("不支持的协议组合 %s", combo)
	}
	entry, ok := row[profile]
	if !ok || !entry.supported {
		if entry.reason != "" {
			return false, entry.reason
		}
		return false, fmt.Sprintf("%s 不支持 %s", profile, combo)
	}
	return true, ""
}

// CheckNodeSupport 在协议组合矩阵基础上校验节点级参数兼容性（如 Snell v4/v5 的 tls 混淆、ShadowTLS v3）。
func CheckNodeSupport(target Target, n Node) (bool, string) {
	eff, _ := ResolveEffectiveTarget(target)
	if n.InfoOnly {
		if targetSupportsInfoNode(eff) {
			return true, ""
		}
		return false, "该格式不支持信息节点"
	}
	if ok, reason := CheckSupport(target, n.Combo); !ok {
		return false, reason
	}
	profile := ProfileForTarget(eff)
	if (n.Combo == ComboSnellV4 || n.Combo == ComboSnellV5) && n.SnellObfs == "tls" {
		switch profile {
		case ClientSingBox:
			return false, "sing-box Snell 仅支持 http 混淆，不支持 tls 混淆"
		case ClientSurge:
			return false, "Surge 6 对 Snell v4/v5 仅支持 http 混淆，不支持 tls 混淆"
		case ClientLoon:
			return false, "Loon 对 Snell v4/v5 仅支持 http 混淆，不支持 tls 混淆"
		}
	}
	if n.Plugin != "" {
		lp := strings.ToLower(strings.TrimSpace(n.Plugin))
		switch profile {
		case ClientXray, ClientShadowrocket:
		case ClientSingBox:
			switch lp {
			case "obfs-local", "simple-obfs", "obfs", "v2ray-plugin":
			default:
				return false, fmt.Sprintf("sing-box 暂不支持 Shadowsocks 插件（%s）", n.Plugin)
			}
		case ClientMihomo, ClientStash:
			switch lp {
			case "obfs", "obfs-local", "simple-obfs", "v2ray-plugin", "gost-plugin", "shadow-tls", "restls":
			default:
				return false, fmt.Sprintf("%s 暂不支持 Shadowsocks 插件（%s）", profile, n.Plugin)
			}
		default:
			return false, fmt.Sprintf("%s 暂不支持 Shadowsocks SIP003 插件（%s）", profile, n.Plugin)
		}
	}
	if n.Combo == ComboSocks5 && n.Security == "tls" {
		switch profile {
		case ClientSingBox, ClientXray:
			return false, fmt.Sprintf("%s 暂不支持 SOCKS5-TLS", profile)
		}
	}
	if n.ShadowTLS != nil {
		switch profile {
		case ClientMihomo, ClientSingBox, ClientSurge:
		case ClientLoon:
			if n.Combo == ComboSnellV4 || n.Combo == ComboSnellV5 || n.Combo == ComboSnellV6 {
				return false, "Loon 不支持 Snell 叠加 ShadowTLS v3"
			}
		case ClientEgern:
			if n.Combo == ComboSnellV4 || n.Combo == ComboSnellV5 || n.Combo == ComboSnellV6 {
				return false, "Egern 不支持 Snell 叠加 ShadowTLS v3"
			}
		case ClientQX:
			return false, "Quantumult X 不支持 ShadowTLS v3"
		case ClientXray:
			return false, "通用 URI / Xray 格式不支持 ShadowTLS v3"
		case ClientShadowrocket:
			return false, "Shadowrocket URI 订阅不支持 ShadowTLS v3"
		case ClientStash:
			return false, "Stash 对 ShadowTLS v3 支持未确认"
		default:
			return false, fmt.Sprintf("%s 不支持 ShadowTLS v3", profile)
		}
	}
	return true, ""
}

func targetSupportsInfoNode(eff Target) bool {
	switch eff {
	case TargetURI, TargetV2Ray, TargetShadowrocket,
		TargetClash, TargetMihomo, TargetStash,
		TargetSingBox, TargetSurge,
		TargetQX, TargetLoon, TargetEgern:
		return true
	default:
		return false
	}
}

// SupportedTargetsForNode 返回支持指定节点的全部已实现订阅目标名称列表。
func SupportedTargetsForNode(n Node) []string {
	all := AllTargets()
	out := make([]string, 0, len(all))
	for _, t := range all {
		if !t.Implemented {
			continue
		}
		if ok, _ := CheckNodeSupport(Target(t.Name), n); ok {
			out = append(out, t.Name)
		}
	}
	return out
}
