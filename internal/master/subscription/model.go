// Package subscription 实现 ZProxy 多格式订阅生成、客户端能力过滤与中转入口展开。
package subscription

import "strings"

const (
	SettingNameTemplateDirect = "sub.name_template_direct"
	SettingNameTemplateRelay  = "sub.name_template_relay"
	SettingShowPlanInfo       = "sub.show_plan_info"

	DefaultNameTemplateDirect = "{flag} {landing} | {protocol}"
	DefaultNameTemplateRelay  = "{flag} {entry} -> {landing} | {protocol}"

	EntryDirect   = "direct"
	EntryRelay    = "relay"
	EntryExternal = "external"
	EntryInfo     = "info"

	SourceExternal = "external"

	ProtoInfo = "info"
	ProtoHTTP = "http"
)

// Target 表示订阅输出的目标客户端格式。
type Target string

const (
	TargetURI          Target = "uri"
	TargetShadowrocket Target = "shadowrocket"
	TargetV2Ray        Target = "v2ray"
	TargetClash        Target = "clash"
	TargetMihomo       Target = "mihomo"
	TargetStash        Target = "stash"
	TargetSingBox      Target = "singbox"
	TargetSurge        Target = "surge"
	TargetQX           Target = "qx"
	TargetLoon         Target = "loon"
	TargetEgern        Target = "egern"
)

// TargetInfo 描述 GET /api/subscription/targets 的单条信息。
type TargetInfo struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Implemented bool   `json:"implemented"`
}

// ProtoCombo 是与 docs/design/client-matrix.md §1 对应的协议组合标识。
type ProtoCombo string

const (
	ComboVLESSTCPTLS          ProtoCombo = "vless_tcp_tls"          // #1
	ComboVLESSTCPTLSVision    ProtoCombo = "vless_tcp_tls_vision"   // #2
	ComboVLESSTCPReality      ProtoCombo = "vless_tcp_reality"      // #3
	ComboVLESSTCPRealityVis   ProtoCombo = "vless_tcp_reality_vis"  // #4
	ComboVLESSTCPENC          ProtoCombo = "vless_tcp_enc"          // #5
	ComboVLESSTCPNone         ProtoCombo = "vless_tcp_none"         // 兜底（无安全层）
	ComboVLESSWSTLS           ProtoCombo = "vless_ws_tls"           // #6
	ComboVLESSWSNone          ProtoCombo = "vless_ws_none"          // 无 TLS WS
	ComboVLESSGRPCReality     ProtoCombo = "vless_grpc_reality"     // #7
	ComboVLESSGRPCTLS         ProtoCombo = "vless_grpc_tls"         // gRPC + TLS
	ComboVLESSXHTTPReality    ProtoCombo = "vless_xhttp_reality"    // #8
	ComboVLESSXHTTPTLS        ProtoCombo = "vless_xhttp_tls"        // #9
	ComboVLESSXHTTPNone       ProtoCombo = "vless_xhttp_none"       // #10
	ComboVLESSXHTTPENC        ProtoCombo = "vless_xhttp_enc"        // #11
	ComboVLESSXHTTPSplit      ProtoCombo = "vless_xhttp_split"      // #12 上下行分离（CDN + REALITY）
	ComboTrojanTCPTLS         ProtoCombo = "trojan_tcp_tls"         // #13
	ComboTrojanTCPReality     ProtoCombo = "trojan_tcp_reality"     // #14
	ComboTrojanGRPCReality    ProtoCombo = "trojan_grpc_reality"    // #15
	ComboTrojanGRPCTLS        ProtoCombo = "trojan_grpc_tls"        // gRPC + TLS
	ComboVMessTCPNone         ProtoCombo = "vmess_tcp_none"         // #16
	ComboVMessTCPTLS          ProtoCombo = "vmess_tcp_tls"          // #17
	ComboVMessWSNone          ProtoCombo = "vmess_ws_none"          // #18
	ComboVMessWSTLS           ProtoCombo = "vmess_ws_tls"           // #19
	ComboShadowsocksAEAD      ProtoCombo = "shadowsocks_aead"       // #20
	ComboSS2022AES            ProtoCombo = "ss2022_aes"             // #21a
	ComboSS2022ChaCha20       ProtoCombo = "ss2022_chacha20"        // #21b
	ComboHysteria2            ProtoCombo = "hysteria2"              // #22a
	ComboHysteria2Salamander  ProtoCombo = "hysteria2_salamander"   // #22b
	ComboHysteria2PortHopping ProtoCombo = "hysteria2_port_hopping" // #22c
	ComboAnyTLSTLS            ProtoCombo = "anytls_tls"             // #23
	ComboAnyTLSReality        ProtoCombo = "anytls_reality"         // #24
	ComboSocks5               ProtoCombo = "socks5"                 // Socks5
	ComboHTTP                 ProtoCombo = "http"                   // HTTP 代理（外部节点）
	ComboHTTPS                ProtoCombo = "https"                  // HTTPS 代理（外部节点）
	ComboSnellV4              ProtoCombo = "snell_v4"               // Snell v4
	ComboSnellV5              ProtoCombo = "snell_v5"               // Snell v5
	ComboSnellV6              ProtoCombo = "snell_v6"               // Snell v6
)

// Node 是与输出格式无关的订阅中间节点模型，由「用户 × 启用入站 × 入口（直连/中转）」展开得到。
type Node struct {
	Name            string
	Source          string   // ""=zproxy | "external"=用户外部来源
	OrderKey        string   `json:"-"` // 稳定的跨刷新排序身份键（ZProxy: zp:d:<inbID>/zp:r:<inbID>:<fwdID>；外部: ext:<srcID>:<fp>）
	LegacyOrderKeys []string `json:"-"` // 兼容历史指纹（如 Snell UDP 默认值变更前的旧排序键）
	ExtSourceID     int64    `json:"-"` // 外部节点所属来源 ID
	ExtSourceName   string   `json:"-"` // 外部节点所属来源名称
	Entry           string   // direct | relay | info
	InfoOnly        bool     // 仅用于展示套餐剩余流量/到期日等不可连接占位节点
	RelayNode       string   // 中转节点名称（直连为空；多跳时为完整链路）
	EntryNode       string   // 入口节点名称（客户端实际连接的那一跳；直连时为落地节点名）
	LandingNode     string   // 落地节点名称
	LandingFlag     string   // 落地节点国旗 emoji（无国家码为空）
	NodeID          int64
	NodeSort        int
	InboundID       int64
	InboundTag      string
	InboundName     string // 用于节点名称模板中的 {name}
	Protocol        string
	ProtoLabel      string // 用于节点名称模板中的 {protocol}
	Combo           ProtoCombo

	Server string
	Port   int
	UDP    bool

	// 凭据
	UUID       string
	Username   string
	Password   string
	Method     string // ss / ss2022
	Plugin     string // ss SIP003 plugin 名（如 obfs-local / v2ray-plugin）
	PluginOpts string // ss SIP003 plugin 参数串
	ServerKey  string // ss2022 aes
	UserKey    string // ss2022

	// 传输层
	Transport       string // tcp | ws | grpc | xhttp
	WSPath          string
	WSHost          string
	GRPCServiceName string
	XHTTPPath       string
	XHTTPHost       string
	XHTTPMode       string              // auto | packet-up | stream-up | stream-one
	XHTTPExtra      string              // 紧凑 JSON 对象字符串（不含 downloadSettings）
	XHTTPSplit      *XHTTPSplitDownload // #12 上下行分离下行配置（非空时为主通道上行 + 下行 REALITY）

	// 安全层
	Security           string // none | tls | reality
	Flow               string // xtls-rprx-vision
	Encryption         string // VLESS Encryption 客户端参数串（空表示 none）
	SNI                string
	ExplicitServerName string // 入站显式配置的 TLS 节点域名（用于区分于落地地址回退，中转时保留 SNI/Host）
	ALPN               []string
	Fingerprint        string // uTLS 指纹，REALITY 默认 chrome
	PublicKey          string // REALITY x25519 公钥（base64url）
	ShortID            string // REALITY short_id（取第一个）
	SpiderX            string // REALITY spiderX，默认 "/"
	Insecure           bool   // 标记是否为自签证书（仅在客户端不支持证书固定或缺少指纹/PEM 时回退跳过校验）
	PinSHA256          string // 证书 DER 的 SHA-256 指纹（64 位小写 hex），供 pcs / pinSHA256 / fingerprint / server-cert-fingerprint-sha256 使用
	PubKeySHA256       string // 证书 SPKI 公钥的 SHA-256（Base64），供 sing-box certificate_public_key_sha256 使用
	CertPEM            string // 自签证书 PEM（无公钥指纹时的回退）

	// Hysteria2 专用
	Obfs         string // "" | "salamander"
	ObfsPassword string
	PortHopping  string // 如 "20000-50000"；经中转时置空
	UpMbps       int
	DownMbps     int

	// Snell 专用
	SnellVersion  int    // 4 | 5 | 6
	SnellObfs     string // "off" | "http" | "tls"（仅 v4/v5）
	SnellObfsHost string // obfs-host（仅 v4/v5 且 obfs != off）
	SnellMode     string // "default" | "unshaped" | "unsafe-raw"（仅 v6）
	SnellReuse    *bool  `json:",omitempty"` // nil 表示默认 true
	SnellUDPOff   bool   `json:",omitempty"` // true 表示来源或覆盖显式关闭 UDP（用于区分旧缓存 UDP=false）
	SnellPSK      string

	// ShadowTLS v3 外层封装（V9E，适用于 SS2022 / Shadowsocks / Snell）
	ShadowTLS *ShadowTLSNode
}

// ShadowTLSNode 描述订阅节点启用的 ShadowTLS v3 外层封装参数。
type ShadowTLSNode struct {
	Version    int
	Password   string
	SNI        string
	StrictMode bool
}

// XHTTPSplitDownload 描述 #12 XHTTP 上下行分离的下行 REALITY 通道参数。
type XHTTPSplitDownload struct {
	Address     string
	Port        int
	SNI         string
	PublicKey   string
	ShortID     string
	Fingerprint string
	SpiderX     string
	Path        string
	Host        string
	Mode        string
}

// PreviewNode 是订阅预览接口中单个展开节点的状态说明。
// Link 含用户专属凭据，默认不参与 JSON 序列化（json:"-"），避免误泄到门户或未来新增接口；
// 仅管理端订阅预览通过专用 DTO 显式输出。
type PreviewNode struct {
	Name      string `json:"name"`
	Entry     string `json:"entry"`
	RelayNode string `json:"relay_node"`
	Protocol  string `json:"protocol"`
	Included  bool   `json:"included"`
	Reason    string `json:"reason"`
	Link      string `json:"-"`
}

// RenderResult 是一次订阅渲染的完整结果。
type RenderResult struct {
	RequestedTarget Target
	EffectiveTarget Target
	Fallback        string // 非空时响应头附加 X-ZProxy-Fallback
	ContentType     string
	FileExt         string
	Content         string
	Nodes           []PreviewNode
}

// redactSubPath 将 URL 路径中的 /sub/<token> 脱敏为 /sub/***。
// 注：T5 在 M8 中实现全局 server.redactPath 后可统一合并。
func redactSubPath(p string) string {
	const marker = "/sub/"
	idx := strings.Index(p, marker)
	if idx < 0 {
		return p
	}
	rest := p[idx+len(marker):]
	if rest == "" {
		return p
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		return p[:idx+len(marker)] + "***"
	}
	return p[:idx+len(marker)] + "***" + rest[end:]
}
