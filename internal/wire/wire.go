// Package wire 定义主控与 Agent 之间的 WebSocket 消息契约（见 docs/DESIGN.md §4）。
//
// 传输：wss://<master>/api/agent/ws，请求头 Authorization: Bearer <节点令牌>。
// 每条 WebSocket 文本消息是一个 Envelope（JSON）。
// 本包只放数据结构与编解码，不含任何业务逻辑；主控与 Agent 都依赖它，
// 修改字段必须同时兼容两端，并递增 ProtocolVersion。
package wire

import (
	"encoding/json"
	"fmt"
)

// ProtocolVersion 在不兼容地修改消息结构时递增。
const ProtocolVersion = 1

// AgentWSPath 是 Agent 连接主控的 WebSocket 路径（相对 base_path）。
const AgentWSPath = "/api/agent/ws"

type Type string

const (
	TypeHello              Type = "hello"                // A→M 连接后第一条消息
	TypeWelcome            Type = "welcome"              // M→A 认证通过
	TypeConfigApply        Type = "config.apply"         // M→A 完整期望状态
	TypeConfigResult       Type = "config.result"        // A→M 应用结果
	TypeHeartbeat          Type = "heartbeat"            // A→M 周期心跳 + 系统指标
	TypeTrafficReport      Type = "traffic.report"       // A→M 流量增量
	TypeTrafficAck         Type = "traffic.ack"          // M→A 确认已入库
	TypeTrafficNack        Type = "traffic.nack"         // M→A 拒绝超限流量批次，通知 Agent 拆分重发（TRAFFIC-V1）
	TypeLogsTail           Type = "logs.tail"            // M→A 开始/停止推送日志
	TypeLogsChunk          Type = "logs.chunk"           // A→M 日志片段
	TypeConnList           Type = "conn.list"            // M→A 请求在线连接
	TypeConnListResp       Type = "conn.list.resp"       // A→M 在线连接列表
	TypeConnKill           Type = "conn.kill"            // M→A 断开连接
	TypeUpgrade            Type = "upgrade"              // M→A 升级 Agent
	TypeUpgradeResult      Type = "upgrade.result"       // A→M 升级结果
	TypeUpgradeResultAck   Type = "upgrade.result.ack"   // M→A 幂等确认升级终态结果已入库（N26）
	TypeError              Type = "error"                // 双向：错误
	TypeProbeRun           Type = "probe.run"            // M→A 一次性探测（E5），按 Envelope.ID 对应响应
	TypeProbeRunResp       Type = "probe.run.resp"       // A→M 一次性探测结果
	TypeProbeReport        Type = "probe.report"         // A→M 周期延迟探测结果（E6），不持久化、丢失可容忍
	TypeOutboundTest       Type = "outbound.test"        // M→A 经指定出站发一次 HTTP 请求（E2），按 Envelope.ID 对应响应
	TypeOutboundTestResp   Type = "outbound.test.resp"   // A→M 出站测试结果
	TypeAccessLogQuery     Type = "accesslog.query"      // M→A 按用户查询本地访问日志（NF3），按 Envelope.ID 对应响应
	TypeAccessLogQueryResp Type = "accesslog.query.resp" // A→M 访问日志查询结果
	TypeOnlineIPReport     Type = "online_ip.report"     // A→M 周期上报每用户活跃来源 IP（V9B）
	TypeOnlineIPPolicy     Type = "online_ip.policy"     // M→A 下发每用户在线 IP 允许/拒绝策略（V9B）
	TypeOnlineIPKick       Type = "online_ip.kick"       // M→A 立即踢出某用户指定来源 IP 并临时拒绝（V9B）
	TypeAccessRulesApply   Type = "access_rules.apply"   // M→A 下发访问控制规则（V9C）
	TypeAccessRuleHits     Type = "access_rule.hits"     // A→M 上报访问控制规则命中事件（V9C）
	TypeDiagRun            Type = "diag.run"             // M→A 节点一键自检（DIAG1），按 Envelope.ID 对应响应
	TypeDiagRunResp        Type = "diag.run.resp"        // A→M 节点一键自检结果
	TypeIPBlockApply       Type = "ip_block.apply"       // M→A 下发来源 IP 屏蔽名单（IPBLOCK1）
	TypeIPBlockReport      Type = "ip_block.report"      // A→M 上报拦截计数与认证失败（IPBLOCK1）
	TypeIPListApply        Type = "ip_list.apply"        // M→A 下发 IP 名单清单（IPLIST1）
	TypeIPListReport       Type = "ip_list.report"       // A→M 上报名单状态与命中（IPLIST1）
	TypePortGuardApply     Type = "port_guard.apply"     // M→A 下发端口防护配置
	TypePortGuardReport    Type = "port_guard.report"    // A→M 上报状态与丢弃统计
	TypePortGuardScan      Type = "port_guard.scan"      // M→A 扫描对外监听端口（请求，按 Envelope.ID 配对）
	TypePortGuardScanResp  Type = "port_guard.scan.resp" // A→M
	TypeLogReport          Type = "log.report"           // A→M 上报聚合后的 Warn/Error 日志（LOG1）
)

// Agent 能力标识（Hello.Capabilities）。
const (
	CapSnell                 = "snell.v1"                    // 节点具备可用的 snell-server（内置或显式配置）（SN1）
	CapAccessRuleDomainRegex = "access_rule.domain_regex.v1" // 节点支持 domain_regex 访问控制规则匹配（AUDITREGEX）
	// EGRESSIP
	CapOutboundSendThroughDual = "outbound.send_through_dual.v1" // 节点支持出站分别绑定 IPv4 / IPv6 出口源地址
	CapSnellLiveTargets        = "snell.live_targets.v1"         // 按托管进程采集活动出站目标
	// SNELLSNIFF
	CapSnellSniff    = "snell.sniff.v1"     // 节点支持 Snell TCP 透明重定向协议识别（SNELLSNIFF）
	CapSnellSniffUDP = "snell.sniff_udp.v1" // 节点支持 Snell UDP TPROXY 协议识别（SNELLSNIFF）
	// FWDIP
	CapForwardSendThrough = "forward.send_through.v1" // 节点支持转发规则绑定出口源 IP（FWDIP）

	CapRelayPathProbe = "probe.relay_path.v1" // 节点支持中转专用地址自动识别探测（RELAYADDR）
	CapPortCheck      = "probe.port_check.v1" // 节点支持 probe.run kind=port_check 实时端口试绑定检查（INBSORT-D）
	CapTCPDialProbe   = "probe.tcp_dial.v1"   // 节点支持 probe.run kind=tcp_dial 实时 TCP 建连检测（TOPOLOGY）
)

// Envelope 是线上的消息外壳。ID 用于请求/响应配对（响应沿用请求的 ID）。
type Envelope struct {
	Type Type            `json:"type"`
	ID   string          `json:"id,omitempty"`
	Data json.RawMessage `json:"data,omitempty"`
}

// Encode 把 payload 包进 Envelope 并序列化。
func Encode(t Type, id string, payload any) ([]byte, error) {
	env := Envelope{Type: t, ID: id}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("wire: marshal %s: %w", t, err)
		}
		env.Data = b
	}
	return json.Marshal(env)
}

// Decode 解析外壳；payload 用 DecodeData 再解。
func Decode(b []byte) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return env, fmt.Errorf("wire: decode envelope: %w", err)
	}
	if env.Type == "" {
		return env, fmt.Errorf("wire: missing type")
	}
	return env, nil
}

// DecodeData 把 Envelope.Data 解到 v。
func DecodeData[T any](env Envelope) (T, error) {
	var v T
	if len(env.Data) == 0 {
		return v, nil
	}
	if err := json.Unmarshal(env.Data, &v); err != nil {
		return v, fmt.Errorf("wire: decode %s: %w", env.Type, err)
	}
	return v, nil
}

// ---------- 握手 ----------

type Hello struct {
	AgentVersion    string  `json:"agent_version"`
	ProtocolVersion int     `json:"protocol_version"`
	Revision        int64   `json:"revision"` // Agent 当前已应用的配置版本，0 表示无
	SysInfo         SysInfo `json:"sysinfo"`
	// Capabilities 是 Agent 支持的可选能力（Cap* 常量）。旧 Agent 不发送。
	Capabilities []string `json:"capabilities,omitempty"`
	// ActiveUpgradeID / ActiveUpgradeTaskUID 声明 Agent 当前正在后台执行（下载/自检/切换中）的升级任务（R6-03），
	// 使主控在短暂断线重连时能区分「仍在执行」与「确已中止」，避免误判失败提前释放互斥槽。
	ActiveUpgradeID      int64  `json:"active_upgrade_id,omitempty"`
	ActiveUpgradeTaskUID string `json:"active_upgrade_task_uid,omitempty"`
}

type SysInfo struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`     // 例如 "Debian GNU/Linux 12"
	Kernel    string `json:"kernel"` // uname -r
	Arch      string `json:"arch"`   // runtime.GOARCH
	CPUModel  string `json:"cpu_model"`
	CPUCores  int    `json:"cpu_cores"`
	MemTotal  uint64 `json:"mem_total"`  // byte
	DiskTotal uint64 `json:"disk_total"` // byte
	BootTime  int64  `json:"boot_time"`  // unix 秒
}

type Welcome struct {
	NodeID               int64  `json:"node_id"`
	NodeName             string `json:"node_name"`
	ServerTime           int64  `json:"server_time"` // unix 秒
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
	TrafficIntervalSec   int    `json:"traffic_interval_sec"`
	// Capabilities 是主控声明支持的可选能力。
	Capabilities []string `json:"capabilities,omitempty"`
}

// ---------- 配置 ----------

// 协议标识，与数据库 inbounds.protocol 一致。
const (
	ProtoSocks5      = "socks5"
	ProtoSS2022      = "ss2022"
	ProtoShadowsocks = "shadowsocks" // 旧版 AEAD（Xray 承载）
	ProtoVLESS       = "vless"       // Xray 承载：TCP/WS/gRPC/XHTTP × none/TLS/REALITY，± Vision / Encryption
	ProtoTrojan      = "trojan"      // Xray 承载
	ProtoVMess       = "vmess"       // Xray 承载
	ProtoHysteria2   = "hysteria2"   // apernet/hysteria 库承载
	ProtoAnyTLS      = "anytls"
	ProtoSnell       = "snell"
)

// ConfigApply 是节点的完整期望状态。Agent 必须自行与当前状态做差异：
// 仅 Users 变化 → Inbound.UpdateUsers 热更新；其他字段变化 → 重建该入站。
type ConfigApply struct {
	Revision int64         `json:"revision"`
	Inbounds []InboundSpec `json:"inbounds"`
	Outbound OutboundSpec  `json:"outbound"`
	Log      LogSpec       `json:"log"`
	// Forwards 是该节点的端口转发规则（F1，来自 Forward-Go 合并）。旧 Agent 忽略该字段。
	Forwards []ForwardSpec `json:"forwards,omitempty"`
	// Probes 是周期延迟探测配置（E6）。nil 表示不探测。旧 Agent 忽略该字段。
	Probes *ProbeSpec `json:"probes,omitempty"`
	// 以下为出站与分流（E2）。
	// Outbounds 是除内置 direct / block 之外的出站；Routing 为 nil 时全部走 direct（即旧行为）。
	Outbounds []OutboundItem `json:"outbounds,omitempty"`
	Routing   *RoutingSpec   `json:"routing,omitempty"`
	// GeoData 只在规则引用了 geoip / geosite 时下发。
	GeoData *GeoDataSpec `json:"geo_data,omitempty"`
}

// ---------- 端口转发（F1） ----------
// 转发规则与代理入站共用节点的端口空间：同一 network（tcp / udp）下端口不得冲突。
// 转发的应用错误复用 ConfigResult.Errors，Tag 为 ForwardSpec.Tag。
// 转发的在线连接复用 ConnInfo：InboundTag = ForwardSpec.Tag，UserID = 0，Destination 为实际目标。

const (
	ForwardNetTCP    = "tcp"
	ForwardNetUDP    = "udp"
	ForwardNetTCPUDP = "tcp+udp"

	BalanceFailover   = "failover"   // 按 Targets 顺序取第一个健康的目标（需要 HealthCheck 且至少 2 个目标）
	BalanceRoundRobin = "roundrobin" // 按权重加权轮询
	BalanceIPHash     = "iphash"     // 按来源 IP 哈希（加权），同一来源固定到同一目标
)

type ForwardSpec struct {
	ID      int64  `json:"id"`
	Tag     string `json:"tag"`    // "fwd-<id>"，节点内唯一，不与入站 tag 冲突
	Listen  string `json:"listen"` // 默认 "::"
	Port    int    `json:"port"`
	Network string `json:"network"` // tcp | udp | tcp+udp

	Targets []ForwardTarget `json:"targets"` // 至少 1 个
	Balance string          `json:"balance"` // 只有 1 个目标时忽略；默认 roundrobin

	// HealthCheck 开启后 Agent 周期性探测目标（TCP 建连；纯 udp 规则只做 DNS 解析检查），
	// 不健康的目标不参与选择；全部不健康时退回使用全部目标。
	HealthCheck bool `json:"health_check"`
	// ConnLog 开启后 Agent 记录每个新连接 / UDP 会话的来源，随 TrafficReport 上报。
	ConnLog bool `json:"conn_log"`
	// UDPIdleSec 是 UDP 会话空闲超时，0 表示默认 60 秒。
	UDPIdleSec int `json:"udp_idle_sec,omitempty"`
	// SendThrough 转发连接目标时绑定的本机出口源 IP；空串表示由系统默认路由决定（FWDIP）。
	SendThrough string `json:"send_through,omitempty"`
}

type ForwardTarget struct {
	Addr   string `json:"addr"`             // host:port，host 可以是域名（每次新连接按 DNS 缓存解析）
	Weight int    `json:"weight,omitempty"` // 0 视为 1
}

// ForwardTraffic 是转发规则的流量增量，和 TrafficItem 一样随 Seq 持久化、去重。
type ForwardTraffic struct {
	ForwardID int64  `json:"forward_id"`
	Up        uint64 `json:"up"`   // 客户端→目标 byte
	Down      uint64 `json:"down"` // 目标→客户端 byte
}

// ConnEvent 是一条新连接记录（只对 ConnLog=true 的规则）。
type ConnEvent struct {
	Time      int64  `json:"time"` // unix 秒
	ForwardID int64  `json:"forward_id"`
	Network   string `json:"network"` // tcp | udp
	Source    string `json:"source"`  // ip:port
	Target    string `json:"target"`  // 实际选中的目标 host:port
}

// ForwardHealth 是转发规则各目标的当前健康状态（只对 HealthCheck=true 的规则）。
type ForwardHealth struct {
	ForwardID int64          `json:"forward_id"`
	Targets   []TargetHealth `json:"targets"`
}

type TargetHealth struct {
	Addr      string `json:"addr"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"` // 固定取值：timeout | refused | dns | unreachable | connect
	LatencyMs int    `json:"latency_ms,omitempty"`
	CheckedAt int64  `json:"checked_at"` // unix 秒
}

type InboundSpec struct {
	Tag      string          `json:"tag"` // 节点内唯一
	Protocol string          `json:"protocol"`
	Listen   string          `json:"listen"` // 默认 "::"
	Port     int             `json:"port"`   // snell、ss2022(chacha20) 忽略，端口在 UserCred.Port
	Settings json.RawMessage `json:"settings"`
	Users    []UserCred      `json:"users"`
	// AccessLog 为 true 时该入站记录连接级访问日志（默认关闭）。
	AccessLog bool `json:"access_log"`
}

// UserCred 是下发给 Agent 的用户凭据，按协议使用不同字段。
type UserCred struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username,omitempty"` // socks5
	// Password：socks5、anytls 用各自的密码；trojan、hysteria2 用 users.uuid 的字符串；
	// shadowsocks（旧版）用 users.ss_key 的字符串。
	Password      string `json:"password,omitempty"`
	UUID          string `json:"uuid,omitempty"`           // vless、vmess
	Key           string `json:"key,omitempty"`            // ss2022 用户密钥（base64）；chacha20 时为该用户独立端口的完整 32 字节密钥
	PSK           string `json:"psk,omitempty"`            // snell
	Port          int    `json:"port,omitempty"`           // snell、ss2022(chacha20)：该用户独占端口
	ShadowTLSPass string `json:"shadowtls_pass,omitempty"` // shadowtls v3 每用户密码（V9E）

	// 以下为套餐限速（PK）。由主控按「该用户在该入站上计费的套餐」计算；0 表示不限。
	// 限速按「用户 × 入站」生效（同一用户在同一节点多个入站各自独立计算）；
	// MaxConns 是该用户在该入站上的并发连接（TCP 连接 + UDP 会话）上限，超出的新连接直接拒绝。
	RateUpBps   uint64 `json:"rate_up_bps,omitempty"`   // 客户端→服务端 byte/s
	RateDownBps uint64 `json:"rate_down_bps,omitempty"` // 服务端→客户端 byte/s
	MaxConns    int    `json:"max_conns,omitempty"`
}

// 各协议的 Settings。

type Socks5Settings struct {
	UDP bool `json:"udp"`
}

// ShadowTLSSettings 是 SS2022 / Shadowsocks / Snell 入站的可选 ShadowTLS v3 外层封装配置（V9E）。
type ShadowTLSSettings struct {
	Enabled    bool   `json:"enabled"`
	Version    int    `json:"version,omitempty"`     // 固定 3（0 视为 3）
	Handshake  string `json:"handshake,omitempty"`   // 握手服务器 host:port，默认 www.microsoft.com:443
	StrictMode bool   `json:"strict_mode,omitempty"` // 严格模式（TLS 1.3 校验）
}

type SS2022Settings struct {
	Method    string `json:"method"`     // 2022-blake3-aes-128-gcm | 2022-blake3-aes-256-gcm | 2022-blake3-chacha20-poly1305
	ServerKey string `json:"server_key"` // base64；chacha20 不使用（规范不支持多用户 EIH，每个用户独立端口）
	UDP       bool   `json:"udp"`
	// chacha20 专用：每个用户在该范围内分配一个独占端口（与 Snell 共用分配机制）。aes 方法必须为 0。
	PortRangeStart int                `json:"port_range_start,omitempty"`
	PortRangeEnd   int                `json:"port_range_end,omitempty"`
	ShadowTLS      *ShadowTLSSettings `json:"shadowtls,omitempty"`
}

// ShadowsocksSettings 是旧版 AEAD Shadowsocks（多用户，Xray 承载）。
type ShadowsocksSettings struct {
	Method    string             `json:"method"` // aes-128-gcm | aes-256-gcm | chacha20-ietf-poly1305
	UDP       bool               `json:"udp"`
	ShadowTLS *ShadowTLSSettings `json:"shadowtls,omitempty"`
}

// ---------- 传输层与安全层（VLESS / Trojan / VMess 共用；安全层也用于 AnyTLS） ----------

type TransportSettings struct {
	Type string `json:"type"` // tcp | ws | grpc | xhttp

	// ws、xhttp
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`

	// grpc
	ServiceName string `json:"service_name,omitempty"`

	// xhttp
	Mode string `json:"mode,omitempty"` // auto | packet-up | stream-up | stream-one
	// Extra 透传 Xray XHTTP 的高级参数（xPaddingBytes 等，JSON 对象），主控只校验它是对象。
	Extra json.RawMessage `json:"extra,omitempty"`
}

type SecuritySettings struct {
	Type string `json:"type"` // none | tls | reality

	// tls
	CertPEM string   `json:"cert_pem,omitempty"`
	KeyPEM  string   `json:"key_pem,omitempty"` // 主控任何响应都不返回
	ALPN    []string `json:"alpn,omitempty"`

	// reality
	Reality *RealitySettings `json:"reality,omitempty"`
}

type RealitySettings struct {
	Dest           string   `json:"dest"`                       // 回落目标 host:port（「偷自己」模式下由 Agent 忽略）
	ServerNames    []string `json:"server_names"`               // 允许的 SNI
	PrivateKey     string   `json:"private_key"`                // x25519，base64 raw url；列表接口不返回
	ShortIDs       []string `json:"short_ids"`                  // hex，0–16 位偶数长度
	SelfCertPEM    string   `json:"self_cert_pem,omitempty"`    // 「偷自己」模式：诱饵站点证书链 PEM（非空即启用）
	SelfKeyPEM     string   `json:"self_key_pem,omitempty"`     // 「偷自己」模式：诱饵站点私钥 PEM（主控任何响应都不返回）
	DecoyMode      string   `json:"decoy_mode,omitempty"`       // 「偷自己」诱饵内容模式："" / "default" | "static" | "proxy"
	DecoyStaticDir string   `json:"decoy_static_dir,omitempty"` // static 模式：节点上的绝对静态目录路径
	DecoyUpstream  string   `json:"decoy_upstream,omitempty"`   // proxy 模式：上游 http(s):// URL
}

// VLESSSettings 覆盖全部 VLESS 组合。合法组合由主控校验（见 docs/design/protocol-contract.md）。
type VLESSSettings struct {
	Flow       string            `json:"flow"`       // "" | xtls-rprx-vision（仅 tcp + tls/reality）
	Decryption string            `json:"decryption"` // "none"，或 VLESS Encryption 的服务端参数串（仅 security=none）
	UDP        bool              `json:"udp"`
	Transport  TransportSettings `json:"transport"`
	Security   SecuritySettings  `json:"security"`
	// Fallbacks 是回落规则（#12 XHTTP 上下行分离用），只允许 tcp + tls|reality 且 decryption=none。
	Fallbacks []FallbackRule `json:"fallbacks,omitempty"`
}

// FallbackRule 是 VLESS 入站的一条回落规则：完成 TLS / REALITY 握手后不是合法 VLESS 请求的流量，
// 按 Name / ALPN / Path 匹配后转发到 Dest。Xver 为 PROXY protocol 版本（0 关闭，1/2 对应 v1/v2）。
type FallbackRule struct {
	Name string `json:"name,omitempty"` // SNI，空表示任意
	ALPN string `json:"alpn,omitempty"` // "" | h2 | http/1.1
	Path string `json:"path,omitempty"` // 路径前缀，空或以 / 开头
	Dest string `json:"dest"`           // 只允许回环地址：127.0.0.1:<port> 或 [::1]:<port>
	Xver int    `json:"xver,omitempty"` // PROXY protocol 版本：0 关闭，1/2 为 v1/v2
}

type TrojanSettings struct {
	UDP       bool              `json:"udp"`
	Transport TransportSettings `json:"transport"`
	Security  SecuritySettings  `json:"security"` // tls | reality
}

type VMessSettings struct {
	UDP       bool              `json:"udp"`
	Transport TransportSettings `json:"transport"` // tcp | ws
	Security  SecuritySettings  `json:"security"`  // none | tls
}

type Hysteria2Settings struct {
	CertPEM               string `json:"cert_pem"`
	KeyPEM                string `json:"key_pem"`                           // 主控任何响应都不返回
	ObfsPassword          string `json:"obfs_password,omitempty"`           // Salamander；空为关闭，非空至少 4 字节
	UpMbps                int    `json:"up_mbps,omitempty"`                 // 服务端发送上限，0 不限
	DownMbps              int    `json:"down_mbps,omitempty"`               // 服务端接收上限，0 不限
	IgnoreClientBandwidth bool   `json:"ignore_client_bandwidth,omitempty"` // true 时禁用 Brutal，改用 BBR
	UDP                   bool   `json:"udp"`
	// 端口跳跃：Agent 在 table inet zproxy 内把该 UDP 范围重定向到 Port；0 为不启用。
	PortHopStart int `json:"port_hop_start,omitempty"`
	PortHopEnd   int `json:"port_hop_end,omitempty"`
}

type AnyTLSSettings struct {
	// Security 为空等同 "tls"（兼容旧数据）；"reality" 时使用 Reality 字段，CertPEM/KeyPEM 不用。
	Security      string           `json:"security,omitempty"`
	CertPEM       string           `json:"cert_pem,omitempty"`
	KeyPEM        string           `json:"key_pem,omitempty"`
	Reality       *RealitySettings `json:"reality,omitempty"`
	PaddingScheme []string         `json:"padding_scheme,omitempty"` // 空表示使用协议默认方案
}

type SnellSettings struct {
	Version int    `json:"version"` // 4 | 5 | 6
	Obfs    string `json:"obfs"`    // "off" | "http" | "tls"
	IPv6    bool   `json:"ipv6"`
	// Mode 仅 v6：default | unshaped | unsafe-raw（空等同 default）。v6 服务端不兼容 v4/v5 客户端。
	Mode string `json:"mode,omitempty"`
	// 每个用户在该范围内分配一个独占端口。
	PortRangeStart int                `json:"port_range_start"`
	PortRangeEnd   int                `json:"port_range_end"`
	ShadowTLS      *ShadowTLSSettings `json:"shadowtls,omitempty"`
}

// OutboundSpec 是内置 direct 出站的参数（E2 之后仍然有效，作用于 tag 为 direct 的出站）。
type OutboundSpec struct {
	DisableIPv6    bool     `json:"disable_ipv6"`
	BlockPrivateIP bool     `json:"block_private_ip"` // 禁止访问内网/回环地址
	DNS            []string `json:"dns,omitempty"`    // 空表示系统 DNS
}

type LogSpec struct {
	Level             string `json:"level"`                // debug|info|warn|error
	AccessLogKeepDays int    `json:"access_log_keep_days"` // 0 表示默认 7 天
}

type ConfigResult struct {
	Revision int64          `json:"revision"`
	OK       bool           `json:"ok"`
	Errors   []InboundError `json:"errors,omitempty"`
}

type InboundError struct {
	Tag   string `json:"tag"`
	Error string `json:"error"`
}

// ---------- 心跳 / 流量 ----------

type Heartbeat struct {
	Time       int64   `json:"time"`
	Revision   int64   `json:"revision"`
	CPUPct     float64 `json:"cpu_pct"`
	Load1      float64 `json:"load1"`
	Load5      float64 `json:"load5"`
	Load15     float64 `json:"load15"`
	MemUsed    uint64  `json:"mem_used"`
	MemTotal   uint64  `json:"mem_total"`
	DiskUsed   uint64  `json:"disk_used"`
	DiskTotal  uint64  `json:"disk_total"`
	NetRxBps   uint64  `json:"net_rx_bps"`   // byte/s
	NetTxBps   uint64  `json:"net_tx_bps"`   // byte/s
	NetRxTotal uint64  `json:"net_rx_total"` // 网卡累计（开机以来）
	NetTxTotal uint64  `json:"net_tx_total"`
	Uptime     int64   `json:"uptime"` // 秒
	ProxyConns int     `json:"proxy_conns"`
	// ForwardHealth 是转发目标健康状态快照（F1）。
	ForwardHealth []ForwardHealth `json:"forward_health,omitempty"`
	// Outbounds 是出站可用性快照（E2）。
	Outbounds []OutboundStatus `json:"outbounds,omitempty"`
	// PublicIPv4 / PublicIPv6 为 Agent 定期探测到的公网出口 IP（NS1）。
	PublicIPv4 string `json:"public_ipv4,omitempty"`
	PublicIPv6 string `json:"public_ipv6,omitempty"`
	// AccessLogBytes / AccessLogDays 为本地访问日志目录占用字节数与天数（每 10 分钟重算一次，ALS1）。
	AccessLogBytes uint64 `json:"access_log_bytes,omitempty"`
	AccessLogDays  int    `json:"access_log_days,omitempty"`
	// EGRESSIP
	// LocalAddrs 为 Agent 采集的本机可用出口 IPv4/IPv6 地址列表（排除回环、链路本地、组播、容器虚拟网卡与 IPv6 临时隐私地址）。
	LocalAddrs []LocalAddr `json:"local_addrs,omitempty"`
	// LocalAddrsReported 表示本条心跳已执行本机地址采集（用于区分「支持上报且结果为空」与「旧端不支持/采集失败」，B14）。
	LocalAddrsReported bool `json:"local_addrs_reported,omitempty"`
	// SnellSniffStatus 上报节点 Snell 透明协议识别的理论能力、当前运行态与最近错误（N11）。// SNELLSNIFF
	SnellSniffStatus *SnellSniffStatus `json:"snell_sniff_status,omitempty"` // SNELLSNIFF
}

// SnellSniffStatus 描述节点 Snell 透明协议识别的支持能力与当前实际运行状态。// SNELLSNIFF
type SnellSniffStatus struct {
	SupportedTCP bool   `json:"supported_tcp"`
	SupportedUDP bool   `json:"supported_udp"`
	ActiveTCP    bool   `json:"active_tcp"`
	ActiveUDP    bool   `json:"active_udp"`
	ActiveUDPV4  bool   `json:"active_udp_v4,omitempty"`
	ActiveUDPV6  bool   `json:"active_udp_v6,omitempty"`
	LastError    string `json:"last_error,omitempty"`
}

// EGRESSIP
// LocalAddr 描述 Agent 本机网卡上的一个可用出口地址。
type LocalAddr struct {
	IP     string `json:"ip"`     // 规范化后的 IPv4 或 IPv6 地址
	Iface  string `json:"iface"`  // 所属网卡名称，如 eth0、ens3
	Family string `json:"family"` // "ipv4" | "ipv6"
	Scope  string `json:"scope"`  // "public" | "private"
}

// TrafficReport 是自上次已确认以来的增量。Agent 在收到相同 Seq 的 TrafficAck
// 之前必须把它持久化到磁盘，断线重连后原样重发；主控按 (node, seq) 去重。
type TrafficReport struct {
	Seq    uint64        `json:"seq"`
	Time   int64         `json:"time"` // 采样结束时间 unix 秒
	Items  []TrafficItem `json:"items"`
	Online []OnlineUser  `json:"online"`
	// 以下为端口转发（F1）。ConnEvents 在 Agent 侧有上限（每份报告最多 1000 条，
	// 超出的丢弃并计入 ConnEventsDropped），与流量一起持久化、按 Seq 重发。
	Forwards          []ForwardTraffic `json:"forwards,omitempty"`
	ConnEvents        []ConnEvent      `json:"conn_events,omitempty"`
	ConnEventsDropped uint64           `json:"conn_events_dropped,omitempty"`
	// 以下为出站与分流（E2）。
	Outbounds []OutboundTraffic `json:"outbounds,omitempty"`
	RuleHits  []RuleHit         `json:"rule_hits,omitempty"`
	// NetSnapshots 是离线/周期内采集的网卡累计计数器分时快照（M16）。
	NetSnapshots []NetCounterSnapshot `json:"net_snapshots,omitempty"`
	// OnlineSnapshot 标识本报文是否携带显式在线用户快照（N13）：
	// 可靠计费帧不置此位，仅独立在线快照帧置 true。
	OnlineSnapshot bool `json:"online_snapshot,omitempty"`
}

// NetCounterSnapshot 是 Agent 定期采集的网卡累计字节快照，用于断线跨日/跨周期时按日分摊（M16）。
type NetCounterSnapshot struct {
	Time    int64  `json:"time"`     // 采样时刻 unix 秒
	RxTotal uint64 `json:"rx_total"` // 开机以来累计接收字节
	TxTotal uint64 `json:"tx_total"` // 开机以来累计发送字节
}

type TrafficItem struct {
	UserID     int64  `json:"user_id"`
	InboundTag string `json:"inbound_tag"`
	Up         uint64 `json:"up"`   // 客户端→服务端 byte
	Down       uint64 `json:"down"` // 服务端→客户端 byte
	// 本报告区间内按 1 秒采样得到的最大速率（TD 流量明细「网速峰值」），byte/s。
	PeakUpBps   uint64 `json:"peak_up_bps,omitempty"`
	PeakDownBps uint64 `json:"peak_down_bps,omitempty"`
}

type OnlineUser struct {
	UserID int64    `json:"user_id"`
	Conns  int      `json:"conns"`
	IPs    []string `json:"ips"`
}

type TrafficAck struct {
	Seq uint64 `json:"seq"`
}

// TrafficNack 表示主控拒收该 Seq 的流量报告（例如单批超过条数或字节上限），
// Agent 收到后必须按上限重新拆分并分配新 Seq 重发，不得丢弃数据（H05）。
type TrafficNack struct {
	Seq          uint64 `json:"seq"`
	Reason       string `json:"reason"` // "batch_too_large"
	MaxItems     int    `json:"max_items,omitempty"`
	MaxForwards  int    `json:"max_forwards,omitempty"`
	MaxOutbounds int    `json:"max_outbounds,omitempty"`
	MaxRuleHits  int    `json:"max_rule_hits,omitempty"`
	MaxBytes     int    `json:"max_bytes,omitempty"`
}

// ---------- 日志 / 连接 / 升级 ----------

type LogsTail struct {
	Source string `json:"source"` // "agent" | "access"
	Lines  int    `json:"lines"`  // 先回放最近 N 行
	Follow bool   `json:"follow"` // false 表示停止推送
}

type LogsChunk struct {
	Source      string   `json:"source"`
	Lines       []string `json:"lines"`
	History     bool     `json:"history,omitempty"`      // 属于初始历史回放分块（FIX-LOGHIST）
	HistoryDone bool     `json:"history_done,omitempty"` // 初始历史回放完成边界（最后一块，或空历史标记）
}

type ConnList struct {
	UserID int64 `json:"user_id,omitempty"` // 0 表示全部
}

type ConnInfo struct {
	ID            string `json:"id"`
	UserID        int64  `json:"user_id"`
	InboundTag    string `json:"inbound_tag"`
	Network       string `json:"network"` // tcp|udp
	Source        string `json:"source"`
	Destination   string `json:"destination"`
	Start         int64  `json:"start"`
	Up            uint64 `json:"up"`
	Down          uint64 `json:"down"`
	UpstreamLocal string `json:"upstream_local,omitempty"`
}

type ConnTarget struct {
	InboundTag  string `json:"inbound_tag"`
	UserID      int64  `json:"user_id"`
	Network     string `json:"network"`
	Destination string `json:"destination"`
	Domain      string `json:"domain,omitempty"`
	Start       int64  `json:"start,omitempty"`
	Up          uint64 `json:"up,omitempty"`
	Down        uint64 `json:"down,omitempty"`
}

type ConnListResp struct {
	Conns            []ConnInfo   `json:"conns"`
	Targets          []ConnTarget `json:"targets,omitempty"`
	TargetsTruncated bool         `json:"targets_truncated,omitempty"`
}

type ConnKill struct {
	IDs    []string `json:"ids,omitempty"`
	UserID int64    `json:"user_id,omitempty"` // 断开该用户全部连接
}

// 升级阶段常量（M19：区分已连接、已就绪、已安装、已确认及终态）。
const (
	UpgradePhaseConnected  = "connected"
	UpgradePhaseReady      = "ready"
	UpgradePhaseInstalled  = "installed"
	UpgradePhaseConfirmed  = "confirmed"
	UpgradePhaseFailed     = "failed"
	UpgradePhaseRolledBack = "rolled_back"
)

type Upgrade struct {
	UpgradeID      int64  `json:"upgrade_id,omitempty"`      // 主控升级任务 ID
	TaskUID        string `json:"task_uid,omitempty"`        // 不可重用的全局唯一升级任务标识
	DBInstanceID   string `json:"db_instance_id,omitempty"`  // 签发任务的主控数据库实例标识
	ExpectedSHA256 string `json:"expected_sha256,omitempty"` // 预期目标二进制 SHA-256
	Version        string `json:"version"`
	URL            string `json:"url"`
	SHA256         string `json:"sha256"`
}

type UpgradeResult struct {
	UpgradeID    int64  `json:"upgrade_id,omitempty"`     // 对应升级任务 ID
	TaskUID      string `json:"task_uid,omitempty"`       // 对应不可重用升级任务标识
	DBInstanceID string `json:"db_instance_id,omitempty"` // 对应签发任务的主控数据库实例标识
	OK           bool   `json:"ok"`
	Version      string `json:"version"`
	Phase        string `json:"phase,omitempty"` // connected | ready | installed | confirmed | failed | rolled_back
	Error        string `json:"error,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"` // 确认进程的运行二进制摘要
	Generation   string `json:"generation,omitempty"`    // 确认进程的新进程代次
}

// UpgradeResultAck 是主控对 Agent 升级终态上报的幂等确认（N26 / H11 / R5-08）；Agent 收到后才从持久 outbox 清除。
type UpgradeResultAck struct {
	UpgradeID    int64  `json:"upgrade_id"`
	TaskUID      string `json:"task_uid,omitempty"`       // H11: 对应不可重用升级任务标识
	DBInstanceID string `json:"db_instance_id,omitempty"` // R5-08: 对应签发任务的主控数据库实例标识
	Phase        string `json:"phase,omitempty"`
	Generation   string `json:"generation,omitempty"` // R5-08: 对应进程代次标识
}

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ---------- 探测（E5 / E6） ----------

const (
	ProbeKindRealityDest = "reality_dest"
	ProbeKindRelayListen = "relay_listen"
	ProbeKindRelayDial   = "relay_dial"
	ProbeKindPortCheck   = "port_check"
	ProbeKindTCPDial     = "tcp_dial"
)

const (
	RelayProbeStatusVerified    = "verified"
	RelayProbeStatusReachable   = "reachable"
	RelayProbeStatusUnreachable = "unreachable"
	RelayProbeStatusMismatch    = "mismatch"
)

// PortRange 描述一个闭区间端口段 [Start, End]。
type PortRange struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// PortCheckReq 是 probe.run kind=port_check 的请求载荷（INBSORT-D）。
type PortCheckReq struct {
	Network      string      `json:"network"`                 // tcp | udp | tcp+udp
	Listen       string      `json:"listen,omitempty"`        // 监听地址；空或 "::" 表示通配
	Ports        []int       `json:"ports,omitempty"`         // 待检查的离散端口
	Ranges       []PortRange `json:"ranges,omitempty"`        // 待检查的连续端口区间（与 Ports 合计 <= 1000）
	ExcludePorts []int       `json:"exclude_ports,omitempty"` // 本 Agent/Snell 编辑未变化的自身端口
}

// PortConflict 描述单个试绑定失败的端口及占用进程归因。
type PortConflict struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"`             // tcp | udp
	Reason  string `json:"reason"`            // in_use | permission | addr_not_available
	Process string `json:"process,omitempty"` // 占用进程名（来自 /proc，尽力提供）
	Kind    string `json:"kind,omitempty"`    // zproxy | ssh | master | docker | other
	Error   string `json:"error,omitempty"`   // 原始错误摘要
}

// PortCheckResp 是 probe.run kind=port_check 的响应载荷。
type PortCheckResp struct {
	Conflicts []PortConflict `json:"conflicts"`
	Checked   int            `json:"checked"`
}

// TCPDialReq 是 probe.run kind=tcp_dial 的请求载荷（TOPOLOGY）。
type TCPDialReq struct {
	Targets     []string `json:"targets"`                // host:port，最多 8 个
	Count       int      `json:"count,omitempty"`        // 1～5，默认 3
	TimeoutMs   int      `json:"timeout_ms,omitempty"`   // 单次超时（毫秒），默认 3000，上限 5000
	SendThrough string   `json:"send_through,omitempty"` // 可选源 IP（与转发规则出口 IP 行为一致）
}

// TCPDialTargetResult 是单个目标的 TCP 建连统计结果。
type TCPDialTargetResult struct {
	Addr      string   `json:"addr"`
	Success   int      `json:"success"`
	Failed    int      `json:"failed"`
	MinMs     *float64 `json:"min_ms,omitempty"`
	AvgMs     *float64 `json:"avg_ms,omitempty"`
	MaxMs     *float64 `json:"max_ms,omitempty"`
	Error     string   `json:"error,omitempty"` // 固定取值：timeout | refused | dns | unreachable | connect
	CheckedAt int64    `json:"checked_at"`    // unix 秒
}

// TCPDialResp 是 probe.run kind=tcp_dial 的响应载荷。
type TCPDialResp struct {
	Results []TCPDialTargetResult `json:"results"`
}

// ProbeRun 是一次性探测请求。Agent 并发执行（每个请求最多 8 个并发），总时长不超过 TimeoutSec。
type ProbeRun struct {
	Kind        string          `json:"kind"`                   // reality_dest | relay_listen | relay_dial | port_check | tcp_dial
	Targets     []string        `json:"targets,omitempty"`      // 域名，或 host:port（端口默认 443）；最多 32 个
	TimeoutSec  int             `json:"timeout_sec,omitempty"`  // 0 表示 20 秒；单个目标握手超时 5 秒
	RelayListen *RelayListenReq `json:"relay_listen,omitempty"` // kind=relay_listen 时有效
	RelayDial   *RelayDialReq   `json:"relay_dial,omitempty"`   // kind=relay_dial 时有效
	PortCheck   *PortCheckReq   `json:"port_check,omitempty"`   // kind=port_check 时有效
	TCPDial     *TCPDialReq     `json:"tcp_dial,omitempty"`     // kind=tcp_dial 时有效
}

type ProbeRunResp struct {
	Kind        string           `json:"kind"`
	Reality     []RealityCheck   `json:"reality,omitempty"`
	RelayListen *RelayListenResp `json:"relay_listen,omitempty"`
	RelayDial   *RelayDialResp   `json:"relay_dial,omitempty"`
	PortCheck   *PortCheckResp   `json:"port_check,omitempty"`
	TCPDial     *TCPDialResp     `json:"tcp_dial,omitempty"`
}

// RelayListenReq 指示落地节点在随机端口启动临时 TCP 挑战应答监听（RELAYADDR）。
type RelayListenReq struct {
	Nonce  string `json:"nonce"`   // hex 编码随机密钥（严禁写入日志）
	TTLSec int    `json:"ttl_sec"` // 存活秒数（上限 25）
}

type RelayListenResp struct {
	Port  int    `json:"port,omitempty"`
	Error string `json:"error,omitempty"` // busy | listen_failed | invalid_request
}

// RelayDialReq 指示转发节点直接经本机网络探测落地节点候选地址（RELAYADDR）。
type RelayDialReq struct {
	Candidates    []string `json:"candidates"`               // 候选地址列表（<=16）
	Port          int      `json:"port"`                     // 落地节点临时监听端口
	Nonce         string   `json:"nonce"`                    // hex 编码随机密钥（严禁写入日志）
	FallbackPorts []int    `json:"fallback_ports,omitempty"` // 落地节点已启用 TCP 入站端口（<=2）
	TimeoutMs     int      `json:"timeout_ms,omitempty"`     // 单次超时毫秒（默认 3000，上限 3000）
}

type RelayDialResult struct {
	Address   string `json:"address"`
	Status    string `json:"status"`               // verified | reachable | unreachable | mismatch
	LatencyMs int    `json:"latency_ms,omitempty"` // verified 取 3 次建连最小延迟；reachable 取回退端口建连延迟
	Error     string `json:"error,omitempty"`      // timeout | refused | unreachable | mismatch
}

type RelayDialResp struct {
	Results []RelayDialResult `json:"results,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// RealityCheck 是对一个候选 REALITY dest 的检测结果。Suitable 由 Agent 按以下规则给出：
// TLS13 && H2 && X25519 && CertMatch && Error == ""。
type RealityCheck struct {
	Target    string   `json:"target"` // host:port
	Suitable  bool     `json:"suitable"`
	TLS13     bool     `json:"tls13"`                // 协商到 TLS 1.3
	H2        bool     `json:"h2"`                   // ALPN 协商到 h2
	X25519    bool     `json:"x25519"`               // 密钥交换使用 X25519（只提供 X25519 时握手成功）
	CertMatch bool     `json:"cert_match"`           // 证书链有效且覆盖该 SNI
	CertNames []string `json:"cert_names,omitempty"` // 叶子证书的 DNS 名称（最多 10 个）
	Issuer    string   `json:"issuer,omitempty"`
	Redirect  string   `json:"redirect,omitempty"` // GET / 若返回 3xx，跳转到的地址（跳到其他域名的不适合做 dest，只提示）
	LatencyMs int      `json:"latency_ms"`         // TCP 建连 + TLS 握手
	IP        string   `json:"ip,omitempty"`       // 实际连接的 IP
	Error     string   `json:"error,omitempty"`    // timeout | refused | dns | unreachable | tls | connect
}

// ProbeSpec 是周期延迟探测配置：每 IntervalSec 秒对每个目标做 Count 次 TCP 建连（均匀分布在间隔内），
// 汇总成一条 ProbeResult 上报。
type ProbeSpec struct {
	IntervalSec int           `json:"interval_sec"` // 30–3600，默认 60
	Count       int           `json:"count"`        // 1–10，默认 5
	Targets     []ProbeTarget `json:"targets"`      // 最多 64 个
}

type ProbeTarget struct {
	ID   int64  `json:"id"`
	Addr string `json:"addr"` // host:port
}

type ProbeReport struct {
	Time    int64         `json:"time"` // 本间隔结束时间 unix 秒
	Results []ProbeResult `json:"results"`
}

type ProbeResult struct {
	TargetID int64   `json:"target_id"`
	Sent     int     `json:"sent"`
	Lost     int     `json:"lost"`
	MinMs    float64 `json:"min_ms,omitempty"`
	AvgMs    float64 `json:"avg_ms,omitempty"`
	MaxMs    float64 `json:"max_ms,omitempty"`
	JitterMs float64 `json:"jitter_ms,omitempty"` // 相邻样本差的平均绝对值
	Error    string  `json:"error,omitempty"`     // 全部失败时最后一次的错误分类
}

// ---------- 出站与分流（E2，见 docs/design/e2-outbound-spike.md 与 docs/tasks/E2-outbound-routing.md） ----------

// 内置出站 tag，始终存在，不出现在 ConfigApply.Outbounds 里。
const (
	OutboundTagDirect = "direct"
	OutboundTagBlock  = "block"
)

// 出站类型。
const (
	OutboundTypeDirect    = "direct"    // 额外的直连出站（指定出口 IP、只走 IPv4 / IPv6）
	OutboundTypeSocks5    = "socks5"    // 上游 Socks5 代理
	OutboundTypeHTTP      = "http"      // 上游 HTTP CONNECT 代理
	OutboundTypeNode      = "node"      // 链到另一个 ZProxy 入站，主控已展开成客户端参数
	OutboundTypeWireGuard = "wireguard" // WARP 或自建 WireGuard（用户态 netstack，不需要 root 权限和内核模块）
)

// 域名解析策略（出站拨号时）。
const (
	DomainStrategyAsIs     = ""          // 交给出站自己处理（代理类出站把域名原样交给上游）
	DomainStrategyIPv4Only = "ipv4_only" // 只用 IPv4
	DomainStrategyIPv6Only = "ipv6_only" // 只用 IPv6
	DomainStrategyPreferV4 = "prefer_v4" // 优先 IPv4
	DomainStrategyPreferV6 = "prefer_v6" // 优先 IPv6
)

// OutboundItem 是一个出站。Settings 按 Type 对应下面的 *OutboundSettings。
type OutboundItem struct {
	Tag      string          `json:"tag"` // 节点内唯一，形如 "out-<id>"；不能是 direct / block
	Type     string          `json:"type"`
	Settings json.RawMessage `json:"settings"`
}

type DirectOutboundSettings struct {
	SendThrough    string `json:"send_through,omitempty"` // 本机出口 IP，空表示系统默认
	DomainStrategy string `json:"domain_strategy,omitempty"`
	// EGRESSIP
	SendThroughV4 string `json:"send_through_v4,omitempty"` // 本机 IPv4 出口源地址，空表示系统默认
	SendThroughV6 string `json:"send_through_v6,omitempty"` // 本机 IPv6 出口源地址，空表示系统默认
}

type Socks5OutboundSettings struct {
	Server   string `json:"server"` // host
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// UDP 为 true 时 UDP 也经此出站（UDP ASSOCIATE）；否则 UDP 流量按 block 处理。
	UDP bool `json:"udp,omitempty"`
	// EGRESSIP
	SendThroughV4 string `json:"send_through_v4,omitempty"` // 连接上游 SOCKS5 时绑定的本机 IPv4 源地址
	SendThroughV6 string `json:"send_through_v6,omitempty"` // 连接上游 SOCKS5 时绑定的本机 IPv6 源地址
}

type HTTPOutboundSettings struct {
	Server     string `json:"server"`
	Port       int    `json:"port"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	TLS        bool   `json:"tls,omitempty"`
	ServerName string `json:"server_name,omitempty"` // TLS 时的 SNI，空表示用 Server
	// HTTP 代理不支持 UDP：命中此出站的 UDP 流量按 block 处理。
	// EGRESSIP
	SendThroughV4 string `json:"send_through_v4,omitempty"` // 连接上游 HTTP 代理时绑定的本机 IPv4 源地址
	SendThroughV6 string `json:"send_through_v6,omitempty"` // 连接上游 HTTP 代理时绑定的本机 IPv6 源地址
}

// NodeOutboundSettings 是链到 ZProxy 入站的客户端参数，由主控按目标入站和所选用户的凭据展开。
// 第一版支持的 Protocol：vless（含 Vision）、trojan、vmess、shadowsocks（AEAD 与 2022 aes）。
// vless 的 UDP 一律使用 XUDP（同一会话可发往多个目标）。
type NodeOutboundSettings struct {
	Protocol  string            `json:"protocol"` // ProtoVLESS | ProtoTrojan | ProtoVMess | ProtoShadowsocks | ProtoSS2022
	Server    string            `json:"server"`
	Port      int               `json:"port"`
	UUID      string            `json:"uuid,omitempty"`     // vless / vmess
	Flow      string            `json:"flow,omitempty"`     // vless：xtls-rprx-vision 或空
	Password  string            `json:"password,omitempty"` // trojan / shadowsocks；SS2022 多用户时为 "<服务端 PSK>:<用户 PSK>"
	Method    string            `json:"method,omitempty"`   // shadowsocks
	Transport TransportSettings `json:"transport"`          // 复用入站的传输层定义
	Security  ClientSecurity    `json:"security"`
}

// ClientSecurity 是客户端视角的安全层（与服务端的 SecuritySettings 不同，不含私钥和证书）。
type ClientSecurity struct {
	Type        string   `json:"type"`                  // none | tls | reality
	ServerName  string   `json:"server_name,omitempty"` // SNI
	ALPN        []string `json:"alpn,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"` // uTLS 指纹，默认 chrome
	// PinnedCertSHA256 是目标证书链中某张证书 DER 的 SHA-256（hex），目标用自签证书时由主控填写。
	// Xray 新版已移除 allowInsecure，因此不提供「跳过校验」选项。
	PinnedCertSHA256 string `json:"pinned_cert_sha256,omitempty"`
	// reality
	PublicKey string `json:"public_key,omitempty"` // x25519 公钥，base64 raw url
	ShortID   string `json:"short_id,omitempty"`
}

type WireGuardOutboundSettings struct {
	SecretKey     string   `json:"secret_key"`               // 32 字节，标准 base64；Agent 自行转换为 Xray 需要的格式，非法时拒绝（不得 panic）
	Address       []string `json:"address"`                  // 隧道内地址，CIDR，例如 ["172.16.0.2/32", "2606:4700:110::2/128"]
	PeerPublicKey string   `json:"peer_public_key"`          // 标准 base64
	PreSharedKey  string   `json:"pre_shared_key,omitempty"` // 标准 base64
	Endpoint      string   `json:"endpoint"`                 // host:port
	Reserved      []int    `json:"reserved,omitempty"`       // 0 或 3 个 0–255 的数（WARP client_id）
	MTU           int      `json:"mtu,omitempty"`            // 0 表示 1280
	KeepAliveSec  int      `json:"keepalive_sec,omitempty"`  // 0 表示不发
	// DomainStrategy 决定隧道内如何解析目标域名，默认 prefer_v4。
	DomainStrategy string `json:"domain_strategy,omitempty"`
}

// 路由阶段的域名解析策略。
const (
	RouteDomainAsIs         = ""                // 域名目标只匹配域名条件，IP 目标只匹配 IP 条件
	RouteDomainIPIfNonMatch = "ip_if_non_match" // 域名目标按域名条件一条都没命中时，解析成 IP 再按 IP 条件匹配一遍
)

// RoutingSpec 是一个节点的分流配置。规则按顺序匹配，第一条命中生效；都不命中走 DefaultOutbound。
type RoutingSpec struct {
	DefaultOutbound string        `json:"default_outbound"` // 空表示 direct
	DomainStrategy  string        `json:"domain_strategy,omitempty"`
	Sniffing        SniffingSpec  `json:"sniffing"`
	Rules           []RoutingRule `json:"rules"`
}

// SniffingSpec 控制协议嗅探（TLS SNI、HTTP Host、QUIC SNI、BitTorrent）。
// 只在需要时嗅探：目标是 IP 且存在域名条件，或者存在 Protocols 条件。
type SniffingSpec struct {
	Enabled bool `json:"enabled"`
	// Override 为 true 时用嗅探到的域名替换实际拨号目标；默认 false，只用于路由匹配。
	Override  bool `json:"override,omitempty"`
	TimeoutMs int  `json:"timeout_ms,omitempty"` // 等待首包的超时，0 表示 300ms
}

// 嗅探得到的协议名（RoutingRule.Protocols）。
const (
	SniffTLS        = "tls"
	SniffHTTP       = "http"
	SniffQUIC       = "quic"
	SniffBitTorrent = "bittorrent"
)

// RoutingRule 是一条规则。不同条件组之间是 AND，同一组内是 OR；空的组不参与判断。
// 一条规则至少要有一个非空条件组（主控校验）。
type RoutingRule struct {
	ID          int64  `json:"id"`           // 主控规则 id，用于命中统计
	OutboundTag string `json:"outbound_tag"` // direct | block | OutboundItem.Tag

	InboundTags []string `json:"inbound_tags,omitempty"`
	UserIDs     []int64  `json:"user_ids,omitempty"`
	Network     string   `json:"network,omitempty"` // "" | tcp | udp
	Ports       string   `json:"ports,omitempty"`   // 目标端口，例如 "80,443,1000-2000"
	Protocols   []string `json:"protocols,omitempty"`

	DomainFull    []string `json:"domain_full,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"` // "example.com" 同时匹配自身和子域名
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegexp  []string `json:"domain_regexp,omitempty"` // Go regexp 语法
	GeoSite       []string `json:"geosite,omitempty"`       // 分类名，小写；支持 "cn@ads" 形式的属性过滤

	IPCIDR []string `json:"ip_cidr,omitempty"`
	GeoIP  []string `json:"geoip,omitempty"` // 分类名，小写，例如 cn、private
}

// GeoDataSpec 指明需要的 geo 数据文件。文件按内容寻址，从主控 /dl/geodata/<kind>-<sha256>.dat 下载，
// Agent 本地缓存在 <data_dir>/geodata/，校验 sha256 后原子替换；只解析规则里用到的分类。
type GeoDataSpec struct {
	GeoSite *GeoFile `json:"geosite,omitempty"`
	GeoIP   *GeoFile `json:"geoip,omitempty"`
}

type GeoFile struct {
	SHA256 string `json:"sha256"` // hex
	Size   int64  `json:"size"`
	URL    string `json:"url"` // 相对主控的路径，例如 "/dl/geodata/geoip-<sha256>.dat"
}

// OutboundStatus 是非内置出站的可用性，随 Heartbeat 上报（每个出站每 60 秒最多检查一次，
// 只检查最近被规则引用的出站）。
type OutboundStatus struct {
	Tag       string `json:"tag"`
	OK        bool   `json:"ok"`
	LatencyMs int    `json:"latency_ms,omitempty"`
	Error     string `json:"error,omitempty"` // timeout | refused | dns | handshake | auth | connect
	CheckedAt int64  `json:"checked_at"`
}

// OutboundTraffic 是按出站汇总的流量增量，随 TrafficReport 上报。
// 用户流量仍然按入站统计，这里只是额外的出站维度，不重复计入用户。
type OutboundTraffic struct {
	Tag  string `json:"tag"`
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

// RuleHit 是规则命中次数增量（新连接 / UDP 会话数），随 TrafficReport 上报。
type RuleHit struct {
	RuleID int64  `json:"rule_id"` // 0 表示走了默认出站
	Count  uint64 `json:"count"`
}

// OutboundTest 让 Agent 经指定出站请求一次 URL（默认 https://www.gstatic.com/generate_204），
// 并顺带获取出口 IP（默认 https://cloudflare.com/cdn-cgi/trace）。
type OutboundTest struct {
	Tag        string `json:"tag"`
	URL        string `json:"url,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"` // 0 表示 10
}

type OutboundTestResp struct {
	Tag       string `json:"tag"`
	OK        bool   `json:"ok"`
	Status    int    `json:"status,omitempty"`     // HTTP 状态码
	LatencyMs int    `json:"latency_ms,omitempty"` // 从拨号到收到响应头
	ExitIP    string `json:"exit_ip,omitempty"`
	ExitLoc   string `json:"exit_loc,omitempty"` // trace 里的 loc 字段，例如 JP
	Error     string `json:"error,omitempty"`
}

// ---------- 按用户访问日志查询（NF3） ----------

// AccessLogQuery 由主控发往 Agent，在本地 JSONL 访问日志上流式筛选或按注册域聚合。
type AccessLogQuery struct {
	UserID   int64  `json:"user_id"`
	From     int64  `json:"from,omitempty"`      // unix 秒，含
	To       int64  `json:"to,omitempty"`        // unix 秒，含
	Keyword  string `json:"keyword,omitempty"`   // 域名或 IP 子串（忽略大小写）
	GroupBy  string `json:"group_by,omitempty"`  // "domain" | "day" | "none"（空等价于 "none"）；UserID==0 仅在 "day"/"domain" 时表示全部用户
	Limit    int    `json:"limit,omitempty"`     // 单次上限 1000
	Cursor   string `json:"cursor,omitempty"`    // 分页游标
	TZOffset int    `json:"tz_offset,omitempty"` // 相对 UTC 的秒数（如东八区 28800，0 表示 UTC），用于 group_by=day 分天（ALS1）
}

// AccessLogEntry 是一条明细访问记录（NF3）。
type AccessLogEntry struct {
	Time        int64  `json:"time"` // unix 秒
	Inbound     string `json:"inbound"`
	UserID      int64  `json:"user_id"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	DestIP      string `json:"dest_ip,omitempty"`
	Network     string `json:"network"`
	Up          uint64 `json:"up"`
	Down        uint64 `json:"down"`
	DurationMs  int64  `json:"duration_ms"`
	RuleID      int64  `json:"rule_id,omitempty"`
	Action      string `json:"action,omitempty"`   // block | log
	Protocol    string `json:"protocol,omitempty"` // SNELLSNIFF: 嗅探识别出的应用层协议（如 bittorrent / tls / http / quic）
}

// AccessLogDomainAgg 是按注册域聚合后的统计行（NF3）。
type AccessLogDomainAgg struct {
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
	Up     uint64 `json:"up"`
	Down   uint64 `json:"down"`
	First  int64  `json:"first"` // unix 秒
	Last   int64  `json:"last"`  // unix 秒
}

// AccessLogDayAgg 是按天聚合后的访问统计行（ALS1）。
type AccessLogDayAgg struct {
	Day     string `json:"day"` // "YYYY-MM-DD"
	Count   int64  `json:"count"`
	Up      uint64 `json:"up"`
	Down    uint64 `json:"down"`
	Domains int    `json:"domains"` // 当天去重注册域数
}

// AccessLogQueryResp 是 Agent 返回的访问日志查询结果（NF3 / ALS1）。
type AccessLogQueryResp struct {
	Entries    []AccessLogEntry     `json:"entries,omitempty"`
	Domains    []AccessLogDomainAgg `json:"domains,omitempty"`
	Days       []AccessLogDayAgg    `json:"days,omitempty"`
	Truncated  bool                 `json:"truncated,omitempty"`
	NextCursor string               `json:"next_cursor,omitempty"`
	Error      string               `json:"error,omitempty"`
}

// ---------- 在线 IP / 设备数限制（V9B） ----------

const (
	OnlineIPActionAlert  = "alert"
	OnlineIPActionReject = "reject"
)

// OnlineIPReport 由 Agent 定期（默认 30 秒）上报各用户当前活跃的来源 IP 集合。
type OnlineIPReport struct {
	Time           int64                `json:"time"` // unix 秒
	Users          []OnlineIPUserReport `json:"users"`
	PolicyRevision int64                `json:"policy_revision,omitempty"` // M09：节点已确认应用的最新在线 IP 策略版本
}

type OnlineIPUserReport struct {
	UserID int64    `json:"user_id"`
	IPs    []string `json:"ips"`
}

// OnlineIPPolicy 由主控下发给 Agent，声明需要实施限制或临时封禁的用户来源 IP 策略。
// 主控不可达时 Agent 清空策略（fail-open），不拦截正常连接。
type OnlineIPPolicy struct {
	Revision int64                `json:"revision,omitempty"` // M09：单调递增策略版本，Agent 忽略旧版
	Users    []OnlineIPUserPolicy `json:"users"`
}

type OnlineIPUserPolicy struct {
	UserID       int64    `json:"user_id"`
	MaxOnlineIPs int      `json:"max_online_ips"`        // 0 表示不限数量（可能仍有 BlockedIPs）
	Action       string   `json:"action"`                // alert | reject
	AllowedIPs   []string `json:"allowed_ips,omitempty"` // 达到上限时仅允许集合内的 IP 建新连
	BlockedIPs   []string `json:"blocked_ips,omitempty"` // 手动踢出后临时拒绝的 IP 集合
}

// OnlineIPKick 由主控发往 Agent，立即断开指定用户来自 IP 的现有连接并在 DurationSec 秒内拒绝新连。
type OnlineIPKick struct {
	UserID      int64  `json:"user_id"`
	IP          string `json:"ip"`
	DurationSec int    `json:"duration_sec"` // 默认 600（10 分钟）
}

// ---------- 访问控制规则（V9C） ----------

const (
	AccessRuleMatchDomain        = "domain"
	AccessRuleMatchDomainSuffix  = "domain_suffix"
	AccessRuleMatchDomainKeyword = "domain_keyword"
	AccessRuleMatchDomainRegex   = "domain_regex"
	AccessRuleMatchIPCIDR        = "ip_cidr"
	AccessRuleMatchPort          = "port"
	AccessRuleMatchProtocol      = "protocol"

	AccessRuleActionBlock = "block"
	AccessRuleActionLog   = "log"

	AccessRuleScopeGlobal = "global"
	AccessRuleScopePlan   = "plan"
	AccessRuleScopeUser   = "user"

	// AccessControlModeStrict 严格目的地址控制模式（默认，空值亦视为严格）。
	AccessControlModeStrict = "strict"
	// AccessControlModeRemoteDNSCompat 远端 DNS 兼容模式（代理出站无法本地解析时放行，保留原始域名）。
	AccessControlModeRemoteDNSCompat = "remote_dns_compat"
)

// AccessRulesApply 由主控下发到 Agent，包含已按用户展开作用域的访问控制规则列表（按优先级有序）。
type AccessRulesApply struct {
	Revision          int64            `json:"revision"`
	Rules             []AccessRuleSpec `json:"rules"`
	AccessControlMode string           `json:"access_control_mode,omitempty"`
}

type AccessRuleSpec struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name,omitempty"`
	MatchType string  `json:"match_type"`          // domain | domain_suffix | domain_keyword | ip_cidr | port | protocol
	Pattern   string  `json:"pattern"`             // 匹配模式（端口支持逗号/区间，如 "25,465,587" 或 "6881-6889"）
	Action    string  `json:"action"`              // block | log
	Priority  int     `json:"priority"`            // 越小越优先
	AllUsers  bool    `json:"all_users,omitempty"` // 全局作用域
	UserIDs   []int64 `json:"user_ids,omitempty"`  // 非全局作用域时展开后的用户 ID 集合
}

// AccessRuleHits 由 Agent 批量上报访问控制规则命中事件，供主控触发告警通知。
type AccessRuleHits struct {
	Hits []AccessRuleHit `json:"hits"`
}

type AccessRuleHit struct {
	RuleID      int64  `json:"rule_id"`
	RuleName    string `json:"rule_name,omitempty"`
	UserID      int64  `json:"user_id"`
	Inbound     string `json:"inbound"`
	Destination string `json:"destination"`
	DestIP      string `json:"dest_ip,omitempty"`
	Action      string `json:"action"` // block | log
	Time        int64  `json:"time"`   // unix 秒
}

// ---------- 节点一键自检（DIAG1） ----------

const (
	DiagStatusOK   = "ok"
	DiagStatusWarn = "warn"
	DiagStatusFail = "fail"
	DiagStatusSkip = "skip"
)

// DiagRun 由主控发往 Agent 请求执行节点只读自检。Checks 为空时执行全部检查项。
type DiagRun struct {
	Checks []string `json:"checks,omitempty"`
}

// DiagItem 表示单个自检项的只读检查结果。
type DiagItem struct {
	ID         string `json:"id"`
	Category   string `json:"category"`
	Name       string `json:"name"`
	Status     string `json:"status"` // ok | warn | fail | skip
	Detail     string `json:"detail"`
	Hint       string `json:"hint,omitempty"`
	DurationMs int64  `json:"duration_ms"`
}

// DiagRunResp 是 Agent 返回的节点自检汇总结果。
type DiagRunResp struct {
	Items []DiagItem `json:"items"`
	Error string     `json:"error,omitempty"`
}

// ---------- 来源 IP 屏蔽（IPBLOCK1） ----------

// IPBlockApply 为某节点当前应生效的全量名单，Agent 收到后整体替换。
type IPBlockApply struct {
	Revision  int64          `json:"revision"`
	Entries   []IPBlockEntry `json:"entries"`
	Allow     []string       `json:"allow,omitempty"`      // 永不拦截的 IP/CIDR（白名单 + 节点公网 IP）
	AutoWatch bool           `json:"auto_watch,omitempty"` // 是否统计并上报认证失败
}

type IPBlockEntry struct {
	ID        int64  `json:"id"`
	Prefix    string `json:"prefix"`               // 归一化 CIDR，单 IP 为 /32 或 /128
	ExpiresAt int64  `json:"expires_at,omitempty"` // unix 秒，0 = 永久
}

// IPBlockReport 每 10 秒聚合上报一次，无内容不发；均为增量。
type IPBlockReport struct {
	Time     int64              `json:"time"`
	Hits     []IPBlockHit       `json:"hits,omitempty"`
	Failures []IPBlockAuthFails `json:"failures,omitempty"` // 最多 500 条，按 Count 降序
}

type IPBlockHit struct {
	EntryID  int64 `json:"entry_id"`
	Count    int64 `json:"count"`
	Packets  int64 `json:"packets,omitempty"` // 防火墙丢弃的数据包数；Count 为连接尝试数（近似）
	LastSeen int64 `json:"last_seen"`
}

type IPBlockAuthFails struct {
	IP     string `json:"ip"`
	Count  int    `json:"count"`             // 认证失败次数
	Ports  []int  `json:"ports,omitempty"`   // 失败涉及的本机监听端口（去重，最多 32 个）
	LastOK int64  `json:"last_ok,omitempty"` // 该 IP 最近一次成功认证时间，0 = 没有
}

// ---------- IP 名单屏蔽（IPLIST1） ----------

// IPListApply 为某节点当前应生效的全部名单，Agent 整体替换；正文按 SHA256 走 HTTP 下载。
type IPListApply struct {
	Revision int64        `json:"revision"`
	Lists    []IPListSpec `json:"lists"`
}

type IPListSpec struct {
	ID      int64  `json:"id"`
	SHA256  string `json:"sha256"`            // 正文（未压缩）的 hex
	Count   int    `json:"count"`             // 条数
	Observe bool   `json:"observe,omitempty"` // true = 只统计不拦截
}

type IPListReport struct {
	Time     int64       `json:"time"`
	Revision int64       `json:"revision"`        // 已处理的清单版本
	State    string      `json:"state"`           // ok | userspace_only | error
	Error    string      `json:"error,omitempty"` // 最多 300 字符
	Hits     []IPListHit `json:"hits,omitempty"`  // 增量
}

type IPListHit struct {
	ListID   int64 `json:"list_id"`
	Count    int64 `json:"count"` // 连接尝试
	Packets  int64 `json:"packets,omitempty"`
	LastSeen int64 `json:"last_seen"`
}

// ---------- 节点端口防护（PORTGUARD1） ----------

type PortGuardApply struct {
	Revision   int64           `json:"revision"`
	Enabled    bool            `json:"enabled"`
	Confirmed  bool            `json:"confirmed"`
	ConfirmSec int             `json:"confirm_sec,omitempty"` // 默认 120
	Ports      []PortGuardPort `json:"ports,omitempty"`       // 用户自定义放行
	SSHPorts   []int           `json:"ssh_ports,omitempty"`   // 手动填写，与自动识别取并集
}

type PortGuardPort struct {
	Proto string   `json:"proto"` // tcp | udp
	Port  int      `json:"port"`
	End   int      `json:"end,omitempty"`   // 范围终点
	CIDRs []string `json:"cidrs,omitempty"` // 空 = 任意来源
}

type PortGuardScan struct{}

type PortGuardScanResp struct {
	Available bool                `json:"available"`        // nft 与权限就绪
	Reason    string              `json:"reason,omitempty"` // no_nft | no_permission | no_conntrack | ssh_unknown | ...
	SSHPorts  []int               `json:"ssh_ports"`
	Listeners []PortGuardListener `json:"listeners"`
	Error     string              `json:"error,omitempty"`
}

type PortGuardListener struct {
	Proto        string `json:"proto"`
	Port         int    `json:"port"`
	Process      string `json:"process,omitempty"`      // 空 = 未知或内核（如 WireGuard）
	Kind         string `json:"kind"`                   // zproxy | ssh | master | docker | other
	Uncontrolled bool   `json:"uncontrolled,omitempty"` // Docker 映射，走 forward，管不到
}

type PortGuardReport struct {
	Time           int64              `json:"time"`
	Revision       int64              `json:"revision"`
	State          string             `json:"state"`                     // off | pending | active | reverted | off_local | error
	KernelState    string             `json:"kernel_state,omitempty"`    // M27: 内核 nft 当前状态（off | active）
	PersistedState string             `json:"persisted_state,omitempty"` // M27: 磁盘已持久化状态
	PersistError   string             `json:"persist_error,omitempty"`   // M27: 持久化失败原因（非空表示未完整落盘）
	DeadlineIn     int                `json:"deadline_in,omitempty"`     // pending 剩余秒数，避免两机时钟差
	ActiveRevision int64              `json:"active_revision"`           // 当前真正生效的已确认版本，0=未生效
	Reason         string             `json:"reason,omitempty"`
	SSHPorts       []int              `json:"ssh_ports,omitempty"`
	Allowed        []PortGuardAllowed `json:"allowed,omitempty"`
	Drops          []PortGuardDrop    `json:"drops,omitempty"` // 增量，最多 100 条
}

type PortGuardAllowed struct {
	Proto  string `json:"proto"`
	Port   int    `json:"port"`
	End    int    `json:"end,omitempty"`
	Source string `json:"source"`          // zproxy | ssh | custom
	Label  string `json:"label,omitempty"` // 入站 tag / 转发名
}

type PortGuardDrop struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	IP    string `json:"ip"`
	Count int64  `json:"count"`
	Time  int64  `json:"time"`
}
