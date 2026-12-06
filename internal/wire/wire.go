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
	TypeHello         Type = "hello"          // A→M 连接后第一条消息
	TypeWelcome       Type = "welcome"        // M→A 认证通过
	TypeConfigApply   Type = "config.apply"   // M→A 完整期望状态
	TypeConfigResult  Type = "config.result"  // A→M 应用结果
	TypeHeartbeat     Type = "heartbeat"      // A→M 周期心跳 + 系统指标
	TypeTrafficReport Type = "traffic.report" // A→M 流量增量
	TypeTrafficAck    Type = "traffic.ack"    // M→A 确认已入库
	TypeLogsTail      Type = "logs.tail"      // M→A 开始/停止推送日志
	TypeLogsChunk     Type = "logs.chunk"     // A→M 日志片段
	TypeConnList      Type = "conn.list"      // M→A 请求在线连接
	TypeConnListResp  Type = "conn.list.resp" // A→M 在线连接列表
	TypeConnKill      Type = "conn.kill"      // M→A 断开连接
	TypeUpgrade       Type = "upgrade"        // M→A 升级 Agent
	TypeUpgradeResult Type = "upgrade.result" // A→M 升级结果
	TypeError         Type = "error"          // 双向：错误
	TypeProbeRun      Type = "probe.run"      // M→A 一次性探测（E5），按 Envelope.ID 对应响应
	TypeProbeRunResp  Type = "probe.run.resp" // A→M 一次性探测结果
	TypeProbeReport   Type = "probe.report"   // A→M 周期延迟探测结果（E6），不持久化、丢失可容忍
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

	// Deprecated: 由迁移 00003 改写为 ProtoVLESS + tcp + reality。新代码不得再使用。
	ProtoVLESSReality = "vless_reality"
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
	Password string `json:"password,omitempty"`
	UUID     string `json:"uuid,omitempty"` // vless、vmess
	Key      string `json:"key,omitempty"`  // ss2022 用户密钥（base64）；chacha20 时为该用户独立端口的完整 32 字节密钥
	PSK      string `json:"psk,omitempty"`  // snell
	Port     int    `json:"port,omitempty"` // snell、ss2022(chacha20)：该用户独占端口
}

// 各协议的 Settings。

type Socks5Settings struct {
	UDP bool `json:"udp"`
}

type SS2022Settings struct {
	Method    string `json:"method"`     // 2022-blake3-aes-128-gcm | 2022-blake3-aes-256-gcm | 2022-blake3-chacha20-poly1305
	ServerKey string `json:"server_key"` // base64；chacha20 不使用（规范不支持多用户 EIH，每个用户独立端口）
	UDP       bool   `json:"udp"`
	// chacha20 专用：每个用户在该范围内分配一个独占端口（与 Snell 共用分配机制）。aes 方法必须为 0。
	PortRangeStart int `json:"port_range_start,omitempty"`
	PortRangeEnd   int `json:"port_range_end,omitempty"`
}

// ShadowsocksSettings 是旧版 AEAD Shadowsocks（多用户，Xray 承载）。
type ShadowsocksSettings struct {
	Method string `json:"method"` // aes-128-gcm | aes-256-gcm | chacha20-ietf-poly1305
	UDP    bool   `json:"udp"`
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
	Dest        string   `json:"dest"`         // 回落目标 host:port
	ServerNames []string `json:"server_names"` // 允许的 SNI
	PrivateKey  string   `json:"private_key"`  // x25519，base64 raw url；列表接口不返回
	ShortIDs    []string `json:"short_ids"`    // hex，0–16 位偶数长度
}

// VLESSSettings 覆盖全部 VLESS 组合。合法组合由主控校验（见 docs/design/protocol-contract.md）。
type VLESSSettings struct {
	Flow       string            `json:"flow"`       // "" | xtls-rprx-vision（仅 tcp + tls/reality）
	Decryption string            `json:"decryption"` // "none"，或 VLESS Encryption 的服务端参数串（仅 security=none）
	UDP        bool              `json:"udp"`
	Transport  TransportSettings `json:"transport"`
	Security   SecuritySettings  `json:"security"`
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

// Deprecated: 仅供迁移读取旧数据，新代码使用 VLESSSettings。
type VLESSRealitySettings struct {
	Flow        string   `json:"flow"`         // "" 或 "xtls-rprx-vision"
	Dest        string   `json:"dest"`         // 回落目标 host:port，例如 "www.microsoft.com:443"
	ServerNames []string `json:"server_names"` // 允许的 SNI
	PrivateKey  string   `json:"private_key"`  // x25519，base64 raw url
	ShortIDs    []string `json:"short_ids"`    // hex
	UDP         bool     `json:"udp"`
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
	PortRangeStart int `json:"port_range_start"`
	PortRangeEnd   int `json:"port_range_end"`
}

type OutboundSpec struct {
	DisableIPv6    bool     `json:"disable_ipv6"`
	BlockPrivateIP bool     `json:"block_private_ip"` // 禁止访问内网/回环地址
	DNS            []string `json:"dns,omitempty"`    // 空表示系统 DNS
}

type LogSpec struct {
	Level             string `json:"level"`               // debug|info|warn|error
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
}

type TrafficItem struct {
	UserID     int64  `json:"user_id"`
	InboundTag string `json:"inbound_tag"`
	Up         uint64 `json:"up"`   // 客户端→服务端 byte
	Down       uint64 `json:"down"` // 服务端→客户端 byte
}

type OnlineUser struct {
	UserID int64    `json:"user_id"`
	Conns  int      `json:"conns"`
	IPs    []string `json:"ips"`
}

type TrafficAck struct {
	Seq uint64 `json:"seq"`
}

// ---------- 日志 / 连接 / 升级 ----------

type LogsTail struct {
	Source string `json:"source"` // "agent" | "access"
	Lines  int    `json:"lines"`  // 先回放最近 N 行
	Follow bool   `json:"follow"` // false 表示停止推送
}

type LogsChunk struct {
	Source string   `json:"source"`
	Lines  []string `json:"lines"`
}

type ConnList struct {
	UserID int64 `json:"user_id,omitempty"` // 0 表示全部
}

type ConnInfo struct {
	ID          string `json:"id"`
	UserID      int64  `json:"user_id"`
	InboundTag  string `json:"inbound_tag"`
	Network     string `json:"network"` // tcp|udp
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Start       int64  `json:"start"`
	Up          uint64 `json:"up"`
	Down        uint64 `json:"down"`
}

type ConnListResp struct {
	Conns []ConnInfo `json:"conns"`
}

type ConnKill struct {
	IDs    []string `json:"ids,omitempty"`
	UserID int64    `json:"user_id,omitempty"` // 断开该用户全部连接
}

type Upgrade struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

type UpgradeResult struct {
	OK      bool   `json:"ok"`
	Version string `json:"version"`
	Error   string `json:"error,omitempty"`
}

type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ---------- 探测（E5 / E6） ----------

const ProbeKindRealityDest = "reality_dest"

// ProbeRun 是一次性探测请求。Agent 并发执行（每个请求最多 8 个并发），总时长不超过 TimeoutSec。
type ProbeRun struct {
	Kind       string   `json:"kind"`        // reality_dest
	Targets    []string `json:"targets"`     // 域名，或 host:port（端口默认 443）；最多 32 个
	TimeoutSec int      `json:"timeout_sec"` // 0 表示 20 秒；单个目标握手超时 5 秒
}

type ProbeRunResp struct {
	Kind    string         `json:"kind"`
	Reality []RealityCheck `json:"reality,omitempty"`
}

// RealityCheck 是对一个候选 REALITY dest 的检测结果。Suitable 由 Agent 按以下规则给出：
// TLS13 && H2 && X25519 && CertMatch && Error == ""。
type RealityCheck struct {
	Target    string   `json:"target"`             // host:port
	Suitable  bool     `json:"suitable"`
	TLS13     bool     `json:"tls13"`              // 协商到 TLS 1.3
	H2        bool     `json:"h2"`                 // ALPN 协商到 h2
	X25519    bool     `json:"x25519"`             // 密钥交换使用 X25519（只提供 X25519 时握手成功）
	CertMatch bool     `json:"cert_match"`         // 证书链有效且覆盖该 SNI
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
