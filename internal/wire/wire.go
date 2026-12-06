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
	ProtoSocks5       = "socks5"
	ProtoSS2022       = "ss2022"
	ProtoVLESSReality = "vless_reality"
	ProtoAnyTLS       = "anytls"
	ProtoSnell        = "snell"
)

// ConfigApply 是节点的完整期望状态。Agent 必须自行与当前状态做差异：
// 仅 Users 变化 → Inbound.UpdateUsers 热更新；其他字段变化 → 重建该入站。
type ConfigApply struct {
	Revision int64         `json:"revision"`
	Inbounds []InboundSpec `json:"inbounds"`
	Outbound OutboundSpec  `json:"outbound"`
	Log      LogSpec       `json:"log"`
}

type InboundSpec struct {
	Tag      string          `json:"tag"` // 节点内唯一
	Protocol string          `json:"protocol"`
	Listen   string          `json:"listen"` // 默认 "::"
	Port     int             `json:"port"`   // snell 忽略，端口在 UserCred.Port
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
	Password string `json:"password,omitempty"` // socks5, anytls
	UUID     string `json:"uuid,omitempty"`     // vless
	Key      string `json:"key,omitempty"`      // ss2022 用户密钥（base64）
	PSK      string `json:"psk,omitempty"`      // snell
	Port     int    `json:"port,omitempty"`     // snell：该用户独占端口
}

// 各协议的 Settings。

type Socks5Settings struct {
	UDP bool `json:"udp"`
}

type SS2022Settings struct {
	Method    string `json:"method"`     // 2022-blake3-aes-128-gcm | 2022-blake3-aes-256-gcm | 2022-blake3-chacha20-poly1305
	ServerKey string `json:"server_key"` // base64
	UDP       bool   `json:"udp"`
}

type VLESSRealitySettings struct {
	Flow        string   `json:"flow"`         // "" 或 "xtls-rprx-vision"
	Dest        string   `json:"dest"`         // 回落目标 host:port，例如 "www.microsoft.com:443"
	ServerNames []string `json:"server_names"` // 允许的 SNI
	PrivateKey  string   `json:"private_key"`  // x25519，base64 raw url
	ShortIDs    []string `json:"short_ids"`    // hex
	UDP         bool     `json:"udp"`
}

type AnyTLSSettings struct {
	CertPEM       string   `json:"cert_pem"`
	KeyPEM        string   `json:"key_pem"`
	PaddingScheme []string `json:"padding_scheme,omitempty"` // 空表示使用协议默认方案
}

type SnellSettings struct {
	Version int    `json:"version"` // 4 或 5
	Obfs    string `json:"obfs"`    // "off" | "http" | "tls"
	IPv6    bool   `json:"ipv6"`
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
}

// TrafficReport 是自上次已确认以来的增量。Agent 在收到相同 Seq 的 TrafficAck
// 之前必须把它持久化到磁盘，断线重连后原样重发；主控按 (node, seq) 去重。
type TrafficReport struct {
	Seq    uint64        `json:"seq"`
	Time   int64         `json:"time"` // 采样结束时间 unix 秒
	Items  []TrafficItem `json:"items"`
	Online []OnlineUser  `json:"online"`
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
