// Package core 是 ZProxy 自研代理内核的公共契约（见 docs/DESIGN.md §3.2）。
//
// 数据流：协议入站（proto/*）完成握手与鉴权后，构造 Metadata，
// 把连接交给 Handler（由 Router 实现）；Router 负责连接跟踪、流量计数、
// 出站拨号与双向转发。协议实现不得自行拨号目标，也不得自行计数。
//
// 本包只依赖标准库，不依赖 wire：Agent 负责把 wire.InboundSpec 转成 InboundConfig。
package core

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
)

// User 是内核视角的用户。各协议按需使用凭据字段。
type User struct {
	ID       int64
	Name     string
	Username string // socks5
	Password string // socks5, anytls
	UUID     string // vless
	Key      string // ss2022（base64）
	PSK      string // snell
	Port     int    // snell

	// 套餐限速（PK），0 表示不限；语义见 wire.UserCred。
	RateUpBps   uint64
	RateDownBps uint64
	MaxConns    int
}

// Destination 是代理目标。Host 为域名时 Addr 为零值；反之亦然。
type Destination struct {
	Host string
	Addr netip.Addr
	Port uint16
}

func (d Destination) IsDomain() bool { return d.Host != "" }

func (d Destination) String() string {
	h := d.Host
	if h == "" {
		h = d.Addr.String()
	}
	return net.JoinHostPort(h, strconv.Itoa(int(d.Port)))
}

// Metadata 描述一条已通过鉴权的代理连接。
type Metadata struct {
	Inbound     string // 入站 tag
	Protocol    string // 协议标识，同 wire.Proto*
	UserID      int64
	Network     string // "tcp" | "udp"
	Source      netip.AddrPort
	Destination Destination
}

// PacketConn 是入站解出的 UDP 会话（已去掉协议封装）。
// ReadPacket 返回客户端发往 dst 的载荷；WritePacket 把来自 src 的回包送回客户端。
type PacketConn interface {
	ReadPacket(b []byte) (n int, dst Destination, err error)
	WritePacket(b []byte, src Destination) (n int, err error)
	Close() error
}

// Handler 由 Router 实现，入站把鉴权后的连接交给它。
// 调用会阻塞到连接结束；实现负责关闭 conn / pc。
type Handler interface {
	HandleTCP(ctx context.Context, meta Metadata, conn net.Conn)
	HandlePacket(ctx context.Context, meta Metadata, pc PacketConn)
}

// Inbound 是一个监听中的协议入站。
type Inbound interface {
	Tag() string
	// Start 开始监听，非阻塞；监听失败应同步返回错误。
	Start(ctx context.Context) error
	// UpdateUsers 原子替换用户表，不得断开已有连接；
	// 已删除用户的现存连接由 Router/Tracker 负责断开。
	UpdateUsers(users []User) error
	Close() error
}

// InboundConfig 是构造入站所需的全部参数。
type InboundConfig struct {
	Tag      string
	Protocol string
	Listen   string // 空表示 "::"
	Port     int
	Settings json.RawMessage // 对应 wire.<Proto>Settings
	Users    []User
}

// Env 是入站可用的运行环境。
type Env struct {
	Handler Handler
	Logger  *slog.Logger
}

// InboundFactory 按配置构造入站（不启动）。
type InboundFactory func(cfg InboundConfig, env Env) (Inbound, error)

// Outbound 负责实际连接目标。第一版只有直连实现。
type Outbound interface {
	DialTCP(ctx context.Context, dst Destination) (net.Conn, error)
	ListenPacket(ctx context.Context) (net.PacketConn, error)
}
