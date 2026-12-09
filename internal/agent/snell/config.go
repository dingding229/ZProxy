// Package snell 在 Agent 侧托管官方 snell-server 子进程并通过 internal/agent/nft 做按端口流量计数。
//
// 放在 internal/agent/snell 而非 internal/core/proto/snell 的原因：
// internal/core 仅承载进程内 Go 代理内核（通过 core.Handler 交由 Router 转发与计数）；
// Snell 为外部闭源二进制子进程，依赖 Agent 的 DataDir、二进制路径配置与 nftables 计数，
// 归属 Agent 运行时管理层，保持 internal/core 的纯净。
package snell

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

// RenderConfig 按 Snell 版本生成单个用户对应的 snell-server.conf 内容。
//   - v4 / v5（由 snell-server v5 承载）：包含 listen、psk、ipv6、obfs
//   - v6（由 snell-server v6 承载）：包含 listen、psk、ipv6、mode（v6 取消 obfs 与 QUIC）
func RenderConfig(listen string, port int, psk string, s wire.SnellSettings) string {
	return RenderConfigWithDNS(listen, port, psk, s, "")
}

// RenderConfigWithDNS 在 RenderConfig 基础上，当 dnsIP 非空时写入单个本地审计 DNS（仅裸 IP，不含端口）。
func RenderConfigWithDNS(listen string, port int, psk string, s wire.SnellSettings, dnsIP string) string {
	host := strings.TrimSpace(listen)
	if host == "" || host == "::" || host == "0.0.0.0" {
		if s.IPv6 {
			host = "::"
		} else {
			host = "0.0.0.0"
		}
	}
	listenAddr := net.JoinHostPort(host, strconv.Itoa(port))

	var b strings.Builder
	b.WriteString("[snell-server]\n")
	fmt.Fprintf(&b, "listen = %s\n", listenAddr)
	fmt.Fprintf(&b, "psk = %s\n", psk)
	fmt.Fprintf(&b, "ipv6 = %t\n", s.IPv6)

	ver := s.Version
	if ver == 0 {
		ver = 6
	}
	if ver == 6 {
		mode := strings.TrimSpace(s.Mode)
		if mode == "" {
			mode = "default"
		}
		fmt.Fprintf(&b, "mode = %s\n", mode)
	} else {
		obfs := strings.TrimSpace(s.Obfs)
		if obfs == "" {
			obfs = "off"
		}
		fmt.Fprintf(&b, "obfs = %s\n", obfs)
	}
	if ip := strings.TrimSpace(dnsIP); ip != "" {
		fmt.Fprintf(&b, "dns = %s\n", ip)
	}
	return b.String()
}

// RedactPSK 将子进程日志行中可能出现的 PSK 替换为 ***。
func RedactPSK(line, psk string) string {
	if psk == "" {
		return line
	}
	return strings.ReplaceAll(line, psk, "***")
}
