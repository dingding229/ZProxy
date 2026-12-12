//go:build linux

package snell

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"sort"
	"strings"

	"zproxy/internal/wire"
)

const ipLimitNFTTable = "zproxy_ip_limit"

type snellIPLimitRule struct {
	Port         int
	MaxOnlineIPs int
	Action       string
	AllowedIPs   []string
	BlockedIPs   []string
}

func splitV4V6(ips []string) (v4 []string, v6 []string) {
	seen4 := make(map[string]bool)
	seen6 := make(map[string]bool)
	for _, raw := range ips {
		a, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		a = a.Unmap()
		s := a.String()
		if a.Is4() {
			if !seen4[s] {
				seen4[s] = true
				v4 = append(v4, s)
			}
		} else if a.Is6() {
			if !seen6[s] {
				seen6[s] = true
				v6 = append(v6, s)
			}
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

// syncOnlineIPFilterNFT 原子同步 table inet zproxy_ip_limit（按 Snell 用户端口 + 源 IP 拦截新连）。
// 已有连接（established/related）不断开；手动踢出的 BlockedIPs 立即拦截新连并由 KillUserIP 断开旧连。
func syncOnlineIPFilterNFT(ctx context.Context, rules []snellIPLimitRule) error {
	var active []snellIPLimitRule
	for _, r := range rules {
		if r.Port <= 0 {
			continue
		}
		needReject := r.Action == wire.OnlineIPActionReject && r.MaxOnlineIPs > 0 && len(r.AllowedIPs) >= r.MaxOnlineIPs
		if needReject || len(r.BlockedIPs) > 0 {
			active = append(active, r)
		}
	}
	if len(active) == 0 {
		return cleanupOnlineIPFilterNFT(ctx)
	}
	sort.Slice(active, func(i, j int) bool { return active[i].Port < active[j].Port })

	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\n", ipLimitNFTTable)
	fmt.Fprintf(&b, "flush table inet %s\n", ipLimitNFTTable)
	fmt.Fprintf(&b, "table inet %s {\n", ipLimitNFTTable)
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority 0; policy accept;\n")
	for _, r := range active {
		b4, b6 := splitV4V6(r.BlockedIPs)
		if len(b4) > 0 {
			set := strings.Join(b4, ", ")
			fmt.Fprintf(&b, "    tcp dport %d ip saddr { %s } drop\n", r.Port, set)
			fmt.Fprintf(&b, "    udp dport %d ip saddr { %s } drop\n", r.Port, set)
		}
		if len(b6) > 0 {
			set := strings.Join(b6, ", ")
			fmt.Fprintf(&b, "    tcp dport %d ip6 saddr { %s } drop\n", r.Port, set)
			fmt.Fprintf(&b, "    udp dport %d ip6 saddr { %s } drop\n", r.Port, set)
		}
		if r.Action == wire.OnlineIPActionReject && r.MaxOnlineIPs > 0 && len(r.AllowedIPs) >= r.MaxOnlineIPs {
			a4, a6 := splitV4V6(r.AllowedIPs)
			if len(a4) > 0 {
				set := strings.Join(a4, ", ")
				fmt.Fprintf(&b, "    ct state new tcp dport %d ip saddr != { %s } drop\n", r.Port, set)
				fmt.Fprintf(&b, "    ct state new udp dport %d ip saddr != { %s } drop\n", r.Port, set)
			} else {
				fmt.Fprintf(&b, "    ct state new tcp dport %d meta nfproto ipv4 drop\n", r.Port)
				fmt.Fprintf(&b, "    ct state new udp dport %d meta nfproto ipv4 drop\n", r.Port)
			}
			if len(a6) > 0 {
				set := strings.Join(a6, ", ")
				fmt.Fprintf(&b, "    ct state new tcp dport %d ip6 saddr != { %s } drop\n", r.Port, set)
				fmt.Fprintf(&b, "    ct state new udp dport %d ip6 saddr != { %s } drop\n", r.Port, set)
			} else {
				fmt.Fprintf(&b, "    ct state new tcp dport %d meta nfproto ipv6 drop\n", r.Port)
				fmt.Fprintf(&b, "    ct state new udp dport %d meta nfproto ipv6 drop\n", r.Port)
			}
		}
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")

	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(b.String())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft sync %s: %w (%s)", ipLimitNFTTable, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func cleanupOnlineIPFilterNFT(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "nft", "delete", "table", "inet", ipLimitNFTTable)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil
		}
		msg := stderr.String()
		if strings.Contains(msg, "No such file or directory") || strings.Contains(msg, "does not exist") {
			return nil
		}
		low := strings.ToLower(msg)
		if strings.Contains(low, "operation not permitted") || strings.Contains(low, "permission denied") {
			slog.Warn("cleanup snell online ip nft table skipped due to insufficient permissions",
				"table", ipLimitNFTTable, "err", strings.TrimSpace(msg))
			return nil
		}
		return fmt.Errorf("nft delete %s: %w (%s)", ipLimitNFTTable, err, strings.TrimSpace(msg))
	}
	return nil
}
