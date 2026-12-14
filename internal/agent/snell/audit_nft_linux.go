//go:build linux

package snell

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

const auditNFTTable = "zproxy_audit"

type auditNFTRule struct {
	UID          uint32
	CTMark       uint32
	DNSIP        string
	FallbackPort int
	BlockCIDRsV4 []string
	BlockCIDRsV6 []string
	BlockPorts   []string // e.g. "25", "6881-6889"
	SniffTCP     bool
	SniffUDP     bool
}

// 可注入钩子，便于单测对 N02 规则提交失败与回滚进行故障注入。
var (
	syncAuditNFTFn    = syncAuditNFTReal
	cleanupAuditNFTFn = cleanupAuditNFTReal
)

// syncAuditNFT 原子同步 table inet zproxy_audit（独立于既有 inet zproxy_snell 表）。
// 若 rules 为空则清理表。
func syncAuditNFT(ctx context.Context, rules []auditNFTRule, sniff auditNFTSniffConfig) error {
	return syncAuditNFTFn(ctx, rules, sniff)
}

func cleanupAuditNFT(ctx context.Context) error {
	return cleanupAuditNFTFn(ctx)
}

func syncAuditNFTReal(ctx context.Context, rules []auditNFTRule, sniff auditNFTSniffConfig) error {
	if len(rules) == 0 {
		return cleanupAuditNFT(ctx)
	}
	script := buildAuditNFTScript(rules, sniff)
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft sync %s: %w (%s)", auditNFTTable, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func buildAuditNFTScript(rules []auditNFTRule, sniff auditNFTSniffConfig) string {
	sorted := append([]auditNFTRule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].UID < sorted[j].UID })

	var hasNAT, hasSniffTCP, hasSniffUDP bool
	for _, r := range sorted {
		if r.FallbackPort > 0 {
			hasNAT = true
		}
		if r.SniffTCP && sniff.hasTCP() {
			hasSniffTCP = true
		}
		if r.SniffUDP && sniff.hasUDP() {
			hasSniffUDP = true
		}
	}

	var b strings.Builder
	// 先确保表存在再原子 delete + 重建，保证首次创建与重复下发幂等且不遗留已停用的空链（如 tproxy_prerouting）
	fmt.Fprintf(&b, "table inet %s\n", auditNFTTable)
	fmt.Fprintf(&b, "delete table inet %s\n", auditNFTTable)
	fmt.Fprintf(&b, "table inet %s {\n", auditNFTTable)
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy accept;\n")
	if hasSniffTCP || hasSniffUDP {
		fmt.Fprintf(&b, "    meta mark 0x%08x accept\n", snellSniffBypassMark)
	}
	for _, r := range sorted {
		// 先放行该用户发往自身本地审计 DNS 的流量，避免阻断 127.0.0.0/8 或 53 端口规则打断域名解析
		if r.FallbackPort > 0 {
			fmt.Fprintf(&b, "    meta skuid %d ip daddr 127.0.0.1 udp dport %d accept\n", r.UID, r.FallbackPort)
			fmt.Fprintf(&b, "    meta skuid %d ip daddr 127.0.0.1 tcp dport %d accept\n", r.UID, r.FallbackPort)
		} else if r.DNSIP != "" {
			fmt.Fprintf(&b, "    meta skuid %d ip daddr %s udp dport 53 accept\n", r.UID, r.DNSIP)
			fmt.Fprintf(&b, "    meta skuid %d ip daddr %s tcp dport 53 accept\n", r.UID, r.DNSIP)
		}
		if len(r.BlockCIDRsV4) > 0 {
			fmt.Fprintf(&b, "    meta skuid %d ip daddr { %s } drop\n", r.UID, strings.Join(r.BlockCIDRsV4, ", "))
		}
		if len(r.BlockCIDRsV6) > 0 {
			fmt.Fprintf(&b, "    meta skuid %d ip6 daddr { %s } drop\n", r.UID, strings.Join(r.BlockCIDRsV6, ", "))
		}
		if len(r.BlockPorts) > 0 {
			safePorts := make([]string, 0, len(r.BlockPorts))
			for _, p := range r.BlockPorts {
				if clean, ok := sanitizeNFTPortSpec(p); ok {
					safePorts = append(safePorts, clean)
				}
			}
			safePorts = dedupSortedStrings(safePorts)
			if len(safePorts) > 0 {
				pset := strings.Join(safePorts, ", ")
				fmt.Fprintf(&b, "    meta skuid %d tcp dport { %s } drop\n", r.UID, pset)
				fmt.Fprintf(&b, "    meta skuid %d udp dport { %s } drop\n", r.UID, pset)
			}
		}
		// 对已由透明嗅探器接管的地址族/协议不再打 conntrack 标记，避免与嗅探器访问日志重复记录；
		// 未被接管的地址族（如 IPv6 未就绪时）保留 conntrack 标记继续审计。
		tcpV4 := r.SniffTCP && sniff.TCPV4Port > 0
		tcpV6 := r.SniffTCP && sniff.TCPV6Port > 0
		udpV4 := r.SniffUDP && sniff.UDPV4Port > 0
		udpV6 := r.SniffUDP && sniff.UDPV6Port > 0
		if !tcpV4 && !tcpV6 && !udpV4 && !udpV6 {
			fmt.Fprintf(&b, "    meta skuid %d ct state new ct mark set 0x%08x\n", r.UID, r.CTMark)
		} else {
			if !tcpV4 {
				fmt.Fprintf(&b, "    meta skuid %d ip protocol tcp ct state new ct mark set 0x%08x\n", r.UID, r.CTMark)
			}
			if !tcpV6 {
				fmt.Fprintf(&b, "    meta skuid %d ip6 nexthdr tcp ct state new ct mark set 0x%08x\n", r.UID, r.CTMark)
			}
			if !udpV4 {
				fmt.Fprintf(&b, "    meta skuid %d ip protocol udp ct state new ct mark set 0x%08x\n", r.UID, r.CTMark)
			}
			if !udpV6 {
				fmt.Fprintf(&b, "    meta skuid %d ip6 nexthdr udp ct state new ct mark set 0x%08x\n", r.UID, r.CTMark)
			}
		}
	}
	b.WriteString("  }\n")
	if hasNAT || hasSniffTCP {
		b.WriteString("  chain nat_output {\n")
		b.WriteString("    type nat hook output priority -100; policy accept;\n")
		for _, r := range sorted {
			if r.FallbackPort > 0 && r.DNSIP != "" {
				fmt.Fprintf(&b, "    meta skuid %d ip daddr %s udp dport 53 dnat ip to 127.0.0.1:%d\n", r.UID, r.DNSIP, r.FallbackPort)
				fmt.Fprintf(&b, "    meta skuid %d ip daddr %s tcp dport 53 dnat ip to 127.0.0.1:%d\n", r.UID, r.DNSIP, r.FallbackPort)
			}
		}
		if hasSniffTCP {
			// 防环路与本机/DNS 豁免：Agent 自身出站、本机地址与回环地址一律不重定向
			fmt.Fprintf(&b, "    meta mark 0x%08x return\n", snellSniffBypassMark)
			b.WriteString("    fib daddr type local return\n")
			b.WriteString("    ip daddr 127.0.0.0/8 return\n")
			b.WriteString("    ip6 daddr ::1/128 return\n")
			for _, r := range sorted {
				if !r.SniffTCP {
					continue
				}
				if sniff.TCPV4Port > 0 {
					fmt.Fprintf(&b, "    meta skuid %d ip protocol tcp redirect to :%d\n", r.UID, sniff.TCPV4Port)
				}
				if sniff.TCPV6Port > 0 {
					fmt.Fprintf(&b, "    meta skuid %d ip6 nexthdr tcp redirect to :%d\n", r.UID, sniff.TCPV6Port)
				}
			}
		}
		b.WriteString("  }\n")
	}
	if hasSniffUDP {
		b.WriteString("  chain mangle_output {\n")
		b.WriteString("    type route hook output priority mangle; policy accept;\n")
		fmt.Fprintf(&b, "    meta mark 0x%08x return\n", snellSniffBypassMark)
		b.WriteString("    fib daddr type local return\n")
		b.WriteString("    ip daddr 127.0.0.0/8 return\n")
		b.WriteString("    ip6 daddr ::1/128 return\n")
		for _, r := range sorted {
			if !r.SniffUDP {
				continue
			}
			if r.FallbackPort > 0 {
				fmt.Fprintf(&b, "    meta skuid %d ip daddr 127.0.0.1 udp dport %d return\n", r.UID, r.FallbackPort)
			}
			if r.DNSIP != "" {
				fmt.Fprintf(&b, "    meta skuid %d ip daddr %s udp dport 53 return\n", r.UID, r.DNSIP)
			}
			// N03：仅对完整就绪的地址族打 TPROXY 标记
			if sniff.UDPV4Port > 0 {
				fmt.Fprintf(&b, "    meta skuid %d ip protocol udp meta mark set 0x%08x\n", r.UID, snellSniffTProxyMark)
			}
			if sniff.UDPV6Port > 0 {
				fmt.Fprintf(&b, "    meta skuid %d ip6 nexthdr udp meta mark set 0x%08x\n", r.UID, snellSniffTProxyMark)
			}
		}
		b.WriteString("  }\n")
		b.WriteString("  chain tproxy_prerouting {\n")
		b.WriteString("    type filter hook prerouting priority mangle; policy accept;\n")
		if sniff.UDPV4Port > 0 {
			fmt.Fprintf(&b, "    meta mark 0x%08x ip protocol udp tproxy ip to 127.0.0.1:%d accept\n", snellSniffTProxyMark, sniff.UDPV4Port)
		}
		if sniff.UDPV6Port > 0 {
			fmt.Fprintf(&b, "    meta mark 0x%08x ip6 nexthdr udp tproxy ip6 to [::1]:%d accept\n", snellSniffTProxyMark, sniff.UDPV6Port)
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func cleanupAuditNFTReal(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "nft", "delete", "table", "inet", auditNFTTable)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := stderr.String()
		if strings.Contains(msg, "No such file or directory") || strings.Contains(msg, "does not exist") {
			return nil
		}
		return fmt.Errorf("nft delete %s: %w (%s)", auditNFTTable, err, strings.TrimSpace(msg))
	}
	return nil
}
