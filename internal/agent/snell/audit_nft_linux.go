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
}

// syncAuditNFT 原子同步 table inet zproxy_audit（独立于既有 inet zproxy_snell 表）。
// 若 rules 为空则清理表。
func syncAuditNFT(ctx context.Context, rules []auditNFTRule) error {
	if len(rules) == 0 {
		return cleanupAuditNFT(ctx)
	}
	script := buildAuditNFTScript(rules)
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft sync %s: %w (%s)", auditNFTTable, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func buildAuditNFTScript(rules []auditNFTRule) string {
	sorted := append([]auditNFTRule(nil), rules...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].UID < sorted[j].UID })

	var hasNAT bool
	for _, r := range sorted {
		if r.FallbackPort > 0 {
			hasNAT = true
			break
		}
	}

	var b strings.Builder
	// 先建空表再 flush，保证首次创建和重复下发都幂等且原子
	fmt.Fprintf(&b, "table inet %s\n", auditNFTTable)
	fmt.Fprintf(&b, "flush table inet %s\n", auditNFTTable)
	fmt.Fprintf(&b, "table inet %s {\n", auditNFTTable)
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy accept;\n")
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
		fmt.Fprintf(&b, "    meta skuid %d ct state new ct mark set 0x%08x\n", r.UID, r.CTMark)
	}
	b.WriteString("  }\n")
	if hasNAT {
		b.WriteString("  chain nat_output {\n")
		b.WriteString("    type nat hook output priority -100; policy accept;\n")
		for _, r := range sorted {
			if r.FallbackPort > 0 && r.DNSIP != "" {
				fmt.Fprintf(&b, "    meta skuid %d ip daddr %s udp dport 53 dnat ip to 127.0.0.1:%d\n", r.UID, r.DNSIP, r.FallbackPort)
				fmt.Fprintf(&b, "    meta skuid %d ip daddr %s tcp dport 53 dnat ip to 127.0.0.1:%d\n", r.UID, r.DNSIP, r.FallbackPort)
			}
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func cleanupAuditNFT(ctx context.Context) error {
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
