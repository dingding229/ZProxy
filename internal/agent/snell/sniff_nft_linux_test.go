//go:build linux

package snell

import (
	"strings"
	"testing"
)

func TestBuildAuditNFTScriptWithSniffRedirectAndTProxy(t *testing.T) {
	script := buildAuditNFTScript([]auditNFTRule{
		{
			UID:          3000000001,
			CTMark:       AuditMarkPrefix | 1,
			DNSIP:        "127.18.0.1",
			FallbackPort: 53001,
			SniffTCP:     true,
			SniffUDP:     true,
		},
		{
			UID:      3000000002,
			CTMark:   AuditMarkPrefix | 2,
			DNSIP:    "127.18.0.2",
			SniffTCP: false,
			SniffUDP: false,
		},
	}, auditNFTSniffConfig{
		TCPPort:   41001,
		UDPV4Port: 41002,
		UDPV6Port: 41003,
	})

	for _, want := range []string{
		"meta mark 0x5a500001 return",
		"fib daddr type local return",
		"ip daddr 127.0.0.0/8 return",
		"ip6 daddr ::1/128 return",
		"meta skuid 3000000001 meta l4proto tcp redirect to :41001",
		"chain mangle_output {",
		"meta skuid 3000000001 ip daddr 127.0.0.1 udp dport 53001 return",
		"meta skuid 3000000001 ip daddr 127.18.0.1 udp dport 53 return",
		"meta skuid 3000000001 meta l4proto udp meta mark set 0x5a500002",
		"chain tproxy_prerouting {",
		"meta mark 0x5a500002 ip protocol udp tproxy ip to 127.0.0.1:41002 accept",
		"meta mark 0x5a500002 ip6 nexthdr udp tproxy ip6 to [::1]:41003 accept",
		"meta skuid 3000000002 ct state new ct mark set",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("nft script missing %q:\n%s", want, script)
		}
	}

	// 用户 3000000002 未开启协议嗅探，不得被重定向或 tproxy
	for _, forbid := range []string{
		"meta skuid 3000000002 meta l4proto tcp redirect",
		"meta skuid 3000000002 meta l4proto udp meta mark set",
	} {
		if strings.Contains(script, forbid) {
			t.Errorf("nft script should not redirect non-sniffing user: %q\n%s", forbid, script)
		}
	}
}
