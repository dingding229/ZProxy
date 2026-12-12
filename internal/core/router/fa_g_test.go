package router

import (
	"context"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

// TestFAG01_PreSniffBlockDefersToHigherPriorityDomainAllow 验证 FA-G-01：
// 当目标为 IP 时，若存在更高优先级的非阻断域名规则（domain/domain_suffix/domain_keyword），
// MatchPreSniffBlock 不得提前命中低优先级 port/ip_cidr block 规则而跳过 SNI 嗅探。
func TestFAG01_PreSniffBlockDefersToHigherPriorityDomainAllow(t *testing.T) {
	cases := []struct {
		name      string
		blockRule wire.AccessRuleSpec
	}{
		{
			name: "higher_domain_allow_over_port_block",
			blockRule: wire.AccessRuleSpec{
				ID: 2, Name: "block-443", MatchType: wire.AccessRuleMatchPort,
				Pattern: "443", Action: wire.AccessRuleActionBlock,
				Priority: 2, AllUsers: true,
			},
		},
		{
			name: "higher_domain_allow_over_ip_cidr_block",
			blockRule: wire.AccessRuleSpec{
				ID: 2, Name: "block-cidr", MatchType: wire.AccessRuleMatchIPCIDR,
				Pattern: "198.51.100.0/24", Action: wire.AccessRuleActionBlock,
				Priority: 2, AllUsers: true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var dialed atomic.Int32
			out := &stubOutbound{
				dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
					dialed.Add(1)
					s1, s2 := net.Pipe()
					go func() {
						_, _ = io.Copy(io.Discard, s2)
						_ = s2.Close()
					}()
					return s1, nil
				},
			}
			r := New(out, tracker.New(), stats.New(), nil)
			r.SetAccessRules(wire.AccessRulesApply{
				Revision: 1,
				Rules: []wire.AccessRuleSpec{
					{
						ID: 1, Name: "allow-domain", MatchType: wire.AccessRuleMatchDomain,
						Pattern: "allowed.example", Action: wire.AccessRuleActionLog,
						Priority: 1, AllUsers: true,
					},
					tc.blockRule,
				},
			})

			hello := buildTLSClientHello("allowed.example")
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write(hello)
				_ = c2.Close()
			}()

			r.HandleTCP(context.Background(), core.Metadata{
				Inbound:     "in-1",
				UserID:      1,
				Network:     "tcp",
				Source:      netip.MustParseAddrPort("198.51.100.20:30000"),
				Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.1"), Port: 443},
			}, c1)

			if dialed.Load() != 1 {
				t.Fatalf("FA-G-01 (%s): pre-sniff block overrode higher-priority domain allow rule on IP dest (dialed=%d)", tc.name, dialed.Load())
			}
		})
	}
}

// TestFAG01_PreSniffBlockDifferentialRandomRules 差分测试：
// 随机生成规则集 × IP/域名目标 × 任意嗅探协议/域名，验证不变量：
// 只要 MatchPreSniffBlock 返回阻断，则完整嗅探后 evalTCPAccessRules 也必然阻断。
func TestFAG01_PreSniffBlockDifferentialRandomRules(t *testing.T) {
	rng := rand.New(rand.NewSource(20261212))

	matchTypes := []string{
		wire.AccessRuleMatchDomain,
		wire.AccessRuleMatchDomainSuffix,
		wire.AccessRuleMatchDomainKeyword,
		wire.AccessRuleMatchIPCIDR,
		wire.AccessRuleMatchPort,
		wire.AccessRuleMatchProtocol,
	}
	actions := []string{wire.AccessRuleActionBlock, wire.AccessRuleActionLog}
	domains := []string{"allowed.example", "evil.example", "sub.allowed.example", "other.test"}
	cidrs := []string{"198.51.100.0/24", "203.0.113.5/32", "198.51.100.1/32"}
	ports := []string{"80", "443", "80,443", "1000-2000"}
	protos := []string{wire.SniffTLS, wire.SniffHTTP, wire.SniffBitTorrent}

	targets := []core.Destination{
		{Addr: netip.MustParseAddr("198.51.100.1"), Port: 443},
		{Addr: netip.MustParseAddr("203.0.113.5"), Port: 80},
		{Host: "allowed.example", Port: 443},
		{Host: "evil.example", Port: 80},
		{Host: "sub.allowed.example", Port: 1500},
	}
	sniffCombos := []struct {
		proto  string
		domain string
	}{
		{"", ""},
		{wire.SniffTLS, "allowed.example"},
		{wire.SniffTLS, "evil.example"},
		{wire.SniffHTTP, "sub.allowed.example"},
		{wire.SniffBitTorrent, ""},
	}

	r := New(&stubOutbound{}, tracker.New(), stats.New(), nil)

	for iter := 0; iter < 500; iter++ {
		nRules := 1 + rng.Intn(6)
		rules := make([]wire.AccessRuleSpec, 0, nRules)
		for i := 0; i < nRules; i++ {
			mt := matchTypes[rng.Intn(len(matchTypes))]
			act := actions[rng.Intn(len(actions))]
			var pat string
			switch mt {
			case wire.AccessRuleMatchDomain, wire.AccessRuleMatchDomainSuffix:
				pat = domains[rng.Intn(len(domains))]
			case wire.AccessRuleMatchDomainKeyword:
				pat = []string{"allowed", "evil", "other"}[rng.Intn(3)]
			case wire.AccessRuleMatchIPCIDR:
				pat = cidrs[rng.Intn(len(cidrs))]
			case wire.AccessRuleMatchPort:
				pat = ports[rng.Intn(len(ports))]
			case wire.AccessRuleMatchProtocol:
				pat = protos[rng.Intn(len(protos))]
			}
			allUsers := rng.Intn(2) == 0
			var uids []int64
			if !allUsers {
				uids = []int64{int64(1 + rng.Intn(2))}
			}
			rules = append(rules, wire.AccessRuleSpec{
				ID:        int64(i + 1),
				Name:      "r",
				MatchType: mt,
				Pattern:   pat,
				Action:    act,
				Priority:  i + 1,
				AllUsers:  allUsers,
				UserIDs:   uids,
			})
		}

		ar := CompileAccessRules(wire.AccessRulesApply{Revision: int64(iter + 1), Rules: rules})
		if ar == nil {
			continue
		}

		for _, dst := range targets {
			origHostIP, origIsIP := destIP(dst)
			for _, uid := range []int64{1, 2} {
				preRule, preHit := ar.MatchPreSniffBlock(uid, dst.Host, origHostIP, dst.Port)
				if !preHit {
					continue
				}
				if preRule.Action != wire.AccessRuleActionBlock {
					t.Fatalf("iter=%d: MatchPreSniffBlock returned non-block rule %+v", iter, preRule)
				}
				meta := core.Metadata{Inbound: "in-1", UserID: uid, Network: "tcp", Destination: dst}
				for _, sc := range sniffCombos {
					_, _, blocked := r.evalTCPAccessRules(ar, meta, dst, origHostIP, origIsIP, sc.proto, sc.domain)
					if !blocked {
						t.Fatalf("FA-G-01 differential violation iter=%d uid=%d dst=%s sniff=(%q,%q): pre-sniff blocked by %+v, but full eval allowed; rules=%+v",
							iter, uid, dst.String(), sc.proto, sc.domain, preRule, rules)
					}
				}
			}
		}
	}
}

// TestFAG02_RouteResolverRoundRobin 验证 FA-G-02：
// buildRouteResolver 在配置多个自定义 DNS 服务器时，UDP Dial 按轮询依次使用全部上游而非永远停留在第一个。
func TestFAG02_RouteResolverRoundRobin(t *testing.T) {
	pc1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp1: %v", err)
	}
	defer pc1.Close()
	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp2: %v", err)
	}
	defer pc2.Close()

	a1 := pc1.LocalAddr().String()
	a2 := pc2.LocalAddr().String()
	res := buildRouteResolver([]string{a1, a2})

	seen := map[string]bool{}
	for i := 0; i < 4; i++ {
		c, err := res.Dial(context.Background(), "udp", "ignored:53")
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		seen[c.RemoteAddr().String()] = true
		_ = c.Close()
	}
	if !seen[a1] || !seen[a2] {
		t.Fatalf("FA-G-02: buildRouteResolver UDP dial did not round-robin across servers: seen=%v want {%s, %s}", seen, a1, a2)
	}
}
