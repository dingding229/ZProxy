package nft

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestPortGuardManagerRulesDockerBridgeCustomCIDRDropsAndLifecycle(t *testing.T) {
	r := &fakeRunner{}
	m := NewPortGuardManagerWithRunner(r, nil)
	m.SetLeaseDuration(15 * time.Minute)
	ctx := context.Background()

	spec := PortGuardSpec{
		Enabled:  true,
		AllowTCP: []int{22, 443, 8443},
		AllowUDP: []int{443, 20000, 20001, 20002},
		CustomCIDR: []PortGuardCIDRRule{
			{
				Proto: "tcp",
				Port:  8080,
				V4:    []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
				V6:    []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
			},
		},
	}

	if err := m.Sync(ctx, spec); err != nil {
		t.Fatalf("Sync enable: %v", err)
	}
	if !m.Active() {
		t.Fatalf("expected Active=true after enable")
	}
	s1 := r.calls[0].stdin
	for _, want := range []string{
		"priority filter - 5; policy accept;",
		"add rule inet zproxy_portguard input meta l4proto != @lease accept",
		"add rule inet zproxy_portguard input iifname \"lo\" accept",
		"add rule inet zproxy_portguard input iifname \"docker0\" accept",
		"add rule inet zproxy_portguard input iifname \"br-*\" accept",
		"add rule inet zproxy_portguard input iifname \"veth*\" accept",
		"add rule inet zproxy_portguard input ct state established,related accept",
		"add rule inet zproxy_portguard input meta l4proto { icmp, icmpv6 } accept",
		"add rule inet zproxy_portguard input udp dport { 68, 546 } accept",
		"add element inet zproxy_portguard allow_tcp { 22, 443, 8443 }",
		"add element inet zproxy_portguard allow_udp { 443, 20000-20002 }",
		"add rule inet zproxy_portguard input ip saddr { 203.0.113.0/24 } tcp dport 8080 accept",
		"add rule inet zproxy_portguard input ip6 saddr { 2001:db8::/32 } tcp dport 8080 accept",
		"size 4096;",
		"timeout 1h;",
		"tcp flags & (fin|syn|rst|ack) == syn drop",
		"ct state new meta l4proto udp drop",
	} {
		if !strings.Contains(s1, want) {
			t.Fatalf("portguard script missing %q:\n%s", want, s1)
		}
	}

	// 增量更新（不删表，保留 drops_v4 / drops_v6）
	spec.AllowTCP = []int{22, 443, 8443, 9443}
	if err := m.Sync(ctx, spec); err != nil {
		t.Fatalf("Sync update: %v", err)
	}
	s2 := r.calls[len(r.calls)-1].stdin
	if strings.Contains(s2, "delete table") || !strings.Contains(s2, "flush set inet zproxy_portguard allow_tcp") {
		t.Fatalf("expected atomic in-place update without deleting table:\n%s", s2)
	}

	// 读取 drops_v4 增量
	r.stdout = []byte(`{"nftables":[{"set":{"name":"drops_v4","elem":[{"elem":{"val":{"concat":[6,9999,"203.0.113.55"]},"counter":{"packets":4,"bytes":240}}}]}}]}`)
	drops := m.ReadDrops(ctx)
	if len(drops) != 1 || drops[0].Proto != "tcp" || drops[0].Port != 9999 || drops[0].IP != "203.0.113.55" || drops[0].Count != 4 {
		t.Fatalf("unexpected drops: %+v", drops)
	}
	if drops2 := m.ReadDrops(ctx); len(drops2) != 0 {
		t.Fatalf("expected 0 delta on unchanged drops, got %+v", drops2)
	}

	// Detach 后 Close / RenewLease / Sync 不得触碰表
	r.stdout = nil
	before := len(r.calls)
	m.Detach()
	_ = m.RenewLease(ctx)
	_ = m.Close(ctx)
	_ = m.Sync(ctx, PortGuardSpec{Enabled: false})
	if len(r.calls) != before {
		t.Fatalf("Detach must prevent nft mutations, got %d calls", len(r.calls)-before)
	}
	m.Reattach()
	if err := m.ForceDelete(ctx); err != nil {
		t.Fatalf("ForceDelete: %v", err)
	}
	if !strings.Contains(r.calls[len(r.calls)-1].stdin, "delete table inet zproxy_portguard") {
		t.Fatalf("expected ForceDelete to delete table")
	}
}
