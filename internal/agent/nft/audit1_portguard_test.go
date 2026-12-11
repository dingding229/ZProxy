package nft

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

type pgMockRunner struct {
	scripts []string
	listFn  func(args []string) ([]byte, error)
}

func (r *pgMockRunner) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	if stdin != "" {
		r.scripts = append(r.scripts, stdin)
		return nil, nil
	}
	if r.listFn != nil {
		return r.listFn(args)
	}
	return nil, nil
}

// TestPortGuardDisjointCustomCIDR 验证重叠的自定义 CIDR 会剔除子前缀，避免 nft 匿名集合报 conflicting intervals。
func TestPortGuardDisjointCustomCIDR(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("10.1.2.3/32"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.1.0.0/16"),
		netip.MustParsePrefix("192.168.1.0/24"),
	}
	got := disjointPrefixes(in)
	if len(got) != 2 {
		t.Fatalf("expected 2 disjoint prefixes, got %v", got)
	}
	joined := joinPrefixes(got)
	if !strings.Contains(joined, "10.0.0.0/8") || !strings.Contains(joined, "192.168.1.0/24") {
		t.Fatalf("unexpected disjoint prefixes: %s", joined)
	}
}

// TestPortGuardReadDropsPartialFailurePreservesBaseline 验证 drops_v4 失败时不会清空 v4 的 prevDrops 基线。
func TestPortGuardReadDropsPartialFailurePreservesBaseline(t *testing.T) {
	var failV4 bool
	runner := &pgMockRunner{
		listFn: func(args []string) ([]byte, error) {
			setName := args[len(args)-1]
			if setName == "drops_v4" {
				if failV4 {
					return nil, errors.New("timeout")
				}
				return []byte(`{"nftables":[{"set":{"name":"drops_v4","elem":[{"elem":{"val":{"concat":["tcp",8080,"1.2.3.4"]},"counter":{"packets":10,"bytes":600}}}]}}]}`), nil
			}
			return []byte(`{"nftables":[{"set":{"name":"drops_v6","elem":[]}}]}`), nil
		},
	}
	m := NewPortGuardManagerWithRunner(runner, nil)
	if err := m.Sync(context.Background(), PortGuardSpec{Enabled: true, AllowTCP: []int{22}}); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	// 第 1 次成功采集：增量 10
	d1 := m.ReadDrops(context.Background())
	if len(d1) != 1 || d1[0].Count != 10 {
		t.Fatalf("first ReadDrops want count=10, got %+v", d1)
	}

	// 第 2 次 drops_v4 超时失败：不得清空 v4 基线
	failV4 = true
	_ = m.ReadDrops(context.Background())

	// 第 3 次恢复正常（内核计数仍为 10）：增量应为 0，不能重复上报 10
	failV4 = false
	d3 := m.ReadDrops(context.Background())
	if len(d3) != 0 {
		t.Fatalf("expected 0 delta after transient failure, got %+v", d3)
	}
}
