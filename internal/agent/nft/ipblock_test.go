package nft

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/core/ipblock"
	"zproxy/internal/wire"
)

func TestIPBlockManagerSyncDisjointCountersDetachAndClose(t *testing.T) {
	r := &fakeRunner{}
	m := NewIPBlockManagerWithRunner(r, nil)
	ctx := context.Background()

	v4 := []ipblock.ActivePrefix{
		{EntryID: 1, Prefix: netip.MustParsePrefix("203.0.113.0/24")},
		// 被 203.0.113.0/24 覆盖的重叠 /32 应自动去重，避免 nft interval overlap 报错
		{EntryID: 2, Prefix: netip.MustParsePrefix("203.0.113.5/32")},
		{EntryID: 3, Prefix: netip.MustParsePrefix("198.51.100.7/32")},
	}
	allowV4 := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

	if _, err := m.Sync(ctx, []int{443, 8443, 30000, 30001, 30002}, []int{443}, v4, nil, allowV4, nil); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("expected 1 nft call, got %d", len(r.calls))
	}
	script := r.calls[0].stdin
	for _, want := range []string{
		"add table inet zproxy_ipblock",
		"add element inet zproxy_ipblock ports_tcp { 443, 8443, 30000-30002 }",
		"add element inet zproxy_ipblock ports_udp { 443 }",
		"add rule inet zproxy_ipblock input ip saddr @allow_v4 return",
		"add element inet zproxy_ipblock blocked_v4 { 203.0.113.0/24, 198.51.100.7/32 }",
		"add rule inet zproxy_ipblock input tcp dport @ports_tcp ip saddr @blocked_v4 drop",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("nft script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "203.0.113.5/32") {
		t.Fatalf("overlapping /32 should be deduplicated out of nft interval set:\n%s", script)
	}

	// 解析 nft -j list set counter 输出并计算增量
	r.stdout = []byte(`{"nftables":[{"set":{"name":"blocked_v4","elem":[{"elem":{"val":{"prefix":{"addr":"203.0.113.0","len":24}},"counter":{"packets":5,"bytes":300}}},{"elem":{"val":"198.51.100.7","counter":{"packets":2,"bytes":120}}}]}}]}`)
	hits1 := m.ReadHits(ctx)
	if len(hits1) != 2 {
		t.Fatalf("expected 2 hit entries, got %+v", hits1)
	}
	// 相同数值再次读取，增量应为 0
	if hits2 := m.ReadHits(ctx); len(hits2) != 0 {
		t.Fatalf("expected 0 delta hits on unchanged counter, got %+v", hits2)
	}

	// Detach 后 Close 与 Sync 均不得删除/触碰内核表（零停机升级由新进程接管）
	callsBefore := len(r.calls)
	m.Detach()
	if err := m.Close(ctx); err != nil {
		t.Fatalf("Close after Detach: %v", err)
	}
	if _, err := m.Sync(ctx, []int{443}, nil, nil, nil, allowV4, nil); err != nil {
		t.Fatalf("Sync after Detach: %v", err)
	}
	if len(r.calls) != callsBefore {
		t.Fatalf("Close/Sync after Detach must not issue nft commands, got %d new calls", len(r.calls)-callsBefore)
	}

	// Reattach 后重新 Sync 与正常 Close 必须恢复接管并能删表
	m.Reattach()
	r.stdout = nil
	if _, err := m.Sync(ctx, []int{443}, nil, v4[:1], nil, allowV4, nil); err != nil {
		t.Fatalf("re-Sync after Reattach: %v", err)
	}
	if err := m.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	last := r.calls[len(r.calls)-1].stdin
	if !strings.Contains(last, "delete table inet zproxy_ipblock") {
		t.Fatalf("expected Close to delete table inet zproxy_ipblock, got:\n%s", last)
	}
}

func TestIPBlockManagerEmptyStartupCleanupAndNoSpamWithoutNFT(t *testing.T) {
	ctx := context.Background()

	// 1. 刚启动且名单为空：状态为未知，必须执行一次幂等删表清理可能残留的旧表。
	r := &fakeRunner{}
	m := NewIPBlockManagerWithRunner(r, nil)
	if _, err := m.Sync(ctx, []int{443}, nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("empty startup Sync: %v", err)
	}
	if len(r.calls) != 1 || !strings.Contains(r.calls[0].stdin, "delete table inet zproxy_ipblock") {
		t.Fatalf("expected 1 idempotent delete table call on startup, got %+v", r.calls)
	}
	// 第二次空名单 Sync 应为 no-op，不再调用 nft。
	if _, err := m.Sync(ctx, []int{443}, nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("second empty Sync: %v", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("expected second empty Sync to be no-op, got %d calls", len(r.calls))
	}

	// 2. 无 nft 节点上空名单启动：返回 ErrUnavailable 后转为 clean，后续空名单不再反复调用 nft。
	rNoNFT := &fakeRunner{err: ErrUnavailable}
	mNoNFT := NewIPBlockManagerWithRunner(rNoNFT, nil)
	_, err := mNoNFT.Sync(ctx, []int{443}, nil, nil, nil, nil, nil)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable, got %v", err)
	}
	if len(rNoNFT.calls) != 1 {
		t.Fatalf("expected 1 call, got %d", len(rNoNFT.calls))
	}
	if _, err := mNoNFT.Sync(ctx, []int{443}, nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("subsequent empty Sync without nft should be no-op, got %v", err)
	}
	if len(rNoNFT.calls) != 1 {
		t.Fatalf("expected no further nft calls after ErrUnavailable on empty startup, got %d", len(rNoNFT.calls))
	}
}

func TestIPBlockManagerDetachRecoverEmptyAndExpiredStartup(t *testing.T) {
	ctx := context.Background()

	// 1. Detach 后切换失败恢复（Reattach）且此时名单已为空：必须幂等删表，解除旧表拦截。
	r := &fakeRunner{}
	m := NewIPBlockManagerWithRunner(r, nil)
	v4 := []ipblock.ActivePrefix{{EntryID: 1, Prefix: netip.MustParsePrefix("203.0.113.9/32")}}
	if _, err := m.Sync(ctx, []int{443}, nil, v4, nil, nil, nil); err != nil {
		t.Fatalf("initial Sync: %v", err)
	}
	m.Detach()
	callsAfterDetach := len(r.calls)
	m.Reattach()
	if _, err := m.Sync(ctx, []int{443}, nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("empty Sync after Reattach: %v", err)
	}
	if len(r.calls) != callsAfterDetach+1 {
		t.Fatalf("expected 1 delete call after Reattach+empty Sync, got %d", len(r.calls)-callsAfterDetach)
	}
	if !strings.Contains(r.calls[len(r.calls)-1].stdin, "delete table inet zproxy_ipblock") {
		t.Fatalf("expected delete table after Reattach, got:\n%s", r.calls[len(r.calls)-1].stdin)
	}

	// 2. 停机期间条目到期后重启：持久化文件里的条目已过期，ActiveSnapshot 为空，首次 Sync 必须清理残留旧表。
	path := filepath.Join(t.TempDir(), "ip-blocks.json")
	b1 := ipblock.New(path)
	if _, err := b1.Apply(wire.IPBlockApply{
		Revision: 1,
		Entries: []wire.IPBlockEntry{
			{ID: 10, Prefix: "198.51.100.20/32", ExpiresAt: time.Now().Add(-10 * time.Second).Unix()},
		},
	}); err != nil {
		t.Fatalf("persist ip blocks: %v", err)
	}

	// 模拟重启加载：条目已过期
	b2 := ipblock.New(path)
	if err := b2.Load(); err != nil {
		t.Fatalf("load persisted ip blocks: %v", err)
	}
	gotV4, gotV6, allowV4, allowV6, _ := b2.ActiveSnapshot()
	if len(gotV4) != 0 || len(gotV6) != 0 {
		t.Fatalf("expected expired entries to be filtered out, got v4=%d v6=%d", len(gotV4), len(gotV6))
	}
	rRestart := &fakeRunner{}
	mRestart := NewIPBlockManagerWithRunner(rRestart, nil)
	if _, err := mRestart.Sync(ctx, []int{443}, nil, gotV4, gotV6, allowV4, allowV6); err != nil {
		t.Fatalf("restart Sync: %v", err)
	}
	if len(rRestart.calls) != 1 || !strings.Contains(rRestart.calls[0].stdin, "delete table inet zproxy_ipblock") {
		t.Fatalf("expected restart with expired entries to delete stale table, got %+v", rRestart.calls)
	}
}
