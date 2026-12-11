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
	now := time.Unix(1700000000, 0)
	m.nowFn = func() time.Time { return now }
	ctx := context.Background()

	v4 := []ipblock.ActivePrefix{
		{EntryID: 1, Prefix: netip.MustParsePrefix("203.0.113.0/24"), ExpiresAt: 0},
		// 被 203.0.113.0/24 覆盖的重叠 /32 应自动去重，避免 nft interval overlap 报错
		{EntryID: 2, Prefix: netip.MustParsePrefix("203.0.113.5/32"), ExpiresAt: 0},
		// 剩余有效期 120s < 15m 租约 -> 元素 timeout 应为 120s
		{EntryID: 3, Prefix: netip.MustParsePrefix("198.51.100.7/32"), ExpiresAt: now.Add(120 * time.Second).Unix()},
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
		"add set inet zproxy_ipblock blocked_v4 { type ipv4_addr; flags interval,timeout; counter; }",
		"add set inet zproxy_ipblock blocked_v4_conn { type ipv4_addr; flags interval,timeout; counter; }",
		"add element inet zproxy_ipblock blocked_v4 { 203.0.113.0/24 timeout 900s, 198.51.100.7/32 timeout 120s }",
		"add rule inet zproxy_ipblock input tcp dport @ports_tcp tcp flags & (fin|syn|rst|ack) == syn ip saddr @blocked_v4_conn",
		"add rule inet zproxy_ipblock input tcp dport @ports_tcp ip saddr @blocked_v4 drop",
		"add rule inet zproxy_ipblock input udp dport @ports_udp ct state new ip saddr @blocked_v4_conn",
		"add rule inet zproxy_ipblock input udp dport @ports_udp ip saddr @blocked_v4 drop",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("nft script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "203.0.113.5/32") {
		t.Fatalf("overlapping /32 should be deduplicated out of nft interval set:\n%s", script)
	}

	// 解析 nft -j list set counter 输出并分别计算 Packets（blocked_v4）与 Count（blocked_v4_conn）增量
	sr := &setAwareRunner{
		outputs: map[string][]byte{
			"blocked_v4":      []byte(`{"nftables":[{"set":{"name":"blocked_v4","elem":[{"elem":{"val":{"prefix":{"addr":"203.0.113.0","len":24}},"counter":{"packets":15,"bytes":900}}},{"elem":{"val":"198.51.100.7","counter":{"packets":7,"bytes":420}}}]}}]}`),
			"blocked_v4_conn": []byte(`{"nftables":[{"set":{"name":"blocked_v4_conn","elem":[{"elem":{"val":{"prefix":{"addr":"203.0.113.0","len":24}},"counter":{"packets":3,"bytes":180}}},{"elem":{"val":"198.51.100.7","counter":{"packets":0,"bytes":0}}}]}}]}`),
		},
	}
	m.runner = sr
	hits1 := m.ReadHits(ctx)
	if len(hits1) != 2 {
		t.Fatalf("expected 2 hit entries, got %+v", hits1)
	}
	hitByID := map[int64]wire.IPBlockHit{}
	for _, h := range hits1 {
		hitByID[h.EntryID] = h
	}
	if hitByID[1].Count != 3 || hitByID[1].Packets != 15 {
		t.Fatalf("expected entry 1 Count=3 Packets=15, got %+v", hitByID[1])
	}
	if hitByID[3].Count != 0 || hitByID[3].Packets != 7 {
		t.Fatalf("expected entry 3 Count=0 Packets=7 (existing conn packets not counted as conn attempts), got %+v", hitByID[3])
	}
	// 相同数值再次读取，增量应为 0
	if hits2 := m.ReadHits(ctx); len(hits2) != 0 {
		t.Fatalf("expected 0 delta hits on unchanged counter, got %+v", hits2)
	}
	m.runner = r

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

type setAwareRunner struct {
	outputs map[string][]byte
}

func (r *setAwareRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	if len(args) > 0 {
		setName := args[len(args)-1]
		if out, ok := r.outputs[setName]; ok {
			return out, nil
		}
	}
	return nil, nil
}

type rejectTimeoutRunner struct {
	scripts []string
}

func (r *rejectTimeoutRunner) Run(_ context.Context, stdin string, _ ...string) ([]byte, error) {
	r.scripts = append(r.scripts, stdin)
	if strings.Contains(stdin, "flags interval,timeout") {
		return nil, errors.New("Error: Could not process rule: Operation not supported")
	}
	return nil, nil
}

func TestIPBlockManagerLeaseFallbackAndForceDelete(t *testing.T) {
	ctx := context.Background()
	r := &rejectTimeoutRunner{}
	m := NewIPBlockManagerWithRunner(r, nil)
	v4 := []ipblock.ActivePrefix{{EntryID: 1, Prefix: netip.MustParsePrefix("203.0.113.9/32")}}

	if !m.LeaseEnabled() {
		t.Fatalf("expected LeaseEnabled=true initially")
	}
	// 第一次 Sync：尝试 interval,timeout 失败，自动退回无租约脚本并成功
	if _, err := m.Sync(ctx, []int{443}, nil, v4, nil, nil, nil); err != nil {
		t.Fatalf("Sync with fallback: %v", err)
	}
	if len(r.scripts) != 2 {
		t.Fatalf("expected 2 nft attempts (lease + fallback), got %d", len(r.scripts))
	}
	if m.LeaseEnabled() {
		t.Fatalf("expected LeaseEnabled=false after fallback")
	}
	if strings.Contains(r.scripts[1], "timeout") {
		t.Fatalf("fallback script should not contain timeout:\n%s", r.scripts[1])
	}

	// 第二次 Sync：直接使用无租约脚本（1 次 nft 调用）
	before := len(r.scripts)
	if _, err := m.Sync(ctx, []int{443}, nil, v4, nil, nil, nil); err != nil {
		t.Fatalf("second Sync after fallback: %v", err)
	}
	// 期间会先 readHitsLocked(list blocked_v4 / blocked_v4_conn)，最后一条是 -f - 脚本
	last := r.scripts[len(r.scripts)-1]
	if strings.Contains(last, "timeout") || len(r.scripts) <= before {
		t.Fatalf("expected direct non-lease sync, got:\n%s", last)
	}

	// ForceDelete 必须直接删表
	if err := m.ForceDelete(ctx); err != nil {
		t.Fatalf("ForceDelete: %v", err)
	}
	if !strings.Contains(r.scripts[len(r.scripts)-1], "delete table inet zproxy_ipblock") {
		t.Fatalf("expected ForceDelete to delete table, got:\n%s", r.scripts[len(r.scripts)-1])
	}
}
