package nft

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeCall struct {
	stdin string
	args  []string
}

type fakeRunner struct {
	calls  []fakeCall
	stdout []byte
	err    error
}

func (f *fakeRunner) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, fakeCall{
		stdin: stdin,
		args:  append([]string(nil), args...),
	})
	return f.stdout, f.err
}

func TestSyncPortHopsAndClear(t *testing.T) {
	// 初始链不存在时，探测返回错误；后续写规则与清空均成功
	r := &fakeRunner{}
	probeMissing := true
	m := NewWithRunner(runnerFunc(func(ctx context.Context, stdin string, args ...string) ([]byte, error) {
		r.calls = append(r.calls, fakeCall{stdin: stdin, args: append([]string(nil), args...)})
		if probeMissing && len(args) >= 2 && args[0] == "list" && args[1] == "chain" {
			return nil, errors.New("No such file or directory")
		}
		return nil, nil
	}), nil)
	ctx := context.Background()

	// M28：首次空列表先探测内核链（不存在时不写规则），第二次空列表直接走快路径不再调用 nft
	if err := m.SyncPortHops(ctx, nil); err != nil {
		t.Fatalf("empty initial SyncPortHops: %v", err)
	}
	if len(r.calls) != 1 || r.calls[0].args[0] != "list" {
		t.Fatalf("expected 1 list-chain probe on empty initial sync, got %+v", r.calls)
	}
	if err := m.SyncPortHops(ctx, nil); err != nil {
		t.Fatalf("second empty SyncPortHops: %v", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("expected fast-path (no extra nft calls) after reconciled, got %d", len(r.calls))
	}
	r.calls = nil

	// 写入两条规则，验证按 tag 排序且仅操作 table inet zproxy 的 prerouting 链
	err := m.SyncPortHops(ctx, []PortHopRule{
		{Tag: "hy2-b", PortStart: 30000, PortEnd: 30099, TargetPort: 18107},
		{Tag: "hy2-a", PortStart: 20000, PortEnd: 20099, TargetPort: 18106},
	})
	if err != nil {
		t.Fatalf("SyncPortHops: %v", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("expected 1 nft call, got %d", len(r.calls))
	}
	want := strings.Join([]string{
		"add table inet zproxy",
		"add chain inet zproxy prerouting { type nat hook prerouting priority dstnat; policy accept; }",
		"flush chain inet zproxy prerouting",
		`add rule inet zproxy prerouting udp dport 20000-20099 redirect to :18106 comment "zproxy:hop:hy2-a"`,
		`add rule inet zproxy prerouting udp dport 30000-30099 redirect to :18107 comment "zproxy:hop:hy2-b"`,
		"",
	}, "\n")
	if r.calls[0].stdin != want {
		t.Fatalf("unexpected nft script:\ngot:\n%s\nwant:\n%s", r.calls[0].stdin, want)
	}

	// 清空规则时，flush prerouting 链且不再包含 add rule
	if err := m.SyncPortHops(ctx, nil); err != nil {
		t.Fatalf("clear SyncPortHops: %v", err)
	}
	if len(r.calls) != 2 {
		t.Fatalf("expected 2 nft calls, got %d", len(r.calls))
	}
	if strings.Contains(r.calls[1].stdin, "add rule") {
		t.Fatalf("expected no add rule on clear, got:\n%s", r.calls[1].stdin)
	}
	if !strings.Contains(r.calls[1].stdin, "flush chain inet zproxy prerouting") {
		t.Fatalf("expected flush chain on clear, got:\n%s", r.calls[1].stdin)
	}
}

type runnerFunc func(ctx context.Context, stdin string, args ...string) ([]byte, error)

func (f runnerFunc) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	return f(ctx, stdin, args...)
}

func TestM28SyncPortHopsReconcilesStaleChainOnStartup(t *testing.T) {
	// 模拟 Agent 崩溃重启：新 Manager 进程内 hasPortHops=false，但内核中残留 prerouting 链
	var calls []fakeCall
	m := NewWithRunner(runnerFunc(func(_ context.Context, stdin string, args ...string) ([]byte, error) {
		calls = append(calls, fakeCall{stdin: stdin, args: append([]string(nil), args...)})
		if len(args) >= 2 && args[0] == "list" && args[1] == "chain" {
			return []byte("table inet zproxy { chain prerouting { udp dport 20000-20099 redirect to :18106 } }\n"), nil
		}
		return nil, nil
	}), nil)

	ctx := context.Background()
	if err := m.SyncPortHops(ctx, nil); err != nil {
		t.Fatalf("SyncPortHops(nil) with stale chain: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 nft calls (probe + flush), got %d: %+v", len(calls), calls)
	}
	if !strings.Contains(calls[1].stdin, "flush chain inet zproxy prerouting") {
		t.Fatalf("expected flush chain on stale prerouting, got:\n%s", calls[1].stdin)
	}
	// 第二次空同步走快路径，不再重复调用 nft
	if err := m.SyncPortHops(ctx, nil); err != nil {
		t.Fatalf("second SyncPortHops(nil): %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected fast-path after reconciliation, got %d calls", len(calls))
	}
}

func TestPortCountersLifecycleAndRead(t *testing.T) {
	r := &fakeRunner{}
	m := NewWithRunner(r, nil)
	ctx := context.Background()

	// 创建两个端口计数（带重复端口，验证去重与排序）
	if err := m.EnsurePortCounters(ctx, []int{21002, 21001, 21002}); err != nil {
		t.Fatalf("EnsurePortCounters: %v", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("expected 1 call, got %d", len(r.calls))
	}
	s1 := r.calls[0].stdin
	for _, substr := range []string{
		"add table inet zproxy",
		"add chain inet zproxy snell_in",
		"add chain inet zproxy snell_out",
		"add counter inet zproxy snell_in_21001",
		"add counter inet zproxy snell_out_21001",
		`add rule inet zproxy snell_in tcp dport 21001 counter name "snell_in_21001"`,
		`add rule inet zproxy snell_in udp dport 21001 counter name "snell_in_21001"`,
		`add rule inet zproxy snell_out tcp sport 21002 counter name "snell_out_21002"`,
		`add rule inet zproxy snell_out udp sport 21002 counter name "snell_out_21002"`,
	} {
		if !strings.Contains(s1, substr) {
			t.Fatalf("script missing %q:\n%s", substr, s1)
		}
	}

	// 删除 21001，保留 21002
	if err := m.DeletePortCounters(ctx, []int{21001}); err != nil {
		t.Fatalf("DeletePortCounters: %v", err)
	}
	s2 := r.calls[1].stdin
	if !strings.Contains(s2, "delete counter inet zproxy snell_in_21001") ||
		!strings.Contains(s2, "delete counter inet zproxy snell_out_21001") {
		t.Fatalf("expected delete counter for 21001:\n%s", s2)
	}
	if strings.Contains(s2, "delete counter inet zproxy snell_in_21002") {
		t.Fatalf("must not delete active counter 21002:\n%s", s2)
	}

	// 读取计数器 JSON
	r.stdout = []byte(`{
		"nftables": [
			{"metainfo": {"version": "1.0.6", "json_schema_version": 1}},
			{"counter": {"family": "inet", "name": "snell_in_21002", "table": "zproxy", "bytes": 12345}},
			{"counter": {"family": "inet", "name": "snell_out_21002", "table": "zproxy", "bytes": 67890}},
			{"counter": {"family": "inet", "name": "other_table_cnt", "table": "other", "bytes": 999}}
		]
	}`)
	got, err := m.ReadPortCounters(ctx)
	if err != nil {
		t.Fatalf("ReadPortCounters: %v", err)
	}
	if len(got) != 1 || got[21002].UpBytes != 12345 || got[21002].DownBytes != 67890 {
		t.Fatalf("unexpected counters: %+v", got)
	}

	// Close 清理整张 zproxy 表
	r.stdout = nil
	if err := m.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	last := r.calls[len(r.calls)-1].stdin
	if last != "add table inet zproxy\ndelete table inet zproxy\n" {
		t.Fatalf("unexpected Close script:\n%s", last)
	}
}

func TestSyncPortHopsValidationAndErrors(t *testing.T) {
	r := &fakeRunner{err: ErrNoPermission}
	m := NewWithRunner(r, nil)
	ctx := context.Background()

	// 非法端口范围直接拦截，不调 nft
	if err := m.SyncPortHops(ctx, []PortHopRule{{Tag: "bad", PortStart: 30000, PortEnd: 20000, TargetPort: 443}}); err == nil {
		t.Fatalf("expected validation error for start > end")
	}
	if len(r.calls) != 0 {
		t.Fatalf("expected 0 calls on invalid range")
	}

	// 权限错误透传
	err := m.SyncPortHops(ctx, []PortHopRule{{Tag: "hy2", PortStart: 20000, PortEnd: 20010, TargetPort: 443}})
	if !errors.Is(err, ErrNoPermission) {
		t.Fatalf("expected ErrNoPermission, got %v", err)
	}

	// 缺少 nft 二进制时返回 ErrUnavailable
	er := &execRunner{lookPath: func(string) (string, error) { return "", errors.New("not found") }}
	m2 := NewWithRunner(er, nil)
	if err := m2.Available(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable, got %v", err)
	}
}
