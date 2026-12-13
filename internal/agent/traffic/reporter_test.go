package traffic_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/agent/traffic"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

func TestReporterPendingPersistResendAndAck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep1, err := traffic.NewReporter(path, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}

	// 第一次采集并落盘
	r1, err := rep1.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "socks", Up: 100, Down: 500},
	}, nil)
	if err != nil {
		t.Fatalf("collect 1: %v", err)
	}
	if r1.Seq == 0 || len(r1.Items) != 1 || r1.Items[0].Down != 500 {
		t.Fatalf("unexpected report 1: %+v", r1)
	}
	if _, err := os.Stat(rep1.ActiveFilePath()); err != nil {
		t.Fatalf("active spool file should exist: %v", err)
	}

	// 未收到 ack 时第二次采集：原在途批次 Seq 与数据保持不变（防止主控重复入库），新增量暂存到 buffered 并落盘。
	now = now.Add(30 * time.Second)
	r2, err := rep1.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "socks", Up: 50, Down: 300},
	}, nil)
	if err != nil {
		t.Fatalf("collect 2: %v", err)
	}
	if r2.Seq != r1.Seq || len(r2.Items) != 1 || r2.Items[0].Up != 100 || r2.Items[0].Down != 500 {
		t.Fatalf("in-flight batch must stay immutable before ack: r1=%+v r2=%+v", r1, r2)
	}

	// 模拟进程重启：旧进程退出释放 flock，新进程重新加载并先重发 r1（不重复计费）
	_ = rep1.Close()
	rep2, err := traffic.NewReporter(path, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("reload reporter: %v", err)
	}
	defer rep2.Close()
	pending, ok := rep2.Pending(nil)
	if !ok || pending.Seq != r1.Seq || len(pending.Items) != 1 || pending.Items[0].Down != 500 {
		t.Fatalf("reloaded in-flight pending mismatch: ok=%v rep=%+v", ok, pending)
	}

	// 收到不匹配 seq 的 ack 不删除
	if err := rep2.Ack(r1.Seq + 999); err != nil {
		t.Fatalf("wrong ack: %v", err)
	}
	if _, ok := rep2.Pending(nil); !ok {
		t.Fatalf("mismatched seq ack should not clear pending")
	}

	// 收到 r1.Seq ack -> 清除 r1 并自动将 buffered 提升为新批次（seq > r1.Seq，仅含新增 50/300）
	if err := rep2.Ack(r1.Seq); err != nil {
		t.Fatalf("ack r1: %v", err)
	}
	promoted, ok := rep2.Pending(nil)
	if !ok || promoted.Seq <= r1.Seq || len(promoted.Items) != 1 || promoted.Items[0].Up != 50 || promoted.Items[0].Down != 300 {
		t.Fatalf("promoted buffered batch mismatch: ok=%v rep=%+v", ok, promoted)
	}

	// 收到提升批次的 ack -> 删除 pending 文件
	if err := rep2.Ack(promoted.Seq); err != nil {
		t.Fatalf("ack promoted: %v", err)
	}
	if _, ok := rep2.Pending(nil); ok {
		t.Fatalf("pending should be cleared after matching ack")
	}
	if rep2.QueueLen() != 0 {
		t.Fatalf("queue should be empty after ack, got %d", rep2.QueueLen())
	}
	if _, err := os.Stat(rep2.ActiveFilePath()); err != nil {
		t.Fatalf("active spool file should persist last_seq watermark after ack, err=%v", err)
	}
}

func TestReporterOutboundTrafficAndRuleHitsPersistResend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep1, err := traffic.NewReporter(path, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}

	r1, err := rep1.CollectAndSaveAll(
		nil, nil, nil, 0,
		[]wire.OutboundTraffic{{Tag: "out-1", Up: 100, Down: 200}},
		[]wire.RuleHit{{RuleID: 7, Count: 3}},
		nil,
	)
	if err != nil {
		t.Fatalf("collect 1: %v", err)
	}
	if len(r1.Outbounds) != 1 || r1.Outbounds[0].Down != 200 || len(r1.RuleHits) != 1 || r1.RuleHits[0].Count != 3 {
		t.Fatalf("unexpected r1: %+v", r1)
	}

	// Second delta before ack is buffered without mutating r1
	now = now.Add(30 * time.Second)
	r2, err := rep1.CollectAndSaveAll(
		nil, nil, nil, 0,
		[]wire.OutboundTraffic{{Tag: "out-1", Up: 50, Down: 300}, {Tag: "direct", Up: 10, Down: 20}},
		[]wire.RuleHit{{RuleID: 7, Count: 2}, {RuleID: 8, Count: 5}},
		nil,
	)
	if err != nil {
		t.Fatalf("collect 2: %v", err)
	}
	if r2.Seq != r1.Seq || len(r2.Outbounds) != 1 || len(r2.RuleHits) != 1 {
		t.Fatalf("in-flight r1 should stay immutable: %+v", r2)
	}

	// Reload from disk (simulating restart), ack r1, verify buffered promoted with exact second delta
	_ = rep1.Close()
	rep2, err := traffic.NewReporter(path, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("reload reporter: %v", err)
	}
	defer rep2.Close()
	if err := rep2.Ack(r1.Seq); err != nil {
		t.Fatalf("ack r1: %v", err)
	}
	p2, ok := rep2.Pending(nil)
	if !ok || p2.Seq <= r1.Seq || len(p2.Outbounds) != 2 || len(p2.RuleHits) != 2 {
		t.Fatalf("unexpected promoted outbound/rulehits batch: ok=%v p2=%+v", ok, p2)
	}
	if err := rep2.Ack(p2.Seq); err != nil {
		t.Fatalf("ack p2: %v", err)
	}
	if _, ok := rep2.Pending(nil); ok {
		t.Fatalf("expected pending cleared after ack")
	}
}

func TestReporterDiskFullPreservesInMemoryTrafficWithoutDuplicateSeq(t *testing.T) {
	// 启动时路径合法；随后将子目录替换为普通文件模拟运行期持久落盘失败（等价 ENOSPC / EROFS）。
	tmp := t.TempDir()
	subDir := filepath.Join(tmp, "sub")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badPath := filepath.Join(subDir, "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep, err := traffic.NewReporter(badPath, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	if err := os.RemoveAll(subDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. 首次采集落盘失败，但内存 pending 保留且返回有效 Seq
	r1, err := rep.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "vless", Up: 100, Down: 200},
	}, nil)
	if err == nil {
		t.Fatalf("expected persist error on unwritable path")
	}
	if r1.Seq == 0 || len(r1.Items) != 1 || r1.Items[0].Down != 200 {
		t.Fatalf("expected in-memory report preserved on disk error, got %+v", r1)
	}

	// 2. 仍未 Ack 时第二周期继续落盘失败：r1 的 Seq 与载荷必须保持不变（防重复计费），新流量合入 buffered
	now = now.Add(30 * time.Second)
	r2, err := rep.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "vless", Up: 50, Down: 70},
	}, nil)
	if err == nil {
		t.Fatalf("expected persist error on second collect")
	}
	if r2.Seq != r1.Seq || len(r2.Items) != 1 || r2.Items[0].Up != 100 || r2.Items[0].Down != 200 {
		t.Fatalf("in-flight batch mutated on disk error: r1=%+v r2=%+v", r1, r2)
	}

	// 3. 收到 r1.Seq 的 Ack：buffered 提升为新批次（含第二周期 50/70，Seq > r1.Seq）
	_ = rep.Ack(r1.Seq)
	promoted, ok := rep.Pending(nil)
	if !ok || promoted.Seq <= r1.Seq || len(promoted.Items) != 1 || promoted.Items[0].Up != 50 || promoted.Items[0].Down != 70 {
		t.Fatalf("expected buffered traffic promoted without loss, ok=%v rep=%+v", ok, promoted)
	}
}

func TestReporterLastSeqPersistsAcrossRestartAndClockRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep1, err := traffic.NewReporter(path, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	r1, err := rep1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "a", Up: 10, Down: 20}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rep1.Ack(r1.Seq); err != nil {
		t.Fatal(err)
	}

	// 模拟系统墙钟回拨 1 小时后重启进程
	_ = rep1.Close()
	rolledBack := now.Add(-1 * time.Hour)
	rep2, err := traffic.NewReporter(path, traffic.WithNow(func() time.Time { return rolledBack }))
	if err != nil {
		t.Fatal(err)
	}
	defer rep2.Close()
	r2, err := rep2.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "a", Up: 30, Down: 40}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r2.Seq <= r1.Seq {
		t.Fatalf("expected strictly monotonic seq after clock rollback + restart: r1=%d r2=%d", r1.Seq, r2.Seq)
	}
}
