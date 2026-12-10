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

	rep1, err := traffic.NewReporterWithNow(path, func() time.Time { return now })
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
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("pending file should exist: %v", err)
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

	// 模拟进程重启：重新加载 pending 文件，先重发 r1（不重复计费）
	rep2, err := traffic.NewReporterWithNow(path, func() time.Time { return now })
	if err != nil {
		t.Fatalf("reload reporter: %v", err)
	}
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
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("pending file should be deleted after ack, err=%v", err)
	}
}

func TestReporterOutboundTrafficAndRuleHitsPersistResend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep1, err := traffic.NewReporterWithNow(path, func() time.Time { return now })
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
	rep2, err := traffic.NewReporterWithNow(path, func() time.Time { return now })
	if err != nil {
		t.Fatalf("reload reporter: %v", err)
	}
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
