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

	// 未收到 ack 时第二次采集：增量与未确认数据合并，seq 递增
	now = now.Add(30 * time.Second)
	r2, err := rep1.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "socks", Up: 50, Down: 300},
	}, nil)
	if err != nil {
		t.Fatalf("collect 2: %v", err)
	}
	if r2.Seq <= r1.Seq || len(r2.Items) != 1 || r2.Items[0].Up != 150 || r2.Items[0].Down != 800 {
		t.Fatalf("unexpected merged report 2: %+v", r2)
	}

	// 模拟进程重启：重新加载 pending 文件并重发
	rep2, err := traffic.NewReporterWithNow(path, func() time.Time { return now })
	if err != nil {
		t.Fatalf("reload reporter: %v", err)
	}
	pending, ok := rep2.Pending(nil)
	if !ok || pending.Seq != r2.Seq || len(pending.Items) != 1 || pending.Items[0].Down != 800 {
		t.Fatalf("reloaded pending mismatch: ok=%v rep=%+v", ok, pending)
	}

	// 收到旧 seq 的 ack 不删除
	if err := rep2.Ack(r1.Seq); err != nil {
		t.Fatalf("old ack: %v", err)
	}
	if _, ok := rep2.Pending(nil); !ok {
		t.Fatalf("old seq ack should not clear newer pending")
	}

	// 收到匹配的 seq ack -> 删除 pending 文件
	if err := rep2.Ack(r2.Seq); err != nil {
		t.Fatalf("matching ack: %v", err)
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

	// Merge second delta before ack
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
	if len(r2.Outbounds) != 2 || len(r2.RuleHits) != 2 {
		t.Fatalf("unexpected merged r2: %+v", r2)
	}

	// Reload from disk (simulating restart)
	rep2, err := traffic.NewReporterWithNow(path, func() time.Time { return now })
	if err != nil {
		t.Fatalf("reload reporter: %v", err)
	}
	pending, ok := rep2.Pending(nil)
	if !ok || pending.Seq != r2.Seq {
		t.Fatalf("pending reload failed: ok=%v rep=%+v", ok, pending)
	}
	obMap := map[string]wire.OutboundTraffic{}
	for _, ob := range pending.Outbounds {
		obMap[ob.Tag] = ob
	}
	if obMap["out-1"].Up != 150 || obMap["out-1"].Down != 500 || obMap["direct"].Down != 20 {
		t.Fatalf("reloaded outbounds mismatch: %+v", obMap)
	}
	hitMap := map[int64]uint64{}
	for _, h := range pending.RuleHits {
		hitMap[h.RuleID] = h.Count
	}
	if hitMap[7] != 5 || hitMap[8] != 5 {
		t.Fatalf("reloaded rule hits mismatch: %+v", hitMap)
	}

	if err := rep2.Ack(r2.Seq); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if _, ok := rep2.Pending(nil); ok {
		t.Fatalf("expected pending cleared after ack")
	}
}
