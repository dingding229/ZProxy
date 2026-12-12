package traffic_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"zproxy/internal/agent/traffic"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

// 复现 R-01：NackResplit 给拆分后的子批分配了比后续未发送批次更大的 Seq，
// 导致主控按 seq <= last_traffic_seq 静默丢弃后续全部批次。
func TestReview_R01_NackResplitCausesSeqInversion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithBatchLimits(traffic.BatchLimits{MaxItems: 4, MaxBytes: 64 * 1024}),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer rep.Close()

	// 8 条拆成 2 批：B0(seq=S1, 4条), B1(seq=S2, 4条)
	snap := make([]stats.Item, 8)
	for i := range snap {
		snap[i] = stats.Item{UserID: int64(i + 1), InboundTag: "inb-1", Up: 100, Down: 200}
	}
	head, err := rep.CollectAndSave(snap, nil)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	// 主控 NACK B0，要求 MaxItems=2 -> 拆成 S0, S1，且 B1 必须同步重排为严格递增的新 Seq
	split, err := rep.NackResplit(wire.TrafficNack{Seq: head.Seq, Reason: "batch_too_large", MaxItems: 2})
	if err != nil || !split {
		t.Fatalf("nack resplit failed: split=%v err=%v", split, err)
	}

	// 模拟主控严格按 seq <= lastSeq 去重
	var masterLastSeq uint64
	var masterAcceptedItems int
	for {
		b, ok := rep.Pending(nil)
		if !ok {
			break
		}
		if b.Seq <= masterLastSeq {
			t.Errorf("seq inversion: got seq=%d <= masterLastSeq=%d (master silently drops %d items!)",
				b.Seq, masterLastSeq, len(b.Items))
		} else {
			masterLastSeq = b.Seq
			masterAcceptedItems += len(b.Items)
		}
		if err := rep.Ack(b.Seq); err != nil {
			t.Fatalf("ack %d: %v", b.Seq, err)
		}
	}
	if masterAcceptedItems != 8 {
		t.Fatalf("master accepted %d/8 items (dropped %d due to seq inversion)", masterAcceptedItems, 8-masterAcceptedItems)
	}
}

// 复现 R-03：当单次采样条目数 > MaxItems 时，coalesceTailBatches 相邻合并全部失败，
// 导致队列长度突破 maxQueuedBatches 无上限增长。
func TestReview_R03_CoalesceBypassedAboveMaxBatchItems(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	const maxItems = 10
	const maxQueued = 6
	rep, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithBatchLimits(traffic.BatchLimits{MaxItems: maxItems, MaxBytes: 1 << 20}),
		traffic.WithMaxQueuedBatches(maxQueued),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer rep.Close()

	// 每次采样 12 个活跃用户（> maxItems=10），拆成 10 + 2 两批；同一小时内采样 10 次
	snap := make([]stats.Item, 12)
	for i := range snap {
		snap[i] = stats.Item{UserID: int64(i + 1), InboundTag: "inb-1", Up: 10, Down: 20}
	}
	for round := 0; round < 10; round++ {
		now = now.Add(30 * time.Second)
		if _, err := rep.CollectAndSave(snap, nil); err != nil {
			t.Fatalf("round %d collect: %v", round, err)
		}
	}

	if got := rep.QueueLen(); got > maxQueued {
		t.Fatalf("queue bypassed maxQueuedBatches: got=%d want<=%d", got, maxQueued)
	}

	// 同时验证合并后 Seq 严格递增且总字节零丢失（10 rounds * 12 users * (10 up + 20 down)）
	var prevSeq, totalUp, totalDown uint64
	for {
		b, ok := rep.Pending(nil)
		if !ok {
			break
		}
		if b.Seq <= prevSeq {
			t.Fatalf("seq not strictly increasing after coalesce: prev=%d cur=%d", prevSeq, b.Seq)
		}
		prevSeq = b.Seq
		for _, it := range b.Items {
			totalUp += it.Up
			totalDown += it.Down
		}
		if err := rep.Ack(b.Seq); err != nil {
			t.Fatalf("ack: %v", err)
		}
	}
	if totalUp != 1200 || totalDown != 2400 {
		t.Fatalf("coalesced bytes mismatch: up=%d down=%d want 1200/2400", totalUp, totalDown)
	}
}

// 复现 R-04：运行期 adoptHandoffsLocked 接管旧版 traffic-pending.json 时忽略原 st.Seq，
// 若主控已入账 st.Seq 但旧父未收到 ACK，子进程分配新 Seq 会导致双倍计费。
func TestReview_R04_AdoptLegacyPendingInRuntimeDoubleBills(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_700_000_100, 0)

	rep, err := traffic.NewReporter(legacyPath, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer rep.Close()

	// 模拟旧版 0.0.16 父进程在子进程启动后落盘了一个带原 Seq=1700000000000 的未确认 pending
	const oldSeq uint64 = 1_700_000_000_000
	legacy := map[string]any{
		"seq":   oldSeq,
		"time":  1_700_000_000,
		"items": []wire.TrafficItem{{UserID: 7, InboundTag: "inb-1", Up: 500, Down: 1000}},
	}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(legacyPath, raw, 0o600); err != nil {
		t.Fatalf("write legacy pending: %v", err)
	}

	if _, err := rep.AdoptHandoffs(); err != nil {
		t.Fatalf("adopt handoffs: %v", err)
	}
	b, ok := rep.Pending(nil)
	if !ok {
		t.Fatalf("expected adopted batch")
	}
	if b.Seq != oldSeq {
		t.Fatalf("adopted legacy pending changed seq from %d to %d -> master will double-bill!", oldSeq, b.Seq)
	}
}

// 复现 R-05：死父遗留的 active-*.json（较老 Seq）被子进程运行期接管后不得破坏 Seq 单调性，
// 且当队头已在途（Pending 已调用）时绝不得插到 batches[0] 之前破坏 ACK 匹配。
func TestReview_R05_AdoptOutOfOrderSeqGetsDroppedByMaster(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_700_000_100, 0)

	child, err := traffic.NewReporter(legacyPath, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new child reporter: %v", err)
	}
	defer child.Close()

	// 子进程已产生较新批次 B_child(seq >= 1700000100000)
	childBatch, err := child.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "inb-1", Up: 10, Down: 20}}, nil)
	if err != nil {
		t.Fatalf("child collect: %v", err)
	}

	// 1. 队头尚未发送时接管死父遗留 active-dead.json（较老 Seq）
	spoolDir := filepath.Join(dir, "traffic-spool")
	deadFile := filepath.Join(spoolDir, "active-dead-parent.json")
	deadSpool := map[string]any{
		"version":  2,
		"gen_id":   "dead-parent",
		"pid":      999999,
		"last_seq": childBatch.Seq - 1000,
		"batches": []map[string]any{{
			"seq":   childBatch.Seq - 1000,
			"time":  1_700_000_050,
			"items": []wire.TrafficItem{{UserID: 2, InboundTag: "inb-1", Up: 999, Down: 888}},
		}},
	}
	raw, _ := json.Marshal(deadSpool)
	if err := os.WriteFile(deadFile, raw, 0o600); err != nil {
		t.Fatalf("write dead active spool: %v", err)
	}

	if _, err := child.AdoptHandoffs(); err != nil {
		t.Fatalf("adopt handoffs: %v", err)
	}

	// 2. 触发 Pending() 使队头进入在途态，再注入一个更老 Seq 的滞后 handoff-*-pre.json：
	//    绝不得插到在途 batches[0] 之前，且 Ack(inFlight.Seq) 必须正常命中并推进队列。
	inFlight, ok := child.Pending(nil)
	if !ok {
		t.Fatalf("expected head pending")
	}
	latePreFile := filepath.Join(spoolDir, "handoff-late-pre.json")
	latePre := map[string]any{
		"version":  2,
		"gen_id":   "late-parent",
		"pid":      888888,
		"last_seq": inFlight.Seq - 500,
		"batches": []map[string]any{{
			"seq":   inFlight.Seq - 500,
			"time":  1_700_000_060,
			"items": []wire.TrafficItem{{UserID: 3, InboundTag: "inb-1", Up: 111, Down: 222}},
		}},
	}
	raw2, _ := json.Marshal(latePre)
	if err := os.WriteFile(latePreFile, raw2, 0o600); err != nil {
		t.Fatalf("write late pre: %v", err)
	}
	if _, err := child.AdoptHandoffs(); err != nil {
		t.Fatalf("adopt late pre: %v", err)
	}
	// 在途 batches[0] 必须仍是 inFlight.Seq
	stillHead, ok := child.Pending(nil)
	if !ok || stillHead.Seq != inFlight.Seq {
		t.Fatalf("in-flight head mutated by runtime handoff: got=%d want=%d", stillHead.Seq, inFlight.Seq)
	}

	var prevSeq uint64
	var seenUsers int
	for {
		b, ok := child.Pending(nil)
		if !ok {
			break
		}
		if b.Seq <= prevSeq {
			t.Fatalf("adopted batch has out-of-order seq=%d after prevSeq=%d (will be dropped by master)", b.Seq, prevSeq)
		}
		prevSeq = b.Seq
		seenUsers += len(b.Items)
		if err := child.Ack(b.Seq); err != nil {
			t.Fatalf("ack: %v", err)
		}
	}
	if seenUsers != 3 {
		t.Fatalf("expected all 3 users delivered in monotonic seq order, got %d", seenUsers)
	}
}

// 复现 R-06：降级回旧版 Agent 时，traffic-last-seq 与旧版 traffic-pending.json 均同步导出。
func TestReview_R06_DowngradeSyncsLastSeqAndExportsLegacyPending(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "traffic-pending.json")
	lastSeqPath := filepath.Join(dir, "traffic-last-seq")
	now := time.Unix(1_700_000_000, 0)

	rep, err := traffic.NewReporter(legacyPath, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer rep.Close()

	r1, err := rep.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s1", Up: 100, Down: 200}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if _, err := rep.CollectAndSave([]stats.Item{{UserID: 2, InboundTag: "s1", Up: 300, Down: 400}}, nil); err != nil {
		t.Fatal(err)
	}

	if err := rep.ExportLegacyForDowngrade(); err != nil {
		t.Fatalf("export legacy for downgrade: %v", err)
	}

	bSeq, err := os.ReadFile(lastSeqPath)
	if err != nil {
		t.Fatalf("traffic-last-seq missing after downgrade export: %v", err)
	}
	gotSeq, err := strconv.ParseUint(strings.TrimSpace(string(bSeq)), 10, 64)
	if err != nil || gotSeq <= r1.Seq {
		t.Fatalf("unexpected traffic-last-seq: got=%d err=%v (r1=%d)", gotSeq, err, r1.Seq)
	}

	bPend, err := os.ReadFile(legacyPath)
	if err != nil {
		t.Fatalf("traffic-pending.json missing after downgrade export: %v", err)
	}
	var exported map[string]any
	if err := json.Unmarshal(bPend, &exported); err != nil {
		t.Fatalf("parse exported legacy pending: %v", err)
	}
	if uint64(exported["seq"].(float64)) != r1.Seq {
		t.Fatalf("exported head seq mismatch: got=%v want=%d", exported["seq"], r1.Seq)
	}
	if exported["buffered"] == nil {
		t.Fatalf("expected buffered field populated with second batch")
	}
}

// 复现 R-07：不可再拆分的单条批次收到反复 NACK 时，先返回有界退避，达到上限后隔离至 rejected 文件并解除队列阻塞。
func TestReview_R07_UnsplittableNackBackoffAndQuarantine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithMaxNackRetries(3),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rep.Close()

	// B0：仅 1 条记录（不可再拆分），B1：正常后续批次
	b0, err := rep.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "bad", Up: 10, Down: 20}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if _, err := rep.CollectAndSave([]stats.Item{{UserID: 2, InboundTag: "good", Up: 30, Down: 40}}, nil); err != nil {
		t.Fatal(err)
	}

	// 前 2 次返回有界退避且不隔离
	for attempt := 1; attempt <= 2; attempt++ {
		res, err := rep.NackResplitEx(wire.TrafficNack{Seq: b0.Seq, Reason: "batch_too_large"})
		if err != nil || res.Split || res.Quarantined || res.Backoff <= 0 || res.Retries != attempt {
			t.Fatalf("attempt %d unexpected nack result: %+v err=%v", attempt, res, err)
		}
	}
	// 第 3 次隔离到 rejected-*.json 并解除队列阻塞
	res3, err := rep.NackResplitEx(wire.TrafficNack{Seq: b0.Seq, Reason: "batch_too_large"})
	if err != nil || !res3.Quarantined || res3.RejectedPath == "" {
		t.Fatalf("attempt 3 expected quarantine, got %+v err=%v", res3, err)
	}
	if _, err := os.Stat(res3.RejectedPath); err != nil {
		t.Fatalf("expected rejected file on disk: %v", err)
	}
	next, ok := rep.Pending(nil)
	if !ok || len(next.Items) != 1 || next.Items[0].UserID != 2 {
		t.Fatalf("expected queue unblocked to user 2, got ok=%v next=%+v", ok, next)
	}
}

// 复现 R-09：验证增量 WAL 追加避免每次采样/ACK 全量重写，且重启后可完整重放恢复。
func TestReview_R09_WALAppendAvoidsFullRewriteAndRecoversAfterCrash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep1, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithWALCompactThresholds(100, 4<<20),
	)
	if err != nil {
		t.Fatal(err)
	}

	var wantDown uint64
	for i := 0; i < 20; i++ {
		now = now.Add(30 * time.Second)
		down := uint64((i + 1) * 100)
		wantDown += down
		if _, err := rep1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s1", Up: 10, Down: down}}, nil); err != nil {
			t.Fatalf("collect %d: %v", i, err)
		}
	}

	ops, walBytes, compactions := rep1.WALStats()
	if compactions != 1 || ops != 19 || walBytes <= 0 {
		t.Fatalf("expected 1 initial checkpoint + 19 WAL appends, got ops=%d bytes=%d compactions=%d", ops, walBytes, compactions)
	}

	// 模拟崩溃重启：仅释放锁，不触发压缩，验证新进程从 checkpoint + .wal 完整恢复全部 20 批
	_ = rep1.Close()
	rep2, err := traffic.NewReporter(path, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("reload from checkpoint+wal: %v", err)
	}
	defer rep2.Close()

	var gotDown uint64
	var batches int
	for {
		b, ok := rep2.Pending(nil)
		if !ok {
			break
		}
		batches++
		for _, it := range b.Items {
			gotDown += it.Down
		}
		if err := rep2.Ack(b.Seq); err != nil {
			t.Fatalf("ack: %v", err)
		}
	}
	if batches != 20 || gotDown != wantDown {
		t.Fatalf("WAL recovery mismatch: batches=%d/20 down=%d/%d", batches, gotDown, wantDown)
	}
}
