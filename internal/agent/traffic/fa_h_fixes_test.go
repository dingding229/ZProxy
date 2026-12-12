package traffic

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/core/stats"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestFAH01_SpillPlusNackResplitKeepsAllBatchesBilledInMasterStore 复现 FA-H-01：
// 溢出分段（spillFiles + tailBatches）存在时队头收到 traffic.nack 触发 NackResplitEx 重排 Seq，
// 随后全部批次回放到真实主控 store.IngestTrafficReportFullWithNet，所有内存与溢出流量均必须 100% 入账（旧代码溢出段全部被主控按旧 Seq 丢弃）。
func TestFAH01_SpillPlusNackResplitKeepsAllBatchesBilledInMasterStore(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "master.db")
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open master store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	node, err := st.CreateNode(ctx, "fah01-node", "127.0.0.1", "tokhash-fah01")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	user, err := st.CreateUser(ctx, store.User{Name: "fah01-user", Enabled: true, SubToken: "sub-fah01-1", UUID: "11111111-1111-1111-1111-111111111111", SocksUser: "fah01-u1", SocksPass: "p1"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	u2, err := st.CreateUser(ctx, store.User{Name: "fah01-user2", Enabled: true, SubToken: "sub-fah01-2", UUID: "22222222-2222-2222-2222-222222222222", SocksUser: "fah01-u2", SocksPass: "p2"})
	if err != nil {
		t.Fatalf("create user2: %v", err)
	}
	inb, err := st.CreateInbound(ctx, store.Inbound{
		NodeID:   node.ID,
		Tag:      "vless-fah01",
		Protocol: "vless",
		Port:     443,
		Enabled:  true,
	}, []int64{user.ID, u2.ID})
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	pendingPath := filepath.Join(dir, "traffic-pending.json")
	baseHour := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseHour

	r, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4), // 强制产生 spillFiles 与 tailBatches
		WithMaxBackfillAge(30*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	var expectedUp, expectedDown uint64
	// 10 个不同 UTC 小时，每小时 2 条记录（使队头可被 NACK MaxItems=1 拆分）
	for h := 0; h < 10; h++ {
		now = baseHour.Add(time.Duration(h) * time.Hour)
		items := []stats.Item{
			{UserID: user.ID, InboundTag: inb.Tag, Up: uint64(1000 + h*10), Down: uint64(2000 + h*10)},
			{UserID: user.ID, InboundTag: inb.Tag, Up: uint64(300 + h*5), Down: uint64(400 + h*5)},
		}
		// 用不同入站标签？不，同用户同入站会在 buildInputBatch 合并，用两个用户确保队头有 2 条可拆！
		if h == 0 {
			items[1].UserID = u2.ID
		} else {
			items = items[:1]
		}
		for _, it := range items {
			expectedUp += it.Up
			expectedDown += it.Down
		}
		if _, err := r.CollectAndSave(items, nil); err != nil {
			t.Fatalf("collect hour %d: %v", h, err)
		}
	}
	if r.SpillFileCount() == 0 {
		t.Fatalf("expected spill segments created for 10 hours with maxQueued=4")
	}

	// 队头触发 NACK 拆批（MaxItems=1）
	head, ok := r.Pending(nil)
	if !ok || len(head.Items) != 2 {
		t.Fatalf("expected splittable head with 2 items, ok=%v len=%d", ok, len(head.Items))
	}
	res, err := r.NackResplitEx(wire.TrafficNack{Seq: head.Seq, MaxItems: 1, Reason: "batch_too_large"})
	if err != nil || !res.Split {
		t.Fatalf("expected head resplit, res=%+v err=%v", res, err)
	}

	// 逐批发送到真实主控 store 并 ACK
	var prevSeq uint64
	for step := 0; step < 100; step++ {
		rep, ok := r.Pending(nil)
		if !ok {
			break
		}
		if rep.Seq <= prevSeq {
			t.Fatalf("FA-H-01 seq non-monotonic at step %d: seq=%d <= prev=%d", step, rep.Seq, prevSeq)
		}
		prevSeq = rep.Seq
		applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(
			ctx, node.ID, rep.Seq, rep.Time,
			rep.Items, rep.Forwards, rep.ConnEvents,
			rep.Outbounds, rep.RuleHits, rep.NetSnapshots,
			now.Unix(), true, time.UTC, nil,
		)
		if err != nil {
			t.Fatalf("ingest seq=%d: %v", rep.Seq, err)
		}
		if !applied {
			t.Fatalf("FA-H-01: master dropped batch seq=%d as duplicate!", rep.Seq)
		}
		if err := r.Ack(rep.Seq); err != nil {
			t.Fatalf("ack seq=%d: %v", rep.Seq, err)
		}
	}

	// 校验主控 SQLite traffic_hourly 总入账字节数与发送总量精确相等
	var gotUp, gotDown uint64
	if err := st.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM traffic_hourly`).Scan(&gotUp, &gotDown); err != nil {
		t.Fatalf("query traffic_hourly sum: %v", err)
	}
	if gotUp != expectedUp || gotDown != expectedDown {
		t.Fatalf("FA-H-01 master store billing mismatch: got up=%d down=%d, want up=%d down=%d", gotUp, gotDown, expectedUp, expectedDown)
	}
}

// TestFAH02_PathA_AdoptEmptyBatchesWithSpillFilesPreservesAllData 复现 FA-H-02 路径 A：
// 接管 sf.Batches 为空但 sf.SpillFiles / sf.TailBatches 非空的文件时，不得因 len(imported)==0 提前返回而丢弃溢出分段。
func TestFAH02_PathA_AdoptEmptyBatchesWithSpillFilesPreservesAllData(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	spoolDir := filepath.Join(dir, "traffic-spool")
	now := time.Unix(1_760_000_000, 0)

	// 构造一个独立 spill 分段文件 + 一个 Batches 为空的 pre-handoff
	spillName := "spill-oldgen-000001.json"
	if err := writeSpoolFileAtomic(filepath.Join(spoolDir, spillName), spoolFile{
		Version: spoolSchemaVersion,
		GenID:   "oldgen",
		LastSeq: 200,
		Batches: []trafficBatch{{
			Seq:   150,
			Time:  now.Unix(),
			Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 3000, Down: 4000}},
		}},
	}); err != nil {
		t.Fatalf("write spill: %v", err)
	}
	if err := writeSpoolFileAtomic(filepath.Join(spoolDir, "handoff-oldgen-pre.json"), spoolFile{
		Version:     spoolSchemaVersion,
		GenID:       "oldgen",
		LastSeq:     250,
		TransferID:  "pre-oldgen",
		Batches:     nil, // 关键：队头窗口恰好为空
		SpillFiles:  []string{spillName},
		TailBatches: []trafficBatch{{Seq: 250, Time: now.Add(time.Hour).Unix(), Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 500, Down: 600}}}},
	}); err != nil {
		t.Fatalf("write pre-handoff: %v", err)
	}

	r, err := NewReporter(pendingPath, WithNow(func() time.Time { return now.Add(2 * time.Hour) }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	var m simMaster
	m.drain(t, r)
	if m.up != 3500 || m.down != 4600 {
		t.Fatalf("FA-H-02 Path A lost spill/tail data: got up=%d down=%d, want up=3500 down=4600", m.up, m.down)
	}
}

// TestFAH02_PathB_AdoptDrainHandoffWhileSpilledPreservesOrder 复现 FA-H-02 路径 B：
// 当前进程已有 spillFiles 时接管父进程 Unsent=true 的 drain-handoff，必须追加到 tailBatches 而不是插在 spillFiles 之前，
// 防止高 Seq 尾批抢先发送导致整个 spillFiles 被主控按旧 Seq 丢弃。
func TestFAH02_PathB_AdoptDrainHandoffWhileSpilledPreservesOrder(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	spoolDir := filepath.Join(dir, "traffic-spool")
	baseHour := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseHour

	r, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4),
		WithMaxBackfillAge(30*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	var expectedUp, expectedDown uint64
	for h := 0; h < 8; h++ {
		now = baseHour.Add(time.Duration(h) * time.Hour)
		up, down := uint64(100*(h+1)), uint64(200*(h+1))
		expectedUp += up
		expectedDown += down
		if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: up, Down: down}}, nil); err != nil {
			t.Fatalf("collect %d: %v", h, err)
		}
	}
	if r.SpillFileCount() == 0 {
		t.Fatalf("expected spill files")
	}

	// 写入一份 Unsent=true 的 drain-handoff（777/888）
	expectedUp += 777
	expectedDown += 888
	if err := writeSpoolFileAtomic(filepath.Join(spoolDir, "handoff-parent-drain.json"), spoolFile{
		Version:    spoolSchemaVersion,
		GenID:      "parent",
		Unsent:     true,
		TransferID: "drain-parent",
		Batches:    []trafficBatch{{Time: now.Add(time.Minute).Unix(), Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 777, Down: 888}}}},
	}); err != nil {
		t.Fatalf("write drain handoff: %v", err)
	}
	if _, err := r.AdoptHandoffs(); err != nil {
		t.Fatalf("AdoptHandoffs: %v", err)
	}

	var m simMaster
	m.drain(t, r)
	if m.up != expectedUp || m.down != expectedDown {
		t.Fatalf("FA-H-02 Path B lost spilled batches after drain adopt: got up=%d down=%d, want up=%d down=%d", m.up, m.down, expectedUp, expectedDown)
	}
}

// TestFAH03_CorruptOrMissingSpillSegmentHaltsWithoutSkippingAndResumesAfterRestore 复现 FA-H-03 / R4-H03：
// 磁盘分段缺失或损坏时，refillFromSpillLocked 严禁越过该段，必须保留清单与原件、记录带 gen_id/segment/err 的 ERROR 日志、
// 拒绝降级导出；当损坏/缺失分段修复还原后，自动按原 FIFO 顺序继续上报全部流量，0 字节丢失。
func TestFAH03_CorruptOrMissingSpillSegmentHaltsWithoutSkippingAndResumesAfterRestore(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	spoolDir := filepath.Join(dir, "traffic-spool")
	baseHour := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseHour

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	r, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4),
		WithMaxBackfillAge(30*24*time.Hour),
		WithLogger(logger),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	// 写入 10 个不同小时（总计 1000/2000），产生 >=2 个 spill 分段
	for h := 0; h < 10; h++ {
		now = baseHour.Add(time.Duration(h) * time.Hour)
		if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 100, Down: 200}}, nil); err != nil {
			t.Fatalf("collect %d: %v", h, err)
		}
	}
	if r.SpillFileCount() < 2 {
		t.Fatalf("expected >=2 spill files, got %d", r.SpillFileCount())
	}

	// 备份第 1 个 spill 文件后将其删除（模拟缺段）
	r.mu.Lock()
	missingName := r.spillFiles[0]
	r.mu.Unlock()
	missingPath := filepath.Join(spoolDir, missingName)
	backupBytes, err := os.ReadFile(missingPath)
	if err != nil {
		t.Fatalf("read spill backup: %v", err)
	}
	if err := os.Remove(missingPath); err != nil {
		t.Fatalf("remove spill: %v", err)
	}

	// 缺段时降级导出必须失败（R4-H03）
	if err := r.ExportLegacyForDowngrade(); err == nil {
		t.Fatalf("R4-H03: ExportLegacyForDowngrade must fail when a spill segment is missing")
	}

	// 排空内存队头 2 批后遇到缺段：必须停止且不得越过缺段，清单保留，并输出 ERROR 诊断日志
	var m simMaster
	for i := 0; i < 10; i++ {
		rep, ok := r.Pending(nil)
		if !ok {
			break
		}
		m.ingest(rep)
		_ = r.Ack(rep.Seq)
	}
	if r.SpillFileCount() < 2 {
		t.Fatalf("R4-H03: missing spill segment was skipped! remaining spills=%d", r.SpillFileCount())
	}
	if !r.Degraded() || r.LastPersistErr() == nil {
		t.Fatalf("R4-H03: reporter must record degraded + diagnostic error on missing spill")
	}
	if !strings.Contains(logBuf.String(), "level=ERROR") || !strings.Contains(logBuf.String(), missingName) {
		t.Fatalf("R4-H03: expected ERROR log naming %s, got: %s", missingName, logBuf.String())
	}

	// 还原缺段文件后，再次 drain 必须精确补齐全部 1000/2000 字节
	if err := os.WriteFile(missingPath, backupBytes, 0o600); err != nil {
		t.Fatalf("restore spill: %v", err)
	}
	m.drain(t, r)
	if m.up != 1000 || m.down != 2000 {
		t.Fatalf("R4-H03 restore mismatch: got up=%d down=%d, want up=1000 down=2000", m.up, m.down)
	}
}

// TestR4_H02_NewSampleAfterLastSpillLoadedDoesNotJumpTailBatches 复现 R4-H02：
// 最后一个磁盘段装入 batches 后（spillFiles 为空但 tailBatches 仍有旧尾批），新采样必须追加到 tailBatches 而非 batches，
// 绝不允许新采样越过旧尾批推进主控水位导致旧尾批被主控按重复 Seq 丢弃。
func TestR4_H02_NewSampleAfterLastSpillLoadedDoesNotJumpTailBatches(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	baseHour := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseHour

	r, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4), // half=2: 写 5 批 -> batches=[0,1], spill=[2,3,4]; 再写第 6 批 -> tail=[5]
		WithMaxBackfillAge(30*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	var expectedUp, expectedDown uint64
	for h := 0; h < 6; h++ {
		now = baseHour.Add(time.Duration(h) * time.Hour)
		up, down := uint64(100*(h+1)), uint64(200*(h+1))
		expectedUp += up
		expectedDown += down
		if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: up, Down: down}}, nil); err != nil {
			t.Fatalf("collect %d: %v", h, err)
		}
	}

	// 排空内存队头 2 批，触发最后一段 spill 装入 batches（此时 spillFiles 为空但 tailBatches 非空）
	var m simMaster
	for i := 0; i < 2; i++ {
		rep, ok := r.Pending(nil)
		if !ok {
			t.Fatalf("expected head batch %d", i)
		}
		m.ingest(rep)
		if err := r.Ack(rep.Seq); err != nil {
			t.Fatalf("ack %d: %v", i, err)
		}
	}
	// 关键时刻：插入新采样 7，绝不能插到 tailBatches 之前！
	now = baseHour.Add(6 * time.Hour)
	expectedUp += 700
	expectedDown += 1400
	if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 700, Down: 1400}}, nil); err != nil {
		t.Fatalf("collect during tail refill: %v", err)
	}

	m.drain(t, r)
	if m.up != expectedUp || m.down != expectedDown {
		t.Fatalf("R4-H02 tail batch jumped/dropped: got up=%d down=%d, want up=%d down=%d (seqs=%v)",
			m.up, m.down, expectedUp, expectedDown, m.seqs)
	}
}

// TestR4_H10_SealDrainHandoffFailurePreservesNewSnapshot 复现 R4-H10：
// SealDrainHandoff 写盘失败时，新采集的排空尾批不得随局部变量丢失，必须回存队列并可在恢复后完整上报。
func TestR4_H10_SealDrainHandoffFailurePreservesNewSnapshot(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_760_000_000, 0)

	r, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 1000, Down: 2000}}, nil); err != nil {
		t.Fatalf("collect: %v", err)
	}

	// 注入目录同步失败使 SealDrainHandoff 失败
	prev := onSyncDir
	onSyncDir = func(string) error { return os.ErrPermission }
	_, err = r.SealDrainHandoff([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 500, Down: 600}}, nil, nil, 0, nil, nil, nil)
	onSyncDir = prev
	if err == nil {
		t.Fatalf("expected SealDrainHandoff to fail on dir sync error")
	}

	// 解除故障后排空队列，旧 1000/2000 与新排空尾批 500/600 必须全部保住
	var m simMaster
	m.drain(t, r)
	if m.up != 1500 || m.down != 2600 {
		t.Fatalf("R4-H10 SealDrainHandoff lost new snapshot on error: got up=%d down=%d, want up=1500 down=2600", m.up, m.down)
	}
}

// TestR4_M02_ExportLegacyRefusesLossyNetSnapshotsAndCrossHour 复现 R4-M02：
// 存在网卡快照或跨 UTC 小时尾批时，ExportLegacyForDowngrade 必须拒绝有损导出并保留全部源文件。
func TestR4_M02_ExportLegacyRefusesLossyNetSnapshotsAndCrossHour(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	baseHour := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseHour

	r, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	// 1. 含 NetSnapshots → 必须拒绝导出
	if _, err := r.CollectAndSaveAllWithNet(
		[]stats.Item{{UserID: 1, InboundTag: "vless", Up: 100, Down: 200}},
		nil, nil, 0, nil, nil,
		[]wire.NetCounterSnapshot{{Time: now.Unix(), RxTotal: 1000, TxTotal: 2000}},
		nil,
	); err != nil {
		t.Fatalf("collect net: %v", err)
	}
	if err := r.ExportLegacyForDowngrade(); err == nil {
		t.Fatalf("R4-M02: ExportLegacyForDowngrade must refuse batches containing NetSnapshots")
	}

	// 2. 清空后写入跨 3 个 UTC 小时的批次 → 尾批跨小时必须拒绝导出
	rep, _ := r.Pending(nil)
	_ = r.Ack(rep.Seq)
	for h := 0; h < 3; h++ {
		now = baseHour.Add(time.Duration(h) * time.Hour)
		if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 10, Down: 20}}, nil); err != nil {
			t.Fatalf("collect hour %d: %v", h, err)
		}
	}
	if err := r.ExportLegacyForDowngrade(); err == nil {
		t.Fatalf("R4-M02: ExportLegacyForDowngrade must refuse cross-hour buffered tail")
	}
}

// TestR4_M06_ExpiredSpillSegmentsPrunedDuringLongOffline 复现 R4-M06：
// 连续离线超过 7 天时，超出保留窗口的最老磁盘分段在后续采样时自动按时间清理并统计 expiredBatches/expiredBytes。
func TestR4_M06_ExpiredSpillSegmentsPrunedDuringLongOffline(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	baseHour := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseHour

	r, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4),
		WithMaxBackfillAge(7*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	// 写入 6 个第 0 天批次产生 spill
	for h := 0; h < 6; h++ {
		now = baseHour.Add(time.Duration(h) * time.Hour)
		if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 100, Down: 200}}, nil); err != nil {
			t.Fatalf("collect day0 %d: %v", h, err)
		}
	}
	spillsBefore := r.SpillFileCount()
	if spillsBefore == 0 {
		t.Fatalf("expected spill files")
	}

	// 快进到第 10 天写入新批次，最老过期分段应自动清理
	now = baseHour.Add(10 * 24 * time.Hour)
	if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 50, Down: 60}}, nil); err != nil {
		t.Fatalf("collect day10: %v", err)
	}
	expBatches, expBytes := r.ExpiredStats()
	if expBatches == 0 || expBytes == 0 {
		t.Fatalf("R4-M06: expected expired spill segments pruned and counted, got batches=%d bytes=%d", expBatches, expBytes)
	}
}

// TestFAH04_PendingPrunesExpiredThenImmediatelyRefillsSpill 复现 FA-H-04：
// 内存队头全部过期被 prune 清空后，Pending() 必须在同一次调用中立即从 spillFiles 加载未过期分段返回，不得延迟 30s。
func TestFAH04_PendingPrunesExpiredThenImmediatelyRefillsSpill(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	baseHour := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseHour

	r, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4),
		WithMaxBackfillAge(7*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	// 先写入 5 个 10 天前的批次触发溢出，其中前 2 个留在内存队头
	oldBase := baseHour.Add(-10 * 24 * time.Hour)
	for i := 0; i < 5; i++ {
		now = oldBase.Add(time.Duration(i) * time.Hour)
		if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 10, Down: 20}}, nil); err != nil {
			t.Fatalf("collect old %d: %v", i, err)
		}
	}
	// 再把时钟拨回当前，写入 2 个新鲜批次（进入 tailBatches）
	now = baseHour
	if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 999, Down: 888}}, nil); err != nil {
		t.Fatalf("collect fresh: %v", err)
	}

	// 单次 Pending() 调用必须淘汰旧批次并立即从 spill/tail 加载出新鲜批次 999/888
	rep, ok := r.Pending(nil)
	if !ok {
		t.Fatalf("FA-H-04: Pending() returned false after pruning expired head instead of refilling fresh spill/tail")
	}
	if len(rep.Items) != 1 || rep.Items[0].Up != 999 || rep.Items[0].Down != 888 {
		t.Fatalf("FA-H-04: expected fresh batch 999/888, got %+v", rep.Items)
	}
}
