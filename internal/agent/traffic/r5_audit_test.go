package traffic

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/core/stats"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestR5_01_AckWALReplayPreservesLastAckedSeqAcrossRestart 复现 R5-01 路径一：
// 溢出分段存在时，队头经 NACK 拆批重排为更高 Seq；随后主控 ACK 全部重排后的队头窗口，
// 在最后一次 ACK 写入 WAL 后、refill 写新 checkpoint 前进程崩溃重启。
// 旧代码 WAL 回放不推进 sf.LastAckedSeq，导致重启后 refill 的溢出分段仍带旧 Seq 被主控按重复丢弃；
// 修复后每个唯一载荷在真实主控 store 中恰好 applied 一次，按用户与方向字节完全守恒。
func TestR5_01_AckWALReplayPreservesLastAckedSeqAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "master.db")
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open master store: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "r501-node", Address: "127.0.0.1", TokenHash: "tokhash-r501"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	u1, err := st.CreateUser(ctx, store.User{Name: "r501-u1", Enabled: true, SubToken: "sub-r501-1", UUID: "11111111-1111-1111-1111-111111111501", SocksUser: "r501-u1", SocksPass: "p1"})
	if err != nil {
		t.Fatalf("create u1: %v", err)
	}
	u2, err := st.CreateUser(ctx, store.User{Name: "r501-u2", Enabled: true, SubToken: "sub-r501-2", UUID: "22222222-2222-2222-2222-222222221501", SocksUser: "r501-u2", SocksPass: "p2"})
	if err != nil {
		t.Fatalf("create u2: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:   node.ID,
		Tag:      "vless-r501",
		Protocol: "vless",
		Port:     443,
		Enabled:  true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	if sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID}); err == nil && len(sns) > 0 {
		if p, perr := st.CreatePlan(ctx, store.Plan{Name: "p-r501", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: []int64{sns[0].ID}}); perr == nil {
			_, _, _ = st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u1.ID, PlanID: p.ID}, nil)
			_, _, _ = st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u2.ID, PlanID: p.ID}, nil)
		}
	}

	pendingPath := filepath.Join(dir, "traffic-pending.json")
	baseHour := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseHour

	var crashOnLastAck bool
	crashErr := errors.New("simulated crash after last head-window ACK WAL append")
	r1, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4),
		WithMaxBackfillAge(30*24*time.Hour),
		WithWALCompactThresholds(100, 10*1024*1024), // 确保 ACK 走 WAL 而非立即压缩
		WithCrashHook(func(point string) error {
			if crashOnLastAck && point == "after_wal_append" {
				return crashErr
			}
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("new r1: %v", err)
	}

	var expU1Up, expU1Down, expU2Up, expU2Down uint64
	// 8 个不同 UTC 小时，强制产生 spillFiles 与 tailBatches；第 0 小时含 2 个用户便于 NACK MaxItems=1 拆批
	for h := 0; h < 8; h++ {
		now = baseHour.Add(time.Duration(h) * time.Hour)
		var items []stats.Item
		if h == 0 {
			items = []stats.Item{
				{UserID: u1.ID, InboundTag: inb.Tag, Up: 1000, Down: 2000},
				{UserID: u2.ID, InboundTag: inb.Tag, Up: 300, Down: 400},
			}
		} else {
			items = []stats.Item{
				{UserID: u1.ID, InboundTag: inb.Tag, Up: uint64(500 + h*10), Down: uint64(600 + h*10)},
			}
		}
		for _, it := range items {
			if it.UserID == u1.ID {
				expU1Up += it.Up
				expU1Down += it.Down
			} else {
				expU2Up += it.Up
				expU2Down += it.Down
			}
		}
		if _, err := r1.CollectAndSave(items, nil); err != nil {
			t.Fatalf("collect hour %d: %v", h, err)
		}
	}
	if r1.SpillFileCount() == 0 {
		t.Fatalf("expected spill segments created")
	}

	// 队头触发 NACK 拆批，使当前内存窗口整体重排到更高 Seq（此时 checkpoint 中 LastAckedSeq 仍为 0）
	head, ok := r1.Pending(nil)
	if !ok || len(head.Items) != 2 {
		t.Fatalf("expected splittable head, ok=%v len=%d", ok, len(head.Items))
	}
	res, err := r1.NackResplitEx(wire.TrafficNack{Seq: head.Seq, MaxItems: 1, Reason: "batch_too_large"})
	if err != nil || !res.Split {
		t.Fatalf("NackResplitEx failed: res=%+v err=%v", res, err)
	}

	// 计算重排后当前队头内存窗口大小，逐个发送给真实主控并在最后一个窗口批次 ACK 写完 WAL 后注入崩溃
	r1.mu.Lock()
	headWinLen := len(r1.batches)
	r1.mu.Unlock()
	if headWinLen < 2 {
		t.Fatalf("expected head window >= 2 after split, got %d", headWinLen)
	}

	var prevSeq uint64
	ingestOne := func(rep wire.TrafficReport) {
		if rep.Seq <= prevSeq {
			t.Fatalf("R5-01: non-monotonic seq %d <= %d", rep.Seq, prevSeq)
		}
		prevSeq = rep.Seq
		applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(
			ctx, node.ID, rep.Seq, rep.Time,
			rep.Items, rep.Forwards, rep.ConnEvents,
			rep.Outbounds, rep.RuleHits, rep.NetSnapshots,
			now.Unix(), true, time.UTC, nil,
		)
		if err != nil {
			t.Fatalf("master ingest seq=%d: %v", rep.Seq, err)
		}
		if !applied {
			t.Fatalf("R5-01: master dropped seq=%d as duplicate (applied=false)!", rep.Seq)
		}
	}

	for i := 0; i < headWinLen; i++ {
		rep, ok := r1.Pending(nil)
		if !ok {
			t.Fatalf("expected pending batch %d/%d", i, headWinLen)
		}
		ingestOne(rep)
		if i == headWinLen-1 {
			crashOnLastAck = true
		}
		err := r1.Ack(rep.Seq)
		if i == headWinLen-1 {
			if !errors.Is(err, crashErr) {
				t.Fatalf("expected injected crash on last head-window ACK, got %v", err)
			}
			// 模拟进程直接被杀：仅释放 flock，不写新 checkpoint
			r1.mu.Lock()
			if r1.lockFile != nil {
				releaseSpoolLock(r1.lockFile, "")
				r1.lockFile = nil
			}
			r1.mu.Unlock()
			break
		}
		if err != nil {
			t.Fatalf("ack %d: %v", i, err)
		}
	}

	// 重启新世代 Reporter：从 active-*.json + active-*.wal 恢复并回放全部剩余 spill/tail 批次
	r2, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4),
		WithMaxBackfillAge(30*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("restart r2: %v", err)
	}
	defer r2.Close()

	replayedAfterRestart := 0
	for {
		rep, ok := r2.Pending(nil)
		if !ok {
			break
		}
		ingestOne(rep)
		if err := r2.Ack(rep.Seq); err != nil {
			t.Fatalf("r2 ack seq=%d: %v", rep.Seq, err)
		}
		replayedAfterRestart++
	}
	if replayedAfterRestart == 0 {
		t.Fatalf("expected remaining spill/tail batches replayed after restart")
	}

	// 核对真实主控 DB 中两用户入账精确守恒
	var gotU1Up, gotU1Down, gotU2Up, gotU2Down uint64
	if err := st.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM traffic_hourly WHERE user_id = ?`, u1.ID).Scan(&gotU1Up, &gotU1Down); err != nil {
		t.Fatalf("query u1: %v", err)
	}
	if err := st.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(up),0), COALESCE(SUM(down),0) FROM traffic_hourly WHERE user_id = ?`, u2.ID).Scan(&gotU2Up, &gotU2Down); err != nil {
		t.Fatalf("query u2: %v", err)
	}
	if gotU1Up != expU1Up || gotU1Down != expU1Down || gotU2Up != expU2Up || gotU2Down != expU2Down {
		t.Fatalf("R5-01 billing mismatch after WAL ACK restart: u1=(%d,%d) want (%d,%d); u2=(%d,%d) want (%d,%d)",
			gotU1Up, gotU1Down, expU1Up, expU1Down, gotU2Up, gotU2Down, expU2Up, expU2Down)
	}
}

// TestR5_01_NormalRestartPromotesTailBatchesAboveExistingBatches 复现 R5-01 路径二：
// 最后一个溢出段已重编号进 batches（SpillFiles 已空），但 TailBatches 仍持有旧的低 Seq，此时正常重启。
// 旧代码直接将 TailBatches 追加进 batches 恢复出倒序导致主控丢账；修复后必须按严格递增水位晋升。
func TestR5_01_NormalRestartPromotesTailBatchesAboveExistingBatches(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	spoolDir := filepath.Join(dir, "traffic-spool")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatalf("mkdir spool: %v", err)
	}
	now := time.Unix(1_760_000_000, 0)

	// 构造已退出父世代的 active 文件：Batches 已重排为 5000/5001，SpillFiles 为空，TailBatches 仍带旧低 Seq 1000/1001
	activePath := filepath.Join(spoolDir, "active-oldgen.json")
	sf := spoolFile{
		Version:      spoolSchemaVersion,
		GenID:        "oldgen",
		PID:          99999,
		Epoch:        3,
		LastSeq:      5001,
		LastAckedSeq: 4999,
		Batches: []trafficBatch{
			{Seq: 5000, Time: now.Unix(), Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 100, Down: 200}}},
			{Seq: 5001, Time: now.Unix() + 60, Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 110, Down: 210}}},
		},
		TailBatches: []trafficBatch{
			{Seq: 1000, Time: now.Unix() + 120, Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 300, Down: 400}}},
			{Seq: 1001, Time: now.Unix() + 180, Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 310, Down: 410}}},
		},
	}
	if err := writeSpoolFileAtomic(activePath, sf); err != nil {
		t.Fatalf("write active: %v", err)
	}

	r, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }), WithMaxBackfillAge(30*24*time.Hour))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	var prevSeq, gotUp, gotDown uint64
	count := 0
	for {
		rep, ok := r.Pending(nil)
		if !ok {
			break
		}
		if rep.Seq <= prevSeq {
			t.Fatalf("R5-01(tail-promote): out-of-order seq %d <= %d at batch %d", rep.Seq, prevSeq, count)
		}
		prevSeq = rep.Seq
		for _, it := range rep.Items {
			gotUp += it.Up
			gotDown += it.Down
		}
		if err := r.Ack(rep.Seq); err != nil {
			t.Fatalf("ack seq=%d: %v", rep.Seq, err)
		}
		count++
	}
	if count != 4 || gotUp != 820 || gotDown != 1220 {
		t.Fatalf("R5-01(tail-promote): got count=%d up=%d down=%d, want 4/820/1220", count, gotUp, gotDown)
	}
}

// TestR5_03_ExpiredSpillPruneCommitsCheckpointBeforeUnlinkAndGCsOrphans 复现 R5-03：
// 1. 若过期清理时 checkpoint 写入失败，不得预先删除磁盘上的过期分段（避免重启后旧清单引用已删段被 H03 卡死）；
// 2. 若 checkpoint 已提交（不再引用过期段）但在删除文件前崩溃，重启后过期段不会复活、会被孤儿 GC 清理，且新鲜批次可正常发送。
func TestR5_03_ExpiredSpillPruneCommitsCheckpointBeforeUnlinkAndGCsOrphans(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	baseHour := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseHour

	var crashAfterPruneCheckpoint bool
	crashErr := errors.New("simulated crash after prune checkpoint before unlink")

	r1, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4),
		WithMaxBackfillAge(7*24*time.Hour),
		WithCrashHook(func(point string) error {
			if crashAfterPruneCheckpoint && point == "after_prune_spill_checkpoint_before_remove" {
				return crashErr
			}
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("new r1: %v", err)
	}

	// 写入 8 个不同 UTC 小时，生成磁盘 spill 分段
	for h := 0; h < 8; h++ {
		now = baseHour.Add(time.Duration(h) * time.Hour)
		if _, err := r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 100, Down: 200}}, nil); err != nil {
			t.Fatalf("collect h=%d: %v", h, err)
		}
	}
	if r1.SpillFileCount() == 0 {
		t.Fatalf("expected spill segments created")
	}
	r1.mu.Lock()
	initialSpills := append([]string(nil), r1.spillFiles...)
	r1.mu.Unlock()

	// 推进时钟到 8 天后（全部旧段均过期），阶段一：注入 checkpoint 目录同步失败，确认过期段文件未被提前删除
	now = baseHour.Add(8 * 24 * time.Hour)
	prevSync := onSyncDir
	onSyncDir = func(string) error { return errors.New("injected checkpoint sync failure") }
	_, err = r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 777, Down: 888}}, nil)
	onSyncDir = prevSync
	if err == nil {
		t.Fatalf("expected checkpoint failure when onSyncDir fails")
	}
	for _, fn := range initialSpills {
		if _, serr := os.Stat(filepath.Join(r1.SpoolDir(), fn)); serr != nil {
			t.Fatalf("R5-03: expired spill %s must NOT be unlinked before checkpoint commits: %v", fn, serr)
		}
	}

	// 阶段二：恢复目录同步，但注入「checkpoint 提交后、unlink 过期段前」崩溃
	crashAfterPruneCheckpoint = true
	_, err = r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 999, Down: 1111}}, nil)
	if !errors.Is(err, crashErr) {
		t.Fatalf("expected crash at after_prune_spill_checkpoint_before_remove, got %v", err)
	}
	// 确认此时旧过期段文件仍在磁盘上（尚未 unlink）
	for _, fn := range initialSpills {
		if _, serr := os.Stat(filepath.Join(r1.SpoolDir(), fn)); serr != nil {
			t.Fatalf("expected expired spill %s still on disk at crash point: %v", fn, serr)
		}
	}
	// 模拟崩溃：释放锁不写新文件
	r1.mu.Lock()
	if r1.lockFile != nil {
		releaseSpoolLock(r1.lockFile, "")
		r1.lockFile = nil
	}
	r1.mu.Unlock()

	// 重启 r2：孤儿过期段应被自动 GC，不会复活，且新鲜批次（777/888 与 999/1111）无需人工介入即可正常发送
	r2, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(4),
		WithMaxBackfillAge(7*24*time.Hour),
	)
	if err != nil {
		t.Fatalf("restart r2: %v", err)
	}
	defer r2.Close()

	for _, fn := range initialSpills {
		if _, serr := os.Stat(filepath.Join(r2.SpoolDir(), fn)); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("R5-03: orphan expired spill %s should be GC'd on startup, stat err=%v", fn, serr)
		}
	}

	var gotUp, gotDown uint64
	for {
		rep, ok := r2.Pending(nil)
		if !ok {
			break
		}
		for _, it := range rep.Items {
			gotUp += it.Up
			gotDown += it.Down
		}
		if err := r2.Ack(rep.Seq); err != nil {
			t.Fatalf("r2 ack seq=%d: %v", rep.Seq, err)
		}
	}
	if gotUp != 777+999 || gotDown != 888+1111 {
		t.Fatalf("R5-03: fresh batches blocked or expired resurrected: got up=%d down=%d, want %d/%d",
			gotUp, gotDown, 777+999, 888+1111)
	}
}

// TestR5_04_CompactionPreservesPerEntityFirstSeenTimeForScopeAuth 复现 R5-04 Agent 端压缩身份问题：
// 同一 UTC 小时内，用户 1 在 14:05 有流量，用户 2 在 14:40 才获授权并于 14:45/14:55 产生流量。
// 压缩合并后，用户 2 所在批次的时间戳必须是其自身首次出现时间（14:45），绝不得被拉回用户 1 的 14:05，
// 防止主控按批次时间戳做授权校验时误拒用户 2 的合法流量。
func TestR5_04_CompactionPreservesPerEntityFirstSeenTimeForScopeAuth(t *testing.T) {
	baseHour := int64(1_760_000_000/3600) * 3600
	t1405 := baseHour + 5*60
	t1415 := baseHour + 15*60
	t1440Grant := baseHour + 40*60
	t1445 := baseHour + 45*60
	t1455 := baseHour + 55*60

	group := []trafficBatch{
		{
			Time:  t1405,
			Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 1000, Down: 2000}},
		},
		{
			Time:  t1415,
			Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 1500, Down: 2500}},
		},
		{
			Time: t1445,
			Items: []wire.TrafficItem{
				{UserID: 1, InboundTag: "vless", Up: 500, Down: 500},
				{UserID: 2, InboundTag: "vless", Up: 3000, Down: 4000},
			},
		},
		{
			Time:  t1455,
			Items: []wire.TrafficItem{{UserID: 2, InboundTag: "vless", Up: 500, Down: 600}},
		},
	}

	compacted := aggregateBatchGroup(group, DefaultBatchLimits())
	if len(compacted) != 2 {
		t.Fatalf("R5-04: expected 2 time-partitioned batches (14:05 for u1, 14:45 for u2), got %d", len(compacted))
	}

	var u1Up, u1Down, u2Up, u2Down uint64
	for _, b := range compacted {
		for _, it := range b.Items {
			switch it.UserID {
			case 1:
				if b.Time != t1405 {
					t.Fatalf("R5-04: user 1 batch time=%d, want %d", b.Time, t1405)
				}
				u1Up += it.Up
				u1Down += it.Down
			case 2:
				// 关键断言：用户 2 所在批次时间必须 >= 14:40（实际应为 14:45），绝不得被拉回 14:05
				if b.Time < t1440Grant {
					t.Fatalf("R5-04: user 2 compacted batch time=%d pulled before grant time=%d (14:05=%d)!",
						b.Time, t1440Grant, t1405)
				}
				if b.Time != t1445 {
					t.Fatalf("R5-04: user 2 batch time=%d, want %d", b.Time, t1445)
				}
				u2Up += it.Up
				u2Down += it.Down
			}
		}
	}
	if u1Up != 3000 || u1Down != 5000 || u2Up != 3500 || u2Down != 4600 {
		t.Fatalf("R5-04: byte totals mismatch: u1=(%d,%d) want (3000,5000); u2=(%d,%d) want (3500,4600)",
			u1Up, u1Down, u2Up, u2Down)
	}
}
