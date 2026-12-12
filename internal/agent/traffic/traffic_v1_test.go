package traffic_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/agent/traffic"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

func TestH05_SplitByItemCountAndBytesNoSilentDrop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep, err := traffic.NewReporter(path, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}

	// 超过旧版 Agent 10,000 上限且超过主控 4,096 上限：绝不得静默丢弃计费数据
	const totalItems = 10500
	snap := make([]stats.Item, totalItems)
	var wantUp, wantDown uint64
	for i := 0; i < totalItems; i++ {
		up := uint64(i + 1)
		down := uint64((i + 1) * 2)
		snap[i] = stats.Item{
			UserID:     int64(i + 1),
			InboundTag: fmt.Sprintf("inb-%02d", i%10),
			Up:         up,
			Down:       down,
		}
		wantUp += up
		wantDown += down
	}

	if _, err := rep.CollectAndSave(snap, nil); err != nil {
		t.Fatalf("collect large snap: %v", err)
	}
	if rep.QueueLen() < 6 {
		t.Fatalf("expected >= 6 split batches for %d items, got %d", totalItems, rep.QueueLen())
	}

	var gotUp, gotDown uint64
	var gotCount int
	var prevSeq uint64
	for {
		batch, ok := rep.Pending(nil)
		if !ok {
			break
		}
		if batch.Seq <= prevSeq {
			t.Fatalf("batch seq not strictly increasing: prev=%d cur=%d", prevSeq, batch.Seq)
		}
		if batch.Time != now.Unix() {
			t.Fatalf("batch time mismatch: got=%d want=%d", batch.Time, now.Unix())
		}
		if len(batch.Items) > traffic.DefaultMaxBatchItems {
			t.Fatalf("batch items %d exceeds limit %d", len(batch.Items), traffic.DefaultMaxBatchItems)
		}
		raw, err := json.Marshal(batch)
		if err != nil {
			t.Fatalf("marshal batch: %v", err)
		}
		if len(raw) > traffic.DefaultMaxBatchBytes {
			t.Fatalf("batch bytes %d exceeds limit %d", len(raw), traffic.DefaultMaxBatchBytes)
		}
		for _, it := range batch.Items {
			gotUp += it.Up
			gotDown += it.Down
			gotCount++
		}
		prevSeq = batch.Seq
		if err := rep.Ack(batch.Seq); err != nil {
			t.Fatalf("ack seq %d: %v", batch.Seq, err)
		}
	}
	if gotCount != totalItems || gotUp != wantUp || gotDown != wantDown {
		t.Fatalf("billing mismatch: count=%d/%d up=%d/%d down=%d/%d",
			gotCount, totalItems, gotUp, wantUp, gotDown, wantDown)
	}
}

func TestH05_SplitByEncodedBytesAndNackResplit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	// 条数上限很大但字节上限很小，验证按编码字节数拆分
	rep, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithBatchLimits(traffic.BatchLimits{
			MaxItems: 100,
			MaxBytes: 512,
		}),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	snap := make([]stats.Item, 20)
	var wantDown uint64
	for i := range snap {
		snap[i] = stats.Item{UserID: int64(i + 1), InboundTag: "very-long-inbound-tag-name-for-byte-split", Up: 10, Down: 100}
		wantDown += 100
	}
	r1, err := rep.CollectAndSave(snap, nil)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if rep.QueueLen() <= 1 {
		t.Fatalf("expected byte-limit split into multiple batches, got %d", rep.QueueLen())
	}

	// 模拟主控对队头返回 traffic.nack（进一步要求 MaxItems=1）
	origHeadCount := len(r1.Items)
	if origHeadCount > 1 {
		split, err := rep.NackResplit(wire.TrafficNack{
			Seq:      r1.Seq,
			Reason:   "batch_too_large",
			MaxItems: 1,
		})
		if err != nil || !split {
			t.Fatalf("expected NackResplit to split head batch: split=%v err=%v", split, err)
		}
		head2, ok := rep.Pending(nil)
		if !ok || head2.Seq <= r1.Seq || len(head2.Items) != 1 {
			t.Fatalf("unexpected head after nack resplit: ok=%v head=%+v", ok, head2)
		}
	}

	var gotDown uint64
	for {
		b, ok := rep.Pending(nil)
		if !ok {
			break
		}
		for _, it := range b.Items {
			gotDown += it.Down
		}
		if err := rep.Ack(b.Seq); err != nil {
			t.Fatalf("ack: %v", err)
		}
	}
	if gotDown != wantDown {
		t.Fatalf("total down mismatch after nack resplit: got=%d want=%d", gotDown, wantDown)
	}
}

func TestH06_M15_OfflineQueuePreservesTimeBucketsAndCoalescesBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	base := time.Date(2026, 5, 1, 22, 0, 0, 0, time.UTC)
	now := base

	// 队列上限 4：batches[0] 不可变，batches[1:] 超过上限时优先合并同小时批次
	rep, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithMaxQueuedBatches(4),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}

	// 5 次离线采样：22:00, 22:30, 23:00, 23:30, 次日 00:05
	times := []time.Time{
		base,
		base.Add(30 * time.Minute),
		base.Add(60 * time.Minute),
		base.Add(90 * time.Minute),
		base.Add(125 * time.Minute),
	}
	var wantDown uint64
	for i, ts := range times {
		now = ts
		down := uint64((i + 1) * 1000)
		wantDown += down
		_, err := rep.CollectAndSaveAllWithNet(
			[]stats.Item{{UserID: 1, InboundTag: "s1", Up: 100, Down: down}},
			nil, nil, 0, nil, nil,
			[]wire.NetCounterSnapshot{{Time: ts.Unix(), RxTotal: uint64((i + 1) * 5000), TxTotal: uint64((i + 1) * 2000)}},
			nil,
		)
		if err != nil {
			t.Fatalf("collect %d: %v", i, err)
		}
	}
	if rep.QueueLen() > 4 {
		t.Fatalf("queue length %d exceeded bound 4", rep.QueueLen())
	}

	// 队头必须仍保持第一次采样时间 22:00 与 1000 字节，不被后续采样改写
	var gotDown uint64
	var seenTimes []int64
	var seenNetSnaps int
	for {
		b, ok := rep.Pending(nil)
		if !ok {
			break
		}
		seenTimes = append(seenTimes, b.Time)
		seenNetSnaps += len(b.NetSnapshots)
		for _, it := range b.Items {
			gotDown += it.Down
		}
		if err := rep.Ack(b.Seq); err != nil {
			t.Fatalf("ack: %v", err)
		}
	}
	if gotDown != wantDown {
		t.Fatalf("total down lost during coalescing: got=%d want=%d", gotDown, wantDown)
	}
	if len(seenTimes) < 3 {
		t.Fatalf("expected distinct hour/day buckets preserved, got times=%v", seenTimes)
	}
	if seenTimes[0] != base.Unix() {
		t.Fatalf("first bucket time overwritten: got=%d want=%d", seenTimes[0], base.Unix())
	}
	if seenTimes[len(seenTimes)-1] != times[len(times)-1].Unix() {
		t.Fatalf("next-day bucket time lost: got=%d want=%d", seenTimes[len(seenTimes)-1], times[len(times)-1].Unix())
	}
	if seenNetSnaps < 3 {
		t.Fatalf("expected hourly net snapshots preserved across buckets, got %d", seenNetSnaps)
	}
}

func TestH07_UpgradePerGenSpoolAndDrainHandoff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	parent, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithPID(1001),
		traffic.WithGenID("parent-1001"),
	)
	if err != nil {
		t.Fatalf("new parent: %v", err)
	}
	defer parent.Close()

	// 1. 父进程产生在途批次 pre (1000 bytes)
	preRep, err := parent.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s1", Up: 400, Down: 600}}, nil)
	if err != nil {
		t.Fatalf("parent collect pre: %v", err)
	}
	if _, err := parent.SealPreSwitchover(); err != nil {
		t.Fatalf("seal pre-switchover: %v", err)
	}

	// 2. 子进程启动（父进程仍持有 active-parent-1001.lock），不抢占父进程 active 文件，立即接管 pre-handoff（保留原 Seq）
	now = now.Add(5 * time.Second)
	child, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithPID(1002),
		traffic.WithGenID("child-1002"),
	)
	if err != nil {
		t.Fatalf("new child: %v", err)
	}
	defer child.Close()
	if _, err := os.Stat(parent.ActiveFilePath()); err != nil {
		t.Fatalf("child must not remove parent's locked active file during switchover: %v", err)
	}
	gotPre, ok := child.Pending(nil)
	if !ok || gotPre.Seq != preRep.Seq || gotPre.Items[0].Down != 600 {
		t.Fatalf("child did not adopt pre-switchover batch with original seq: ok=%v got=%+v wantSeq=%d", ok, gotPre, preRep.Seq)
	}
	if err := child.Ack(gotPre.Seq); err != nil {
		t.Fatalf("child ack pre: %v", err)
	}

	// 3. 子进程服务新连接并上报且已 ACK（主控水位推进到 childSeq）
	now = now.Add(10 * time.Second)
	childRep, err := child.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s1", Up: 1000, Down: 2000}}, nil)
	if err != nil {
		t.Fatalf("child collect: %v", err)
	}
	if err := child.Ack(childRep.Seq); err != nil {
		t.Fatalf("child ack own: %v", err)
	}

	// 4. 父进程排空旧连接后封账 drain 尾批 (3000 bytes) 并释放自身 flock
	now = now.Add(5 * time.Second)
	if _, err := parent.SealDrainHandoff([]stats.Item{{UserID: 1, InboundTag: "s1", Up: 1200, Down: 1800}}, nil, nil, 0, nil, nil, nil); err != nil {
		t.Fatalf("parent seal drain: %v", err)
	}

	// 5. 子进程自动发现并接管 drain-handoff，且分配严格大于 childRep.Seq 的新 Seq（绝不被主控去重丢弃）
	drainRep, ok := child.Pending(nil)
	if !ok {
		t.Fatalf("child did not pick up parent drain handoff")
	}
	if drainRep.Seq <= childRep.Seq {
		t.Fatalf("drain handoff seq must be > child last seq (%d), got %d", childRep.Seq, drainRep.Seq)
	}
	if len(drainRep.Items) != 1 || drainRep.Items[0].Up != 1200 || drainRep.Items[0].Down != 1800 {
		t.Fatalf("unexpected drain handoff items: %+v", drainRep.Items)
	}
	if err := child.Ack(drainRep.Seq); err != nil {
		t.Fatalf("child ack drain: %v", err)
	}

	totalBytes := (gotPre.Items[0].Up + gotPre.Items[0].Down) +
		(childRep.Items[0].Up + childRep.Items[0].Down) +
		(drainRep.Items[0].Up + drainRep.Items[0].Down)
	if totalBytes != 7000 {
		t.Fatalf("parent+child total bytes mismatch: got=%d want=7000", totalBytes)
	}
}

func TestM30_AtomicWatermarkAndCorruptVsTransientIO(t *testing.T) {
	// 1. 损坏文件必须返回 ErrCorruptSpool + 精确路径
	tmp := t.TempDir()
	path := filepath.Join(tmp, "traffic-pending.json")
	spoolDir := filepath.Join(tmp, "traffic-spool")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	corruptFile := filepath.Join(spoolDir, "active-dead-1.json")
	if err := os.WriteFile(corruptFile, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := traffic.NewReporter(path)
	if !errors.Is(err, traffic.ErrCorruptSpool) {
		t.Fatalf("expected ErrCorruptSpool, got %v", err)
	}
	var ce *traffic.CorruptSpoolError
	if !errors.As(err, &ce) || ce.Path != corruptFile {
		t.Fatalf("expected CorruptSpoolError pointing to %s, got %+v", corruptFile, ce)
	}

	// 2. 临时 I/O 错误不返回 ErrCorruptSpool；降级 Reporter 保留路径并可自动恢复
	tmp2 := t.TempDir()
	blockedParent := filepath.Join(tmp2, "blocked")
	if err := os.WriteFile(blockedParent, []byte("file-blocking-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	blockedPath := filepath.Join(blockedParent, "traffic-pending.json")
	_, ioErr := traffic.NewReporter(blockedPath)
	if ioErr == nil || errors.Is(ioErr, traffic.ErrCorruptSpool) {
		t.Fatalf("expected transient I/O error (not ErrCorruptSpool), got %v", ioErr)
	}

	deg := traffic.NewDegradedReporter(blockedPath, ioErr)
	if !deg.Degraded() || deg.LastPersistErr() == nil {
		t.Fatalf("expected degraded state to be observable")
	}
	r1, cerr := deg.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s", Up: 10, Down: 20}}, nil)
	if cerr == nil || !deg.Degraded() {
		t.Fatalf("expected persist error while dir blocked: err=%v degraded=%v", cerr, deg.Degraded())
	}

	// Ack 在磁盘不可写时也必须返回错误（不再静默吞掉 lastSeq 落盘失败）
	if aerr := deg.Ack(r1.Seq); aerr == nil {
		t.Fatalf("expected Ack to return error when watermark persist fails")
	}

	// 恢复目录可写后，下一次采样自动恢复持久化并退出降级状态
	if err := os.Remove(blockedParent); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(blockedParent, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := deg.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s", Up: 30, Down: 40}}, nil); err != nil {
		t.Fatalf("expected auto-recovery after disk restored, got err=%v", err)
	}
	if deg.Degraded() || deg.LastPersistErr() != nil {
		t.Fatalf("expected degraded=false after recovery, got degraded=%v err=%v", deg.Degraded(), deg.LastPersistErr())
	}
}

func TestM15_AgentMaxBackfillWindow7Days(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	now := base

	rep, err := traffic.NewReporter(path, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	// 第 0 天落盘 1000 字节
	if _, err := rep.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s1", Up: 400, Down: 600}}, nil); err != nil {
		t.Fatal(err)
	}
	// 第 3 天落盘 2000 字节
	now = base.Add(3 * 24 * time.Hour)
	if _, err := rep.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s1", Up: 800, Down: 1200}}, nil); err != nil {
		t.Fatal(err)
	}

	// 推进到第 8 天（超出 7 天最长补报窗口）：第 0 天批次被淘汰，第 3 天批次（距今 5 天 <= 7 天）保留
	now = base.Add(8 * 24 * time.Hour)
	pending, ok := rep.Pending(nil)
	if !ok {
		t.Fatalf("expected day-3 batch still within 7d window")
	}
	if pending.Time != base.Add(3*24*time.Hour).Unix() || pending.Items[0].Down != 1200 {
		t.Fatalf("unexpected pending after 7d prune: %+v", pending)
	}
	expBatches, expBytes := rep.ExpiredStats()
	if expBatches != 1 || expBytes != 1000 {
		t.Fatalf("expected 1 expired batch / 1000 bytes, got batches=%d bytes=%d", expBatches, expBytes)
	}
}

// TestH07_FlockAdoptsOrphanDespitePIDReuseAndRuntimeScan 验证：
// 1. 容器/系统重启后遗留 active-*.json 记录的 PID 已被其他存活进程复用（kill(pid,0)==nil），
//    但因为没有进程持有其 flock，新进程仍能立即接管而不永久卡死；
// 2. 运行期周期性扫描：父进程排空期间持有 flock 时子进程不抢占；一旦父进程异常退出释放 flock，
//    子进程在运行期 Pending() 扫描中自动接管遗留 active 文件并清理旧文件与锁文件。
func TestH07_FlockAdoptsOrphanDespitePIDReuseAndRuntimeScan(t *testing.T) {
	// 1. 模拟 PID 复用：遗留文件记录当前存活的 os.Getpid()，新 Reporter 使用不同 PID（模拟无关进程复用旧 PID）
	tmp := t.TempDir()
	path := filepath.Join(tmp, "traffic-pending.json")
	spoolDir := filepath.Join(tmp, "traffic-spool")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	livePID := os.Getpid() // 系统中真实存活的 PID，旧 kill(pid,0) 逻辑会误判为「持有者存活」
	orphanPath := filepath.Join(spoolDir, "active-reused-pid.json")
	orphanJSON := fmt.Sprintf(`{"version":2,"gen_id":"reused-pid","pid":%d,"last_seq":1700000000001,"batches":[{"seq":1700000000001,"time":1700000000,"items":[{"user_id":9,"inbound_tag":"s1","up":700,"down":1300}]}]}`, livePID)
	if err := os.WriteFile(orphanPath, []byte(orphanJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithPID(livePID+9999),
		traffic.WithGenID("new-gen"),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer rep.Close()

	got, ok := rep.Pending(nil)
	if !ok || len(got.Items) != 1 || got.Items[0].Up != 700 || got.Items[0].Down != 1300 {
		t.Fatalf("failed to adopt orphan spool with reused live PID: ok=%v got=%+v", ok, got)
	}
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("expected adopted orphan active file to be removed, err=%v", err)
	}
	if err := rep.Ack(got.Seq); err != nil {
		t.Fatalf("ack orphan: %v", err)
	}

	// 2. 运行期周期性扫描：持有 flock 时不抢占；模拟原进程异常退出释放 flock 后，运行期 Pending() 自动接管
	tmp2 := t.TempDir()
	path2 := filepath.Join(tmp2, "traffic-pending.json")
	parent, err := traffic.NewReporter(path2,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithGenID("parent-drain-crash"),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parent.CollectAndSave([]stats.Item{{UserID: 2, InboundTag: "s2", Up: 2000, Down: 3000}}, nil); err != nil {
		t.Fatal(err)
	}
	parentActive := parent.ActiveFilePath()
	parentLock := parent.ActiveLockPath()

	child, err := traffic.NewReporter(path2,
		traffic.WithNow(func() time.Time { return now.Add(5 * time.Second) }),
		traffic.WithGenID("child-live"),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()

	// 父进程仍持有 flock：子进程绝不得抢占
	if _, ok := child.Pending(nil); ok {
		t.Fatalf("child must not adopt parent's active spool while flock is held")
	}

	// 模拟父进程在排空中途 SIGKILL 崩溃（未写 drain handoff，但内核释放 flock）
	_ = parent.Close()

	// 子进程运行期扫描立即发现锁已释放并接管遗留 active 文件
	recovered, ok := child.Pending(nil)
	if !ok || len(recovered.Items) != 1 || recovered.Items[0].Up != 2000 || recovered.Items[0].Down != 3000 {
		t.Fatalf("runtime scan did not adopt crashed parent's active spool: ok=%v got=%+v", ok, recovered)
	}
	if _, err := os.Stat(parentActive); !os.IsNotExist(err) {
		t.Fatalf("expected crashed parent active file removed after runtime adoption, err=%v", err)
	}
	if _, err := os.Stat(parentLock); !os.IsNotExist(err) {
		t.Fatalf("expected crashed parent lock file removed after runtime adoption, err=%v", err)
	}
}
