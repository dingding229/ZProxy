package traffic

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

var errSimulatedCrash = errors.New("simulated process crash")

// simMaster 模拟主控按 seq > lastSeq 去重入账并返回 ACK。
type simMaster struct {
	lastSeq uint64
	up      uint64
	down    uint64
	seqs    []uint64
}

func (m *simMaster) ingest(rep wire.TrafficReport) {
	if rep.Seq == 0 || rep.Seq <= m.lastSeq {
		return
	}
	m.lastSeq = rep.Seq
	m.seqs = append(m.seqs, rep.Seq)
	for _, it := range rep.Items {
		m.up += it.Up
		m.down += it.Down
	}
}

func (m *simMaster) drain(t *testing.T, r *Reporter) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		rep, ok := r.Pending(nil)
		if !ok {
			return
		}
		m.ingest(rep)
		if err := r.Ack(rep.Seq); err != nil {
			t.Fatalf("ack seq=%d: %v", rep.Seq, err)
		}
	}
	t.Fatalf("drain exceeded 1000 iterations, remaining=%d", r.QueueLen())
}

// simulateSIGKILL 模拟进程在持有 flock 时被 SIGKILL：仅关闭锁 fd（内核自动释放 flock），不清理任何磁盘文件。
func simulateSIGKILL(r *Reporter) {
	r.mu.Lock()
	if r.lockFile != nil {
		_ = r.lockFile.Close()
		r.lockFile = nil
	}
	r.mu.Unlock()
}

// TestFinal_T01_CheckpointCrashBeforeWALRemoveDoubleBills 复现终审 T-01：
// checkpoint 压缩写盘后、删除 WAL 前崩溃，重启后重放残留 WAL 不得导致未 ACK 批次重复追加或被重赋新 Seq（旧代码双倍计费）。
func TestFinal_T01_CheckpointCrashBeforeWALRemoveDoubleBills(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_760_000_000, 0)

	// 通过崩溃钩子在 after_checkpoint_write_before_wal_remove 处精确中断
	var armed bool
	r1, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithWALCompactThresholds(2, 1<<20), // 第 1 次建基线 checkpoint，第 2 次写 WAL，第 3 次触发 checkpoint 压缩
		WithCrashHook(func(point string) error {
			if armed && point == "after_checkpoint_write_before_wal_remove" {
				return errSimulatedCrash
			}
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("new r1: %v", err)
	}

	// 第 1 批建立初始 checkpoint
	if _, err := r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 1000, Down: 2000}}, nil); err != nil {
		t.Fatalf("record batch 1: %v", err)
	}
	// 第 2 批追加写入 WAL
	now = now.Add(30 * time.Second)
	if _, err := r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 1500, Down: 2500}}, nil); err != nil {
		t.Fatalf("record batch 2 (WAL): %v", err)
	}
	// 第 3 批触发 checkpoint 压缩，并在删 WAL 前崩溃
	armed = true
	now = now.Add(30 * time.Second)
	_, crashErr := r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 3000, Down: 4000}}, nil)
	if !errors.Is(crashErr, errSimulatedCrash) {
		t.Fatalf("expected simulated crash at after_checkpoint_write_before_wal_remove, got %v", crashErr)
	}
	// 确认磁盘上同时存在 active-*.json 和未删掉的 active-*.wal
	if _, err := os.Stat(r1.ActiveFilePath()); err != nil {
		t.Fatalf("expected active checkpoint file on disk: %v", err)
	}
	if _, err := os.Stat(r1.ActiveWALPath()); err != nil {
		t.Fatalf("expected stale WAL file still on disk: %v", err)
	}
	simulateSIGKILL(r1)

	// 重启新进程接管并排空到主控
	r2, err := NewReporter(pendingPath, WithNow(func() time.Time { return now.Add(30 * time.Second) }))
	if err != nil {
		t.Fatalf("new r2: %v", err)
	}
	defer r2.Close()

	var m simMaster
	m.drain(t, r2)
	if m.up != 5500 || m.down != 8500 {
		t.Fatalf("T-01 double billing detected: got up=%d down=%d, want up=5500 down=8500 (seqs=%v)", m.up, m.down, m.seqs)
	}
}

// TestFinal_T02_AdoptHandoffPersistFailureDuplicatesBatches 复现终审 T-02：
// adoptHandoffsLocked 在 persistCheckpointLocked 失败时必须回滚内存状态，
// 防止源文件留在磁盘上后每 30 秒被重复接管造成 N 倍计费。
func TestFinal_T02_AdoptHandoffPersistFailureDuplicatesBatches(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	spoolDir := filepath.Join(dir, "traffic-spool")
	now := time.Unix(1_760_000_000, 0)

	r, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	// 模拟旧父进程写出的 drain handoff 文件
	handoffPath := filepath.Join(spoolDir, "handoff-oldparent-drain.json")
	sf := spoolFile{
		Version: spoolSchemaVersion,
		GenID:   "oldparent",
		PID:     99999,
		LastSeq: 100,
		Unsent:  true,
		Batches: []trafficBatch{{
			Time:  now.Unix(),
			Items: []wire.TrafficItem{{UserID: 7, InboundTag: "ss", Up: 1000, Down: 2000}},
		}},
	}
	if err := writeSpoolFileAtomic(handoffPath, sf); err != nil {
		t.Fatalf("write handoff: %v", err)
	}

	// 将 spoolDir 设为只读使 persistCheckpointLocked 必然失败（root 容器环境改用崩溃钩子模拟写盘失败）
	if os.Geteuid() != 0 {
		if err := os.Chmod(spoolDir, 0o555); err != nil {
			t.Fatalf("chmod ro: %v", err)
		}
		defer os.Chmod(spoolDir, 0o755)
	} else {
		r.mu.Lock()
		r.crashHook = func(point string) error {
			if point == "after_checkpoint_write_before_wal_remove" {
				return errors.New("injected persist failure")
			}
			return nil
		}
		r.mu.Unlock()
	}

	// 连续两次失败接管，内存必须回滚保持干净
	for i := 0; i < 2; i++ {
		if _, err := r.AdoptHandoffs(); err == nil {
			t.Fatalf("attempt %d: expected AdoptHandoffs to fail when spool persist fails", i+1)
		}
		if r.QueueLen() != 0 {
			t.Fatalf("T-02 memory leak on rollback: attempt %d left QueueLen=%d, want 0", i+1, r.QueueLen())
		}
	}

	// 恢复可写状态并再次接管
	if os.Geteuid() != 0 {
		if err := os.Chmod(spoolDir, 0o755); err != nil {
			t.Fatalf("chmod rw: %v", err)
		}
	} else {
		r.mu.Lock()
		r.crashHook = nil
		r.mu.Unlock()
	}

	if _, err := r.AdoptHandoffs(); err != nil {
		t.Fatalf("AdoptHandoffs after recovery: %v", err)
	}
	// 再调一次确保幂等
	if _, err := r.AdoptHandoffs(); err != nil {
		t.Fatalf("second AdoptHandoffs: %v", err)
	}

	var m simMaster
	m.drain(t, r)
	if m.up != 1000 || m.down != 2000 {
		t.Fatalf("T-02 duplicate billing detected: got up=%d down=%d, want up=1000 down=2000", m.up, m.down)
	}
}

// TestFinal_T04_AggregateBatchGroupLinearCorrectness 验证 T-04 一次性归并算法在多批次聚合下的正确性：
// 字节数精确累加、峰值取最大值、输出按主键有序、连接事件受限且累计丢弃数正确。
func TestFinal_T04_AggregateBatchGroupLinearCorrectness(t *testing.T) {
	const numBatches = 200
	group := make([]trafficBatch, 0, numBatches)
	for i := 0; i < numBatches; i++ {
		group = append(group, trafficBatch{
			Seq:  uint64(i + 1),
			Time: int64(1_760_000_000 + i*30),
			Items: []wire.TrafficItem{
				{UserID: 2, InboundTag: "vless", Up: 100, Down: 200, PeakUpBps: uint64(i * 10), PeakDownBps: uint64(i * 20)},
				{UserID: 1, InboundTag: "ss", Up: 50, Down: 75, PeakUpBps: 500, PeakDownBps: 800},
			},
			Forwards: []wire.ForwardTraffic{
				{ForwardID: 10, Up: 10, Down: 20},
			},
			Outbounds: []wire.OutboundTraffic{
				{Tag: "direct", Up: 30, Down: 40},
			},
			RuleHits: []wire.RuleHit{
				{RuleID: 5, Count: 2},
			},
			NetSnapshots: []wire.NetCounterSnapshot{
				{Time: int64(1_760_000_000/3600)*3600 + int64(i/40)*3600 + int64(i%40)*60, RxTotal: uint64((i + 1) * 100), TxTotal: uint64((i + 1) * 200)},
			},
		})
	}
	lim := DefaultBatchLimits()
	res := aggregateBatchGroup(group, lim)
	if len(res) != 1 {
		t.Fatalf("len(res)=%d, want 1", len(res))
	}
	agg := res[0]

	if agg.Time != 1_760_000_000 {
		t.Fatalf("agg.Time=%d, want 1760000000", agg.Time)
	}
	if len(agg.Items) != 2 {
		t.Fatalf("len(agg.Items)=%d, want 2", len(agg.Items))
	}
	// 排序后 UserID=1 在前，UserID=2 在后
	if agg.Items[0].UserID != 1 || agg.Items[0].Up != 50*numBatches || agg.Items[0].Down != 75*numBatches {
		t.Fatalf("unexpected item[0]: %+v", agg.Items[0])
	}
	if agg.Items[1].UserID != 2 || agg.Items[1].Up != 100*numBatches || agg.Items[1].Down != 200*numBatches ||
		agg.Items[1].PeakUpBps != uint64((numBatches-1)*10) || agg.Items[1].PeakDownBps != uint64((numBatches-1)*20) {
		t.Fatalf("unexpected item[1]: %+v", agg.Items[1])
	}
	if len(agg.Forwards) != 1 || agg.Forwards[0].Up != 10*numBatches || agg.Forwards[0].Down != 20*numBatches {
		t.Fatalf("unexpected forwards: %+v", agg.Forwards)
	}
	if len(agg.Outbounds) != 1 || agg.Outbounds[0].Up != 30*numBatches || agg.Outbounds[0].Down != 40*numBatches {
		t.Fatalf("unexpected outbounds: %+v", agg.Outbounds)
	}
	if len(agg.RuleHits) != 1 || agg.RuleHits[0].Count != 2*numBatches {
		t.Fatalf("unexpected rule hits: %+v", agg.RuleHits)
	}
	// H04：5 个 UTC 小时各保留首点与末点（共 10 点），避免组首复位或跨日 unapportioned 边界被覆盖。
	if len(agg.NetSnapshots) != 10 {
		t.Fatalf("len(agg.NetSnapshots)=%d, want 10", len(agg.NetSnapshots))
	}
}

// TestFinal_ExhaustiveCrashInjectionBetweenEveryDiskStep 穷举 spool 每一个写盘/删除/重命名步骤之间的崩溃注入：
// 模拟进程在每个关键落盘点之间被 SIGKILL，重启新进程接管并上报主控，
// 断言主控最终入账字节数与真实产生流量精确相等（零丢失、零双倍计费）。
func TestFinal_ExhaustiveCrashInjectionBetweenEveryDiskStep(t *testing.T) {
	crashPoints := []struct {
		name  string
		point string
		setup func(t *testing.T, pendingPath string, now *time.Time, hook func(string) error) (expectedUp, expectedDown uint64, preIngested *simMaster)
	}{
		{
			name:  "after_wal_append",
			point: "after_wal_append",
			setup: func(t *testing.T, pendingPath string, now *time.Time, hook func(string) error) (uint64, uint64, *simMaster) {
				r, err := NewReporter(pendingPath, WithNow(func() time.Time { return *now }), WithCrashHook(hook))
				if err != nil {
					t.Fatalf("new r: %v", err)
				}
				// 第 1 批建立初始 checkpoint
				if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 1000, Down: 2000}}, nil); err != nil {
					t.Fatalf("record baseline: %v", err)
				}
				// 第 2 批走增量 WAL 追加，并在 after_wal_append 崩溃
				*now = now.Add(30 * time.Second)
				_, err = r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 1111, Down: 2222}}, nil)
				if !errors.Is(err, errSimulatedCrash) {
					t.Fatalf("expected crash at after_wal_append, got %v", err)
				}
				simulateSIGKILL(r)
				return 2111, 4222, &simMaster{}
			},
		},
		{
			name:  "after_checkpoint_write_before_wal_remove",
			point: "after_checkpoint_write_before_wal_remove",
			setup: func(t *testing.T, pendingPath string, now *time.Time, hook func(string) error) (uint64, uint64, *simMaster) {
				var armed bool
				r, err := NewReporter(pendingPath,
					WithNow(func() time.Time { return *now }),
					WithWALCompactThresholds(2, 1<<20),
					WithCrashHook(func(point string) error {
						if armed {
							return hook(point)
						}
						return nil
					}),
				)
				if err != nil {
					t.Fatalf("new r: %v", err)
				}
				// 第 1 批建基线 checkpoint
				if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 500, Down: 600}}, nil); err != nil {
					t.Fatalf("record 1: %v", err)
				}
				// 模拟第 1 批已在崩溃前被主控收到但 Agent 尚未收到 ACK
				m := &simMaster{}
				if rep, ok := r.Pending(nil); ok {
					m.ingest(rep)
				}
				// 第 2 批写 WAL
				*now = now.Add(30 * time.Second)
				if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 300, Down: 400}}, nil); err != nil {
					t.Fatalf("record 2 (WAL): %v", err)
				}
				// 第 3 批触发 checkpoint 压缩，并在删 WAL 前崩溃
				armed = true
				*now = now.Add(30 * time.Second)
				_, err = r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 700, Down: 800}}, nil)
				if !errors.Is(err, errSimulatedCrash) {
					t.Fatalf("expected crash at after_checkpoint_write_before_wal_remove, got %v", err)
				}
				simulateSIGKILL(r)
				return 1500, 1800, m
			},
		},
		{
			name:  "after_adopt_checkpoint_before_source_remove",
			point: "after_adopt_checkpoint_before_source_remove",
			setup: func(t *testing.T, pendingPath string, now *time.Time, hook func(string) error) (uint64, uint64, *simMaster) {
				// 先由旧进程写入一批并 SIGKILL
				rOld, err := NewReporter(pendingPath, WithNow(func() time.Time { return *now }))
				if err != nil {
					t.Fatalf("new rOld: %v", err)
				}
				if _, err := rOld.CollectAndSave([]stats.Item{{UserID: 2, InboundTag: "ss", Up: 3333, Down: 4444}}, nil); err != nil {
					t.Fatalf("rOld record: %v", err)
				}
				simulateSIGKILL(rOld)

				// 新进程接管时在写完新 checkpoint、删除旧源文件前崩溃
				*now = now.Add(10 * time.Second)
				rMid, err := NewReporter(pendingPath, WithNow(func() time.Time { return *now }), WithCrashHook(hook))
				if err != nil && !errors.Is(err, errSimulatedCrash) {
					t.Fatalf("new rMid unexpected err: %v", err)
				}
				if rMid != nil {
					if _, err := rMid.AdoptHandoffs(); err != nil && !errors.Is(err, errSimulatedCrash) {
						t.Fatalf("rMid AdoptHandoffs unexpected err: %v", err)
					}
					simulateSIGKILL(rMid)
				}
				return 3333, 4444, &simMaster{}
			},
		},
		{
			name:  "after_adopt_source_remove_before_lock_release",
			point: "after_adopt_source_remove_before_lock_release",
			setup: func(t *testing.T, pendingPath string, now *time.Time, hook func(string) error) (uint64, uint64, *simMaster) {
				rOld, err := NewReporter(pendingPath, WithNow(func() time.Time { return *now }))
				if err != nil {
					t.Fatalf("new rOld: %v", err)
				}
				if _, err := rOld.CollectAndSave([]stats.Item{{UserID: 3, InboundTag: "ss", Up: 5555, Down: 6666}}, nil); err != nil {
					t.Fatalf("rOld record: %v", err)
				}
				simulateSIGKILL(rOld)

				*now = now.Add(10 * time.Second)
				rMid, err := NewReporter(pendingPath, WithNow(func() time.Time { return *now }), WithCrashHook(hook))
				if err != nil && !errors.Is(err, errSimulatedCrash) {
					t.Fatalf("new rMid unexpected err: %v", err)
				}
				if rMid != nil {
					simulateSIGKILL(rMid)
				}
				return 5555, 6666, &simMaster{}
			},
		},
		{
			name:  "after_pre_handoff_write_before_parent_clear",
			point: "after_pre_handoff_write_before_parent_clear",
			setup: func(t *testing.T, pendingPath string, now *time.Time, hook func(string) error) (uint64, uint64, *simMaster) {
				rParent, err := NewReporter(pendingPath, WithNow(func() time.Time { return *now }), WithCrashHook(hook))
				if err != nil {
					t.Fatalf("new rParent: %v", err)
				}
				if _, err := rParent.CollectAndSave([]stats.Item{{UserID: 4, InboundTag: "vless", Up: 7777, Down: 8888}}, nil); err != nil {
					t.Fatalf("rParent record: %v", err)
				}
				_, err = rParent.SealPreSwitchover()
				if !errors.Is(err, errSimulatedCrash) {
					t.Fatalf("expected crash at after_pre_handoff_write_before_parent_clear, got %v", err)
				}
				simulateSIGKILL(rParent)
				return 7777, 8888, &simMaster{}
			},
		},
		{
			name:  "after_drain_handoff_write_before_active_remove",
			point: "after_drain_handoff_write_before_active_remove",
			setup: func(t *testing.T, pendingPath string, now *time.Time, hook func(string) error) (uint64, uint64, *simMaster) {
				rParent, err := NewReporter(pendingPath, WithNow(func() time.Time { return *now }), WithCrashHook(hook))
				if err != nil {
					t.Fatalf("new rParent: %v", err)
				}
				if _, err := rParent.CollectAndSave([]stats.Item{{UserID: 5, InboundTag: "vless", Up: 2000, Down: 3000}}, nil); err != nil {
					t.Fatalf("rParent record: %v", err)
				}
				*now = now.Add(10 * time.Second)
				_, err = rParent.SealDrainHandoff(
					[]stats.Item{{UserID: 5, InboundTag: "vless", Up: 1500, Down: 2500}},
					nil, nil, 0, nil, nil, nil,
				)
				if !errors.Is(err, errSimulatedCrash) {
					t.Fatalf("expected crash at after_drain_handoff_write_before_active_remove, got %v", err)
				}
				simulateSIGKILL(rParent)
				return 3500, 5500, &simMaster{}
			},
		},
	}

	for _, tc := range crashPoints {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pendingPath := filepath.Join(dir, "traffic-pending.json")
			now := time.Unix(1_760_000_000, 0)
			hook := func(point string) error {
				if point == tc.point {
					return errSimulatedCrash
				}
				return nil
			}
			expectedUp, expectedDown, master := tc.setup(t, pendingPath, &now, hook)

			// 重启干净进程，接管所有遗留文件并排空到主控
			now = now.Add(30 * time.Second)
			rRecovered, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }))
			if err != nil {
				t.Fatalf("recover reporter: %v", err)
			}
			defer rRecovered.Close()

			if _, err := rRecovered.AdoptHandoffs(); err != nil {
				t.Fatalf("recover AdoptHandoffs: %v", err)
			}
			master.drain(t, rRecovered)

			if master.up != expectedUp || master.down != expectedDown {
				t.Fatalf("crash point %s billing mismatch: got up=%d down=%d, want up=%d down=%d (seqs=%v)",
					tc.point, master.up, master.down, expectedUp, expectedDown, master.seqs)
			}
		})
	}
}

// TestR2_01_CheckpointLSNAndEpochSkipStaleWAL 验证 R2-01：
// checkpoint 记录 (Epoch, LastLSN)，恢复时仅重放同 Epoch 且 LSN > LastLSN 的 WAL 记录，绝不重编号重复项。
func TestR2_01_CheckpointLSNAndEpochSkipStaleWAL(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_760_000_000, 0)

	r1, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithWALCompactThresholds(100, 10<<20),
	)
	if err != nil {
		t.Fatalf("new r1: %v", err)
	}
	// 第 1 批建基线 checkpoint (Epoch=1, LastLSN=0)
	if _, err := r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 100, Down: 200}}, nil); err != nil {
		t.Fatalf("batch 1: %v", err)
	}
	// 第 2 批写 WAL (Epoch=1, LSN=1)
	now = now.Add(30 * time.Second)
	if _, err := r1.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 300, Down: 400}}, nil); err != nil {
		t.Fatalf("batch 2: %v", err)
	}
	activePath := r1.ActiveFilePath()
	walPath := r1.ActiveWALPath()

	// 读取当前 checkpoint 并核对 Epoch/LastLSN
	sf, err := readSpoolFile(activePath)
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	if sf.Epoch != 1 {
		t.Fatalf("expected checkpoint Epoch=1, got %d", sf.Epoch)
	}

	// 手动再追加一条旧 LSN (LSN=1, 同 Epoch=1) 与一条更晚 LSN (LSN=2, 同 Epoch=1)，然后把 checkpoint.LastLSN 设为 1
	sf.LastLSN = 1
	if err := writeSpoolFileAtomic(activePath, sf); err != nil {
		t.Fatalf("rewrite checkpoint: %v", err)
	}
	if _, err := appendWALEntry(walPath, walEntry{
		Op:      "add",
		Epoch:   1,
		LSN:     2,
		LastSeq: sf.LastSeq + 999,
		Batches: []trafficBatch{{
			Seq:   sf.LastSeq + 999,
			Time:  now.Add(60 * time.Second).Unix(),
			Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 500, Down: 600}},
		}},
	}); err != nil {
		t.Fatalf("append LSN=2: %v", err)
	}
	simulateSIGKILL(r1)

	// 重启后仅应包含 checkpoint 的 batch 1 (100/200) + LSN=2 的 batch (500/600)；LSN=1 (<= LastLSN=1) 必须跳过
	r2, err := NewReporter(pendingPath, WithNow(func() time.Time { return now.Add(90 * time.Second) }))
	if err != nil {
		t.Fatalf("new r2: %v", err)
	}
	defer r2.Close()

	var m simMaster
	m.drain(t, r2)
	if m.up != 600 || m.down != 800 {
		t.Fatalf("R2-01 LSN filter failed: got up=%d down=%d, want up=600 down=800 (seqs=%v)", m.up, m.down, m.seqs)
	}
}

// TestR2_02_HandoffImmutableTransferIDAtomicDedup 验证 R2-02：
// handoff 携带不可变 TransferID，接收方 checkpoint 原子保存 AdoptedTransferIDs，
// 即使源文件未被删除或被改写格式后再次扫描，也严格只入账一次。
func TestR2_02_HandoffImmutableTransferIDAtomicDedup(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	spoolDir := filepath.Join(dir, "traffic-spool")
	now := time.Unix(1_760_000_000, 0)

	rParent, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new parent: %v", err)
	}
	handoffPath, err := rParent.SealDrainHandoff(
		[]stats.Item{{UserID: 9, InboundTag: "ss", Up: 4000, Down: 5000}},
		nil, nil, 0, nil, nil, nil,
	)
	if err != nil {
		t.Fatalf("SealDrainHandoff: %v", err)
	}
	sf, err := readSpoolFile(handoffPath)
	if err != nil {
		t.Fatalf("read handoff: %v", err)
	}
	if sf.TransferID == "" {
		t.Fatalf("R2-02: expected non-empty immutable TransferID on drain handoff")
	}

	// 子进程首次接管
	rChild, err := NewReporter(pendingPath, WithNow(func() time.Time { return now.Add(10 * time.Second) }))
	if err != nil {
		t.Fatalf("new child: %v", err)
	}
	defer rChild.Close()

	// 核对接收方 checkpoint 已原子持久化 TransferID
	childSF, err := readSpoolFile(rChild.ActiveFilePath())
	if err != nil {
		t.Fatalf("read child checkpoint: %v", err)
	}
	foundID := false
	for _, id := range childSF.AdoptedTransferIDs {
		if id == sf.TransferID {
			foundID = true
			break
		}
	}
	if !foundID {
		t.Fatalf("R2-02: child checkpoint missing AdoptedTransferIDs=%v (want %s)", childSF.AdoptedTransferIDs, sf.TransferID)
	}

	// 即使同一 TransferID 的 handoff 文件以不同文件名/内容摘要重新出现（例如删前崩溃或不同序列化），也绝不重复接管
	sf.PID = 123456 // 故意改变字节内容使内容哈希不同，专测 TransferID 去重
	dupPath := filepath.Join(spoolDir, "handoff-reappeared-drain.json")
	if err := writeSpoolFileAtomic(dupPath, sf); err != nil {
		t.Fatalf("write dup handoff: %v", err)
	}
	if _, err := rChild.AdoptHandoffs(); err != nil {
		t.Fatalf("AdoptHandoffs dup: %v", err)
	}

	var m simMaster
	m.drain(t, rChild)
	if m.up != 4000 || m.down != 5000 {
		t.Fatalf("R2-02 TransferID dedup failed: got up=%d down=%d, want up=4000 down=5000", m.up, m.down)
	}
}

// TestR2_03_CoalesceTailNeverCrossesHourBucket 验证 R2-03（Agent 侧）：
// 队列压缩只能合并同一 UTC 小时时间桶内的样本，绝不跨小时/跨天合并。
func TestR2_03_CoalesceTailNeverCrossesHourBucket(t *testing.T) {
	baseHour := int64(1_760_000_000/3600) * 3600 // 整点 UTC
	batches := []trafficBatch{
		// head (batches[0])
		{Seq: 1, Time: baseHour, Items: []wire.TrafficItem{{UserID: 1, InboundTag: "vless", Up: 10, Down: 0}}},
	}
	// 在 4 个不同 UTC 小时内各放入 3 个采样批次（共 12 个尾部批次）
	seq := uint64(2)
	for h := int64(0); h < 4; h++ {
		for s := int64(0); s < 3; s++ {
			batches = append(batches, trafficBatch{
				Seq:  seq,
				Time: baseHour + h*3600 + s*60,
				Items: []wire.TrafficItem{{
					UserID:     1,
					InboundTag: "vless",
					Up:         uint64(100 * (h + 1)),
					Down:       uint64(200 * (h + 1)),
				}},
			})
			seq++
		}
	}

	// 故意将 maxBatches 设得比小时数还小（maxBatches=3 < 1+4=5），验证绝不跨小时合并！
	out, changed := coalesceTailBatches(batches, 3, DefaultBatchLimits())
	if !changed {
		t.Fatalf("expected same-hour compaction to happen")
	}
	// 结果必须是 1(head) + 4(每个 UTC 小时 1 批) = 5 批，绝不能被跨小时压缩成 <=3 批
	if len(out) != 5 {
		t.Fatalf("R2-03: crossed hour bucket! got %d batches, want 5 (1 head + 4 distinct UTC hours)", len(out))
	}
	for i := 0; i < 4; i++ {
		b := out[1+i]
		wantHour := (baseHour + int64(i)*3600) / 3600
		if b.Time/3600 != wantHour {
			t.Fatalf("batch[%d] hour=%d, want %d", i+1, b.Time/3600, wantHour)
		}
		wantUp := uint64(3 * 100 * (i + 1))
		wantDown := uint64(3 * 200 * (i + 1))
		if len(b.Items) != 1 || b.Items[0].Up != wantUp || b.Items[0].Down != wantDown {
			t.Fatalf("batch[%d] unexpected items=%+v, want up=%d down=%d", i+1, b.Items, wantUp, wantDown)
		}
	}
}

// TestR2_09_EnvelopeBudgetHardCap 验证 R2-09：
// encodedBatchSize 按完整 wire.Envelope 精确计量，且 splitBatch 保证最终完整 Envelope 严格不超过预算上限（< 1 MiB）。
func TestR2_09_EnvelopeBudgetHardCap(t *testing.T) {
	lim := BatchLimits{MaxBytes: 2 << 20}.normalized()
	if lim.MaxBytes != MaxEnvelopeBudgetBytes {
		t.Fatalf("R2-09: expected MaxBytes capped at %d, got %d", MaxEnvelopeBudgetBytes, lim.MaxBytes)
	}

	// 构造一个带大量条目的批次，按 4 KiB Envelope 硬预算切分
	smallLim := BatchLimits{MaxItems: 10000, MaxBytes: 4096}
	items := make([]wire.TrafficItem, 200)
	for i := range items {
		items[i] = wire.TrafficItem{
			UserID:     int64(i + 1),
			InboundTag: "vless-reality-prod-01",
			Up:         123456789,
			Down:       987654321,
		}
	}
	subs := splitBatch(trafficBatch{Time: 1_760_000_000, Items: items}, smallLim)
	if len(subs) < 2 {
		t.Fatalf("expected split into multiple batches under 4096B envelope budget, got %d", len(subs))
	}
	for i := range subs {
		envSize := encodedBatchSize(&subs[i])
		if envSize > smallLim.MaxBytes {
			t.Fatalf("R2-09: sub-batch %d complete wire.Envelope size %d exceeds budget %d", i, envSize, smallLim.MaxBytes)
		}
	}
}

// TestR2_22_PersistFailureDoesNotAdvanceOrPopHead 验证 R2-22：
// 1. NackResplitEx(quarantine / resplit) 在持久化失败时必须回滚内存状态，绝不提前弹出或推进队头；
// 2. Ack 在顺带接管 handoff 失败时绝不吞掉错误且必须回滚未落盘的接管。
func TestR2_22_PersistFailureDoesNotAdvanceOrPopHead(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	spoolDir := filepath.Join(dir, "traffic-spool")
	now := time.Unix(1_760_000_000, 0)

	r, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxNackRetries(1),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	if _, err := r.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "vless", Up: 100, Down: 200},
		{UserID: 2, InboundTag: "vless", Up: 300, Down: 400},
	}, nil); err != nil {
		t.Fatalf("record: %v", err)
	}
	pend, ok := r.Pending(nil)
	if !ok {
		t.Fatalf("expected pending batch")
	}

	// 1. NackResplitEx 拆批分支在 checkpoint 写盘失败时不得推进/改写队头
	r.mu.Lock()
	r.crashHook = func(point string) error {
		if point == "after_checkpoint_write_before_wal_remove" {
			return errors.New("disk full")
		}
		return nil
	}
	r.mu.Unlock()

	resSplit, err := r.NackResplitEx(wire.TrafficNack{Seq: pend.Seq, MaxItems: 1, Reason: "too_many_items"})
	if err == nil || resSplit.Split {
		t.Fatalf("R2-22: expected resplit to fail and rollback on persist error, res=%+v err=%v", resSplit, err)
	}
	if r.QueueLen() != 1 {
		t.Fatalf("R2-22: resplit mutated queue on persist error: QueueLen=%d, want 1", r.QueueLen())
	}

	// 2. 放入不可拆分的单条批次，NackResplitEx 隔离分支在 checkpoint 写盘失败时不得弹出队头
	r.mu.Lock()
	r.crashHook = nil
	r.mu.Unlock()
	if err := r.Ack(pend.Seq); err != nil {
		t.Fatalf("ack initial: %v", err)
	}
	now = now.Add(30 * time.Second)
	if _, err := r.CollectAndSave([]stats.Item{{UserID: 3, InboundTag: "vless", Up: 500, Down: 600}}, nil); err != nil {
		t.Fatalf("record single: %v", err)
	}
	pend2, ok := r.Pending(nil)
	if !ok {
		t.Fatalf("expected pending batch 2")
	}
	r.mu.Lock()
	r.crashHook = func(point string) error {
		if point == "after_checkpoint_write_before_wal_remove" {
			return errors.New("disk full")
		}
		return nil
	}
	r.mu.Unlock()

	resQ, err := r.NackResplitEx(wire.TrafficNack{Seq: pend2.Seq, Reason: "bad_batch"})
	if err == nil || resQ.Quarantined {
		t.Fatalf("R2-22: must not report Quarantined=true when checkpoint persist failed, res=%+v err=%v", resQ, err)
	}
	if r.QueueLen() != 1 {
		t.Fatalf("R2-22: quarantine popped head despite persist failure! QueueLen=%d, want 1", r.QueueLen())
	}

	// 3. 放入一个待接管 handoff，Ack 成功后顺带 adoptHandoffsLocked 失败时必须返回错误（不吞掉）且回滚接管
	handoffPath := filepath.Join(spoolDir, "handoff-ackfail-drain.json")
	if err := writeSpoolFileAtomic(handoffPath, spoolFile{
		Version:    spoolSchemaVersion,
		GenID:      "ackfail",
		Unsent:     true,
		TransferID: "drain-ackfail",
		Batches:    []trafficBatch{{Time: now.Unix(), Items: []wire.TrafficItem{{UserID: 8, InboundTag: "ss", Up: 77, Down: 88}}}},
	}); err != nil {
		t.Fatalf("write handoff: %v", err)
	}
	if err := r.Ack(pend2.Seq); err == nil {
		t.Fatalf("R2-22: Ack must surface adoptHandoffsLocked error instead of swallowing it")
	}
	if r.QueueLen() != 0 {
		t.Fatalf("R2-22: failed adopt inside Ack must roll back adopted batch, QueueLen=%d, want 0", r.QueueLen())
	}
}

// TestR2_27_ParentDirSyncedOnWALCreateAndCheckpoint 验证 R2-27：
// 首次创建 WAL、checkpoint 原子替换以及删除旧 WAL 时均会同步父目录（syncDir）。
func TestR2_27_ParentDirSyncedOnWALCreateAndCheckpoint(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	spoolDir := filepath.Join(dir, "traffic-spool")
	now := time.Unix(1_760_000_000, 0)

	var syncedDirs []string
	prev := onSyncDir
	onSyncDir = func(d string) error {
		syncedDirs = append(syncedDirs, d)
		return nil
	}
	defer func() { onSyncDir = prev }()

	r, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithWALCompactThresholds(2, 1<<20),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	// 1. 初始 checkpoint 写盘 → syncDir（同时会同步 traffic-last-seq 所在父目录）
	syncedDirs = nil
	if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 10, Down: 20}}, nil); err != nil {
		t.Fatalf("batch 1: %v", err)
	}
	foundSpoolSync := false
	for _, d := range syncedDirs {
		if d == spoolDir {
			foundSpoolSync = true
			break
		}
	}
	if !foundSpoolSync {
		t.Fatalf("R2-27: expected syncDir(%s) after initial checkpoint, got %v", spoolDir, syncedDirs)
	}

	// 2. 首次创建 WAL 文件 → 必须触发 syncDir
	syncedDirs = nil
	now = now.Add(30 * time.Second)
	if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 30, Down: 40}}, nil); err != nil {
		t.Fatalf("batch 2 (create WAL): %v", err)
	}
	if len(syncedDirs) == 0 || syncedDirs[len(syncedDirs)-1] != spoolDir {
		t.Fatalf("R2-27: expected syncDir(%s) on WAL creation, got %v", spoolDir, syncedDirs)
	}

	// 3. 触发 checkpoint 压缩 + 删除旧 WAL → 必须触发 syncDir
	syncedDirs = nil
	now = now.Add(30 * time.Second)
	if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 50, Down: 60}}, nil); err != nil {
		t.Fatalf("batch 3 (compact): %v", err)
	}
	if len(syncedDirs) < 2 {
		t.Fatalf("R2-27: expected syncDir on checkpoint rename AND WAL removal, got %v", syncedDirs)
	}
}
