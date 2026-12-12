package traffic

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

// TestR3_N04_SealDrainHandoffPreservesSentHeadIdentity 验证 N04：
// 模拟 OpenRC 路径未提前调用 SealPreSwitchover 时直接调用 SealDrainHandoff：
// 1. 已存在于队列中（Seq > 0，可能已被主控入账但尚未收到 ACK）的队头必须写入 pre-handoff（Unsent=false，保留原 Seq），绝不重编号；
// 2. 新采集的排空尾批写入 drain-handoff（Unsent=true，由子进程分配新 Seq）；
// 3. 主控在升级前已收到旧队头但 Agent 未消费 ACK 时，子进程接管后主控最终入账精确为 1×（不双扣）。
func TestR3_N04_SealDrainHandoffPreservesSentHeadIdentity(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_760_000_000, 0)

	rParent, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new parent: %v", err)
	}

	// 1. 父进程产生一批流量并发送到主控，主控已入账但 ACK 尚未到达父进程
	if _, err := rParent.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 1000, Down: 2000}}, nil); err != nil {
		t.Fatalf("parent collect: %v", err)
	}
	head, ok := rParent.Pending(nil)
	if !ok {
		t.Fatalf("expected pending head")
	}
	var m simMaster
	m.ingest(head) // 主控已入账 head.Seq

	// 2. 模拟 OpenRC 直接调用 SealDrainHandoff（携带排空期间新产生的尾批 500/600）
	now = now.Add(5 * time.Second)
	if _, err := rParent.SealDrainHandoff(
		[]stats.Item{{UserID: 1, InboundTag: "vless", Up: 500, Down: 600}},
		nil, nil, 0, nil, nil, nil,
	); err != nil {
		t.Fatalf("SealDrainHandoff: %v", err)
	}

	// 3. 子进程启动接管并排空到主控：旧队头必须保留原 Seq 被主控去重，新尾批正常入账 → 总计 1500/2600（旧代码会双扣成 2500/4600）
	rChild, err := NewReporter(pendingPath, WithNow(func() time.Time { return now.Add(5 * time.Second) }))
	if err != nil {
		t.Fatalf("new child: %v", err)
	}
	defer rChild.Close()

	m.drain(t, rChild)
	if m.up != 1500 || m.down != 2600 {
		t.Fatalf("N04 double billing on OpenRC drain handoff: got up=%d down=%d, want up=1500 down=2600 (seqs=%v)", m.up, m.down, m.seqs)
	}
}

// TestR3_N04_SealDrainHandoffPersistFailureKeepsState 验证 N04：
// SealDrainHandoff 写盘或同步目录失败时必须返回错误且不得清空父进程内存与 active 文件。
func TestR3_N04_SealDrainHandoffPersistFailureKeepsState(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_760_000_000, 0)

	rParent, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new parent: %v", err)
	}
	defer rParent.Close()

	if _, err := rParent.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 1000, Down: 2000}}, nil); err != nil {
		t.Fatalf("collect: %v", err)
	}

	prev := onSyncDir
	onSyncDir = func(string) error { return errors.New("injected dir sync error") }
	defer func() { onSyncDir = prev }()

	if _, err := rParent.SealDrainHandoff(
		[]stats.Item{{UserID: 1, InboundTag: "vless", Up: 500, Down: 600}},
		nil, nil, 0, nil, nil, nil,
	); err == nil {
		t.Fatalf("N04/N17: expected SealDrainHandoff to fail when dir sync fails")
	}
	// N04 + R4-H10：封账失败时，既不得清空父进程既有批次，也必须把已取出的新排空尾批回存到父队列（共 2 批），
	// 保证父进程重试或退出后被子进程接管时零丢失。
	if rParent.QueueLen() != 2 {
		t.Fatalf("N04/R4-H10: parent queue must preserve both existing and drain batches on SealDrainHandoff failure, got len=%d, want 2", rParent.QueueLen())
	}
	if _, err := os.Stat(rParent.ActiveFilePath()); err != nil {
		t.Fatalf("N04: parent active file must remain intact on failure: %v", err)
	}
}

// TestR3_N05_NetSnapshotsPreserveCounterResets 验证 N05：
// 同 UTC 小时内发生网卡计数器复位（含复位后继续增长超过复位前峰值的极端场景）时，
// 压缩算法必须保留 (复位前峰值, 复位后谷值) 边界对，使主控按序差分得到的总增量与逐点入账精确相等。
func TestR3_N05_NetSnapshotsPreserveCounterResets(t *testing.T) {
	baseHour := int64(1_760_000_000/3600) * 3600
	// 场景：上一小时基线 100；本小时依次采到 150 -> 复位为 20 -> 增长到 160（超过 150！）-> 再增长到 200
	// 逐点真实增量：(150-100) + 20 + (160-20) + (200-160) = 50 + 20 + 140 + 40 = 250
	raw := []wire.NetCounterSnapshot{
		{Time: baseHour + 60, RxTotal: 150, TxTotal: 300},
		{Time: baseHour + 120, RxTotal: 20, TxTotal: 40},
		{Time: baseHour + 180, RxTotal: 160, TxTotal: 320},
		{Time: baseHour + 240, RxTotal: 200, TxTotal: 400},
	}

	compacted := compactNetSnapshotsPreservingResets(raw)

	// 模拟主控 ComputeNetCounterDelta 逐点累加（基线 prevRx=100, prevTx=200）
	computeTotal := func(snaps []wire.NetCounterSnapshot) (uint64, uint64) {
		prevRx, prevTx := uint64(100), uint64(200)
		var sumRx, sumTx uint64
		for _, s := range snaps {
			if s.RxTotal >= prevRx {
				sumRx += s.RxTotal - prevRx
			} else {
				sumRx += s.RxTotal
			}
			if s.TxTotal >= prevTx {
				sumTx += s.TxTotal - prevTx
			} else {
				sumTx += s.TxTotal
			}
			prevRx, prevTx = s.RxTotal, s.TxTotal
		}
		return sumRx, sumTx
	}

	wantRx, wantTx := computeTotal(raw)
	gotRx, gotTx := computeTotal(compacted)
	if gotRx != wantRx || gotTx != wantTx {
		t.Fatalf("N05 net snapshot reset lost during compaction: got rx=%d tx=%d, want rx=%d tx=%d (compacted=%+v)",
			gotRx, gotTx, wantRx, wantTx, compacted)
	}
	if gotRx != 250 || gotTx != 500 {
		t.Fatalf("unexpected total: got rx=%d tx=%d, want 250/500", gotRx, gotTx)
	}
}

// TestR3_N17_SyncDirErrorPropagatesToCaller 验证 N17：
// 父目录打开/Sync 失败时，CollectAndSave / persistCheckpointLocked 必须返回错误并标记 degraded，绝不宣称持久化成功。
func TestR3_N17_SyncDirErrorPropagatesToCaller(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_760_000_000, 0)

	r, err := NewReporter(pendingPath, WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	prev := onSyncDir
	onSyncDir = func(string) error { return errors.New("EIO on dir fsync") }
	defer func() { onSyncDir = prev }()

	_, err = r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 100, Down: 200}}, nil)
	if err == nil {
		t.Fatalf("N17: expected CollectAndSave to propagate syncDir error, got nil")
	}
	if !r.Degraded() {
		t.Fatalf("N17: reporter must enter degraded state when syncDir fails")
	}
}

// TestR3_N23_HardMaxQueuedSpillAnd100kBacklogReplayRSS 验证 N23：
// 1. maxQueued 作为常驻内存硬上限，跨小时积压超过 maxQueued 时自动溢出到磁盘分段 spill-*.json；
// 2. 模拟 100,000 条计费明细积压并完整回放 ACK 至模拟主控，断言字节 100% 精确相等，并记录峰值内存/RSS。
func TestR3_N23_HardMaxQueuedSpillAnd100kBacklogReplayRSS(t *testing.T) {
	dir := t.TempDir()
	pendingPath := filepath.Join(dir, "traffic-pending.json")
	baseTime := time.Unix(1_760_000_000/3600*3600, 0)
	now := baseTime

	const (
		hardMaxQueued = 32
		totalHours    = 100 // 100 个不同 UTC 小时（> hardMaxQueued=32，无法跨小时合并，必然触发磁盘溢出分段）
		itemsPerHour  = 1000
		totalItems    = totalHours * itemsPerHour // 100,000 条明细
	)

	r, err := NewReporter(pendingPath,
		WithNow(func() time.Time { return now }),
		WithMaxQueuedBatches(hardMaxQueued),
		WithMaxBackfillAge(30*24*time.Hour), // 覆盖 100 小时（~4.2 天）
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer r.Close()

	var expectedUp, expectedDown uint64
	maxInMem := 0
	for h := 0; h < totalHours; h++ {
		now = baseTime.Add(time.Duration(h) * time.Hour)
		items := make([]stats.Item, itemsPerHour)
		for i := 0; i < itemsPerHour; i++ {
			up := uint64(100 + i)
			down := uint64(200 + i)
			items[i] = stats.Item{
				UserID:     int64(i + 1),
				InboundTag: "vless-prod",
				Up:         up,
				Down:       down,
			}
			expectedUp += up
			expectedDown += down
		}
		if _, err := r.CollectAndSave(items, nil); err != nil {
			t.Fatalf("collect hour %d: %v", h, err)
		}
		if q := r.QueueLen(); q > maxInMem {
			maxInMem = q
		}
		if r.QueueLen() > hardMaxQueued {
			t.Fatalf("N23 hard maxQueued violated at hour %d: inMem=%d > hardMaxQueued=%d", h, r.QueueLen(), hardMaxQueued)
		}
	}

	if r.SpillFileCount() == 0 {
		t.Fatalf("N23: expected on-disk spill segments when 100 distinct hours exceed maxQueued=%d", hardMaxQueued)
	}
	spillCountBeforeDrain := r.SpillFileCount()

	// 完整回放并 ACK 全部 100,000 条积压
	var m simMaster
	m.drain(t, r)
	if m.up != expectedUp || m.down != expectedDown {
		t.Fatalf("N23 100k replay mismatch: got up=%d down=%d, want up=%d down=%d", m.up, m.down, expectedUp, expectedDown)
	}
	if r.HasPending() || r.SpillFileCount() != 0 {
		t.Fatalf("N23: expected all in-memory and spill segments drained, hasPending=%v spills=%d", r.HasPending(), r.SpillFileCount())
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	vmHWM := readLinuxVmHWM()
	t.Logf("N23 100k-item replay stats: total_items=%d max_in_mem_batches=%d/%d spill_segments=%d heap_alloc=%.2fMiB heap_inuse=%.2fMiB sys=%.2fMiB vm_hwm=%s",
		totalItems, maxInMem, hardMaxQueued, spillCountBeforeDrain,
		float64(ms.HeapAlloc)/(1024*1024),
		float64(ms.HeapInuse)/(1024*1024),
		float64(ms.Sys)/(1024*1024),
		vmHWM,
	)
}

func readLinuxVmHWM() string {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return "n/a"
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:"))
		}
	}
	return "n/a"
}
