package hub

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
	"zproxy/internal/wire"
)

func TestM19UpgradePhasesAndTaskIDMatching(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "m19.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-m19", Address: "127.0.0.1", TokenHash: "hash-m19"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	h := New(st, slog.Default())
	sess := &session{
		hub:    h,
		nodeID: node.ID,
		ctx:    ctx,
	}

	sendRes := func(res wire.UpgradeResult) {
		raw, _ := json.Marshal(res)
		sess.handleUpgradeResult(wire.Envelope{
			Type: wire.TypeUpgradeResult,
			Data: raw,
		})
	}

	// 1. 创建任务 1（v1.1.0）
	task1, err := st.CreateAgentUpgradeWithBindingForInstance(ctx, "", node.ID, "v1.1.0", store.UpgradeStateDownloading, "dispatched", "", "", "")
	if err != nil {
		t.Fatalf("create task1: %v", err)
	}

	// 推进 connected -> ready -> installed
	sendRes(wire.UpgradeResult{UpgradeID: task1.ID, OK: true, Version: "v1.1.0", Phase: wire.UpgradePhaseConnected})
	got := storetest.Upgrade(t, st, task1.ID)
	if got.State != store.UpgradeStateConnected {
		t.Fatalf("expected connected, got %q", got.State)
	}

	sendRes(wire.UpgradeResult{UpgradeID: task1.ID, OK: true, Version: "v1.1.0", Phase: wire.UpgradePhaseReady})
	got = storetest.Upgrade(t, st, task1.ID)
	if got.State != store.UpgradeStateReady {
		t.Fatalf("expected ready, got %q", got.State)
	}

	sendRes(wire.UpgradeResult{UpgradeID: task1.ID, OK: true, Version: "v1.1.0", Phase: wire.UpgradePhaseInstalled})
	got = storetest.Upgrade(t, st, task1.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("expected installed, got %q", got.State)
	}

	// 迟到的 ready 不得倒退已安装的 installed 状态
	sendRes(wire.UpgradeResult{UpgradeID: task1.ID, OK: true, Version: "v1.1.0", Phase: wire.UpgradePhaseReady})
	got = storetest.Upgrade(t, st, task1.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("stale ready regressed installed to %q", got.State)
	}

	// 2. 创建任务 2（v1.2.0）：任务 1 迟到的 rolled_back 不得污染任务 2！
	// R5-08 起节点级任务槽互斥（含 installed），须先由管理员释放任务 1 才能派发任务 2。
	if _, _, _, err := st.CancelAgentUpgrade(ctx, "", task1.ID, "release slot for test"); err != nil {
		t.Fatalf("cancel task1: %v", err)
	}
	task2, err := st.CreateAgentUpgradeWithBindingForInstance(ctx, "", node.ID, "v1.2.0", store.UpgradeStateDownloading, "dispatched", "", "", "")
	if err != nil {
		t.Fatalf("create task2: %v", err)
	}

	sendRes(wire.UpgradeResult{
		UpgradeID: task1.ID,
		OK:        false,
		Version:   "v1.1.0",
		Phase:     wire.UpgradePhaseRolledBack,
		Error:     "rolled_back: crashed within 5m",
	})

	got1 := storetest.Upgrade(t, st, task1.ID)
	got2 := storetest.Upgrade(t, st, task2.ID)
	// 任务 1 已被释放为终态 failed；迟到的 rolled_back 只作为冲突记录，任务 1 保持终态。
	if got1.State != store.UpgradeStateFailed && got1.State != store.UpgradeStateRolledBack {
		t.Fatalf("expected task1 terminal (failed/rolled_back), got %q", got1.State)
	}
	if got2.State != store.UpgradeStateDownloading {
		t.Fatalf("late result for task1 corrupted task2: got %q, want downloading", got2.State)
	}

	// 3. 旧版 Agent（UpgradeID=0）迟到的旧版本结果也不得污染任务 2
	sendRes(wire.UpgradeResult{
		UpgradeID: 0,
		OK:        false,
		Version:   "v1.1.0",
		Error:     "late old failure",
	})
	got2 = storetest.Upgrade(t, st, task2.ID)
	if got2.State != store.UpgradeStateDownloading {
		t.Fatalf("stale version-mismatched legacy result corrupted task2: got %q", got2.State)
	}

	// 4. 任务 2 确认成功
	sendRes(wire.UpgradeResult{UpgradeID: task2.ID, OK: true, Version: "v1.2.0", Phase: wire.UpgradePhaseConfirmed})
	got2 = storetest.Upgrade(t, st, task2.ID)
	if got2.State != store.UpgradeStateSucceeded || got2.FinishedAt == 0 {
		t.Fatalf("expected task2 succeeded with finished_at>0, got %+v", got2)
	}
}
