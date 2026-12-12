package hub

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestR208RejectUnknownNonEmptyPhaseAndVersionMismatch(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "r208.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-r208", "127.0.0.1", "hash-r208")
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

	// 任务 1：v1.2.0
	task1, err := st.CreateAgentUpgrade(ctx, node.ID, "v1.2.0", store.UpgradeStateInstalled, "installed")
	if err != nil {
		t.Fatalf("create task1: %v", err)
	}

	// 1. 未知非空 phase（OK=true）必须拒绝，绝不当成 succeeded（旧代码会误标 succeeded）
	sendRes(wire.UpgradeResult{
		UpgradeID: task1.ID,
		OK:        true,
		Version:   "v1.2.0",
		Phase:     "unknown_future_phase",
	})
	got, _ := st.GetAgentUpgradeByID(ctx, task1.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("unknown non-empty OK phase must be rejected, got state=%q", got.State)
	}

	// 2. 未知非空 phase（OK=false）也必须拒绝
	sendRes(wire.UpgradeResult{
		UpgradeID: task1.ID,
		OK:        false,
		Version:   "v1.2.0",
		Phase:     "mystery_error_phase",
		Error:     "boom",
	})
	got, _ = st.GetAgentUpgradeByID(ctx, task1.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("unknown non-empty error phase must be rejected, got state=%q", got.State)
	}

	// 3. 按 upgrade_id 匹配时，版本不符（例如旧进程 v1.1.0 误报 confirmed）必须拒绝（旧代码未校验版本）
	sendRes(wire.UpgradeResult{
		UpgradeID: task1.ID,
		OK:        true,
		Version:   "v1.1.0",
		Phase:     wire.UpgradePhaseConfirmed,
	})
	got, _ = st.GetAgentUpgradeByID(ctx, task1.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("version-mismatched confirmed must be rejected, got state=%q", got.State)
	}

	// 4. confirmed 缺少版本号也必须拒绝
	sendRes(wire.UpgradeResult{
		UpgradeID: task1.ID,
		OK:        true,
		Version:   "",
		Phase:     wire.UpgradePhaseConfirmed,
	})
	got, _ = st.GetAgentUpgradeByID(ctx, task1.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("confirmed without version must be rejected, got state=%q", got.State)
	}

	// 5. 合法 confirmed（版本号规范化 1.2.0 匹配 v1.2.0）正常完成
	sendRes(wire.UpgradeResult{
		UpgradeID:    task1.ID,
		OK:           true,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Generation:   "gen-120",
	})
	got, _ = st.GetAgentUpgradeByID(ctx, task1.ID)
	if got.State != store.UpgradeStateSucceeded || got.FinishedAt == 0 {
		t.Fatalf("expected valid confirmed to succeed, got %+v", got)
	}

	// 6. 只有空 phase 走旧协议兼容
	task2, err := st.CreateAgentUpgrade(ctx, node.ID, "v1.3.0", store.UpgradeStateDownloading, "dispatched")
	if err != nil {
		t.Fatalf("create task2: %v", err)
	}
	sendRes(wire.UpgradeResult{
		UpgradeID: 0,
		OK:        true,
		Version:   "v1.3.0",
		Phase:     "",
	})
	got2, _ := st.GetAgentUpgradeByID(ctx, task2.ID)
	if got2.State != store.UpgradeStateSucceeded {
		t.Fatalf("expected empty phase legacy protocol to succeed, got state=%q", got2.State)
	}
}
