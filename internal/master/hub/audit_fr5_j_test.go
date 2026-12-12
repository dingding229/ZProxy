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

func TestFR5R507StrictBoundTaskValidationRejectsMissingFields(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr5-r507.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-r507", "127.0.0.1", "hash-r507")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	curDBInst := st.CurrentDBInstanceID()
	rec, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curDBInst, node.ID, "1.3.0", store.UpgradeStateDownloading, "dispatched",
		"uid-strict-1", curDBInst, "sha-strict-1",
	)
	if err != nil {
		t.Fatalf("create bound upgrade: %v", err)
	}

	h := New(st, slog.Default())
	sess := &session{
		hub:              h,
		nodeID:           node.ID,
		hasUpgradeV2:     true,
		hasUpgradeBindV1: true,
		ctx:              ctx,
		sendCh:           make(chan []byte, 8),
	}
	send := func(res wire.UpgradeResult) {
		raw, _ := json.Marshal(res)
		sess.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw})
	}
	expectNoAck := func(label string) {
		t.Helper()
		select {
		case raw := <-sess.sendCh:
			t.Fatalf("R5-07 (%s): expected NO ack, got %s", label, string(raw))
		default:
		}
	}

	// 1. 强绑定任务缺 DBInstanceID -> 拒绝
	send(wire.UpgradeResult{
		UpgradeID:    rec.ID,
		TaskUID:      "uid-strict-1",
		DBInstanceID: "",
		OK:           true,
		Version:      "1.3.0",
		Phase:        wire.UpgradePhaseReady,
		BinarySHA256: "sha-strict-1",
		Generation:   "gen-strict-1",
	})
	expectNoAck("missing db_instance_id")
	got, _ := st.GetAgentUpgradeByID(ctx, rec.ID)
	if got.State != store.UpgradeStateDownloading {
		t.Fatalf("R5-07: missing DBInstanceID must not advance state, got %s", got.State)
	}

	// 2. 强绑定任务 ready 缺 BinarySHA256 -> 拒绝
	send(wire.UpgradeResult{
		UpgradeID:    rec.ID,
		TaskUID:      "uid-strict-1",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.3.0",
		Phase:        wire.UpgradePhaseReady,
		BinarySHA256: "",
		Generation:   "gen-strict-1",
	})
	expectNoAck("ready missing binary_sha256")

	// 3. 正确携带全部字段推进 ready（绑定 generation="gen-strict-1"）
	send(wire.UpgradeResult{
		UpgradeID:    rec.ID,
		TaskUID:      "uid-strict-1",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.3.0",
		Phase:        wire.UpgradePhaseReady,
		BinarySHA256: "sha-strict-1",
		Generation:   "gen-strict-1",
	})
	got, _ = st.GetAgentUpgradeByID(ctx, rec.ID)
	if got.State != store.UpgradeStateReady || got.Generation != "gen-strict-1" {
		t.Fatalf("expected ready with generation bound, got %+v", got)
	}

	// 4. 任务已绑定 generation 后，上报 confirmed 缺 Generation -> 必须拒绝且不得 ACK
	send(wire.UpgradeResult{
		UpgradeID:    rec.ID,
		TaskUID:      "uid-strict-1",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.3.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: "sha-strict-1",
		Generation:   "",
	})
	expectNoAck("confirmed missing bound generation")
	got, _ = st.GetAgentUpgradeByID(ctx, rec.ID)
	if got.State != store.UpgradeStateReady {
		t.Fatalf("R5-07: missing generation must not confirm bound task, got %s", got.State)
	}

	// 5. 完整字段 confirmed -> 成功并回复携带 TaskUID/DBInstanceID/Generation 的精确 ACK
	send(wire.UpgradeResult{
		UpgradeID:    rec.ID,
		TaskUID:      "uid-strict-1",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.3.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: "sha-strict-1",
		Generation:   "gen-strict-1",
	})
	select {
	case raw := <-sess.sendCh:
		env, err := wire.Decode(raw)
		if err != nil || env.Type != wire.TypeUpgradeResultAck {
			t.Fatalf("expected upgrade.result.ack, got %+v err=%v", env, err)
		}
		ack, _ := wire.DecodeData[wire.UpgradeResultAck](env)
		if ack.UpgradeID != rec.ID || ack.TaskUID != "uid-strict-1" || ack.DBInstanceID != curDBInst || ack.Generation != "gen-strict-1" {
			t.Fatalf("R5-08: expected exact ACK binding fields, got %+v", ack)
		}
	default:
		t.Fatalf("expected upgrade.result.ack for valid confirmed")
	}
}

func TestFR5J1LegacyCompatibleUpgradeModeCompletesForOldAndV2Agents(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr5-legacy.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-legacy-015", "127.0.0.1", "hash-legacy-015")
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, slog.Default())

	// 1. 模拟旧版兼容派发（无 task_uid/db_instance_id/expected_sha256）+ 旧协议 Agent（!hasUpgradeV2，空 phase OK=true，UpgradeID=0）
	rec1, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", node.ID, "0.0.16", store.UpgradeStateDownloading, "[legacy] 旧版兼容模式：upgrade dispatched",
		"", "", "",
	)
	if err != nil {
		t.Fatalf("create legacy upgrade 1: %v", err)
	}
	legacySess := &session{
		hub:              h,
		nodeID:           node.ID,
		hasUpgradeV2:     false,
		hasUpgradeBindV1: false,
		ctx:              ctx,
		sendCh:           make(chan []byte, 4),
	}
	raw1, _ := json.Marshal(wire.UpgradeResult{
		UpgradeID: 0,
		OK:        true,
		Version:   "0.0.16",
		Phase:     "",
	})
	legacySess.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw1})
	got1, _ := st.GetAgentUpgradeByID(ctx, rec1.ID)
	if got1.State != store.UpgradeStateSucceeded || got1.FinishedAt == 0 {
		t.Fatalf("FR5-J 1: legacy empty-phase OK=true must reach succeeded, got %+v", got1)
	}

	// 2. 模拟旧版兼容派发 + 早期 upgrade.v2 Agent（无 upgrade.bind.v1，带数字 UpgradeID 和 v2 phase，无 TaskUID/DBInstanceID）
	rec2, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", node.ID, "0.0.17", store.UpgradeStateDownloading, "[legacy] 旧版兼容模式：upgrade dispatched",
		"", "", "",
	)
	if err != nil {
		t.Fatalf("create legacy upgrade 2: %v", err)
	}
	v2OldSess := &session{
		hub:              h,
		nodeID:           node.ID,
		hasUpgradeV2:     true,
		hasUpgradeBindV1: false,
		ctx:              ctx,
		sendCh:           make(chan []byte, 4),
	}
	for _, phase := range []string{wire.UpgradePhaseInstalled, wire.UpgradePhaseConfirmed} {
		raw, _ := json.Marshal(wire.UpgradeResult{
			UpgradeID: rec2.ID,
			OK:        true,
			Version:   "0.0.17",
			Phase:     phase,
		})
		v2OldSess.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw})
	}
	got2, _ := st.GetAgentUpgradeByID(ctx, rec2.ID)
	if got2.State != store.UpgradeStateSucceeded || got2.FinishedAt == 0 {
		t.Fatalf("FR5-J 1: old upgrade.v2 agent numeric-ID confirmed must reach succeeded, got %+v", got2)
	}
}

func TestFR5J2aHelloWithNonTargetVersionReleasesPendingDownloadingSwitchingSlot(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr5-hello-release.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-hello-rel", "127.0.0.1", "hash-hello-rel")
	if err != nil {
		t.Fatal(err)
	}
	instID := st.CurrentDBInstanceID()
	rec, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, instID, node.ID, "0.0.16", store.UpgradeStateDownloading, "upgrade dispatched",
		"uid-stuck-1", instID, "sha-16",
	)
	if err != nil {
		t.Fatal(err)
	}

	// 模拟 hello 时以旧版本 0.0.15 重新连上（与 hub.go hello 分支一致的条件迁移）
	tr, err := st.TransitionAgentUpgradeStateTx(ctx, store.UpgradeTransitionInput{
		UpgradeID:       rec.ID,
		TaskUID:         rec.TaskUID,
		DBInstanceID:    rec.DBInstanceID,
		NodeID:          node.ID,
		Version:         rec.TargetVersion,
		Phase:           wire.UpgradePhaseFailed,
		TargetState:     store.UpgradeStateFailed,
		Message:         "agent reconnected with non-target version 0.0.15 (expected 0.0.16); upgrade did not take effect, slot released",
		Finished:        true,
		CurrentDBInstID: instID,
	})
	if err != nil || tr.Status != store.UpgradeTransitionApplied {
		t.Fatalf("FR5-J 2a: expected stale downloading converged to failed, status=%s err=%v", tr.Status, err)
	}

	// 释放后可立即派发新任务
	rec2, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, instID, node.ID, "0.0.16", store.UpgradeStateDownloading, "retry after hello release",
		"uid-retry-2", instID, "sha-16",
	)
	if err != nil || rec2.ID <= rec.ID {
		t.Fatalf("FR5-J 2a: expected retry dispatch allowed after slot release, rec2=%+v err=%v", rec2, err)
	}
}
