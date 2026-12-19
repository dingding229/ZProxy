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

func TestFR5R507StrictBoundTaskValidationRejectsMissingFields(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr5-r507.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-r507", Address: "127.0.0.1", TokenHash: "hash-r507"})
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
	defer h.Close()
	sess := &session{
		hub:    h,
		nodeID: node.ID,
		ctx:    ctx,
		sendCh: make(chan []byte, 8),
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
	got := storetest.Upgrade(t, st, rec.ID)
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
	got = storetest.Upgrade(t, st, rec.ID)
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
	got = storetest.Upgrade(t, st, rec.ID)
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

func TestFR5J2aHelloWithNonTargetVersionReleasesPendingDownloadingSwitchingSlot(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr5-hello-release.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-hello-rel", Address: "127.0.0.1", TokenHash: "hash-hello-rel"})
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
