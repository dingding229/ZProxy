package hub

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
	"zproxy/internal/wire"
)

func TestR4H11UpgradeTaskBindingAndSingleTxTransition(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "r4-h11.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-h11", Address: "127.0.0.1", TokenHash: "hash-h11"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	curDBInst := st.CurrentDBInstanceID()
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
			t.Fatalf("H11 (%s): expected NO ack, got %s", label, string(raw))
		default:
		}
	}
	expectAck := func(label string, wantID int64, wantUID, wantPhase string) {
		t.Helper()
		select {
		case raw := <-sess.sendCh:
			env, err := wire.Decode(raw)
			if err != nil || env.Type != wire.TypeUpgradeResultAck {
				t.Fatalf("H11 (%s): expected upgrade.result.ack, got %+v err=%v", label, env, err)
			}
			ack, _ := wire.DecodeData[wire.UpgradeResultAck](env)
			if ack.UpgradeID != wantID || ack.TaskUID != wantUID || ack.Phase != wantPhase {
				t.Fatalf("H11 (%s): unexpected ack %+v", label, ack)
			}
		default:
			t.Fatalf("H11 (%s): expected ack but none sent", label)
		}
	}

	// 1. upgrade.v2 Agent 上报 UpgradeID == 0 必须被拒绝且不得 ACK
	send(wire.UpgradeResult{
		UpgradeID: 0,
		OK:        true,
		Version:   "v1.2.0",
		Phase:     wire.UpgradePhaseConfirmed,
	})
	expectNoAck("v2 zero upgrade_id")

	// 创建绑定唯一 task_uid / db_instance_id / expected_sha256 的升级任务
	rec1, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curDBInst, node.ID, "1.2.0", store.UpgradeStateDownloading, "dispatched",
		"uid-task-1", curDBInst, "sha256-expected-1",
	)
	if err != nil {
		t.Fatalf("create bound upgrade: %v", err)
	}

	// 2. 模拟数据库恢复后 ID 重用：旧任务携带相同整数 id，但 task_uid / db_instance_id 不匹配 -> 拒绝且不 ACK
	send(wire.UpgradeResult{
		UpgradeID:    rec1.ID,
		TaskUID:      "uid-old-before-restore",
		DBInstanceID: "old-db-instance",
		OK:           true,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: "sha256-expected-1",
		Generation:   "gen-old",
	})
	expectNoAck("db restore ID reuse")
	got1 := storetest.Upgrade(t, st, rec1.ID)
	if got1.State != store.UpgradeStateDownloading {
		t.Fatalf("H11: ID reuse must not modify new task state, got %s", got1.State)
	}

	// 3. 摘要不匹配 -> 拒绝且不 ACK
	send(wire.UpgradeResult{
		UpgradeID:    rec1.ID,
		TaskUID:      "uid-task-1",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: "sha256-wrong",
		Generation:   "gen-1",
	})
	expectNoAck("wrong binary_sha256")

	// 4. 推进到 ready（绑定 generation="gen-1"），再测试同版本重试的不同 generation 被拒绝
	send(wire.UpgradeResult{
		UpgradeID:    rec1.ID,
		TaskUID:      "uid-task-1",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseReady,
		BinarySHA256: "sha256-expected-1",
		Generation:   "gen-1",
	})
	expectNoAck("ready non-terminal")
	send(wire.UpgradeResult{
		UpgradeID:    rec1.ID,
		TaskUID:      "uid-task-1",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: "sha256-expected-1",
		Generation:   "gen-other-retry",
	})
	expectNoAck("mismatched generation")

	// 5. 正确绑定上报 confirmed -> 成功落库并 ACK；掉 ACK 重发 -> 幂等再次 ACK
	send(wire.UpgradeResult{
		UpgradeID:    rec1.ID,
		TaskUID:      "uid-task-1",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: "sha256-expected-1",
		Generation:   "gen-1",
	})
	expectAck("confirmed applied", rec1.ID, "uid-task-1", wire.UpgradePhaseConfirmed)
	got1 = storetest.Upgrade(t, st, rec1.ID)
	if got1.State != store.UpgradeStateSucceeded || got1.FinishedAt == 0 {
		t.Fatalf("H11: expected succeeded, got %+v", got1)
	}
	// 掉 ACK 重发相同终态 -> 幂等 ACK
	send(wire.UpgradeResult{
		UpgradeID:    rec1.ID,
		TaskUID:      "uid-task-1",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: "sha256-expected-1",
		Generation:   "gen-1",
	})
	expectAck("idempotent duplicate confirmed", rec1.ID, "uid-task-1", wire.UpgradePhaseConfirmed)

	// 6. 冲突终态（DB 已 succeeded，但上报 rolled_back）-> 不得 ACK，且 conflict_note 留痕！
	send(wire.UpgradeResult{
		UpgradeID:    rec1.ID,
		TaskUID:      "uid-task-1",
		DBInstanceID: curDBInst,
		OK:           false,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseRolledBack,
		Error:        "late rollback report",
		BinarySHA256: "sha256-expected-1",
		Generation:   "gen-1",
	})
	expectNoAck("conflicting terminal state")
	got1 = storetest.Upgrade(t, st, rec1.ID)
	if got1.State != store.UpgradeStateSucceeded {
		t.Fatalf("H11: conflict must not overwrite terminal state, got %s", got1.State)
	}
	if !strings.Contains(got1.ConflictNote, "db_state=succeeded vs reported_state=rolled_back") {
		t.Fatalf("H11: expected conflict_note recorded, got %q", got1.ConflictNote)
	}

	// 7. 条件 UPDATE 命中 0 行（模拟并发修改）-> 不得 ACK
	rec2, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curDBInst, node.ID, "1.2.0", store.UpgradeStateInstalled, "installed",
		"uid-task-2", curDBInst, "sha256-expected-2",
	)
	if err != nil {
		t.Fatalf("create rec2: %v", err)
	}
	restoreHook := store.SetUpgradeTransitionBeforeUpdateHookForTest(func(tx *sql.Tx, id int64) {
		// 在条件 UPDATE 前修改 state，制造 RowsAffected() == 0
		_, _ = tx.ExecContext(ctx, `UPDATE agent_upgrades SET state = ? WHERE id = ?`, store.UpgradeStateFailed, id)
	})
	send(wire.UpgradeResult{
		UpgradeID:    rec2.ID,
		TaskUID:      "uid-task-2",
		DBInstanceID: curDBInst,
		OK:           true,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: "sha256-expected-2",
		Generation:   "gen-2",
	})
	restoreHook()
	expectNoAck("zero rows conditional update")

	// 8. 跨实例（数据库恢复后记录不存在但 reported db_instance_id != master）-> 不得 ACK
	send(wire.UpgradeResult{
		UpgradeID:    88888,
		TaskUID:      "uid-other-inst",
		DBInstanceID: "other-master-db-instance",
		OK:           true,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseConfirmed,
	})
	expectNoAck("missing task from different db_instance_id")
}
