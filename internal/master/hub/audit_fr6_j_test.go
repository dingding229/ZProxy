package hub

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
	"zproxy/internal/wire"
)

func TestFR6BoundTaskRejectsZeroUpgradeID(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr6-zero-id.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-zero-id", Address: "127.0.0.1", TokenHash: "hash-zero-id"})
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, slog.Default())
	defer h.Close()

	sess := &session{
		hub:    h,
		nodeID: node.ID,
		ctx:    ctx,
		sendCh: make(chan []byte, 8),
	}
	curInst := st.CurrentDBInstanceID()
	rec, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "1.0.1", store.UpgradeStateDownloading, "upgrade dispatched",
		"uid-bound-1", curInst, strings.Repeat("a", 64),
	)
	if err != nil {
		t.Fatalf("create bound task: %v", err)
	}
	raw, _ := json.Marshal(wire.UpgradeResult{UpgradeID: 0, OK: true, Version: "1.0.1", Phase: wire.UpgradePhaseConfirmed})
	sess.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw})
	select {
	case got := <-sess.sendCh:
		t.Fatalf("expected NO ack on zero upgrade_id, got %s", string(got))
	default:
	}
	if got := storetest.Upgrade(t, st, rec.ID); got.State != store.UpgradeStateDownloading {
		t.Fatalf("bound task must stay downloading on zero upgrade_id, got %s", got.State)
	}
}

func TestFR6R603HelloActiveUpgradeAndManualCancelLateTerminalAck(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr6-r603.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-r603", Address: "127.0.0.1", TokenHash: "hash-r603"})
	if err != nil {
		t.Fatal(err)
	}
	curInst := st.CurrentDBInstanceID()
	h := New(st, slog.Default())
	defer h.Close()
	now := time.Now()

	// 1. 慢下载期间短暂断线重连（Agent 在 hello 中声明正在执行该任务）：绝不能误判 failed！
	rec1, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "1.4.0", store.UpgradeStateDownloading, "upgrade dispatched",
		"uid-slow-dl", curInst, strings.Repeat("b", 64),
	)
	if err != nil {
		t.Fatal(err)
	}
	h.reconcileUpgradeOnHello(node, wire.Hello{
		AgentVersion:         "1.3.0",
		ActiveUpgradeID:      rec1.ID,
		ActiveUpgradeTaskUID: rec1.TaskUID,
	}, now)
	if got := storetest.Upgrade(t, st, rec1.ID); got.State != store.UpgradeStateDownloading {
		t.Fatalf("R6-03: active slow download reconnect must keep downloading, got %s", got.State)
	}

	// 2. 入队后断线/未收到任务/已中止（Agent hello 声明 ActiveUpgradeID=0）：收敛为 failed 并释放槽
	h.reconcileUpgradeOnHello(node, wire.Hello{
		AgentVersion:    "1.3.0",
		ActiveUpgradeID: 0,
	}, now)
	if got := storetest.Upgrade(t, st, rec1.ID); got.State != store.UpgradeStateFailed || got.FinishedAt == 0 {
		t.Fatalf("R6-03: inactive reconnect must converge to failed and release slot, got %+v", got)
	}

	// 3. 手动「标记失败并释放」后，迟到的合法终态结果：写入 conflict_note 留痕并安全回复 ACK 停止重发，且允许再次派发
	rec3, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "1.4.0", store.UpgradeStateInstalled, "installed on disk",
		"uid-manual-cancel", curInst, strings.Repeat("c", 64),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, canceled, err := st.CancelAgentUpgrade(ctx, curInst, rec3.ID, "admin release"); err != nil || !canceled {
		t.Fatalf("CancelAgentUpgrade failed: canceled=%v err=%v", canceled, err)
	}
	sess := &session{
		hub:    h,
		nodeID: node.ID,
		ctx:    ctx,
		sendCh: make(chan []byte, 4),
	}
	lateRaw, _ := json.Marshal(wire.UpgradeResult{
		UpgradeID:    rec3.ID,
		TaskUID:      rec3.TaskUID,
		DBInstanceID: curInst,
		OK:           true,
		Version:      "1.4.0",
		Phase:        wire.UpgradePhaseConfirmed,
		BinarySHA256: strings.Repeat("c", 64),
		Generation:   "gen-late-confirm",
	})
	sess.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: lateRaw})
	got3 := storetest.Upgrade(t, st, rec3.ID)
	if got3.State != store.UpgradeStateFailed || !strings.Contains(got3.ConflictNote, "reported_state=succeeded") {
		t.Fatalf("R6-03: expected conflict_note recorded on manual-canceled task, got %+v", got3)
	}
	select {
	case rawAck := <-sess.sendCh:
		env, err := wire.Decode(rawAck)
		if err != nil || env.Type != wire.TypeUpgradeResultAck {
			t.Fatalf("R6-03: expected ACK after manual-cancel late terminal result, got %+v err=%v", env, err)
		}
	default:
		t.Fatalf("R6-03: missing ACK for late terminal result after manual cancel (would cause infinite resend)")
	}

	// 再次派发新任务必须成功
	rec4, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "1.4.1", store.UpgradeStateDownloading, "re-dispatched",
		"uid-next-after-cancel", curInst, strings.Repeat("d", 64),
	)
	if err != nil || rec4.ID <= rec3.ID {
		t.Fatalf("R6-03: expected next dispatch allowed after manual cancel, rec4=%+v err=%v", rec4, err)
	}
}
