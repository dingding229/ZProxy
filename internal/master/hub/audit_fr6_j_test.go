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
	"zproxy/internal/wire"
)

func TestFR6R601OldParentZeroIDToNewChildV2BindSessionSuccessRollbackAckAndNextDispatch(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr6-r601.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-r601", "127.0.0.1", "hash-r601")
	if err != nil {
		t.Fatal(err)
	}
	h := New(st, slog.Default())

	// 新子进程会话：声明了 upgrade.v2 + upgrade.bind.v1，但因旧父 0.0.15 未传递 UpgradeID，只能以 UpgradeID=0 上报。
	newChildSess := &session{
		hub:              h,
		nodeID:           node.ID,
		hasUpgradeV2:     true,
		hasUpgradeBindV1: true,
		ctx:              ctx,
		sendCh:           make(chan []byte, 8),
	}
	sendChild := func(res wire.UpgradeResult) {
		raw, _ := json.Marshal(res)
		newChildSess.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw})
	}
	expectAck := func(label, wantPhase string) {
		t.Helper()
		select {
		case raw := <-newChildSess.sendCh:
			env, err := wire.Decode(raw)
			if err != nil || env.Type != wire.TypeUpgradeResultAck {
				t.Fatalf("R6-01 (%s): expected upgrade.result.ack, got %+v err=%v", label, env, err)
			}
			ack, _ := wire.DecodeData[wire.UpgradeResultAck](env)
			if ack.Phase != wantPhase {
				t.Fatalf("R6-01 (%s): expected ack phase=%q, got %+v", label, wantPhase, ack)
			}
		default:
			t.Fatalf("R6-01 (%s): expected upgrade.result.ack but none sent", label)
		}
	}
	expectNoAck := func(label string) {
		t.Helper()
		select {
		case raw := <-newChildSess.sendCh:
			t.Fatalf("R6-01 (%s): expected NO ack, got %s", label, string(raw))
		default:
		}
	}

	// 1. 成功路径：主控签发未绑定旧版兼容任务 0.0.16，新子进程换会话以 UpgradeID=0 依次上报 ready -> installed -> confirmed
	rec1, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", node.ID, "0.0.16", store.UpgradeStateDownloading, "[legacy] 旧版兼容模式：upgrade dispatched",
		"", "", "",
	)
	if err != nil {
		t.Fatalf("create legacy task 1: %v", err)
	}
	sendChild(wire.UpgradeResult{UpgradeID: 0, OK: true, Version: "0.0.16", Phase: wire.UpgradePhaseReady})
	if got, _ := st.GetAgentUpgradeByID(ctx, rec1.ID); got.State != store.UpgradeStateReady {
		t.Fatalf("R6-01: expected ready, got %s", got.State)
	}
	sendChild(wire.UpgradeResult{UpgradeID: 0, OK: true, Version: "0.0.16", Phase: wire.UpgradePhaseInstalled})
	if got, _ := st.GetAgentUpgradeByID(ctx, rec1.ID); got.State != store.UpgradeStateInstalled {
		t.Fatalf("R6-01: expected installed, got %s", got.State)
	}
	sendChild(wire.UpgradeResult{UpgradeID: 0, OK: true, Version: "0.0.16", Phase: wire.UpgradePhaseConfirmed})
	if got, _ := st.GetAgentUpgradeByID(ctx, rec1.ID); got.State != store.UpgradeStateSucceeded || got.FinishedAt == 0 {
		t.Fatalf("R6-01: expected succeeded, got %+v", got)
	}
	expectAck("legacy confirmed via new child session", wire.UpgradePhaseConfirmed)
	// 掉 ACK 重发仍可幂等 ACK
	sendChild(wire.UpgradeResult{UpgradeID: 0, OK: true, Version: "0.0.16", Phase: wire.UpgradePhaseConfirmed})
	expectAck("idempotent duplicate legacy confirmed", wire.UpgradePhaseConfirmed)

	// 2. 回滚路径：再次签发未绑定兼容任务 0.0.17，新子进程以 UpgradeID=0 上报 rolled_back -> 推进并 ACK，释放槽位
	rec2, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", node.ID, "0.0.17", store.UpgradeStateInstalled, "[legacy] 旧版兼容模式：upgrade dispatched",
		"", "", "",
	)
	if err != nil {
		t.Fatalf("create legacy task 2: %v", err)
	}
	sendChild(wire.UpgradeResult{UpgradeID: 0, OK: false, Version: "0.0.17", Phase: wire.UpgradePhaseRolledBack, Error: "crashed in window"})
	if got, _ := st.GetAgentUpgradeByID(ctx, rec2.ID); got.State != store.UpgradeStateRolledBack || got.FinishedAt == 0 {
		t.Fatalf("R6-01: expected rolled_back, got %+v", got)
	}
	expectAck("legacy rolled_back via new child session", wire.UpgradePhaseRolledBack)

	// 3. 强绑定任务绝不放宽：下一次派发强绑定任务 0.0.18，UpgradeID=0 必须被拒绝且不 ACK
	curInst := st.CurrentDBInstanceID()
	rec3, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "0.0.18", store.UpgradeStateDownloading, "upgrade dispatched",
		"uid-bound-18", curInst, strings.Repeat("a", 64),
	)
	if err != nil {
		t.Fatalf("create bound task 3 after legacy tasks finished: %v", err)
	}
	sendChild(wire.UpgradeResult{UpgradeID: 0, OK: true, Version: "0.0.18", Phase: wire.UpgradePhaseConfirmed})
	expectNoAck("bound task must reject zero upgrade_id")
	if got, _ := st.GetAgentUpgradeByID(ctx, rec3.ID); got.State != store.UpgradeStateDownloading {
		t.Fatalf("R6-01: bound task must stay downloading on zero upgrade_id, got %s", got.State)
	}
}

func TestFR6R603HelloActiveUpgradeAndManualCancelLateTerminalAck(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr6-r603.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-r603", "127.0.0.1", "hash-r603")
	if err != nil {
		t.Fatal(err)
	}
	curInst := st.CurrentDBInstanceID()
	h := New(st, slog.Default())
	now := time.Now()

	// 1. 慢下载期间短暂断线重连（新版 Agent 在 hello 中声明正在执行该任务）：绝不能误判 failed！
	rec1, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "1.4.0", store.UpgradeStateDownloading, "upgrade dispatched",
		"uid-slow-dl", curInst, strings.Repeat("b", 64),
	)
	if err != nil {
		t.Fatal(err)
	}
	h.reconcileUpgradeOnHello(node, wire.Hello{
		AgentVersion:         "1.3.0",
		Capabilities:         []string{wire.CapUpgradeV2, wire.CapUpgradeBindV1},
		ActiveUpgradeID:      rec1.ID,
		ActiveUpgradeTaskUID: rec1.TaskUID,
	}, now)
	if got, _ := st.GetAgentUpgradeByID(ctx, rec1.ID); got.State != store.UpgradeStateDownloading {
		t.Fatalf("R6-03: active slow download reconnect must keep downloading, got %s", got.State)
	}

	// 2. 入队后断线/未收到任务/已中止（新版 Agent hello 声明 ActiveUpgradeID=0）：收敛为 failed 并释放槽
	h.reconcileUpgradeOnHello(node, wire.Hello{
		AgentVersion:    "1.3.0",
		Capabilities:    []string{wire.CapUpgradeV2, wire.CapUpgradeBindV1},
		ActiveUpgradeID: 0,
	}, now)
	if got, _ := st.GetAgentUpgradeByID(ctx, rec1.ID); got.State != store.UpgradeStateFailed || got.FinishedAt == 0 {
		t.Fatalf("R6-03: inactive reconnect must converge to failed and release slot, got %+v", got)
	}

	// 3. 旧版 Agent（无 upgrade.bind.v1）：未超过 30 分钟不误判失败；超过 30 分钟无进展才收敛 failed
	rec2, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", node.ID, "1.4.0", store.UpgradeStateDownloading, "[legacy] 旧版兼容模式：upgrade dispatched",
		"", "", "",
	)
	if err != nil {
		t.Fatal(err)
	}
	h.reconcileUpgradeOnHello(node, wire.Hello{
		AgentVersion: "0.0.15",
		Capabilities: []string{wire.CapRouting},
	}, time.Unix(rec2.StartedAt, 0).Add(5*time.Minute))
	if got, _ := st.GetAgentUpgradeByID(ctx, rec2.ID); got.State != store.UpgradeStateDownloading {
		t.Fatalf("R6-03: legacy agent reconnect within 30m must keep downloading, got %s", got.State)
	}
	h.reconcileUpgradeOnHello(node, wire.Hello{
		AgentVersion: "0.0.15",
		Capabilities: []string{wire.CapRouting},
	}, time.Unix(rec2.StartedAt, 0).Add(35*time.Minute))
	if got, _ := st.GetAgentUpgradeByID(ctx, rec2.ID); got.State != store.UpgradeStateFailed || got.FinishedAt == 0 {
		t.Fatalf("R6-03: legacy agent stale >30m must converge to failed, got %+v", got)
	}

	// 4. 手动「标记失败并释放」后，迟到的合法终态结果：写入 conflict_note 留痕并安全回复 ACK 停止重发，且允许再次派发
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
		hub:              h,
		nodeID:           node.ID,
		hasUpgradeV2:     true,
		hasUpgradeBindV1: true,
		ctx:              ctx,
		sendCh:           make(chan []byte, 4),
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
	got3, _ := st.GetAgentUpgradeByID(ctx, rec3.ID)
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
