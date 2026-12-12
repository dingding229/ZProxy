package hub

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestFR7J1PeriodicReaperReleasesLegacyStaleTaskWithSingleHelloAndKeepsConnectedReady(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr7-j1.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	nodeLegacy, err := st.CreateNode(ctx, "node-legacy-stale", "127.0.0.1", "hash-legacy-stale")
	if err != nil {
		t.Fatal(err)
	}
	nodeConn, err := st.CreateNode(ctx, "node-connected", "127.0.0.2", "hash-connected")
	if err != nil {
		t.Fatal(err)
	}
	nodeReady, err := st.CreateNode(ctx, "node-ready", "127.0.0.3", "hash-ready")
	if err != nil {
		t.Fatal(err)
	}

	// 在 t=0 创建三条旧版兼容任务：downloading / connected / ready
	recDL, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", nodeLegacy.ID, "0.0.16", store.UpgradeStateDownloading, "[legacy] 旧版兼容模式：upgrade dispatched",
		"", "", "",
	)
	if err != nil {
		t.Fatal(err)
	}
	recConn, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", nodeConn.ID, "0.0.16", store.UpgradeStateConnected, "[legacy] connected",
		"", "", "",
	)
	if err != nil {
		t.Fatal(err)
	}
	recReady, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", nodeReady.ID, "0.0.16", store.UpgradeStateReady, "[legacy] ready",
		"", "", "",
	)
	if err != nil {
		t.Fatal(err)
	}

	// 可控时钟，初始位于 t = StartedAt + 5m
	var (
		clockMu sync.Mutex
		curTime = time.Unix(recDL.StartedAt, 0).Add(5 * time.Minute)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		curTime = ts
		clockMu.Unlock()
	}

	origInterval := staleUpgradeCheckInterval
	staleUpgradeCheckInterval = 20 * time.Millisecond
	defer func() { staleUpgradeCheckInterval = origInterval }()

	h := New(st, slog.Default(), WithNow(nowFn))
	defer h.Close()

	// 1. 只在 t=5m 发一次 hello（之后不再发任何 hello，只持续心跳）
	h.reconcileUpgradeOnHello(nodeLegacy, wire.Hello{
		AgentVersion: "0.0.15",
		Capabilities: []string{wire.CapRouting},
	}, nowFn())
	sess := &session{
		hub:             h,
		nodeID:          nodeLegacy.ID,
		connectedAt:     nowFn(),
		lastHeartbeatAt: nowFn(),
		ctx:             ctx,
	}
	h.mu.Lock()
	h.sessions[nodeLegacy.ID] = sess
	h.mu.Unlock()

	// t=5m 仍在 30m 窗口内，downloading 不得被误释放
	time.Sleep(60 * time.Millisecond)
	if got, _ := st.GetAgentUpgradeByID(ctx, recDL.ID); got.State != store.UpgradeStateDownloading {
		t.Fatalf("FR7-J #1: task within 30m window must stay downloading, got %s", got.State)
	}

	// 2. 持续心跳推进至 t=35m（绝不再发第二次 hello），等待后台周期任务自动到期复核并释放槽
	setClock(time.Unix(recDL.StartedAt, 0).Add(35 * time.Minute))
	sess.mu.Lock()
	sess.lastHeartbeatAt = nowFn()
	sess.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		got, _ := st.GetAgentUpgradeByID(ctx, recDL.ID)
		if got.State == store.UpgradeStateFailed {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	gotDL, err := st.GetAgentUpgradeByID(ctx, recDL.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotDL.State != store.UpgradeStateFailed || gotDL.FinishedAt == 0 || !strings.Contains(gotDL.Message, "timed out") {
		t.Fatalf("FR7-J #1: expected periodic reaper to converge stale legacy downloading to failed, got %+v", gotDL)
	}

	// 3. 确认槽已释放，可立即再次派发新任务
	recNext, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", nodeLegacy.ID, "0.0.16", store.UpgradeStateDownloading, "[legacy] retry after reap",
		"", "", "",
	)
	if err != nil || recNext.ID <= recDL.ID {
		t.Fatalf("FR7-J #1: expected new dispatch allowed after periodic reap, recNext=%+v err=%v", recNext, err)
	}

	// 4. 已推进至 connected / ready 的任务绝不被误释放
	if gotC, _ := st.GetAgentUpgradeByID(ctx, recConn.ID); gotC.State != store.UpgradeStateConnected {
		t.Fatalf("FR7-J #1: connected task must NOT be reaped, got %s", gotC.State)
	}
	if gotR, _ := st.GetAgentUpgradeByID(ctx, recReady.ID); gotR.State != store.UpgradeStateReady {
		t.Fatalf("FR7-J #1: ready task must NOT be reaped, got %s", gotR.State)
	}
}

func TestFR7J2ZeroIDLateTerminalAfterManualCancelAndNewBoundTaskB(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr7-j2.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node1, err := st.CreateNode(ctx, "node-fr7-j2", "127.0.0.1", "hash-fr7-j2")
	if err != nil {
		t.Fatal(err)
	}
	curInst := st.CurrentDBInstanceID()
	h := New(st, slog.Default())
	defer h.Close()

	sess := &session{
		hub:              h,
		nodeID:           node1.ID,
		hasUpgradeV2:     true,
		hasUpgradeBindV1: true,
		ctx:              ctx,
		sendCh:           make(chan []byte, 8),
	}
	send := func(res wire.UpgradeResult) {
		raw, _ := json.Marshal(res)
		sess.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw})
	}
	expectAck := func(label, wantPhase string) {
		t.Helper()
		select {
		case raw := <-sess.sendCh:
			env, err := wire.Decode(raw)
			if err != nil || env.Type != wire.TypeUpgradeResultAck {
				t.Fatalf("FR7-J #2 (%s): expected upgrade.result.ack, got %+v err=%v", label, env, err)
			}
			ack, _ := wire.DecodeData[wire.UpgradeResultAck](env)
			if ack.UpgradeID != 0 || ack.Phase != wantPhase {
				t.Fatalf("FR7-J #2 (%s): expected zero-ID ack phase=%q, got %+v", label, wantPhase, ack)
			}
		default:
			t.Fatalf("FR7-J #2 (%s): expected ACK to stop resend but none sent", label)
		}
	}
	expectNoAck := func(label string) {
		t.Helper()
		select {
		case raw := <-sess.sendCh:
			t.Fatalf("FR7-J #2 (%s): expected NO ack, got %s", label, string(raw))
		default:
		}
	}

	// 1. 旧兼容任务 A（0.0.16）被管理员手动释放，随后派发强绑定任务 B（0.0.17，活跃中）
	recA, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, "", node1.ID, "0.0.16", store.UpgradeStateInstalled, "[legacy] 旧版兼容模式：upgrade dispatched",
		"", "", "",
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, canceled, err := st.CancelAgentUpgrade(ctx, curInst, recA.ID, "admin release A"); err != nil || !canceled {
		t.Fatalf("CancelAgentUpgrade A failed: canceled=%v err=%v", canceled, err)
	}
	recB, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node1.ID, "0.0.17", store.UpgradeStateDownloading, "upgrade dispatched",
		"uid-B-17", curInst, strings.Repeat("b", 64),
	)
	if err != nil {
		t.Fatalf("create bound task B: %v", err)
	}

	// 2. B 活跃时，A 的零 ID 迟到 confirmed 到达：A 留痕并 ACK 停发，B 完全不变！
	send(wire.UpgradeResult{
		UpgradeID: 0,
		OK:        true,
		Version:   "0.0.16",
		Phase:     wire.UpgradePhaseConfirmed,
	})
	expectAck("late zero-ID A while B active", wire.UpgradePhaseConfirmed)
	gotA, _ := st.GetAgentUpgradeByID(ctx, recA.ID)
	if gotA.State != store.UpgradeStateFailed || !strings.Contains(gotA.ConflictNote, "reported_state=succeeded") {
		t.Fatalf("FR7-J #2: expected A conflict_note recorded, got %+v", gotA)
	}
	gotB, _ := st.GetAgentUpgradeByID(ctx, recB.ID)
	if gotB.State != store.UpgradeStateDownloading || gotB.ConflictNote != "" {
		t.Fatalf("FR7-J #2: active bound task B must remain untouched, got %+v", gotB)
	}

	// 3. B 完成后（succeeded），A 的零 ID 迟到 confirmed 再次到达：A 留痕并 ACK 停发，B 仍不变！
	if err := st.UpdateAgentUpgradeState(ctx, recB.ID, store.UpgradeStateSucceeded, "B confirmed", true); err != nil {
		t.Fatal(err)
	}
	send(wire.UpgradeResult{
		UpgradeID: 0,
		OK:        true,
		Version:   "0.0.16",
		Phase:     wire.UpgradePhaseConfirmed,
	})
	expectAck("late zero-ID A after B succeeded", wire.UpgradePhaseConfirmed)
	gotB, _ = st.GetAgentUpgradeByID(ctx, recB.ID)
	if gotB.State != store.UpgradeStateSucceeded || gotB.ConflictNote != "" {
		t.Fatalf("FR7-J #2: completed bound task B must remain untouched, got %+v", gotB)
	}

	// 4. 歧义场景：同一节点存在两条相同版本（0.0.16）的已手动释放兼容任务 -> 绝不猜测归属，两条 conflict_note 均为空且不 ACK
	node2, err := st.CreateNode(ctx, "node-fr7-ambig", "127.0.0.9", "hash-fr7-ambig")
	if err != nil {
		t.Fatal(err)
	}
	amb1, err := st.CreateAgentUpgradeWithBindingForInstance(ctx, "", node2.ID, "0.0.16", store.UpgradeStateInstalled, "[legacy] 1", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.CancelAgentUpgrade(ctx, curInst, amb1.ID, "release 1"); err != nil {
		t.Fatal(err)
	}
	amb2, err := st.CreateAgentUpgradeWithBindingForInstance(ctx, "", node2.ID, "0.0.16", store.UpgradeStateInstalled, "[legacy] 2", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.CancelAgentUpgrade(ctx, curInst, amb2.ID, "release 2"); err != nil {
		t.Fatal(err)
	}
	boundB2, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node2.ID, "0.0.17", store.UpgradeStateDownloading, "bound B2",
		"uid-B2-17", curInst, strings.Repeat("e", 64),
	)
	if err != nil {
		t.Fatal(err)
	}
	sess2 := &session{
		hub:              h,
		nodeID:           node2.ID,
		hasUpgradeV2:     true,
		hasUpgradeBindV1: true,
		ctx:              ctx,
		sendCh:           make(chan []byte, 8),
	}
	rawAmb, _ := json.Marshal(wire.UpgradeResult{
		UpgradeID: 0,
		OK:        true,
		Version:   "0.0.16",
		Phase:     wire.UpgradePhaseConfirmed,
	})
	sess2.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: rawAmb})
	select {
	case raw := <-sess2.sendCh:
		t.Fatalf("FR7-J #2 (ambiguous): expected NO ack on ambiguous canceled legacy tasks, got %s", string(raw))
	default:
	}
	if g1, _ := st.GetAgentUpgradeByID(ctx, amb1.ID); g1.ConflictNote != "" {
		t.Fatalf("FR7-J #2 (ambiguous): must NOT guess attribution to amb1, got %q", g1.ConflictNote)
	}
	if g2, _ := st.GetAgentUpgradeByID(ctx, amb2.ID); g2.ConflictNote != "" {
		t.Fatalf("FR7-J #2 (ambiguous): must NOT guess attribution to amb2, got %q", g2.ConflictNote)
	}
	if gb, _ := st.GetAgentUpgradeByID(ctx, boundB2.ID); gb.State != store.UpgradeStateDownloading || gb.ConflictNote != "" {
		t.Fatalf("FR7-J #2 (ambiguous): bound B2 must remain untouched, got %+v", gb)
	}

	// 5. 与强绑定 B 同版本的零 ID 迟报 -> 拒绝归属、不放宽强绑定、不 ACK
	send(wire.UpgradeResult{
		UpgradeID: 0,
		OK:        true,
		Version:   "0.0.17",
		Phase:     wire.UpgradePhaseConfirmed,
	})
	expectNoAck("zero-ID matching bound B version")
}
