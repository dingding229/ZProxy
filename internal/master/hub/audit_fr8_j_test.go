package hub

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestFR8JBoundUpgradeCrossSecondReconnectInterleavingNotReapedAndConfirms(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "fr8-j.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-fr8-interleave", "127.0.0.1", "hash-fr8")
	if err != nil {
		t.Fatal(err)
	}
	curInst := st.CurrentDBInstanceID()
	targetSHA := strings.Repeat("f", 64)

	// 1. 模拟派发在 t0 创建强绑定任务（started_at = t0）
	rec, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "1.5.0", store.UpgradeStateDownloading, "upgrade dispatched",
		"uid-fr8-interleave", curInst, targetSHA,
	)
	if err != nil {
		t.Fatalf("create bound upgrade: %v", err)
	}

	// 2. 跨秒交错：新会话在 t0 + 2s 注册（派发前 hello 所报 ActiveUpgradeID=0），随后命令发往该新会话
	var (
		clockMu sync.Mutex
		curTime = time.Unix(rec.StartedAt, 0).Add(2 * time.Second)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	origInterval := staleUpgradeCheckInterval
	staleUpgradeCheckInterval = 20 * time.Millisecond
	defer func() { staleUpgradeCheckInterval = origInterval }()

	h := New(st, slog.Default(), WithNow(nowFn))
	defer h.Close()

	newSess := &session{
		hub:              h,
		nodeID:           node.ID,
		hasUpgradeV2:     true,
		hasUpgradeBindV1: true,
		connectedAt:      nowFn(),
		lastHeartbeatAt:  nowFn(),
		ctx:              ctx,
		sendCh:           make(chan []byte, 8),
	}
	h.mu.Lock()
	h.sessions[node.ID] = newSess
	h.mu.Unlock()

	// 向该新会话发送升级命令
	if err := h.Send(node.ID, wire.TypeUpgrade, wire.Upgrade{
		UpgradeID:      rec.ID,
		TaskUID:        rec.TaskUID,
		DBInstanceID:   curInst,
		ExpectedSHA256: targetSHA,
		Version:        "1.5.0",
		URL:            "/dl/agent/1.5.0/manifest.json",
		SHA256:         strings.Repeat("1", 64),
	}); err != nil {
		t.Fatalf("hub.Send to new session: %v", err)
	}
	select {
	case <-newSess.sendCh:
	default:
		t.Fatalf("expected upgrade message delivered to new session sendCh")
	}

	// 3. 保持下载跨越多轮周期扫描（甚至推进到 35 分钟后），强绑定任务绝不得被误释放！
	clockMu.Lock()
	curTime = time.Unix(rec.StartedAt, 0).Add(35 * time.Minute)
	clockMu.Unlock()
	newSess.mu.Lock()
	newSess.lastHeartbeatAt = nowFn()
	newSess.mu.Unlock()

	h.reapStaleUpgradesOnce(nowFn())
	time.Sleep(80 * time.Millisecond)

	got, err := st.GetAgentUpgradeByID(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != store.UpgradeStateDownloading || got.FinishedAt != 0 {
		t.Fatalf("FR8-J: bound task must NOT be reaped during cross-second download, got %+v", got)
	}

	// 4. 节点互斥槽仍保持占用，禁止并发派发第二个任务
	if _, err := st.CreateAgentUpgradeWithBindingForInstance(
		ctx, curInst, node.ID, "1.5.1", store.UpgradeStateDownloading, "second dispatch",
		"uid-fr8-second", curInst, strings.Repeat("2", 64),
	); !errors.Is(err, store.ErrUpgradeInProgress) {
		t.Fatalf("FR8-J: expected active slot still exclusive (ErrUpgradeInProgress), got %v", err)
	}

	// 5. 下载完成后正常推进 ready -> installed -> confirmed，落库 succeeded 并回复 ACK
	for _, phase := range []string{wire.UpgradePhaseReady, wire.UpgradePhaseInstalled, wire.UpgradePhaseConfirmed} {
		raw, _ := json.Marshal(wire.UpgradeResult{
			UpgradeID:    rec.ID,
			TaskUID:      rec.TaskUID,
			DBInstanceID: curInst,
			OK:           true,
			Version:      "1.5.0",
			Phase:        phase,
			BinarySHA256: targetSHA,
			Generation:   "gen-fr8",
		})
		newSess.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw})
	}
	finalRec, err := st.GetAgentUpgradeByID(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if finalRec.State != store.UpgradeStateSucceeded || finalRec.FinishedAt == 0 {
		t.Fatalf("FR8-J: expected task to reach succeeded, got %+v", finalRec)
	}
	select {
	case rawAck := <-newSess.sendCh:
		env, err := wire.Decode(rawAck)
		if err != nil || env.Type != wire.TypeUpgradeResultAck {
			t.Fatalf("FR8-J: expected upgrade.result.ack, got %+v err=%v", env, err)
		}
		ack, _ := wire.DecodeData[wire.UpgradeResultAck](env)
		if ack.UpgradeID != rec.ID || ack.TaskUID != rec.TaskUID || ack.Phase != wire.UpgradePhaseConfirmed {
			t.Fatalf("FR8-J: unexpected ack payload: %+v", ack)
		}
	default:
		t.Fatalf("FR8-J: expected upgrade.result.ack after confirmed")
	}
}
