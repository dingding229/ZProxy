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

func TestN09EmptyPhaseRejectedForUpgradeV2AgentAndAllowedForLegacy(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "n09.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNode(ctx, "node-n09", "127.0.0.1", "hash-n09")
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	h := New(st, slog.Default())

	// 1. 声明了 upgrade.v2 能力的新 Agent 发送空 phase：必须拒绝（OK=true 与 OK=false 均拒绝）
	taskNew, err := st.CreateAgentUpgrade(ctx, node.ID, "v2.0.0", store.UpgradeStateInstalled, "installed")
	if err != nil {
		t.Fatal(err)
	}
	newSess := &session{
		hub:          h,
		nodeID:       node.ID,
		hasUpgradeV2: true,
		ctx:          ctx,
		sendCh:       make(chan []byte, 4),
	}
	send := func(s *session, res wire.UpgradeResult) {
		raw, _ := json.Marshal(res)
		s.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw})
	}

	send(newSess, wire.UpgradeResult{UpgradeID: taskNew.ID, OK: true, Version: "v2.0.0", Phase: ""})
	got, _ := st.GetAgentUpgradeByID(ctx, taskNew.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("upgrade.v2 agent empty OK phase must be rejected, got state=%q", got.State)
	}
	if len(newSess.sendCh) != 0 {
		t.Fatalf("must not send ack for rejected empty phase")
	}

	send(newSess, wire.UpgradeResult{UpgradeID: taskNew.ID, OK: false, Version: "v2.0.0", Phase: "", Error: "err"})
	got, _ = st.GetAgentUpgradeByID(ctx, taskNew.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("upgrade.v2 agent empty error phase must be rejected, got state=%q", got.State)
	}

	// 2. 新 Agent 发送合法 confirmed -> 落库 succeeded 并回复 upgrade.result.ack；重复发送仍幂等回复 ACK（N26）
	send(newSess, wire.UpgradeResult{UpgradeID: taskNew.ID, OK: true, Version: "v2.0.0", Phase: wire.UpgradePhaseConfirmed})
	got, _ = st.GetAgentUpgradeByID(ctx, taskNew.ID)
	if got.State != store.UpgradeStateSucceeded {
		t.Fatalf("expected succeeded, got %q", got.State)
	}
	select {
	case rawAck := <-newSess.sendCh:
		env, err := wire.Decode(rawAck)
		if err != nil || env.Type != wire.TypeUpgradeResultAck {
			t.Fatalf("expected upgrade.result.ack, got env=%+v err=%v", env, err)
		}
		ack, err := wire.DecodeData[wire.UpgradeResultAck](env)
		if err != nil || ack.UpgradeID != taskNew.ID || ack.Phase != wire.UpgradePhaseConfirmed {
			t.Fatalf("unexpected ack payload: %+v err=%v", ack, err)
		}
	default:
		t.Fatalf("expected upgrade.result.ack to be sent on confirmed terminal state")
	}

	// 重复发送 confirmed：任务已是终态，仍幂等回发 ACK 让 Agent 清理持久 outbox
	send(newSess, wire.UpgradeResult{UpgradeID: taskNew.ID, OK: true, Version: "v2.0.0", Phase: wire.UpgradePhaseConfirmed})
	select {
	case rawAck := <-newSess.sendCh:
		env, _ := wire.Decode(rawAck)
		if env.Type != wire.TypeUpgradeResultAck {
			t.Fatalf("expected idempotent upgrade.result.ack on duplicate terminal report, got %s", env.Type)
		}
	default:
		t.Fatalf("expected idempotent upgrade.result.ack on duplicate terminal report")
	}

	// 3. 未声明 upgrade.v2 能力的旧 Agent 发送空 phase：仍允许兼容成功
	taskOld, err := st.CreateAgentUpgrade(ctx, node.ID, "v1.5.0", store.UpgradeStateDownloading, "dispatched")
	if err != nil {
		t.Fatal(err)
	}
	oldSess := &session{
		hub:          h,
		nodeID:       node.ID,
		hasUpgradeV2: false,
		ctx:          ctx,
	}
	send(oldSess, wire.UpgradeResult{UpgradeID: 0, OK: true, Version: "v1.5.0", Phase: ""})
	gotOld, _ := st.GetAgentUpgradeByID(ctx, taskOld.ID)
	if gotOld.State != store.UpgradeStateSucceeded {
		t.Fatalf("legacy agent without upgrade.v2 should still accept empty phase, got %q", gotOld.State)
	}
}
