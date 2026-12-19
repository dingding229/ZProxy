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

func TestN09EmptyPhaseRejectedAndConfirmedIdempotentAck(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "n09.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-n09", Address: "127.0.0.1", TokenHash: "hash-n09"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	h := New(st, slog.Default())
	defer h.Close()

	// 1. 空 phase 一律拒绝（OK=true 与 OK=false 均拒绝）
	taskNew, err := st.CreateAgentUpgradeWithBindingForInstance(ctx, "", node.ID, "v2.0.0", store.UpgradeStateInstalled, "installed", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	newSess := &session{
		hub:    h,
		nodeID: node.ID,
		ctx:    ctx,
		sendCh: make(chan []byte, 4),
	}
	send := func(s *session, res wire.UpgradeResult) {
		raw, _ := json.Marshal(res)
		s.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw})
	}

	send(newSess, wire.UpgradeResult{UpgradeID: taskNew.ID, OK: true, Version: "v2.0.0", Phase: ""})
	got := storetest.Upgrade(t, st, taskNew.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("empty OK phase must be rejected, got state=%q", got.State)
	}
	if len(newSess.sendCh) != 0 {
		t.Fatalf("must not send ack for rejected empty phase")
	}

	send(newSess, wire.UpgradeResult{UpgradeID: taskNew.ID, OK: false, Version: "v2.0.0", Phase: "", Error: "err"})
	got = storetest.Upgrade(t, st, taskNew.ID)
	if got.State != store.UpgradeStateInstalled {
		t.Fatalf("empty error phase must be rejected, got state=%q", got.State)
	}

	// 2. 合法 confirmed -> 落库 succeeded 并回复 upgrade.result.ack；重复发送仍幂等回复 ACK（N26）
	send(newSess, wire.UpgradeResult{UpgradeID: taskNew.ID, OK: true, Version: "v2.0.0", Phase: wire.UpgradePhaseConfirmed})
	got = storetest.Upgrade(t, st, taskNew.ID)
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
}
