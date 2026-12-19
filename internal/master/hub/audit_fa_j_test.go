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

func TestFAJ04UpgradeResultAckForMissingRecord(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "faj04.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-j04", Address: "127.0.0.1", TokenHash: "hash-j04"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	h := New(st, slog.Default())
	defer h.Close()
	sess := &session{
		hub:    h,
		nodeID: node.ID,
		ctx:    ctx,
		sendCh: make(chan []byte, 4),
	}

	send := func(res wire.UpgradeResult) {
		raw, _ := json.Marshal(res)
		sess.handleUpgradeResult(wire.Envelope{Type: wire.TypeUpgradeResult, Data: raw})
	}

	// UpgradeID > 0 但记录已被清理/不存在（ErrNotFound）：对终态幂等回复 ACK，避免 Agent outbox 永久重发
	send(wire.UpgradeResult{
		UpgradeID: 99999,
		OK:        false,
		Version:   "v1.2.0",
		Phase:     wire.UpgradePhaseRolledBack,
		Error:     "rolled back",
	})
	select {
	case rawAck := <-sess.sendCh:
		env, err := wire.Decode(rawAck)
		if err != nil || env.Type != wire.TypeUpgradeResultAck {
			t.Fatalf("FA-J-04: expected idempotent ack for pruned UpgradeID, got %+v err=%v", env, err)
		}
		ack, _ := wire.DecodeData[wire.UpgradeResultAck](env)
		if ack.UpgradeID != 99999 || ack.Phase != wire.UpgradePhaseRolledBack {
			t.Fatalf("unexpected ack payload: %+v", ack)
		}
	default:
		t.Fatalf("FA-J-04: missing idempotent ack for missing UpgradeID terminal result")
	}
}

func TestFAJ09NormalizeUpgradeVersionPrefixMatch(t *testing.T) {
	if normalizeUpgradeVersion("1.0.0") != normalizeUpgradeVersion("v1.0.0") {
		t.Fatalf("expected 1.0.0 and v1.0.0 to match after normalization")
	}
	if normalizeUpgradeVersion("V2.3.4") != "2.3.4" {
		t.Fatalf("expected V2.3.4 -> 2.3.4")
	}
}
