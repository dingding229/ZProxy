package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

func TestForwardSendThroughPersistenceAndRelayPaths(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "fwdip.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// 1. 确认迁移 00012 已创建 send_through 列，默认空串
	var colName string
	if err := st.DB.QueryRowContext(ctx, `SELECT name FROM pragma_table_info('forwards') WHERE name = 'send_through'`).Scan(&colName); err != nil {
		t.Fatalf("expected forwards.send_through column from migration 00012: %v", err)
	}

	landing, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "landing", Address: "198.51.100.10", TokenHash: "tok-landing"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	relay1, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "relay1", Address: "203.0.113.10", TokenHash: "tok-relay1"})
	if err != nil {
		t.Fatalf("CreateNode relay1: %v", err)
	}
	relay2, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "relay2", Address: "203.0.113.20", TokenHash: "tok-relay2"})
	if err != nil {
		t.Fatalf("CreateNode relay2: %v", err)
	}

	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       landing.ID,
		Tag:          "inb-land",
		Name:         "Landing",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         1080,
		SettingsJSON: `{}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}

	// 2. CreateRelayForwards 持久化 listen 与 send_through
	created, _, err := st.CreateRelayForwards(ctx, inb.ID, []RelayCreateItem{{
		NodeID:      relay1.ID,
		Port:        12000,
		Listen:      "203.0.113.10",
		SendThrough: "203.0.113.11",
		Name:        "hop1",
	}})
	if err != nil {
		t.Fatalf("CreateRelayForwards: %v", err)
	}
	if len(created) != 1 || created[0].Listen != "203.0.113.10" || created[0].SendThrough != "203.0.113.11" {
		t.Fatalf("unexpected relay1 forward: %+v", created)
	}

	// 3. CreateChainedRelayForwards 持久化 listen 与 send_through
	chained, _, err := st.CreateChainedRelayForwards(ctx, created[0].ID, []RelayCreateItem{{
		NodeID:      relay2.ID,
		Port:        13000,
		Listen:      "203.0.113.20",
		SendThrough: "203.0.113.21",
		Name:        "hop2",
	}})
	if err != nil {
		t.Fatalf("CreateChainedRelayForwards: %v", err)
	}
	if len(chained) != 1 || chained[0].Listen != "203.0.113.20" || chained[0].SendThrough != "203.0.113.21" {
		t.Fatalf("unexpected chained forward: %+v", chained)
	}

	// 4. UpdateForwardWithCascade 更新 send_through 并记录 config_history 快照
	upd := created[0]
	upd.SendThrough = "203.0.113.12"
	got, _, err := st.UpdateForwardWithCascade(ctx, upd, nil)
	if err != nil {
		t.Fatalf("UpdateForwardWithCascade: %v", err)
	}
	if got.SendThrough != "203.0.113.12" {
		t.Fatalf("got send_through=%q, want 203.0.113.12", got.SendThrough)
	}

	// 验证 config_history 快照包含 send_through
	hist, err := st.ListConfigHistory(ctx, ConfigHistoryFilter{ObjectType: "forward", Limit: 10})
	if err != nil {
		t.Fatalf("ListConfigHistory: %v", err)
	}
	foundUpdatedSnap := false
	for _, h := range hist {
		if h.Action == HistoryActionUpdate {
			var snap ForwardSnapshot
			if err := json.Unmarshal([]byte(h.AfterJSON), &snap); err == nil && snap.SendThrough == "203.0.113.12" {
				foundUpdatedSnap = true
				break
			}
		}
	}
	if !foundUpdatedSnap {
		t.Fatalf("expected config_history update snapshot with send_through=203.0.113.12")
	}

	// 5. UpdateForward 清空 send_through
	got.SendThrough = ""
	cleared, _, err := st.UpdateForwardWithCascade(ctx, got, nil)
	if err != nil {
		t.Fatalf("UpdateForward: %v", err)
	}
	if cleared.SendThrough != "" {
		t.Fatalf("expected cleared send_through, got %q", cleared.SendThrough)
	}
}
