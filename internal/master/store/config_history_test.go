package store_test

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func openHistoryTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestConfigHistoryRedactionAndRetention(t *testing.T) {
	st := openHistoryTestStore(t)
	ctx := store.WithHistoryMeta(context.Background(), store.HistoryMeta{
		Actor: "alice",
		IP:    "198.51.100.7",
	})

	// 1. 敏感字段脱敏：确定性哈希占位，不存明文
	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "node-sec", Address: "1.2.3.4", TokenHash: "super-secret-hash", TokenEnc: "enc-token"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	hist, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(node.ID, 10),
	})
	if err != nil {
		t.Fatalf("ListConfigHistory: %v", err)
	}
	if len(hist) != 1 {
		t.Fatalf("expected 1 history entry, got %d", len(hist))
	}
	if hist[0].Actor != "alice" || hist[0].IP != "198.51.100.7" || hist[0].Action != store.HistoryActionCreate {
		t.Fatalf("unexpected meta: %+v", hist[0])
	}
	if strings.Contains(hist[0].AfterJSON, "super-secret-hash") {
		t.Fatalf("token_hash leaked in history: %s", hist[0].AfterJSON)
	}
	if !strings.Contains(hist[0].AfterJSON, store.RedactedPrefix) {
		t.Fatalf("expected redacted placeholder in history: %s", hist[0].AfterJSON)
	}

	// 2. 单对象保留上限裁剪
	if err := st.SetSetting(ctx, store.SettingHistoryMaxPerObject, "3"); err != nil {
		t.Fatalf("set max per object: %v", err)
	}
	for i := 1; i <= 5; i++ {
		if _, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, node.ID, "node-sec", "1.2.3.4", "", node.EgressIPs, node.CountryCode, true, i, node.RouteSetID, store.NodeQuotaConfig{}, nil); err != nil {
			t.Fatalf("UpdateNode #%d: %v", i, err)
		}
	}
	hist, err = st.ListConfigHistory(ctx, store.ConfigHistoryFilter{
		ObjectType: "node",
		ObjectID:   strconv.FormatInt(node.ID, 10),
		Limit:      20,
	})
	if err != nil {
		t.Fatalf("ListConfigHistory after prune: %v", err)
	}
	if len(hist) != 3 {
		t.Fatalf("expected 3 entries after per-object retention prune, got %d", len(hist))
	}

	// 3. 按时间清理
	origNow := store.Now
	defer func() { store.Now = origNow }()
	future := origNow() + 200*86400
	deleted, err := st.CleanupConfigHistory(ctx, future)
	if err != nil {
		t.Fatalf("CleanupConfigHistory: %v", err)
	}
	if deleted != 3 {
		t.Fatalf("expected 3 deleted, got %d", deleted)
	}
}

func TestConfigHistoryTxRollbackOnConflict(t *testing.T) {
	st := openHistoryTestStore(t)
	ctx := store.WithHistoryMeta(context.Background(), store.HistoryMeta{Actor: "admin", IP: "127.0.0.1"})

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "10.0.0.1", TokenHash: "tok1"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	_, err = st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "s1",
		Name:         "s1",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         10800,
		SettingsJSON: "{}",
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound #1: %v", err)
	}

	// 端口冲突导致事务回滚，不应写入失败入站的 config_history
	_, err = st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID:       node.ID,
		Tag:          "s2",
		Name:         "s2",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         10800,
		SettingsJSON: "{}",
		Enabled:      true,
	}, nil)
	if err == nil {
		t.Fatalf("expected port conflict error")
	}

	hist, err := st.ListConfigHistory(ctx, store.ConfigHistoryFilter{ObjectType: "inbound"})
	if err != nil {
		t.Fatalf("ListConfigHistory: %v", err)
	}
	if len(hist) != 1 {
		t.Fatalf("expected exactly 1 inbound history record (conflict rolled back), got %d", len(hist))
	}
}
