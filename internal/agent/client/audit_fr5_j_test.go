package client

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"testing"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/wire"
)

func TestFR5R507HandleUpgradeEarlyFailuresCarryTaskUIDAndDBInstanceID(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := New(&config.Config{DataDir: t.TempDir()}, logger)

	var (
		mu      sync.Mutex
		results []wire.UpgradeResult
	)
	writeMsg := func(_ context.Context, typ wire.Type, _ string, data any) error {
		if typ == wire.TypeUpgradeResult {
			if res, ok := data.(wire.UpgradeResult); ok {
				mu.Lock()
				results = append(results, res)
				mu.Unlock()
			}
		}
		return nil
	}

	req := wire.Upgrade{
		UpgradeID:    910,
		TaskUID:      "uid-early-fail",
		DBInstanceID: "db-inst-910",
		Version:      "1.3.0",
		URL:          "/dl/agent/1.3.0/manifest.json",
		SHA256:       "deadbeef",
	}
	raw, _ := json.Marshal(req)
	env := wire.Envelope{Type: wire.TypeUpgrade, ID: "req-1", Data: raw}

	// 1. upgrader == nil 早退失败
	c.handleUpgrade(context.Background(), context.Background(), env, writeMsg)

	// 2. upgradeInProgress 忙拒绝早退失败
	c.upgrader = &upgrade.Upgrader{}
	c.upgradeInProgress.Store(true)
	c.handleUpgrade(context.Background(), context.Background(), env, writeMsg)

	mu.Lock()
	defer mu.Unlock()
	if len(results) != 2 {
		t.Fatalf("R5-07: expected 2 early failure results, got %d", len(results))
	}
	for i, res := range results {
		if res.OK || res.Phase != wire.UpgradePhaseFailed || res.UpgradeID != 910 || res.TaskUID != "uid-early-fail" || res.DBInstanceID != "db-inst-910" {
			t.Fatalf("R5-07: early failure[%d] missing binding fields: %+v", i, res)
		}
	}
}
