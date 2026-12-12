package client

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/wire"
)

func TestFAAM07ReportUpgradeConfirmedFallsBackWhenOutboxEnqueueFails(t *testing.T) {
	dir := t.TempDir()
	// 将 outbox.json 占位为非空目录，强制 upgrade.EnqueueOutbox 失败
	outboxBlocker := filepath.Join(dir, "upgrade", "outbox.json", "blocker")
	if err := os.MkdirAll(outboxBlocker, 0o700); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{DataDir: dir}
	c := New(cfg, slog.Default())
	c.agentVersion = "1.2.0"

	// 1. 离线状态下 EnqueueOutbox 失败 -> 必须回退到内存 pendingUpRes（旧代码吞错并直接 return，丢失回执）
	c.ReportUpgradeConfirmed(701)
	pending := c.takePendingUpgradeResult()
	if pending == nil {
		t.Fatalf("FA-A-M07: expected in-memory pendingUpRes fallback when EnqueueOutbox fails")
	}
	if pending.UpgradeID != 701 || !pending.OK || pending.Phase != wire.UpgradePhaseConfirmed {
		t.Fatalf("unexpected fallback pending result: %+v", pending)
	}

	// 2. 在线状态下 EnqueueOutbox 失败 -> 必须直接通过活跃会话发送 confirmed
	var sentType wire.Type
	var sentPayload any
	c.setActiveSession(context.Background(), func(_ context.Context, typ wire.Type, _ string, payload any) error {
		sentType = typ
		sentPayload = payload
		return nil
	})
	c.ReportUpgradeConfirmed(702)
	if sentType != wire.TypeUpgradeResult {
		t.Fatalf("FA-A-M07: expected direct send on active session when EnqueueOutbox fails, got type=%q", sentType)
	}
	res, ok := sentPayload.(wire.UpgradeResult)
	if !ok || res.UpgradeID != 702 || res.Phase != wire.UpgradePhaseConfirmed || !res.OK {
		t.Fatalf("unexpected direct fallback payload: %#v", sentPayload)
	}
}

func TestFAJ09ReportFailPersistsToOutbox(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{DataDir: dir}
	c := New(cfg, slog.Default())
	c.agentVersion = "1.1.0"
	// 使用不可达地址构造 Upgrader，触发 DownloadAndVerify 失败走 reportFail
	c.upgrader = upgrade.NewUpgrader(upgrade.Config{
		MasterURL:      "http://127.0.0.1:1",
		DataDir:        dir,
		CurrentVersion: "1.1.0",
	})

	c.drainWG.Add(1)
	c.runUpgrade(context.Background(), context.Background(), "req-1", wire.Upgrade{
		UpgradeID: 703,
		Version:   "1.2.0",
		URL:       "/dl/agent/1.2.0/manifest.json",
	}, nil)

	entries, err := upgrade.LoadOutbox(dir)
	if err != nil {
		t.Fatalf("LoadOutbox: %v", err)
	}
	if len(entries) != 1 || entries[0].UpgradeID != 703 || entries[0].Phase != wire.UpgradePhaseFailed || entries[0].OK {
		t.Fatalf("FA-J-09: expected failed upgrade persisted in outbox, got %+v", entries)
	}
}
