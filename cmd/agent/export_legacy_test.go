package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/agent/traffic"
	"zproxy/internal/core/stats"
)

// TestR3_N15_ExportLegacyPendingCLI 验证 N15：
// 1. 若有存活 Agent 持有 spool 锁，runExportLegacyPending 必须拒绝执行；
// 2. 停止服务后执行 runExportLegacyPending，导出旧版 traffic-pending.json 与 traffic-last-seq，并清空 traffic-spool/。
func TestR3_N15_ExportLegacyPendingCLI(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := "master_url: http://127.0.0.1:1\ntoken: tok\ndata_dir: " + dir + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	pendingPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_760_000_000, 0)
	r, err := traffic.NewReporter(pendingPath, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	if _, err := r.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 1234, Down: 5678}}, nil); err != nil {
		t.Fatalf("collect: %v", err)
	}

	// 1. 存活 Agent 持锁期间，--export-legacy-pending 与 --inspect-spool 必须拒绝执行
	if err := runExportLegacyPending(cfgPath); err == nil {
		t.Fatalf("N15: expected runExportLegacyPending to refuse while agent lock is held")
	}
	if err := runInspectSpool(cfgPath); err == nil {
		t.Fatalf("N15: expected runInspectSpool to refuse while agent lock is held")
	}

	// 2. 模拟服务已停止（释放锁）后执行 --inspect-spool 与 --export-legacy-pending
	if err := r.Close(); err != nil {
		t.Fatalf("close reporter: %v", err)
	}
	if err := runInspectSpool(cfgPath); err != nil {
		t.Fatalf("runInspectSpool: %v", err)
	}
	if err := runExportLegacyPending(cfgPath); err != nil {
		t.Fatalf("runExportLegacyPending: %v", err)
	}

	// 3. 核对旧版 traffic-pending.json 与 traffic-last-seq 已生成，且 traffic-spool/ 已清空无 active/wal/spill
	if _, err := os.Stat(pendingPath); err != nil {
		t.Fatalf("N15: expected exported legacy pending file %s: %v", pendingPath, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "traffic-last-seq")); err != nil {
		t.Fatalf("N15: expected exported legacy traffic-last-seq: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "traffic-spool"))
	if err != nil {
		t.Fatalf("read spool dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("N15: expected empty traffic-spool after export, got %d leftover entries", len(entries))
	}
}
