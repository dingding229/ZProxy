package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/agent/traffic"
	"zproxy/internal/core/stats"
)

func snapshotDirHashes(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		sum := sha256.Sum256(b)
		out[e.Name()] = hex.EncodeToString(sum[:])
	}
	return out
}

// TestR3_N15_ExportLegacyPendingCLI 验证 N15 / R4-M03：
// 1. 配置文件无效时直接失败，不静默回退默认目录；
// 2. 若有存活 Agent 持有 spool 锁，runExportLegacyPending 与 runInspectSpool 必须拒绝执行；
// 3. 停止服务后执行 runInspectSpool 必须纯只读（前后目录文件清单与摘要 100% 不变）；
// 4. 目录级排他锁持有期间并发启动 NewReporter 必须被拒绝；
// 5. runExportLegacyPending 导出旧版 traffic-pending.json 与 traffic-last-seq 并清理所有 active/wal/spill 文件。
func TestR3_N15_ExportLegacyPendingCLI(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := "master_url: http://127.0.0.1:1\ntoken: tok\ndata_dir: " + dir + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// 0. 无效配置路径必须直接失败（R4-M03）
	if err := runInspectSpool(filepath.Join(dir, "nonexistent.yaml")); err == nil {
		t.Fatalf("R4-M03: runInspectSpool must fail on missing config instead of falling back to default dir")
	}

	pendingPath := filepath.Join(dir, "traffic-pending.json")
	spoolDir := filepath.Join(dir, "traffic-spool")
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

	// 2. 停止服务（释放锁）后执行 --inspect-spool：必须是 100% 纯只读，前后目录文件清单与内容摘要完全一致（R4-M03）
	if err := r.Close(); err != nil {
		t.Fatalf("close reporter: %v", err)
	}
	before := snapshotDirHashes(t, spoolDir)
	if err := runInspectSpool(cfgPath); err != nil {
		t.Fatalf("runInspectSpool: %v", err)
	}
	after := snapshotDirHashes(t, spoolDir)
	if len(before) != len(after) {
		t.Fatalf("R4-M03: --inspect-spool modified spool dir files! before=%v after=%v", before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("R4-M03: --inspect-spool modified file %s hash: before=%s after=%s", k, v, after[k])
		}
	}

	// 3. 离线目录排他锁持有期间，禁止并发启动新 Agent Reporter（R4-M03）
	opLock, err := traffic.AcquireSpoolDirOpLock(pendingPath)
	if err != nil {
		t.Fatalf("AcquireSpoolDirOpLock: %v", err)
	}
	if _, err := traffic.NewReporter(pendingPath); err == nil {
		traffic.ReleaseSpoolDirOpLock(opLock)
		t.Fatalf("R4-M03: NewReporter must fail while exclusive offline export lock is held")
	}
	traffic.ReleaseSpoolDirOpLock(opLock)

	// 4. 执行 --export-legacy-pending，核对旧版文件已生成且 spool 无 active/wal/spill/handoff 残留
	if err := runExportLegacyPending(cfgPath); err != nil {
		t.Fatalf("runExportLegacyPending: %v", err)
	}
	if _, err := os.Stat(pendingPath); err != nil {
		t.Fatalf("N15: expected exported legacy pending file %s: %v", pendingPath, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "traffic-last-seq")); err != nil {
		t.Fatalf("N15: expected exported legacy traffic-last-seq: %v", err)
	}
	entries, err := os.ReadDir(spoolDir)
	if err != nil {
		t.Fatalf("read spool dir: %v", err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "active-") || strings.HasPrefix(name, "handoff-") || strings.HasPrefix(name, "spill-") {
			t.Fatalf("N15: unexpected leftover spool file after export: %s", name)
		}
	}
}
