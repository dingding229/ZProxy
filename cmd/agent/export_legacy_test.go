package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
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

// TestInspectSpoolCLI 验证离线 --inspect-spool：
// 1. 配置文件无效时直接失败，不静默回退默认目录；
// 2. 若有存活 Agent 持有 spool 锁，runInspectSpool 必须拒绝执行；
// 3. 停止服务后执行 runInspectSpool 必须纯只读（前后目录文件清单与摘要 100% 不变）。
func TestInspectSpoolCLI(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := "master_url: http://127.0.0.1:1\ntoken: tok\ndata_dir: " + dir + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// 0. 无效配置路径必须直接失败
	if err := runInspectSpool(filepath.Join(dir, "nonexistent.yaml")); err == nil {
		t.Fatalf("runInspectSpool must fail on missing config instead of falling back to default dir")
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

	// 1. 存活 Agent 持锁期间，--inspect-spool 必须拒绝执行
	if err := runInspectSpool(cfgPath); err == nil {
		t.Fatalf("expected runInspectSpool to refuse while agent lock is held")
	}

	// 2. 停止服务（释放锁）后执行 --inspect-spool：必须是 100% 纯只读，前后目录文件清单与内容摘要完全一致
	if err := r.Close(); err != nil {
		t.Fatalf("close reporter: %v", err)
	}
	before := snapshotDirHashes(t, spoolDir)
	if err := runInspectSpool(cfgPath); err != nil {
		t.Fatalf("runInspectSpool: %v", err)
	}
	after := snapshotDirHashes(t, spoolDir)
	if len(before) != len(after) {
		t.Fatalf("--inspect-spool modified spool dir files! before=%v after=%v", before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("--inspect-spool modified file %s hash: before=%s after=%s", k, v, after[k])
		}
	}
}
