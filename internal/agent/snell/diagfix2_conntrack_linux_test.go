//go:build linux

package snell

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"
)

func TestConntrackEnsureSysctlsRetriesAfterCTRulesLoaded(t *testing.T) {
	orig := tryEnableSysctlFn
	t.Cleanup(func() { tryEnableSysctlFn = orig })

	// 场景 1：首次调用（ct 规则尚未加载）返回 ENOENT，EnsureSysctls 重试时成功 -> 0 告警、0 WARN
	var buf1 bytes.Buffer
	log1 := slog.New(slog.NewTextHandler(&buf1, &slog.HandlerOptions{Level: slog.LevelWarn}))
	loaded := false
	tryEnableSysctlFn = func(path string) (bool, error) {
		if !loaded {
			return false, os.ErrNotExist
		}
		return true, nil
	}
	mon1 := &conntrackMonitor{log: log1}
	// 模拟 nft ct 规则装载后内核加载了 nf_conntrack 模块
	loaded = true
	mon1.EnsureSysctls()
	if ws := mon1.Warnings(); len(ws) != 0 {
		t.Fatalf("expected 0 warnings after sysctl retry succeeds, got %+v", ws)
	}
	if buf1.Len() != 0 {
		t.Fatalf("expected no WARN log after sysctl retry succeeds, got %q", buf1.String())
	}

	// 场景 2：重试后仍然失败 -> 记录一次 WARN 且写入 Warnings()
	var buf2 bytes.Buffer
	log2 := slog.New(slog.NewTextHandler(&buf2, &slog.HandlerOptions{Level: slog.LevelWarn}))
	tryEnableSysctlFn = func(path string) (bool, error) {
		return false, os.ErrPermission
	}
	mon2 := &conntrackMonitor{log: log2}
	mon2.EnsureSysctls()
	mon2.EnsureSysctls() // 再次调用不重复刷 WARN
	ws := mon2.Warnings()
	if len(ws) != 2 {
		t.Fatalf("expected 2 warnings when both sysctls stay unavailable, got %+v", ws)
	}
	if strings.Count(buf2.String(), "nf_conntrack_acct unavailable") != 1 {
		t.Fatalf("expected exactly 1 WARN for nf_conntrack_acct, got %q", buf2.String())
	}
}
