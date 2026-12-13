package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/agent/config"
)

func TestCheckRollbackReturnsErrorAndUnitToleratesFailure(t *testing.T) {
	// C-02: runCheckRollback 在配置缺失/读取失败时应返回非 nil 错误（main 将以退出码 1 退出）
	missingCfg := filepath.Join(t.TempDir(), "nonexistent.yaml")
	if err := runCheckRollback(missingCfg); err == nil {
		t.Fatal("expected runCheckRollback to return error on missing config")
	}

	// N10：systemd unit 的 ExecStartPre 不再用 '-' 忽略失败；状态不确定时由 -check-rollback 写入维护模式。
	svcBytes, err := os.ReadFile(filepath.Join("..", "..", "deploy", "agent", "zproxy-agent.service"))
	if err != nil {
		t.Fatalf("read systemd unit: %v", err)
	}
	if strings.Contains(string(svcBytes), "ExecStartPre=-") {
		t.Fatalf("N10: systemd unit must NOT prefix ExecStartPre with '-' to ignore failures")
	}
	if !strings.Contains(string(svcBytes), "ExecStartPre=/usr/local/bin/zproxy-agent") {
		t.Fatalf("expected systemd unit to declare strict ExecStartPre=/usr/local/bin/zproxy-agent")
	}

	rcBytes, err := os.ReadFile(filepath.Join("..", "..", "deploy", "agent", "zproxy-agent.openrc"))
	if err != nil {
		t.Fatalf("read openrc script: %v", err)
	}
	// FA-I-02：OpenRC 与 systemd 一致，-check-rollback 失败必须阻止启动。
	if strings.Contains(string(rcBytes), "-check-rollback || true") {
		t.Fatalf("FA-I-02: openrc start_pre must NOT swallow -check-rollback failure with '|| true'")
	}
	if !strings.Contains(string(rcBytes), "-check-rollback || rc=$?") {
		t.Fatalf("FA-I-02: expected openrc start_pre to capture -check-rollback exit code")
	}

	procdBytes, err := os.ReadFile(filepath.Join("..", "..", "deploy", "agent", "zproxy-agent.procd"))
	if err != nil {
		t.Fatalf("read procd script: %v", err)
	}
	procd := string(procdBytes)
	if strings.Contains(procd, "-check-rollback || true") {
		t.Fatalf("FA-I-02: procd start_service must NOT swallow -check-rollback failure with '|| true'")
	}
	for _, must := range []string{
		"#!/bin/sh /etc/rc.common",
		"USE_PROCD=1",
		"ZPROXY_PROCD=1",
		"-check-rollback || rc=$?",
		"procd_set_param respawn",
		"procd_set_param stdout 1",
		"procd_set_param stderr 1",
	} {
		if !strings.Contains(procd, must) {
			t.Fatalf("procd script missing %q", must)
		}
	}
}

func TestResolveSnellBinsOpenWrt(t *testing.T) {
	t.Setenv("ZPROXY_PROCD", "1")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	origSnellAvail := snellAvailableFn
	origExtractSnell := extractSnellFn
	origGlibcAvail := glibcAvailableFn
	origExtractGlibc := extractGlibcFn
	t.Cleanup(func() {
		snellAvailableFn = origSnellAvail
		extractSnellFn = origExtractSnell
		glibcAvailableFn = origGlibcAvail
		extractGlibcFn = origExtractGlibc
	})

	tmp := t.TempDir()
	snellDir := filepath.Join(tmp, "snell")
	if err := os.MkdirAll(snellDir, 0o755); err != nil {
		t.Fatal(err)
	}
	v5 := filepath.Join(snellDir, "snell-server-v5")
	v6 := filepath.Join(snellDir, "snell-server-v6")
	_ = os.WriteFile(v5, []byte("v5"), 0o755)
	_ = os.WriteFile(v6, []byte("v6"), 0o755)

	snellAvailableFn = func() bool { return true }
	extractSnellFn = func(string) (string, string, error) { return v5, v6, nil }

	// 1. OpenWrt 上内置 glibc 运行时不可用时，应禁用 Snell（ready=false，不上报 snell.v1）
	glibcAvailableFn = func() bool { return false }
	bins, ready := resolveSnellBins(&config.Config{SnellExtractDir: snellDir}, log)
	if ready || bins.V5 != "" || bins.V6 != "" {
		t.Fatalf("expected Snell disabled when glibc runtime unavailable on OpenWrt, got bins=%+v ready=%v", bins, ready)
	}

	// 2. OpenWrt 上内置 glibc 运行时可用时，应返回 loader/libDir 且 ready=true（上报 snell.v1）
	glibcAvailableFn = func() bool { return true }
	wantLibDir := filepath.Join(tmp, "glibc", "abcdef123456")
	wantLoader := filepath.Join(wantLibDir, "ld-linux-x86-64.so.2")
	extractGlibcFn = func(base string) (string, string, error) {
		if base != filepath.Join(tmp, "glibc") {
			t.Errorf("unexpected glibc base dir: got %q, want %q", base, filepath.Join(tmp, "glibc"))
		}
		return wantLoader, wantLibDir, nil
	}
	bins, ready = resolveSnellBins(&config.Config{SnellExtractDir: snellDir}, log)
	if !ready || bins.V5 != v5 || bins.V6 != v6 || bins.GlibcLoader != wantLoader || bins.GlibcLibDir != wantLibDir {
		t.Fatalf("expected Snell ready with glibc runtime on OpenWrt, got bins=%+v ready=%v", bins, ready)
	}
}
