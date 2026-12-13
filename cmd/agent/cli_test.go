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

func TestResolveSnellBinsDisabledOnOpenWrt(t *testing.T) {
	t.Setenv("ZPROXY_PROCD", "1")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{
		SnellExtractDir: t.TempDir(),
	}
	v5, v6, ready := resolveSnellBins(cfg, log)
	if ready || v5 != "" || v6 != "" {
		t.Fatalf("expected Snell disabled on OpenWrt, got v5=%q v6=%q ready=%v", v5, v6, ready)
	}
}
