package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckRollbackReturnsErrorAndUnitToleratesFailure(t *testing.T) {
	// C-02: runCheckRollback 在配置缺失/读取失败时应返回非 nil 错误（main 将以退出码 1 退出）
	missingCfg := filepath.Join(t.TempDir(), "nonexistent.yaml")
	if err := runCheckRollback(missingCfg); err == nil {
		t.Fatal("expected runCheckRollback to return error on missing config")
	}

	// 同时确认 systemd / OpenRC 服务单元对 -check-rollback 失败具有容错，不会阻塞 Agent 启动
	svcBytes, err := os.ReadFile(filepath.Join("..", "..", "deploy", "agent", "zproxy-agent.service"))
	if err != nil {
		t.Fatalf("read systemd unit: %v", err)
	}
	if !strings.Contains(string(svcBytes), "ExecStartPre=-/usr/local/bin/zproxy-agent") {
		t.Fatalf("expected systemd unit to prefix ExecStartPre with '-' for rollback tolerance")
	}

	rcBytes, err := os.ReadFile(filepath.Join("..", "..", "deploy", "agent", "zproxy-agent.openrc"))
	if err != nil {
		t.Fatalf("read openrc script: %v", err)
	}
	if !strings.Contains(string(rcBytes), "-check-rollback || true") {
		t.Fatalf("expected openrc start_pre to tolerate -check-rollback failure with '|| true'")
	}
}
