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
}
