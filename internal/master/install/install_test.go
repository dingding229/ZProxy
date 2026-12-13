package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderAgentScript(t *testing.T) {
	script, err := RenderAgentScript("https://panel.example.com/zp/")
	if err != nil {
		t.Fatalf("RenderAgentScript: %v", err)
	}
	if !strings.HasPrefix(script, "#!/bin/sh\n") {
		t.Fatalf("script should start with #!/bin/sh")
	}
	if !strings.Contains(script, "MASTER_URL='https://panel.example.com/zp'") {
		t.Fatalf("missing trimmed MASTER_URL in rendered script")
	}
	for _, must := range []string{
		"umask 077",
		"chmod 700 \"$CONF_DIR\" \"$DATA_DIR\" \"$LOG_DIR\"",
		"Type=notify",
		"KillMode=process",
		"-check-rollback",
		"ExecStart=/usr/local/bin/zproxy-agent",
		"#!/sbin/openrc-run",
		"supervise-daemon",
		"ZPROXY_OPENRC=1",
		"#!/bin/sh /etc/rc.common",
		"USE_PROCD=1",
		"ZPROXY_PROCD=1",
		"/etc/openwrt_release",
		"opkg install ca-bundle",
		"opkg install openssl-util",
		"/etc/init.d/zproxy-agent enable",
		"/etc/init.d/zproxy-agent disable",
		"/usr/local/lib/zproxy-agent",
		"sha256sum",
		"--insecure",
		"--purge",
		"nft delete table inet zproxy_portguard 2>/dev/null || true",
		"nft delete table inet zproxy_ipblock 2>/dev/null || true",
		"nft delete table inet zproxy_iplist 2>/dev/null || true",
		"nft delete table inet zproxy_ip_limit 2>/dev/null || true",
		"nft delete table inet zproxy 2>/dev/null || true",
		"nft delete table inet zproxy_audit 2>/dev/null || true",
		"rm -f \"${DATA_DIR}/upgrade/state.json\"",
		"\"${DATA_DIR}/upgrade/install-journal.json\"",
		"\"${DATA_DIR}/upgrade/maintenance.json\"",
		"\"${BIN_PATH}.prev.pre-upgrade\"",
		"upgrade-cleanup.log",
	} {
		if !strings.Contains(script, must) {
			t.Errorf("rendered script missing %q", must)
		}
	}
	if strings.Contains(script, "-check-rollback || true") {
		t.Errorf("rendered OpenRC/procd script must not swallow -check-rollback failures with || true")
	}
	if strings.Contains(script, "dl.nssurge.com") {
		t.Errorf("rendered script should no longer download snell-server from dl.nssurge.com")
	}
	for _, bad := range []string{
		"",
		"ftp://panel.example.com",
		"https://panel.example.com/'bad",
		`https://panel.example.com/"bad`,
		"https://panel.example.com/with space",
		"https://panel.example.com/with\nnewline",
	} {
		if _, err := RenderAgentScript(bad); err == nil {
			t.Errorf("expected error for invalid masterURL %q", bad)
		}
	}
}

func TestInstallScriptNormalizesVersionPrefix(t *testing.T) {
	script, err := RenderAgentScript("https://panel.example.com")
	if err != nil {
		t.Fatalf("RenderAgentScript: %v", err)
	}
	marker := `if [ "$(id -u)" -ne 0 ]; then`
	idx := strings.Index(script, marker)
	if idx < 0 {
		t.Fatalf("rendered script missing root check marker")
	}
	// 仅执行脚本前部的参数解析与版本号规范化逻辑，不触碰系统目录或服务
	snippet := script[:idx] + "\nprintf '%s' \"$VERSION\"\n"

	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--version", "v1.0.0"}, "1.0.0"},
		{[]string{"--version=v1.0.0"}, "1.0.0"},
		{[]string{"--version", "1.0.0"}, "1.0.0"},
		{[]string{"--version=1.0.1-rc.1"}, "1.0.1-rc.1"},
		{[]string{"--version", "v1.0.1-rc.1"}, "1.0.1-rc.1"},
		{[]string{"--version", "latest"}, "latest"},
	}
	for _, tc := range cases {
		cmdArgs := append([]string{"-c", snippet, "install-agent.sh"}, tc.args...)
		out, err := exec.Command("sh", cmdArgs...).CombinedOutput()
		if err != nil {
			t.Fatalf("sh %v failed: %v (output=%q)", tc.args, err, string(out))
		}
		if got := string(out); got != tc.want {
			t.Errorf("args %v => VERSION=%q, want %q", tc.args, got, tc.want)
		}
	}
}

func TestInstallScriptCleanupStaleUpgradeState(t *testing.T) {
	script, err := RenderAgentScript("https://panel.example.com")
	if err != nil {
		t.Fatalf("RenderAgentScript: %v", err)
	}
	startMarker := "json_str_field() {"
	endMarker := "\n# YAML 单引号安全转义"
	sIdx := strings.Index(script, startMarker)
	if sIdx < 0 {
		t.Fatalf("rendered script missing cleanup_stale_upgrade_state start marker")
	}
	relEnd := strings.Index(script[sIdx:], endMarker)
	if relEnd <= 0 {
		t.Fatalf("rendered script missing cleanup_stale_upgrade_state end marker")
	}
	cleanupBlock := script[sIdx : sIdx+relEnd]

	tmpDir := t.TempDir()
	dataDir := filepath.Join(tmpDir, "data")
	logDir := filepath.Join(tmpDir, "log")
	binPath := filepath.Join(tmpDir, "zproxy-agent")
	upDir := filepath.Join(dataDir, "upgrade")
	if err := os.MkdirAll(upDir, 0o700); err != nil {
		t.Fatalf("mkdir upgrade: %v", err)
	}
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatalf("mkdir log: %v", err)
	}
	// 使用单行紧凑 JSON，验证 json_str_field 能正确提取非首字段
	files := map[string]string{
		filepath.Join(upDir, "state.json"):           `{"target_version":"1.2.3","status":"pending_verify"}`,
		filepath.Join(upDir, "install-journal.json"): `{"stage":"replacing","old_sha256":"aaa111","new_sha256":"bbb222"}`,
		filepath.Join(upDir, "maintenance.json"):     `{"code":"rollback_failed","reason":"prev_missing"}`,
		filepath.Join(upDir, "outbox.json"):          `{"pending":true}`,
		binPath + ".prev.pre-upgrade":                "old-bin",
	}
	for p, content := range files {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	cmd := exec.Command("sh", "-c", "set -eu\n"+cleanupBlock)
	cmd.Env = append(os.Environ(),
		"DATA_DIR="+dataDir,
		"LOG_DIR="+logDir,
		"BIN_PATH="+binPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cleanup_stale_upgrade_state failed: %v (out=%q)", err, string(out))
	}

	// 验证残留文件已被删除
	for _, removed := range []string{
		filepath.Join(upDir, "state.json"),
		filepath.Join(upDir, "install-journal.json"),
		filepath.Join(upDir, "maintenance.json"),
		binPath + ".prev.pre-upgrade",
	} {
		if _, err := os.Stat(removed); !os.IsNotExist(err) {
			t.Errorf("expected %s to be removed, stat err=%v", removed, err)
		}
	}
	// 验证 outbox.json 被保留
	if got, err := os.ReadFile(filepath.Join(upDir, "outbox.json")); err != nil || string(got) != `{"pending":true}` {
		t.Errorf("expected outbox.json preserved, got=%q err=%v", string(got), err)
	}
	// 验证输出与 upgrade-cleanup.log 均记录了三类文件的关键字段
	logBytes, err := os.ReadFile(filepath.Join(logDir, "upgrade-cleanup.log"))
	if err != nil {
		t.Fatalf("read upgrade-cleanup.log: %v", err)
	}
	for _, target := range []struct {
		name string
		text string
	}{
		{"stdout", string(out)},
		{"upgrade-cleanup.log", string(logBytes)},
	} {
		for _, want := range []string{
			"status=pending_verify",
			"target_version=1.2.3",
			"stage=replacing",
			"old_sha256=aaa111",
			"new_sha256=bbb222",
			"code=rollback_failed",
			"reason=prev_missing",
		} {
			if !strings.Contains(target.text, want) {
				t.Errorf("%s missing %q; full=%q", target.name, want, target.text)
			}
		}
	}
}
