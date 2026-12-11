package install

import (
	"os/exec"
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
		"install_snell_hook",
		"--with-snell",
		"snell-server 已内置",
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
	} {
		if !strings.Contains(script, must) {
			t.Errorf("rendered script missing %q", must)
		}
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
