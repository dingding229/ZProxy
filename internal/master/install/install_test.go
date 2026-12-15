package install

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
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

func TestRenderAgentScriptSyntaxAndOpenWrtApk(t *testing.T) {
	script, err := RenderAgentScript("https://panel.example.com")
	if err != nil {
		t.Fatalf("RenderAgentScript: %v", err)
	}
	scriptFile := filepath.Join(t.TempDir(), "install-agent.sh")
	if err := os.WriteFile(scriptFile, []byte(script), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}
	if out, err := exec.Command("sh", "-n", scriptFile).CombinedOutput(); err != nil {
		t.Fatalf("sh -n failed: %v\n%s", err, string(out))
	}
	if strings.Contains(script, "base64 -d") && !strings.Contains(script, "openssl base64 -d -A") {
		t.Errorf("script should use openssl base64 -d -A instead of standalone base64 -d")
	}
	for _, must := range []string{
		"openssl base64 -d -A",
		"apk add openssl-util",
		"apk add ca-bundle",
		"apk add nftables-json",
	} {
		if !strings.Contains(script, must) {
			t.Errorf("rendered script missing %q", must)
		}
	}
}

func TestInstallScriptOpenWrtPkgAutoInstall(t *testing.T) {
	script, err := RenderAgentScript("http://panel.example.com")
	if err != nil {
		t.Fatalf("RenderAgentScript: %v", err)
	}
	startMarker := "# OpenWrt 依赖检查与按需安装"
	endMarker := `WORK_DIR="$(mktemp -d)"`
	sIdx := strings.Index(script, startMarker)
	eIdx := strings.Index(script, endMarker)
	if sIdx < 0 || eIdx <= sIdx {
		t.Fatalf("failed to locate OpenWrt dependency block in rendered script")
	}
	block := script[sIdx:eIdx]

	writeStub := func(dir, name, body string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatalf("write stub %s: %v", name, err)
		}
	}

	runCase := func(t *testing.T, pkgMgr string, pkgFail bool, skipSig bool) (string, error, string) {
		t.Helper()
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "calls.log")
		if pkgMgr == "opkg" {
			if pkgFail {
				writeStub(binDir, "opkg", `echo "opkg $*" >> "`+logFile+`"; exit 1`)
			} else {
				writeStub(binDir, "opkg", `echo "opkg $*" >> "`+logFile+`"; if [ "$1" = "install" ] && [ "$2" = "openssl-util" ]; then printf '#!/bin/sh\nexit 0\n' > "`+binDir+`/openssl"; /bin/chmod 755 "`+binDir+`/openssl"; fi; exit 0`)
			}
		} else if pkgMgr == "apk" {
			if pkgFail {
				writeStub(binDir, "apk", `echo "apk $*" >> "`+logFile+`"; exit 1`)
			} else {
				writeStub(binDir, "apk", `echo "apk $*" >> "`+logFile+`"; if [ "$1" = "add" ] && [ "$2" = "openssl-util" ]; then printf '#!/bin/sh\nexit 0\n' > "`+binDir+`/openssl"; /bin/chmod 755 "`+binDir+`/openssl"; fi; exit 0`)
			}
		}
		skipVal := "0"
		if skipSig {
			skipVal = "1"
		}
		harness := "set -eu\nINIT_SYS=procd\nMASTER_URL='http://panel.example.com'\nINSECURE=0\nSKIP_SIG_VERIFY=" + skipVal + "\n" + block
		cmd := exec.Command("/bin/sh", "-c", harness)
		cmd.Env = []string{"PATH=" + binDir}
		out, err := cmd.CombinedOutput()
		logBytes, _ := os.ReadFile(logFile)
		return string(out), err, string(logBytes)
	}

	t.Run("opkg_installs_openssl", func(t *testing.T) {
		out, err, calls := runCase(t, "opkg", false, false)
		if err != nil {
			t.Fatalf("expected success, err=%v out=%s", err, out)
		}
		if !strings.Contains(calls, "opkg install openssl-util") {
			t.Errorf("expected opkg install openssl-util call, got %q", calls)
		}
	})

	t.Run("apk_installs_openssl", func(t *testing.T) {
		out, err, calls := runCase(t, "apk", false, false)
		if err != nil {
			t.Fatalf("expected success, err=%v out=%s", err, out)
		}
		if !strings.Contains(calls, "apk add openssl-util") {
			t.Errorf("expected apk add openssl-util call, got %q", calls)
		}
	})

	t.Run("opkg_failure_exits_with_manual_hint", func(t *testing.T) {
		out, err, _ := runCase(t, "opkg", true, false)
		if err == nil {
			t.Fatalf("expected error when opkg fails, out=%s", out)
		}
		if !strings.Contains(out, "opkg update && opkg install openssl-util") {
			t.Errorf("expected manual opkg hint, got %q", out)
		}
	})

	t.Run("no_pkg_manager_exits_with_error", func(t *testing.T) {
		out, err, _ := runCase(t, "", false, false)
		if err == nil {
			t.Fatalf("expected error when neither opkg nor apk exists, out=%s", out)
		}
		if !strings.Contains(out, "openssl-util") {
			t.Errorf("expected openssl-util hint, got %q", out)
		}
	})

	t.Run("skip_sig_verify_skips_openssl_install", func(t *testing.T) {
		out, err, calls := runCase(t, "opkg", false, true)
		if err != nil {
			t.Fatalf("expected success with --skip-sig-verify, err=%v out=%s", err, out)
		}
		if strings.Contains(calls, "openssl-util") {
			t.Errorf("should not install openssl-util when SKIP_SIG_VERIFY=1, calls=%q", calls)
		}
	})
}

func TestVerifyManifestSigWithoutBase64Command(t *testing.T) {
	opensslBin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed in test container")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))

	script, err := RenderAgentScript("https://panel.example.com")
	if err != nil {
		t.Fatalf("RenderAgentScript: %v", err)
	}
	fnStart := strings.Index(script, "verify_manifest_sig() {")
	fnEnd := strings.Index(script[fnStart:], "\n}\n")
	if fnStart < 0 || fnEnd < 0 {
		t.Fatalf("failed to extract verify_manifest_sig")
	}
	fnBody := script[fnStart : fnStart+fnEnd+3]

	// 构造不含 base64 的最小 PATH（仅 symlink openssl, cat, tr, wc, grep）
	minBin := t.TempDir()
	for _, cmdName := range []string{"cat", "tr", "wc", "grep"} {
		if p, lerr := exec.LookPath(cmdName); lerr == nil {
			_ = os.Symlink(p, filepath.Join(minBin, cmdName))
		}
	}
	_ = os.Symlink(opensslBin, filepath.Join(minBin, "openssl"))

	workDir := t.TempDir()
	manifestFile := filepath.Join(workDir, "manifest.json")
	manifestData := []byte(`{"version":"1.0.0","files":{}}`)
	if err := os.WriteFile(manifestFile, manifestData, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	validSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestData)) + "\n"
	badSigBytes := ed25519.Sign(priv, manifestData)
	badSigBytes[0] ^= 0xff
	tamperedSig := base64.StdEncoding.EncodeToString(badSigBytes) + "\n"
	shortSig := base64.StdEncoding.EncodeToString([]byte("too-short")) + "\n"

	// 把测试公钥注入 verify_manifest_sig（替换模板中可能的零公钥分支）
	injectedFn := strings.Replace(fnBody, "    _key_count=0\n",
		"    _key_count=1\n    cat <<'TEST_PUB_EOF' > \"${WORK_DIR}/release_pub_1.pem\"\n"+pubPEM+"TEST_PUB_EOF\n", 1)

	runVerify := func(sigContent string) (string, error) {
		sigFile := filepath.Join(t.TempDir(), "manifest.json.sig")
		if err := os.WriteFile(sigFile, []byte(sigContent), 0o600); err != nil {
			t.Fatalf("write sig: %v", err)
		}
		harness := "set -eu\nWORK_DIR=" + workDir + "\nSKIP_SIG_VERIFY=0\nDEV_UNSIGNED_EXEMPT=0\n" +
			injectedFn + "\nverify_manifest_sig '" + manifestFile + "' '" + sigFile + "'\n"
		cmd := exec.Command("/bin/sh", "-c", harness)
		cmd.Env = []string{"PATH=" + minBin}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	if out, err := runVerify(validSig); err != nil {
		t.Fatalf("valid signature should pass without base64 binary: err=%v out=%s", err, out)
	}
	if out, err := runVerify(tamperedSig); err == nil {
		t.Fatalf("tampered signature must fail, got success out=%s", out)
	}
	if out, err := runVerify(shortSig); err == nil || !strings.Contains(out, "解码长度异常") {
		t.Fatalf("short signature must fail with length error, err=%v out=%s", err, out)
	}
}
