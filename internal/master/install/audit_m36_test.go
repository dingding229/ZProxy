package install

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/release"
)

func TestM36InstallScriptPinsPublicKeyAndVerifiesManifestSignature(t *testing.T) {
	pubB64, privB64, err := release.GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	priv, err := release.ParsePrivateKey(privB64)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}

	origKeys := release.PublicKeys
	release.PublicKeys = pubB64
	defer func() { release.PublicKeys = origKeys }()

	script, err := RenderAgentScript("https://panel.example.com")
	if err != nil {
		t.Fatalf("RenderAgentScript: %v", err)
	}
	if !strings.Contains(script, "BEGIN PUBLIC KEY") || !strings.Contains(script, "verify_manifest_sig") {
		t.Fatalf("rendered install script must pin Ed25519 public key PEM and verify_manifest_sig")
	}
	if !strings.Contains(script, "--skip-sig-verify") {
		t.Fatalf("rendered install script must support --skip-sig-verify")
	}

	// 验证脚本语法在 POSIX sh 下合法
	if shPath, err := exec.LookPath("sh"); err == nil {
		tmpScript := filepath.Join(t.TempDir(), "install-agent.sh")
		if err := os.WriteFile(tmpScript, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(shPath, "-n", tmpScript).CombinedOutput(); err != nil {
			t.Fatalf("sh -n syntax check failed: %v\n%s", err, string(out))
		}
	}

	// 若环境有 openssl，直接执行脚本中的 verify_manifest_sig 函数验证真实 Ed25519 验签（正例 + 篡改 + 缺工具）
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available in test container")
	}

	// 提取 verify_manifest_sig() { ... } 定义段
	start := strings.Index(script, "verify_manifest_sig() {")
	end := strings.Index(script[start:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatalf("could not extract verify_manifest_sig from rendered script")
	}
	fnDef := script[start : start+end+3]

	dir := t.TempDir()
	mf := release.Manifest{
		Version:   "v1.0.0",
		CreatedAt: 1700000000,
		Files: map[string]release.ManifestFile{
			"linux-amd64": {
				URL:    "zproxy-agent-linux-amd64",
				SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				Size:   12345678,
			},
		},
	}
	manifestBytes, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	sigB64 := release.SignManifest(priv, manifestBytes)

	manifestPath := filepath.Join(dir, "manifest.json")
	sigPath := filepath.Join(dir, "manifest.json.sig")
	sigCRLFPath := filepath.Join(dir, "manifest.crlf.sig")
	tamperedPath := filepath.Join(dir, "manifest.tampered.json")
	_ = os.WriteFile(manifestPath, manifestBytes, 0o600)
	_ = os.WriteFile(sigPath, []byte(sigB64+"\n"), 0o600)
	_ = os.WriteFile(sigCRLFPath, []byte(" "+sigB64[:20]+"\r\n"+sigB64[20:]+" \r\n"), 0o600)
	_ = os.WriteFile(tamperedPath, append(append([]byte(nil), manifestBytes...), ' '), 0o600)

	// B-01：验证 parse_manifest_field 能正确解析真实 release.Manifest JSON 中的字符串与数字（size）字段
	pStart := strings.Index(script, "parse_manifest_field() {")
	pEnd := strings.Index(script[pStart:], "\n}\n")
	if pStart < 0 || pEnd < 0 {
		t.Fatalf("could not extract parse_manifest_field from rendered script")
	}
	parseFnDef := script[pStart : pStart+pEnd+3]
	t.Run("parse_manifest_field_string_and_number", func(t *testing.T) {
		harness := "#!/bin/sh\nset -eu\n" + parseFnDef + "\n" +
			"u=$(parse_manifest_field '" + manifestPath + "' linux-amd64 url)\n" +
			"h=$(parse_manifest_field '" + manifestPath + "' linux-amd64 sha256)\n" +
			"s=$(parse_manifest_field '" + manifestPath + "' linux-amd64 size)\n" +
			"printf '%s|%s|%s' \"$u\" \"$h\" \"$s\"\n"
		out, err := exec.Command("sh", "-c", harness).CombinedOutput()
		if err != nil {
			t.Fatalf("parse_manifest_field failed: %v\nout=%s", err, string(out))
		}
		want := "zproxy-agent-linux-amd64|0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef|12345678"
		if string(out) != want {
			t.Fatalf("parse_manifest_field got %q, want %q", string(out), want)
		}
	})

	runFn := func(t *testing.T, extraEnv []string, skipFlag, mf, sg string) (string, error) {
		t.Helper()
		workDir := filepath.Join(dir, t.Name())
		_ = os.MkdirAll(workDir, 0o700)
		harness := "#!/bin/sh\nset -eu\nWORK_DIR='" + workDir + "'\nSKIP_SIG_VERIFY='" + skipFlag + "'\n" + fnDef + "\nverify_manifest_sig '" + mf + "' '" + sg + "'\n"
		cmd := exec.Command("sh", "-c", harness)
		if len(extraEnv) > 0 {
			cmd.Env = extraEnv
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("valid_signature_passes", func(t *testing.T) {
		if out, err := runFn(t, nil, "0", manifestPath, sigPath); err != nil {
			t.Fatalf("expected valid signature to pass, got err=%v out=%s", err, out)
		}
	})

	t.Run("valid_signature_with_crlf_and_spaces_passes", func(t *testing.T) {
		if out, err := runFn(t, nil, "0", manifestPath, sigCRLFPath); err != nil {
			t.Fatalf("expected CRLF/space-padded signature to pass, got err=%v out=%s", err, out)
		}
	})

	t.Run("tampered_manifest_rejected", func(t *testing.T) {
		if out, err := runFn(t, nil, "0", tamperedPath, sigPath); err == nil {
			t.Fatalf("expected tampered manifest to be rejected, out=%s", out)
		}
	})

	makeNoOpenSSLBin := func(name string) string {
		binDir := filepath.Join(dir, name)
		_ = os.MkdirAll(binDir, 0o755)
		if catPath, err := exec.LookPath("cat"); err == nil {
			_ = os.Symlink(catPath, filepath.Join(binDir, "cat"))
		}
		return binDir
	}

	t.Run("missing_openssl_fails_with_hint", func(t *testing.T) {
		emptyBin := makeNoOpenSSLBin("empty-bin")
		out, err := runFn(t, []string{"PATH=" + emptyBin}, "0", manifestPath, sigPath)
		if err == nil {
			t.Fatalf("expected failure when openssl is missing, out=%s", out)
		}
		for _, wantSub := range []string{"--skip-sig-verify", "apt-get", "apk", "dnf"} {
			if !strings.Contains(out, wantSub) {
				t.Fatalf("expected hint mentioning %q, got: %s", wantSub, out)
			}
		}
	})

	t.Run("explicit_skip_sig_verify_allowed", func(t *testing.T) {
		emptyBin := makeNoOpenSSLBin("empty-bin-skip")
		if out, err := runFn(t, []string{"PATH=" + emptyBin}, "1", manifestPath, sigPath); err != nil {
			t.Fatalf("expected explicit --skip-sig-verify to succeed, err=%v out=%s", err, out)
		}
	})
}
