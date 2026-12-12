package install

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/buildinfo"
	"zproxy/internal/release"
)

func TestR223FailClosedOnMissingOrInvalidReleasePublicKeys(t *testing.T) {
	origKeys := release.PublicKeys
	origVer := buildinfo.Version
	defer func() {
		release.PublicKeys = origKeys
		buildinfo.Version = origVer
	}()

	// 1. 非开发构建缺少发布公钥 -> 拒绝生成脚本（旧代码会悄悄渲染出跳过验签的脚本）
	buildinfo.Version = "v1.0.0"
	release.PublicKeys = ""
	if _, err := RenderAgentScript("https://panel.example.com"); !errors.Is(err, ErrReleasePublicKeyMissing) {
		t.Fatalf("expected ErrReleasePublicKeyMissing for non-dev build without keys, got: %v", err)
	}

	// 2. 非开发构建配置了不可解析的公钥 -> 拒绝生成脚本并返回 ErrReleasePublicKeyInvalid
	buildinfo.Version = "v1.0.0"
	release.PublicKeys = "not-valid-base64!!!"
	if _, err := RenderAgentScript("https://panel.example.com"); !errors.Is(err, ErrReleasePublicKeyInvalid) {
		t.Fatalf("expected ErrReleasePublicKeyInvalid for invalid key in non-dev build, got: %v", err)
	}

	// 3. 开发构建配置了不可解析的公钥 -> 同样拒绝（配置错误不能当成无公钥豁免）
	buildinfo.Version = "dev"
	release.PublicKeys = "invalid-key-bytes"
	if _, err := RenderAgentScript("https://panel.example.com"); !errors.Is(err, ErrReleasePublicKeyInvalid) {
		t.Fatalf("expected ErrReleasePublicKeyInvalid for invalid key in dev build, got: %v", err)
	}

	// 4. 开发构建且未配置公钥 -> 允许生成，但脚本明确标记显式开发豁免
	buildinfo.Version = "dev"
	release.PublicKeys = ""
	devScript, err := RenderAgentScript("https://panel.example.com")
	if err != nil {
		t.Fatalf("expected dev build without keys to render with explicit exemption, got: %v", err)
	}
	if !strings.Contains(devScript, "DEV_UNSIGNED_EXEMPT=1") || !strings.Contains(devScript, "[显式开发豁免]") {
		t.Fatalf("expected dev script to contain explicit dev exemption marker")
	}

	// 5. 在脚本层验证「无公钥」（DEV_UNSIGNED_EXEMPT=0 且 _key_count=0）会失败关闭，与「显式开发豁免」区分
	if _, err := exec.LookPath("sh"); err == nil {
		start := strings.Index(devScript, "verify_manifest_sig() {")
		end := strings.Index(devScript[start:], "\n}\n")
		if start < 0 || end < 0 {
			t.Fatalf("could not extract verify_manifest_sig")
		}
		fnDef := devScript[start : start+end+3]
		workDir := t.TempDir()

		// 5a: 显式开发豁免（DEV_UNSIGNED_EXEMPT=1）-> 返回 0 且打印 [显式开发豁免]
		hDev := "#!/bin/sh\nset -eu\nWORK_DIR='" + workDir + "'\nSKIP_SIG_VERIFY=0\nDEV_UNSIGNED_EXEMPT=1\n" + fnDef + "\nverify_manifest_sig '' ''\n"
		outDev, errDev := exec.Command("sh", "-c", hDev).CombinedOutput()
		if errDev != nil || !strings.Contains(string(outDev), "[显式开发豁免]") {
			t.Fatalf("expected dev exemption to succeed with marker, err=%v out=%s", errDev, string(outDev))
		}

		// 5b: 无公钥且非开发豁免（DEV_UNSIGNED_EXEMPT=0）-> 必须失败并打印 [无公钥]
		hNoKey := "#!/bin/sh\nset -eu\nWORK_DIR='" + workDir + "'\nSKIP_SIG_VERIFY=0\nDEV_UNSIGNED_EXEMPT=0\n" + fnDef + "\nverify_manifest_sig '' ''\n"
		outNoKey, errNoKey := exec.Command("sh", "-c", hNoKey).CombinedOutput()
		if errNoKey == nil {
			t.Fatalf("expected missing key without dev exemption to fail closed, out=%s", string(outNoKey))
		}
		if !strings.Contains(string(outNoKey), "[无公钥]") {
			t.Fatalf("expected [无公钥] message, got: %s", string(outNoKey))
		}
	}

	// 6. 非开发构建配置有效公钥 -> 正常生成，DEV_UNSIGNED_EXEMPT=0，且验签失败输出 [验签失败]
	pubB64, _, err := release.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	buildinfo.Version = "v1.0.0"
	release.PublicKeys = pubB64
	prodScript, err := RenderAgentScript("https://panel.example.com")
	if err != nil {
		t.Fatalf("expected valid prod keys to render script, got: %v", err)
	}
	if !strings.Contains(prodScript, "DEV_UNSIGNED_EXEMPT=0") || !strings.Contains(prodScript, "[验签失败]") {
		t.Fatalf("expected prod script to set DEV_UNSIGNED_EXEMPT=0 and distinguish [验签失败]")
	}
	if shPath, err := exec.LookPath("sh"); err == nil {
		tmp := filepath.Join(t.TempDir(), "prod.sh")
		_ = os.WriteFile(tmp, []byte(prodScript), 0o700)
		if out, err := exec.Command(shPath, "-n", tmp).CombinedOutput(); err != nil {
			t.Fatalf("sh -n failed on prod script: %v\n%s", err, string(out))
		}
	}
}
