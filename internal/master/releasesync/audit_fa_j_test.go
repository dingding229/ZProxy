package releasesync

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zproxy/internal/release"
)

func TestFAJ10ReleaseDirCompletenessAndProxyCredentialRedaction(t *testing.T) {
	dir := t.TempDir()
	mf := release.Manifest{
		Version:   "1.0.0",
		CreatedAt: time.Now().Unix(),
		Files: map[string]release.ManifestFile{
			"linux-amd64": {
				URL:    "zproxy-agent-linux-amd64",
				SHA256: strings.Repeat("b", 64),
				Size:   10,
			},
		},
	}
	raw, _ := json.Marshal(mf)

	// 仅写 manifest.json，缺少 .sig 与二进制 -> 必须判定为不完整（不跳过）
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o644)
	if isReleaseDirComplete(dir) {
		t.Fatalf("FA-J-10: dir with only manifest.json must NOT be treated as complete")
	}

	// 补写 .sig 仍缺二进制 -> 仍为不完整
	_ = os.WriteFile(filepath.Join(dir, "manifest.json.sig"), []byte("sig"), 0o644)
	if isReleaseDirComplete(dir) {
		t.Fatalf("FA-J-10: dir missing binary must NOT be treated as complete")
	}

	// 补齐二进制 -> 判定完整
	_ = os.WriteFile(filepath.Join(dir, "zproxy-agent-linux-amd64"), []byte("0123456789"), 0o755)
	if !isReleaseDirComplete(dir) {
		t.Fatalf("expected complete release dir to return true")
	}

	// 代理 URL 解析错误不得泄露其中的账号密码
	_, _, err := BuildProxyHTTPClient("http://secretuser:secretpass@bad host:8080", time.Second)
	if err == nil {
		t.Fatalf("expected error for invalid proxy URL")
	}
	if strings.Contains(err.Error(), "secretpass") || strings.Contains(err.Error(), "secretuser") {
		t.Fatalf("FA-J-10: proxy parse error leaked credentials: %v", err)
	}
}
