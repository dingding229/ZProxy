package upgrade

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveBinPathUsesEnvAndSkipsUpgradeTempDir(t *testing.T) {
	dataDir := t.TempDir()
	canonical := filepath.Join(t.TempDir(), "zproxy-agent")
	if err := os.WriteFile(canonical, []byte("canonical-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	tempExe := filepath.Join(dataDir, "upgrade", "zproxy-agent.new")

	origRead := readSelfExeFn
	t.Cleanup(func() { readSelfExeFn = origRead })
	readSelfExeFn = func() (string, error) { return tempExe, nil }

	t.Setenv(EnvUpgradeBinPath, canonical)
	got := ResolveBinPath("", dataDir)
	if got != canonical {
		t.Fatalf("ResolveBinPath with env = %q, want %q", got, canonical)
	}

	// 若环境变量误传了临时路径，应拒绝并回退
	t.Setenv(EnvUpgradeBinPath, tempExe)
	got2 := ResolveBinPath(canonical, dataDir)
	if got2 != canonical {
		t.Fatalf("ResolveBinPath explicit = %q, want %q", got2, canonical)
	}
}
