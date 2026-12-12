package upgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestH5CorruptUpgradeStateQuarantined 验证空的或损坏的 state.json 会被自动重命名为 .corrupt.<ts>，
// 不会导致后续重启持续失败。
func TestH5CorruptUpgradeStateQuarantined(t *testing.T) {
	dir := t.TempDir()
	upDir := filepath.Join(dir, "upgrade")
	if err := os.MkdirAll(upDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stFile := filepath.Join(upDir, "state.json")
	if err := os.WriteFile(stFile, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, ok, err := LoadState(dir)
	if err == nil || ok {
		t.Fatalf("expected error on corrupt state.json, got ok=%v err=%v", ok, err)
	}
	if _, statErr := os.Stat(stFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected corrupt state.json to be renamed away, statErr=%v", statErr)
	}
	entries, err := os.ReadDir(upDir)
	if err != nil {
		t.Fatal(err)
	}
	foundCorrupt := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "state.json.corrupt.") {
			foundCorrupt = true
		}
	}
	if !foundCorrupt {
		t.Fatalf("expected state.json.corrupt.* file in %s", upDir)
	}

	// 再次 CheckRollback 应干净返回 (false, zero, nil)
	rolled, _, err := CheckRollback(dir, "", time.Now(), DefaultConfirmWindow)
	if err != nil || rolled {
		t.Fatalf("expected clean CheckRollback after quarantine, got rolled=%v err=%v", rolled, err)
	}
}
