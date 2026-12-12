package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFAJ05SameVersionReinstallPreparedCrashDoesNotEnterMaintenance(t *testing.T) {
	defer resetJournalHooksForTest()

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "zproxy-agent")
	prevPath := binPath + ".prev"
	newBin := filepath.Join(dir, "upgrade", "zproxy-agent.new")
	_ = os.MkdirAll(filepath.Dir(newBin), 0o700)

	// 同版本重装：正式二进制与新二进制内容完全相同（OldSHA256 == NewSHA256）
	if err := os.WriteFile(binPath, []byte("same-binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newBin, []byte("same-binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	sameSHA, _ := fileSHA256(binPath)

	// 模拟在 JournalStagePrepared（尚未备份 .prev）掉电
	if err := saveInstallJournal(dir, InstallJournal{
		Op:            JournalOpInstall,
		UpgradeID:     501,
		Generation:    "gen-501",
		TargetVersion: "1.0.0",
		PrevVersion:   "1.0.0",
		BinPath:       binPath,
		PrevBinPath:   prevPath,
		NewBinPath:    newBin,
		OldSHA256:     sameSHA,
		NewSHA256:     sameSHA,
		Stage:         JournalStagePrepared,
		CreatedAt:     time.Now().Unix(),
	}); err != nil {
		t.Fatal(err)
	}

	// 旧代码会命中 binSHA == NewSHA256 进入 Case A，随后因 .prev 不存在报 MaintenanceRequiredError；
	// 修复后应识别同摘要 + prepared 阶段，走 Case B 干净中止并清理 journal。
	res, err := RecoverInstallJournal(dir)
	if err != nil {
		t.Fatalf("FA-J-05: same-version prepared crash must not fail/enter maintenance, got: %v", err)
	}
	if res.Action != JournalRecoveryRolledBack {
		t.Fatalf("expected JournalRecoveryRolledBack, got %q", res.Action)
	}
	if _, statErr := os.Stat(journalPath(dir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected journal cleaned up, statErr=%v", statErr)
	}
}

func TestFAJ06KeepJournalWhenRestorePrevFails(t *testing.T) {
	defer resetJournalHooksForTest()

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	binPath := filepath.Join(binDir, "zproxy-agent")
	prevPath := binPath + ".prev"
	newBin := filepath.Join(dir, "upgrade", "zproxy-agent.new")
	_ = os.MkdirAll(filepath.Dir(newBin), 0o700)
	_ = os.WriteFile(binPath, []byte("cur-v1"), 0o755)
	_ = os.WriteFile(prevPath, []byte("prior-v0"), 0o755)
	_ = os.WriteFile(newBin, []byte("new-v2"), 0o755)

	// 在 Stage 1 备份 .prev 失败，并且 restorePrev() 也失败时，journal 必须保留在磁盘供启动恢复
	renameCalls := 0
	renameFn = func(oldpath, newpath string) error {
		renameCalls++
		// 1: prevPath -> prevBackupPath (成功)
		if renameCalls == 1 {
			return os.Rename(oldpath, newpath)
		}
		// 后续 rename（Stage 1 写 .prev 及 restorePrev 还原 .prev）均失败
		return errors.New("injected rename EIO")
	}

	_, err := runInstallTransaction(installTxnRequest{
		DataDir:       dir,
		BinPath:       binPath,
		NewBinPath:    newBin,
		TargetVersion: "2.0.0",
		PrevVersion:   "1.0.0",
		UpgradeID:     502,
		Generation:    "gen-502",
		Mode:          "systemd",
	})
	if err == nil {
		t.Fatalf("expected runInstallTransaction to fail")
	}
	if _, statErr := os.Stat(journalPath(dir)); statErr != nil {
		t.Fatalf("FA-J-06: journal must be preserved when restorePrev fails, statErr=%v", statErr)
	}
}
