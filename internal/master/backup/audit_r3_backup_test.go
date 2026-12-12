package backup

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// TestAuditR3_N08_RecoverAndHoldSharedHandoff 验证 N08：
// RecoverPendingRestoreAndHoldShared 在完成恢复检查后无缝降级为共享锁，
// 持锁期间排他恢复锁被拒绝，释放后可重新获取。
func TestAuditR3_N08_RecoverAndHoldSharedHandoff(t *testing.T) {
	ctx := context.Background()
	st, _, dataDir := openTestBackupEnv(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	sharedLock, err := RecoverPendingRestoreAndHoldShared(ctx, dataDir, st.DBPath(), logger)
	if err != nil {
		t.Fatalf("RecoverPendingRestoreAndHoldShared: %v", err)
	}

	// 共享锁持有期间，排他恢复锁必须返回 ErrRestoreInProgress
	if _, err := TryAcquireRestoreLock(dataDir); !errors.Is(err, ErrRestoreInProgress) {
		sharedLock.Release()
		t.Fatalf("expected ErrRestoreInProgress for exclusive lock while shared lock held, got %v", err)
	}
	// 另一共享操作锁可以并存
	sharedLock2, err := TryAcquireSharedOpLock(dataDir)
	if err != nil {
		sharedLock.Release()
		t.Fatalf("expected second shared lock to succeed, got %v", err)
	}
	sharedLock.Release()
	// 仍有 sharedLock2 持有，排他锁仍须被拒绝
	if _, err := TryAcquireRestoreLock(dataDir); !errors.Is(err, ErrRestoreInProgress) {
		sharedLock2.Release()
		t.Fatalf("expected ErrRestoreInProgress while second shared lock held, got %v", err)
	}
	sharedLock2.Release()

	// 所有共享锁释放后，排他恢复锁正常获取
	exLock, err := TryAcquireRestoreLock(dataDir)
	if err != nil {
		t.Fatalf("expected exclusive lock to succeed after shared locks released, got %v", err)
	}
	exLock.Release()
}

// TestAuditR3_N16_LegacyBackupBackfillAndMetaWriteFailureBlocksPrune 验证 N16：
// 1. 缺少 sidecar 元数据的旧备份在首次 List/Prune 时自动验证并补写元数据，从而受到保留策略保护；
// 2. 元数据写失败时禁止创建静默成功，并禁止 PruneAuto 执行破坏性清理；
// 3. 远端上传在缺少 sidecar 时同样做解压尺寸检查，超限返回 ErrBackupTooLarge。
func TestAuditR3_N16_LegacyBackupBackfillAndMetaWriteFailureBlocksPrune(t *testing.T) {
	ctx := context.Background()
	st, svc, _ := openTestBackupEnv(t)
	makeUser(t, st, "n16-user")

	now := time.Date(2026, 12, 12, 4, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }
	if err := svc.SaveSettings(ctx, Settings{Enabled: true, Time: "04:00", Keep: 1}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	// 1. 创建第一份合法自动备份，然后删除其 sidecar 模拟升级前的无元数据旧备份
	fiLegacy, err := svc.RunAutoBackup(ctx)
	if err != nil {
		t.Fatalf("RunAutoBackup(legacy): %v", err)
	}
	metaPath := backupMetaPath(svc.Dir(), fiLegacy.Name)
	if err := os.Remove(metaPath); err != nil {
		t.Fatalf("remove legacy meta: %v", err)
	}

	// M08：首次 List() 不执行同步解压回填，直接返回 unknown 并入队后台校验；显式调用 VerifyLegacyBackups 完成验证并补写 sidecar。
	listed, err := svc.List()
	if err != nil || len(listed) != 1 {
		t.Fatalf("List: len=%d err=%v", len(listed), err)
	}
	if listed[0].VerifyState != VerifyStateUnknown || listed[0].Verified != nil {
		t.Fatalf("expected unverified legacy backup to report unknown on List (M08), got %+v", listed[0])
	}
	if err := svc.VerifyLegacyBackups(ctx); err != nil {
		t.Fatalf("VerifyLegacyBackups: %v", err)
	}
	listed, err = svc.List()
	if err != nil || len(listed) != 1 {
		t.Fatalf("List after verify: len=%d err=%v", len(listed), err)
	}
	if listed[0].Verified == nil || !*listed[0].Verified || listed[0].Restorable == nil || !*listed[0].Restorable {
		t.Fatalf("expected backfilled legacy backup verified & restorable, got %+v", listed[0])
	}
	if _, err := os.Stat(metaPath); err != nil {
		t.Fatalf("expected sidecar metadata file backfilled on disk: %v", err)
	}

	// 2. 再次删掉旧备份 sidecar，然后验证并补写后再测试元数据写失败禁止清理与远端无 sidecar 超限拒绝：
	if err := os.Remove(metaPath); err != nil {
		t.Fatal(err)
	}
	origUncomp := maxUncompressedSize
	defer func() { maxUncompressedSize = origUncomp }()
	if err := svc.VerifyLegacyBackups(ctx); err != nil {
		t.Fatal(err)
	}

	// 创建第二份自动备份（keep=1，此时已有 2 份）
	now = now.Add(time.Hour)
	fi2, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = fi2

	// 注入元数据写失败：RunAutoBackup 与 PruneAuto 均不得吞错或执行破坏性删除
	origWriteMeta := writeBackupMetaFn
	writeBackupMetaFn = func(dir string, meta backupMeta) error {
		return errors.New("injected metadata write error")
	}
	defer func() { writeBackupMetaFn = origWriteMeta }()

	now = now.Add(time.Hour)
	if _, err := svc.CreateManual(ctx); err == nil {
		t.Fatalf("expected CreateManual to fail when metadata write fails")
	}

	// 造出 2 份无 sidecar 的自动备份，在元数据写失败时调用 PruneAuto(1) 必须拒绝删除！
	auto2Path := filepath.Join(svc.Dir(), formatBackupName(now.Add(2*time.Hour), kindAuto))
	rawLegacy, err := os.ReadFile(filepath.Join(svc.Dir(), fiLegacy.Name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auto2Path, rawLegacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := svc.PruneAuto(1); err == nil {
		t.Fatalf("expected PruneAuto to refuse destructive pruning when metadata write fails")
	}
	if _, err := os.Stat(filepath.Join(svc.Dir(), fiLegacy.Name)); err != nil {
		t.Fatalf("legacy backup must not be deleted when metadata write failed: %v", err)
	}
	if _, err := os.Stat(auto2Path); err != nil {
		t.Fatalf("second auto backup must not be deleted when metadata write failed: %v", err)
	}
	writeBackupMetaFn = origWriteMeta

	// 3. 远端上传在无 sidecar 时同样做解压尺寸检查
	maxUncompressedSize = 1024
	_ = os.Remove(backupMetaPath(svc.Dir(), filepath.Base(auto2Path)))
	if err := svc.SaveRemoteSettings(ctx, RemoteSettings{
		Enabled:        true,
		Type:           RemoteTypeWebDAV,
		Endpoint:       "http://127.0.0.1:1/dav",
		Passphrase:     "strong-passphrase-1234",
		Keep:           5,
		AllowPrivateIP: true,
	}); err != nil {
		t.Fatalf("SaveRemoteSettings: %v", err)
	}
	if _, err := svc.UploadLocalToRemote(ctx, filepath.Base(auto2Path)); !errors.Is(err, ErrBackupTooLarge) {
		t.Fatalf("expected ErrBackupTooLarge for legacy backup without sidecar exceeding uncompressed limit, got %v", err)
	}
}

// TestAuditR3_N17_CrossDirRenameSyncsBothDirsAndPropagatesErrors 验证 N17（主控侧）：
// 跨目录 rename 时必须对源目录与目标目录均执行 fsync，且任一目录同步错误必须上抛。
func TestAuditR3_N17_CrossDirRenameSyncsBothDirsAndPropagatesErrors(t *testing.T) {
	ctx := context.Background()

	t.Run("records_both_dirs_on_cross_dir_rename", func(t *testing.T) {
		st, svc, dataDir := openTestBackupEnv(t)
		makeUser(t, st, "n17-user")
		fi, err := svc.CreateManual(ctx)
		if err != nil {
			t.Fatalf("CreateManual: %v", err)
		}

		var mu sync.Mutex
		syncedDirs := make(map[string]int)
		svc.fsOps = &restoreFSOps{
			syncDir: func(dir string) error {
				mu.Lock()
				syncedDirs[filepath.Clean(dir)]++
				mu.Unlock()
				return syncDir(dir)
			},
		}
		if _, err := svc.RestoreFromFile(ctx, fi.Name); err != nil {
			t.Fatalf("RestoreFromFile: %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if syncedDirs[filepath.Clean(dataDir)] == 0 {
			t.Fatalf("expected dataDir %s to be synced, got %v", dataDir, syncedDirs)
		}
		foundRollback := false
		foundWork := false
		for d := range syncedDirs {
			if filepath.Base(d) == "rollback" {
				foundRollback = true
			}
			if filepath.Dir(d) == filepath.Clean(dataDir) && d != filepath.Clean(dataDir) {
				foundWork = true
			}
		}
		if !foundRollback || !foundWork {
			t.Fatalf("expected both rollbackDir and workDir to be synced on cross-dir renames, got %v", syncedDirs)
		}
	})

	t.Run("sync_error_on_rollback_dir_propagates_and_rolls_back", func(t *testing.T) {
		st, svc, _ := openTestBackupEnv(t)
		makeUser(t, st, "n17-v1")
		fi, err := svc.CreateManual(ctx)
		if err != nil {
			t.Fatalf("CreateManual: %v", err)
		}
		makeUser(t, st, "n17-v2")

		injected := false
		svc.fsOps = &restoreFSOps{
			syncDir: func(dir string) error {
				if !injected && filepath.Base(dir) == "rollback" {
					injected = true
					return errors.New("injected rollback dir fsync error")
				}
				return syncDir(dir)
			},
		}
		if _, err := svc.RestoreFromFile(ctx, fi.Name); err == nil {
			t.Fatalf("expected RestoreFromFile to fail when rollbackDir syncDir fails")
		}
		if _, err := st.GetUserByName(ctx, "n17-v2"); err != nil {
			t.Fatalf("expected original DB rolled back intact after syncDir error, got %v", err)
		}
	})
}
