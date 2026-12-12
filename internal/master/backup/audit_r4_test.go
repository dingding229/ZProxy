package backup

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestAuditR4_H09_TransientInspectFailureDoesNotPersistInvalidAndBlocksPrune 验证 H09：
// 校验中途发生非确定性临时故障（即使 sidecar 可写）时，不得持久化成 Verified=false/invalid，
// 不得触发破坏性保留清理，且故障恢复后可重新验证成功。
func TestAuditR4_H09_TransientInspectFailureDoesNotPersistInvalidAndBlocksPrune(t *testing.T) {
	now := time.Date(2026, 12, 12, 4, 0, 0, 0, time.UTC)
	svc, _, _ := newTestService(t, WithNow(func() time.Time { return now }))
	ctx := context.Background()

	if err := svc.SaveSettings(ctx, Settings{Enabled: true, Time: "04:00", Keep: 1}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	fi1, err := svc.RunAutoBackup(ctx)
	if err != nil {
		t.Fatalf("RunAutoBackup #1: %v", err)
	}
	metaPath := backupMetaPath(svc.Dir(), fi1.Name)
	if err := os.Remove(metaPath); err != nil {
		t.Fatalf("remove sidecar: %v", err)
	}

	// 再复制一份作为第二份自动备份（无 sidecar），使自动备份数 > keep=1
	now = now.Add(time.Hour)
	auto2Name := formatBackupName(now, kindAuto)
	raw1, err := os.ReadFile(filepath.Join(svc.Dir(), fi1.Name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svc.Dir(), auto2Name), raw1, 0o600); err != nil {
		t.Fatal(err)
	}

	// 注入临时校验故障（非 ErrInvalidBackup），此时 sidecar 目录本身完全可写
	origValidate := validateBackupSQLiteFn
	validateBackupSQLiteFn = func(ctx context.Context, dbPath string) error {
		return errors.New("transient disk i/o busy")
	}
	t.Cleanup(func() { validateBackupSQLiteFn = origValidate })

	if err := svc.PruneAuto(1); err == nil {
		t.Fatalf("expected PruneAuto to refuse destructive pruning on transient verify failure")
	}
	// 确认临时故障未被持久化为 invalid sidecar
	if _, err := os.Stat(metaPath); !os.IsNotExist(err) {
		t.Fatalf("transient failure must not persist invalid sidecar %s, stat err=%v", metaPath, err)
	}
	// 两份旧备份均未被误删
	if _, err := os.Stat(filepath.Join(svc.Dir(), fi1.Name)); err != nil {
		t.Fatalf("first backup should be preserved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(svc.Dir(), auto2Name)); err != nil {
		t.Fatalf("second backup should be preserved: %v", err)
	}

	// 故障消失后重新验证：两份均恢复为 verified
	validateBackupSQLiteFn = origValidate
	if err := svc.VerifyLegacyBackups(ctx); err != nil {
		t.Fatalf("VerifyLegacyBackups after recovery: %v", err)
	}
	files, err := svc.ListContext(ctx)
	if err != nil || len(files) != 2 {
		t.Fatalf("ListContext after recovery: len=%d err=%v", len(files), err)
	}
	for _, f := range files {
		if f.VerifyState != VerifyStateVerified || f.Verified == nil || !*f.Verified {
			t.Fatalf("expected verified after recovery, got %+v", f)
		}
	}
}

// TestAuditR4_H09_SameSizeContentCorruptionDetectedBySHA256 验证 H09：
// 同尺寸内容损坏时，不得凭文件名+大小复旧的 Verified=true sidecar；远端上传亦拒绝并不触发远端清理。
func TestAuditR4_H09_SameSizeContentCorruptionDetectedBySHA256(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	fi, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	fullPath := filepath.Join(svc.Dir(), fi.Name)
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		t.Fatal(err)
	}
	// 翻转中间字节但保持文件大小完全不变
	corrupted := append([]byte(nil), raw...)
	mid := len(corrupted) / 2
	corrupted[mid] ^= 0xff
	corrupted[mid+1] ^= 0xff
	if err := os.WriteFile(fullPath, corrupted, 0o600); err != nil {
		t.Fatal(err)
	}

	// ListContext 应发现 SHA-256 不匹配，返回 unknown 而非轻信旧 sidecar 的 Verified=true
	listed, err := svc.ListContext(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListContext: len=%d err=%v", len(listed), err)
	}
	if listed[0].VerifyState != VerifyStateUnknown || listed[0].Verified != nil {
		t.Fatalf("same-size corrupted archive must not reuse cached Verified=true, got %+v", listed[0])
	}

	// 重新验证应识别为确定性 invalid
	if err := svc.VerifyLegacyBackups(ctx); err != nil {
		t.Fatalf("VerifyLegacyBackups: %v", err)
	}
	listed, err = svc.ListContext(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListContext after verify: len=%d err=%v", len(listed), err)
	}
	if listed[0].VerifyState != VerifyStateInvalid || listed[0].Verified == nil || *listed[0].Verified {
		t.Fatalf("expected VerifyStateInvalid after verifying corrupted archive, got %+v", listed[0])
	}

	// 远端上传必须拒绝损坏备份，且不发送 PUT/DELETE
	var remoteWrites atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut || r.Method == http.MethodDelete {
			remoteWrites.Add(1)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()
	if err := svc.SaveRemoteSettings(ctx, RemoteSettings{
		Enabled:        true,
		Type:           RemoteTypeWebDAV,
		Endpoint:       ts.URL,
		AccessKey:      "u",
		SecretKey:      "p",
		Passphrase:     "strong-passphrase-1234",
		Keep:           1,
		AllowPrivateIP: true,
	}); err != nil {
		t.Fatalf("SaveRemoteSettings: %v", err)
	}
	if _, err := svc.UploadLocalToRemote(ctx, fi.Name); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("expected ErrInvalidBackup on uploading corrupted archive, got %v", err)
	}
	if got := remoteWrites.Load(); got != 0 {
		t.Fatalf("expected 0 remote PUT/DELETE calls, got %d", got)
	}
}

// TestAuditR4_M08_ListNonBlockingAndAsyncVerifyWorker 验证 M08：
// 并发 ListContext 不阻塞在解压上，投递去重后台验证任务，暴露 pending 数与最后失败阶段，并支持取消。
func TestAuditR4_M08_ListNonBlockingAndAsyncVerifyWorker(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	fi, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	if err := os.Remove(backupMetaPath(svc.Dir(), fi.Name)); err != nil {
		t.Fatal(err)
	}

	orig := inspectAndBackfillBackupMetaFn
	t.Cleanup(func() { inspectAndBackfillBackupMetaFn = orig })

	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	inspectAndBackfillBackupMetaFn = func(ctx context.Context, dir, name string, compressedSize, createdAt int64, log *slog.Logger) (*backupMeta, error) {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return orig(ctx, dir, name, compressedSize, createdAt, log)
	}

	// 并发调用 ListContext 必须立即返回 unknown（不等待 release）
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			files, err := svc.ListContext(ctx)
			if err != nil {
				t.Errorf("ListContext: %v", err)
				return
			}
			if len(files) != 1 || files[0].VerifyState != VerifyStateUnknown {
				t.Errorf("expected unknown on ListContext, got %+v", files)
			}
		}()
	}
	wg.Wait()

	if got := calls.Load(); got != 0 {
		t.Fatalf("ListContext must not synchronously invoke inspect, got %d calls", got)
	}
	stBefore, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if stBefore.PendingVerifyCount != 1 {
		t.Fatalf("PendingVerifyCount = %d, want 1", stBefore.PendingVerifyCount)
	}

	// 启动后台 worker 后应去重执行一次验证
	workerCtx, cancelWorker := context.WithCancel(ctx)
	defer cancelWorker()
	svc.Start(workerCtx)

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for background verify worker to start")
	}
	close(release)

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		stAfter, err := svc.Status(ctx)
		if err == nil && stAfter.PendingVerifyCount == 0 && len(stAfter.Files) == 1 && stAfter.Files[0].VerifyState == VerifyStateVerified {
			if got := calls.Load(); got != 1 {
				t.Fatalf("expected exactly 1 background verify call, got %d", got)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("background verify worker did not finish verifying legacy backup in time")
}

// TestAuditR4_M01_DependencyOrderedDirFsyncBeforeFirstOriginalMove 验证 M01：
// 移动任何原库文件前，必须按依赖顺序同步 dataDir -> workDir -> rollbackDir -> 写 preparing journal -> 首次 rename 原库。
func TestAuditR4_M01_DependencyOrderedDirFsyncBeforeFirstOriginalMove(t *testing.T) {
	ctx := context.Background()
	st, svc, dataDir := openTestBackupEnv(t)
	makeUser(t, st, "m01-user")

	fi, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	var mu sync.Mutex
	var events []string
	base := defaultRestoreFSOps()
	svc.fsOps = &restoreFSOps{
		rename: func(oldpath, newpath string) error {
			mu.Lock()
			events = append(events, "rename:"+filepath.Base(oldpath)+"->"+filepath.Base(newpath))
			mu.Unlock()
			return base.rename(oldpath, newpath)
		},
		remove:    base.remove,
		removeAll: base.removeAll,
		chmod:     base.chmod,
		syncDir: func(dir string) error {
			label := "other"
			switch {
			case dir == dataDir:
				label = "dataDir"
			case strings.HasPrefix(filepath.Base(dir), ".restore-"):
				label = "workDir"
			case filepath.Base(dir) == "rollback":
				label = "rollbackDir"
			}
			mu.Lock()
			events = append(events, "syncDir:"+label)
			mu.Unlock()
			return base.syncDir(dir)
		},
		writeJournal: func(dir string, j RestoreJournal) error {
			mu.Lock()
			events = append(events, "journal:"+j.State)
			mu.Unlock()
			return base.writeJournal(dir, j)
		},
		removeJournal: base.removeJournal,
	}

	if _, err := svc.RestoreFromFile(ctx, fi.Name); err != nil {
		t.Fatalf("RestoreFromFile: %v", err)
	}

	idxOf := func(want string) int {
		for i, ev := range events {
			if ev == want {
				return i
			}
		}
		return -1
	}
	iData := idxOf("syncDir:dataDir")
	iWork := idxOf("syncDir:workDir")
	iRoll := idxOf("syncDir:rollbackDir")
	iPrep := idxOf("journal:preparing")
	iFirstRename := -1
	for i, ev := range events {
		if strings.HasPrefix(ev, "rename:") {
			iFirstRename = i
			break
		}
	}
	if iData < 0 || iWork < 0 || iRoll < 0 || iPrep < 0 || iFirstRename < 0 {
		t.Fatalf("missing expected sequence events: %v", events)
	}
	if !(iData < iWork && iWork < iRoll && iRoll < iPrep && iPrep < iFirstRename) {
		t.Fatalf("dependency order violated (want dataDir < workDir < rollbackDir < preparing < firstRename): %v", events)
	}

	// 注入 workDir sync 失败：必须在动任何原库文件前中止
	var renameCount atomic.Int32
	svc.fsOps = &restoreFSOps{
		rename: func(oldpath, newpath string) error {
			renameCount.Add(1)
			return base.rename(oldpath, newpath)
		},
		remove:    base.remove,
		removeAll: base.removeAll,
		chmod:     base.chmod,
		syncDir: func(dir string) error {
			if strings.HasPrefix(filepath.Base(dir), ".restore-") {
				return errors.New("injected workDir fsync failure")
			}
			return base.syncDir(dir)
		},
		writeJournal:  base.writeJournal,
		removeJournal: base.removeJournal,
	}
	if _, err := svc.RestoreFromFile(ctx, fi.Name); err == nil || !strings.Contains(err.Error(), "injected workDir fsync failure") {
		t.Fatalf("expected injected workDir fsync failure, got %v", err)
	}
	if got := renameCount.Load(); got != 0 {
		t.Fatalf("no original DB file may be renamed when workDir fsync fails, got %d renames", got)
	}
}
