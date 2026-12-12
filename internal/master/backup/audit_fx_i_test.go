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

// TestUploadLocalToRemoteFailsWhenLegacyInspectReturnsNil 验证 I-03：
// 无 sidecar 元数据的旧备份在远端上传前若现场校验失败（meta == nil），绝不跳过解压尺寸校验，直接报错且不触发远端上传。
func TestUploadLocalToRemoteFailsWhenLegacyInspectReturnsNil(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	fi, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	if err := os.Remove(backupMetaPath(svc.Dir(), fi.Name)); err != nil {
		t.Fatalf("remove sidecar meta: %v", err)
	}

	var putCount atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			putCount.Add(1)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	if err := svc.SaveRemoteSettings(ctx, RemoteSettings{
		Enabled:    true,
		Type:       RemoteTypeWebDAV,
		Endpoint:   ts.URL,
		AccessKey:  "user",
		SecretKey:  "pass",
		Passphrase: "test-passphrase-1234",
		Keep:       5,
	}); err != nil {
		t.Fatalf("SaveRemoteSettings: %v", err)
	}

	orig := inspectAndBackfillBackupMetaFn
	t.Cleanup(func() { inspectAndBackfillBackupMetaFn = orig })
	inspectAndBackfillBackupMetaFn = func(ctx context.Context, dir, name string, compressedSize, createdAt int64, log *slog.Logger) (*backupMeta, error) {
		return nil, errors.New("injected inspect failure")
	}

	_, err = svc.UploadLocalToRemote(ctx, fi.Name)
	if err == nil {
		t.Fatalf("expected UploadLocalToRemote to fail when legacy inspect returns nil")
	}
	if !strings.Contains(err.Error(), "injected inspect failure") {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := putCount.Load(); got != 0 {
		t.Fatalf("expected 0 PUT requests to remote when inspect fails, got %d", got)
	}
}

// TestListContextCancelAndDedupLegacyInspect 验证 I-04/M08：
// 1. ListContext 尊重 ctx 取消，且不阻塞在旧备份解压上；
// 2. 多个并发 VerifyLegacyBackups 遇到同一无 sidecar 的旧备份时，仅执行一次解压验证与补写。
func TestListContextCancelAndDedupLegacyInspect(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	fi, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	if err := os.Remove(backupMetaPath(svc.Dir(), fi.Name)); err != nil {
		t.Fatalf("remove sidecar meta: %v", err)
	}

	// 1. 已取消 ctx 应立即返回 context.Canceled
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := svc.ListContext(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ListContext(canceled) err = %v, want context.Canceled", err)
	}

	// 2. 并发 VerifyLegacyBackups 应按文件名 singleflight 合并，仅触发一次实际校验
	orig := inspectAndBackfillBackupMetaFn
	t.Cleanup(func() { inspectAndBackfillBackupMetaFn = orig })

	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	inspectAndBackfillBackupMetaFn = func(ctx context.Context, dir, name string, compressedSize, createdAt int64, log *slog.Logger) (*backupMeta, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return orig(ctx, dir, name, compressedSize, createdAt, log)
	}

	const workers = 4
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	// 先启动一个请求进入 singleflight
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := svc.VerifyLegacyBackups(ctx); err != nil {
			errs <- err
		}
	}()
	<-started

	// 再并发启动其余请求，应全部复用到同一 in-flight 任务
	for i := 1; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := svc.VerifyLegacyBackups(ctx); err != nil {
				errs <- err
			}
		}()
	}
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent VerifyLegacyBackups error: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected inspectAndBackfillBackupMeta to be called once, got %d", got)
	}
	files, err := svc.ListContext(ctx)
	if err != nil || len(files) != 1 || files[0].VerifyState != VerifyStateVerified || files[0].Verified == nil || !*files[0].Verified {
		t.Fatalf("expected verified file after VerifyLegacyBackups, got files=%+v err=%v", files, err)
	}
}

// TestCreateManualCleansUpArchiveWhenMetaWriteFails 验证 I-05：
// CreateManual 在归档已 rename 但写 sidecar 元数据失败时，必须清理孤立归档文件并返回错误。
func TestCreateManualCleansUpArchiveWhenMetaWriteFails(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	orig := writeBackupMetaFn
	t.Cleanup(func() { writeBackupMetaFn = orig })
	writeBackupMetaFn = func(dir string, meta backupMeta) error {
		return errors.New("injected meta write failure")
	}

	_, err := svc.CreateManual(ctx)
	if err == nil {
		t.Fatalf("expected CreateManual to fail when writeBackupMeta fails")
	}
	if !strings.Contains(err.Error(), "injected meta write failure") {
		t.Fatalf("unexpected error: %v", err)
	}

	entries, rerr := os.ReadDir(svc.Dir())
	if rerr != nil {
		t.Fatalf("ReadDir: %v", rerr)
	}
	for _, e := range entries {
		if ValidFilename(e.Name()) {
			t.Fatalf("orphan backup archive left behind after meta write failure: %s", e.Name())
		}
	}
}

// TestSaveSettingsAtomicRollsBackOnFailure 验证 I-06：
// SetSettingsAtomic 在任一 key 写入失败时整体回滚，不会留下半更新状态；
// SaveSettings / SaveRemoteSettings 正常情况下完整落库。
func TestSaveSettingsAtomicRollsBackOnFailure(t *testing.T) {
	svc, st, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.SaveSettings(ctx, Settings{Enabled: true, Time: "03:30", Keep: 7}); err != nil {
		t.Fatalf("SaveSettings initial: %v", err)
	}
	got, err := svc.LoadSettings(ctx)
	if err != nil {
		t.Fatalf("LoadSettings: %v", err)
	}
	if !got.Enabled || got.Time != "03:30" || got.Keep != 7 {
		t.Fatalf("unexpected initial settings: %+v", got)
	}

	// 安装触发器：写入 backup.keep 时强制 ABORT，验证先写入的 backup.enabled / backup.time 也被回滚
	if _, err := st.DB.ExecContext(ctx, `
		CREATE TRIGGER abort_backup_keep_update
		BEFORE UPDATE ON settings
		WHEN NEW.key = 'backup.keep'
		BEGIN
			SELECT RAISE(ABORT, 'injected trigger failure');
		END;
	`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = st.DB.ExecContext(context.Background(), `DROP TRIGGER IF EXISTS abort_backup_keep_update`)
	})

	err = svc.SaveSettings(ctx, Settings{Enabled: false, Time: "05:45", Keep: 14})
	if err == nil {
		t.Fatalf("expected SaveSettings to fail via trigger")
	}

	after, err := svc.LoadSettings(ctx)
	if err != nil {
		t.Fatalf("LoadSettings after rollback: %v", err)
	}
	if !after.Enabled || after.Time != "03:30" || after.Keep != 7 {
		t.Fatalf("partial settings update leaked despite transaction rollback: %+v", after)
	}
}

// TestCleanupStaleTempFiles 验证 I-08：
// 启动清扫只清理残留临时文件、保留合法归档与 sidecar，且在有操作持锁时安全跳过。
func TestCleanupStaleTempFiles(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	fi, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	tmpSub := filepath.Join(svc.Dir(), ".tmp")
	if err := os.MkdirAll(tmpSub, 0o700); err != nil {
		t.Fatalf("mkdir .tmp: %v", err)
	}
	staleFiles := []string{
		filepath.Join(svc.Dir(), ".vacuum-1234.db"),
		filepath.Join(svc.Dir(), ".backup-1234.tmp"),
		filepath.Join(svc.Dir(), ".remote-upload-1234.tmp"),
		filepath.Join(svc.Dir(), ".remote-restore-1234.tmp"),
		filepath.Join(svc.Dir(), ".inspect-meta-1234.db"),
		filepath.Join(tmpSub, "upload-1234.tmp"),
	}
	for _, p := range staleFiles {
		if err := os.WriteFile(p, []byte("stale"), 0o600); err != nil {
			t.Fatalf("write stale %s: %v", p, err)
		}
	}

	// opMu 被占用时应跳过清扫，不删除任何文件
	svc.opMu.Lock()
	removedWhileBusy := svc.CleanupStaleTempFiles()
	svc.opMu.Unlock()
	if removedWhileBusy != 0 {
		t.Fatalf("expected 0 removed while opMu locked, got %d", removedWhileBusy)
	}
	for _, p := range staleFiles {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("stale file %s should not be removed while busy: %v", p, err)
		}
	}

	// 空闲时应清理全部 6 个残留临时文件，并保留合法备份及其 sidecar
	removed := svc.CleanupStaleTempFiles()
	if removed != len(staleFiles) {
		t.Fatalf("CleanupStaleTempFiles removed %d, want %d", removed, len(staleFiles))
	}
	for _, p := range staleFiles {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("expected stale file %s to be removed, stat err=%v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(svc.Dir(), fi.Name)); err != nil {
		t.Errorf("valid backup archive should be preserved: %v", err)
	}
	if _, err := os.Stat(backupMetaPath(svc.Dir(), fi.Name)); err != nil {
		t.Errorf("valid backup sidecar should be preserved: %v", err)
	}
}
