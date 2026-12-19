package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
)

func newTestService(t *testing.T, opts ...Option) (*Service, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "zproxy.db")
	st, err := store.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.CreateAdmin(context.Background(), "admin", "$2a$04$dummyhashdummyhashdummyhashdummyhashdummyhashdummyha"); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := NewService(st, dir, log, opts...)
	return svc, st, dir
}

func TestValidFilename(t *testing.T) {
	valid := []struct {
		name string
		typ  string
	}{
		{"zproxy-20261206-040000.db.gz", TypeAuto},
		{"zproxy-20261206-235959-manual.db.gz", TypeManual},
		{"zproxy-20261206-123045-pre-restore.db.gz", TypeManual},
	}
	for _, tc := range valid {
		if !ValidFilename(tc.name) {
			t.Errorf("expected valid filename %q", tc.name)
		}
		got, ok := BackupType(tc.name)
		if !ok || got != tc.typ {
			t.Errorf("BackupType(%q) = (%q, %v), want (%q, true)", tc.name, got, ok, tc.typ)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"../zproxy-20261206-040000.db.gz",
		"sub/zproxy-20261206-040000.db.gz",
		`sub\zproxy-20261206-040000.db.gz`,
		"zproxy-20261206-040000.db.gz\x00",
		"zproxy-20261399-999999.db.gz", // 非法日期
		"zproxy-20261206-040000.db",
		"zproxy-20261206-040000-other.db.gz",
		"other-20261206-040000.db.gz",
		".backup-1234.tmp",
	}
	for _, name := range invalid {
		if ValidFilename(name) {
			t.Errorf("expected invalid filename %q", name)
		}
	}
}

func TestPruneAutoOnlyDeletesAuto(t *testing.T) {
	cur := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	svc, _, _ := newTestService(t, WithNow(func() time.Time { return cur }))

	ctx := context.Background()
	if err := svc.SaveSettings(ctx, Settings{Enabled: true, Time: "04:00", Keep: 2}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}

	// 创建 2 个手动备份 + 1 个 pre-restore 备份 + 4 个自动备份
	for i := 0; i < 2; i++ {
		cur = cur.Add(time.Minute)
		fi, err := svc.CreateManual(ctx)
		if err != nil {
			t.Fatalf("CreateManual %d: %v", i, err)
		}
		if fi.Type != TypeManual {
			t.Fatalf("expected manual type, got %s", fi.Type)
		}
	}

	// 手动制造一个 pre-restore 文件
	cur = cur.Add(time.Minute)
	prePath := filepath.Join(svc.Dir(), formatBackupName(cur, kindPreRestore))
	if err := os.WriteFile(prePath, []byte("dummy"), 0o600); err != nil {
		t.Fatalf("write pre-restore: %v", err)
	}

	for i := 0; i < 4; i++ {
		cur = cur.Add(time.Minute)
		fi, err := svc.RunAutoBackup(ctx)
		if err != nil {
			t.Fatalf("RunAutoBackup %d: %v", i, err)
		}
		// 设置 mtime 以确保排序确定
		_ = os.Chtimes(filepath.Join(svc.Dir(), fi.Name), cur, cur)
	}

	files, err := svc.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var autoCount, manualCount int
	for _, f := range files {
		switch f.Type {
		case TypeAuto:
			autoCount++
		case TypeManual:
			manualCount++
		}
	}
	if autoCount != 2 {
		t.Fatalf("expected 2 auto backups after keep=2 pruning, got %d (files=%+v)", autoCount, files)
	}
	if manualCount != 3 {
		t.Fatalf("expected 3 manual/pre-restore backups preserved, got %d (files=%+v)", manualCount, files)
	}
}

func TestSchedulerMissedBackupCatchUp(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Shanghai")
	var mu sync.Mutex
	// 启动时间 04:10，计划时间 04:00，上一次成功在昨天 04:00 -> 错过了今天的 04:00
	boot := time.Date(2026, 12, 6, 4, 10, 0, 0, loc)
	now := boot
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	setNow := func(tm time.Time) {
		mu.Lock()
		now = tm
		mu.Unlock()
	}

	svc, _, _ := newTestService(t, WithNow(getNow), WithStartupDelay(time.Minute))
	ctx := context.Background()

	// 写入昨天 04:00 的成功记录
	yesterday := time.Date(2026, 12, 5, 4, 0, 0, 0, loc).Unix()
	if err := svc.saveLastResult(ctx, LastResult{
		Time:          yesterday,
		Success:       true,
		LastSuccessAt: yesterday,
	}); err != nil {
		t.Fatalf("saveLastResult: %v", err)
	}

	startupChecked := false
	// 1. 启动 30 秒后：未到 1 分钟延迟，不应补做
	setNow(boot.Add(30 * time.Second))
	if ran := svc.schedulerTick(ctx, boot, &startupChecked); ran {
		t.Fatalf("should not run catch-up before 1m startup delay")
	}
	if startupChecked {
		t.Fatalf("startupChecked should still be false before delay")
	}

	// 2. 启动 1 分钟后：应触发补做一次
	setNow(boot.Add(time.Minute))
	if ran := svc.schedulerTick(ctx, boot, &startupChecked); !ran {
		t.Fatalf("expected catch-up backup to run after 1m startup delay")
	}
	if !startupChecked {
		t.Fatalf("startupChecked should be true after catch-up")
	}

	// 3. 再次 tick：不应重复补做
	setNow(boot.Add(2 * time.Minute))
	if ran := svc.schedulerTick(ctx, boot, &startupChecked); ran {
		t.Fatalf("should not re-run backup after catch-up already completed")
	}

	// 4. 次日 04:00：应触发新一天的常规自动备份
	nextDay := time.Date(2026, 12, 7, 4, 0, 5, 0, loc)
	setNow(nextDay)
	if ran := svc.schedulerTick(ctx, boot, &startupChecked); !ran {
		t.Fatalf("expected next day scheduled backup to run")
	}

	// 5. 若重启时今天 04:00 已经成功，不应补做
	boot2 := time.Date(2026, 12, 7, 4, 15, 0, 0, loc)
	setNow(boot2.Add(time.Minute))
	checked2 := false
	if ran := svc.schedulerTick(ctx, boot2, &checked2); ran {
		t.Fatalf("should not catch up when today's backup already succeeded")
	}
}

func TestConcurrencyBusy(t *testing.T) {
	svc, _, _ := newTestService(t)
	// 手动占住操作锁模拟正在备份/恢复
	svc.opMu.Lock()
	svc.running.Store(true)
	defer func() {
		svc.running.Store(false)
		svc.opMu.Unlock()
	}()

	var wg sync.WaitGroup
	var busyCount atomic.Int32
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			var err error
			switch idx % 3 {
			case 0:
				_, err = svc.CreateManual(context.Background())
			case 1:
				_, err = svc.RunAutoBackup(context.Background())
			case 2:
				_, err = svc.RestoreFromReader(context.Background(), bytes.NewReader([]byte("x")))
			}
			if errors.Is(err, ErrBusy) {
				busyCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if busyCount.Load() != 4 {
		t.Fatalf("expected all 4 concurrent calls to return ErrBusy, got %d", busyCount.Load())
	}
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestRestoreValidationBranches(t *testing.T) {
	svc, _, _ := newTestService(t)
	ctx := context.Background()

	// 先生成一个合法备份作为基线模板
	goodInfo, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}
	goodGZ, err := os.ReadFile(filepath.Join(svc.Dir(), goodInfo.Name))
	if err != nil {
		t.Fatalf("ReadFile good backup: %v", err)
	}
	// 解压出原始 SQLite 字节供构造变异用例
	gzr, err := gzip.NewReader(bytes.NewReader(goodGZ))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	goodSQLite, err := io.ReadAll(gzr)
	gzr.Close()
	if err != nil {
		t.Fatalf("ReadAll goodSQLite: %v", err)
	}

	// 1. 坏 gzip（有 gzip 魔数但数据截断/损坏）
	badGzip := []byte{0x1f, 0x8b, 0x08, 0x00, 0xff, 0xff, 0x00, 0x01}
	if _, err := svc.RestoreFromReader(ctx, bytes.NewReader(badGzip)); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("bad gzip: expected ErrInvalidBackup, got %v", err)
	}

	// 2. 非 SQLite 文件（合法 gzip 但里面是普通文本）
	nonSQLite := gzipBytes(t, []byte("hello world, not a sqlite database"))
	if _, err := svc.RestoreFromReader(ctx, bytes.NewReader(nonSQLite)); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("non-sqlite: expected ErrInvalidBackup, got %v", err)
	}

	// 3. integrity_check 失败（篡改 SQLite 页面内容）
	corruptSQLite := append([]byte(nil), goodSQLite...)
	if len(corruptSQLite) > 4096 {
		for i := 4096; i < len(corruptSQLite) && i < 8192; i++ {
			corruptSQLite[i] ^= 0xAA
		}
	}
	if _, err := svc.RestoreFromReader(ctx, bytes.NewReader(gzipBytes(t, corruptSQLite))); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("corrupt sqlite: expected ErrInvalidBackup, got %v", err)
	}

	// 4. goose 版本高于当前程序支持版本
	highVerPath := filepath.Join(t.TempDir(), "highver.db")
	if err := os.WriteFile(highVerPath, goodSQLite, 0o600); err != nil {
		t.Fatalf("write highver.db: %v", err)
	}
	hdb, err := sql.Open("sqlite", "file:"+highVerPath)
	if err != nil {
		t.Fatalf("open highver.db: %v", err)
	}
	if _, err := hdb.Exec(`INSERT INTO goose_db_version (version_id, is_applied) VALUES (999999, 1)`); err != nil {
		hdb.Close()
		t.Fatalf("insert high version: %v", err)
	}
	hdb.Close()
	highVerRaw, _ := os.ReadFile(highVerPath)
	if _, err := svc.RestoreFromReader(ctx, bytes.NewReader(gzipBytes(t, highVerRaw))); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("high goose version: expected ErrInvalidBackup, got %v", err)
	}

	// 5. 无管理员（admins 表为空）
	noAdminPath := filepath.Join(t.TempDir(), "noadmin.db")
	if err := os.WriteFile(noAdminPath, goodSQLite, 0o600); err != nil {
		t.Fatalf("write noadmin.db: %v", err)
	}
	ndb, err := sql.Open("sqlite", "file:"+noAdminPath)
	if err != nil {
		t.Fatalf("open noadmin.db: %v", err)
	}
	if _, err := ndb.Exec(`DELETE FROM admins`); err != nil {
		ndb.Close()
		t.Fatalf("delete admins: %v", err)
	}
	ndb.Close()
	noAdminRaw, _ := os.ReadFile(noAdminPath)
	if _, err := svc.RestoreFromReader(ctx, bytes.NewReader(gzipBytes(t, noAdminRaw))); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("no admin: expected ErrInvalidBackup, got %v", err)
	}
}

func TestRestoreSuccessAndRollback(t *testing.T) {
	var restoredCallbackCount atomic.Int32
	svc, st, _ := newTestService(t, WithOnRestored(func() {
		restoredCallbackCount.Add(1)
	}))
	ctx := context.Background()

	// 写入初始用户并备份
	u1, err := st.CreateUser(ctx, store.User{
		Name: "alice", Enabled: true, Note: "note1",
		SubToken: "tok1", UUID: "uuid1", SSKey: "ss1", AnyTLSPass: "any1",
		SocksUser: "su1", SocksPass: "sp1", SnellPSK: "psk1",
	})
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	// 创建一条会话
	if err := storetest.SeedAdminSession(ctx, st, store.Session{
		TokenHash: "sesshash1", AdminID: 1, IP: "127.0.0.1", UserAgent: "test",
		CreatedAt: store.Now(), ExpiresAt: store.Now() + 3600,
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	bk, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	// 删除 alice，新增 bob
	if err := st.DeleteUser(ctx, u1.ID); err != nil {
		t.Fatalf("DeleteUser alice: %v", err)
	}
	if _, err := st.CreateUser(ctx, store.User{
		Name: "bob", Enabled: true, Note: "note2",
		SubToken: "tok2", UUID: "uuid2", SSKey: "ss2", AnyTLSPass: "any2",
		SocksUser: "su2", SocksPass: "sp2", SnellPSK: "psk2",
	}); err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}

	// 1. 注入 swap 后失败，验证回滚到原库（bob 仍在，alice 不在）
	svc.afterSwapHook = func(dbPath string) error {
		return errors.New("simulated swap failure")
	}
	if _, err := svc.RestoreFromFile(ctx, bk.Name); err == nil {
		t.Fatalf("expected restore failure from injected hook")
	}
	svc.afterSwapHook = nil

	usersAfterRollback, err := st.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers after rollback: %v", err)
	}
	if len(usersAfterRollback) != 1 || usersAfterRollback[0].Name != "bob" {
		t.Fatalf("rollback failed: expected [bob], got %+v", usersAfterRollback)
	}

	// 2. 正常恢复：alice 回来，bob 消失，所有会话清空，onRestored 被调用，且生成了 pre-restore 备份
	res, err := svc.RestoreFromFile(ctx, bk.Name)
	if err != nil {
		t.Fatalf("RestoreFromFile: %v", err)
	}
	if res.PreRestoreBackup == "" || !ValidFilename(res.PreRestoreBackup) {
		t.Fatalf("invalid pre_restore_backup: %q", res.PreRestoreBackup)
	}
	if restoredCallbackCount.Load() != 1 {
		t.Fatalf("expected onRestored callback once, got %d", restoredCallbackCount.Load())
	}

	usersAfterRestore, err := st.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers after restore: %v", err)
	}
	if len(usersAfterRestore) != 1 || usersAfterRestore[0].Name != "alice" {
		t.Fatalf("restore failed: expected [alice], got %+v", usersAfterRestore)
	}

	// 会话应全部失效
	if _, _, err := st.GetSessionWithAdmin(ctx, "sesshash1", store.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected session to be invalidated after restore, got err=%v", err)
	}
}

func TestRunAutoBackupSkipsWhenNoAdmins(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "zproxy.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cur := time.Date(2026, 12, 13, 4, 0, 0, 0, time.UTC)
	svc := NewService(st, dir, logger, WithNow(func() time.Time { return cur }))

	// 1. 未注册管理员时，自动备份应静默跳过：不报错、不生成文件、不写失败结果、不写审计、仅记 INFO 日志
	fi, err := svc.RunAutoBackup(ctx)
	if err != nil {
		t.Fatalf("RunAutoBackup without admins returned error: %v", err)
	}
	if fi.Name != "" {
		t.Fatalf("expected empty FileInfo when skipped, got %+v", fi)
	}
	files, err := svc.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(files) != 0 {
		t.Fatalf("expected 0 backup files when skipped, got %d", len(files))
	}
	lastRes, err := svc.LoadLastResult(ctx)
	if err != nil {
		t.Fatalf("LoadLastResult: %v", err)
	}
	if lastRes != nil {
		t.Fatalf("expected nil last result when skipped, got %+v", lastRes)
	}
	audits, err := st.ListAuditLogs(ctx, 10, 0)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	if len(audits) != 0 {
		t.Fatalf("expected 0 backup.auto audit logs when skipped, got %d", len(audits))
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "level=INFO") || !strings.Contains(logs, "auto backup skipped: admin not set up yet") {
		t.Fatalf("expected INFO skip log, got: %s", logs)
	}
	if strings.Contains(logs, "level=ERROR") {
		t.Fatalf("expected no ERROR log when skipped, got: %s", logs)
	}

	// 手动备份校验逻辑保持不变（无管理员时仍报错）
	if _, err := svc.CreateManual(ctx); err == nil {
		t.Fatalf("expected CreateManual to fail when no admin exists")
	}

	// 2. 注册管理员后，自动备份正常执行并生成可恢复的备份文件
	if _, err := st.CreateAdmin(ctx, "admin", "$2a$04$dummyhashdummyhashdummyhashdummyhashdummyhashdummyha"); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	cur = cur.Add(time.Minute)
	fi, err = svc.RunAutoBackup(ctx)
	if err != nil {
		t.Fatalf("RunAutoBackup after CreateAdmin failed: %v", err)
	}
	if fi.Name == "" || fi.Size <= 0 {
		t.Fatalf("expected valid backup file after CreateAdmin, got %+v", fi)
	}
	lastRes, err = svc.LoadLastResult(ctx)
	if err != nil {
		t.Fatalf("LoadLastResult after success: %v", err)
	}
	if lastRes == nil || !lastRes.Success || lastRes.File != fi.Name {
		t.Fatalf("expected successful last result, got %+v", lastRes)
	}
}
