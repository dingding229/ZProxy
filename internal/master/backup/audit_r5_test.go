package backup

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/store"
)

// faultSQLiteConnector 包装真实 modernc.org/sqlite 驱动，在真实 SQL 查询/游标迭代层注入故障（R5-11）。
type faultSQLiteConnector struct {
	baseDriver driver.Driver
	dsn        string
	onQuery    func(query string) error
	onRowsNext func(query string, call int) error
}

func (c *faultSQLiteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.baseDriver.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &faultSQLiteConn{
		Conn:       conn,
		onQuery:    c.onQuery,
		onRowsNext: c.onRowsNext,
	}, nil
}

func (c *faultSQLiteConnector) Driver() driver.Driver { return c.baseDriver }

type faultSQLiteConn struct {
	driver.Conn
	onQuery    func(query string) error
	onRowsNext func(query string, call int) error
}

func (c *faultSQLiteConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if ec, ok := c.Conn.(driver.ExecerContext); ok {
		return ec.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *faultSQLiteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.onQuery != nil {
		if err := c.onQuery(query); err != nil {
			return nil, err
		}
	}
	qc, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := qc.QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	if c.onRowsNext == nil {
		return rows, nil
	}
	return &faultSQLiteRows{Rows: rows, query: query, onNext: c.onRowsNext}, nil
}

type faultSQLiteRows struct {
	driver.Rows
	query  string
	calls  int
	onNext func(query string, call int) error
}

func (r *faultSQLiteRows) Next(dest []driver.Value) error {
	r.calls++
	if err := r.onNext(r.query, r.calls); err != nil {
		return err
	}
	return r.Rows.Next(dest)
}

func newFaultSQLiteOpener(t *testing.T, onQuery func(string) error, onRowsNext func(string, int) error) func(dsn string) (*sql.DB, error) {
	t.Helper()
	probe, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite probe: %v", err)
	}
	baseDrv := probe.Driver()
	_ = probe.Close()
	return func(dsn string) (*sql.DB, error) {
		return sql.OpenDB(&faultSQLiteConnector{
			baseDriver: baseDrv,
			dsn:        dsn,
			onQuery:    onQuery,
			onRowsNext: onRowsNext,
		}), nil
	}
}

// TestAuditR5_11_SQLQueryAndCursorErrorsClassifiedAsIncompleteAndRetryableWithoutDeletingSidecar 验证 R5-11：
// 1. 从真实 SQL 查询层（PRAGMA integrity_check / admins 查询）与游标迭代层（driver.Rows.Next -> rows.Err()）注入运行时 I/O 错误；
// 2. store 层将其结构化归类为 ErrBackupVerifyIncomplete（非 ErrInvalidBackup）并保留原始错误链；
// 3. backup 层将其视为 unknown（绝不写入 invalid sidecar），阻断本地 PruneAuto 与远端上传/清理；
// 4. I/O 恢复后无需人工删除 sidecar 即可直接复验为 verified；
// 5. 真正缺少 admins 表的损坏库仍严格归类为 ErrInvalidBackup。
func TestAuditR5_11_SQLQueryAndCursorErrorsClassifiedAsIncompleteAndRetryableWithoutDeletingSidecar(t *testing.T) {
	now := time.Date(2026, 12, 12, 4, 0, 0, 0, time.UTC)
	svc, st, dir := newTestService(t, WithNow(func() time.Time { return now }))
	ctx := context.Background()

	// 生成一份真实 SQLite 快照用于直接验证 store.ValidateSQLiteFile
	snapPath := filepath.Join(dir, "r5_11_snap.db")
	if err := st.VacuumInto(ctx, snapPath); err != nil {
		t.Fatalf("VacuumInto: %v", err)
	}

	// 1. SQL 查询层注错（PRAGMA integrity_check）
	injectedQueryErr := errors.New("simulated EIO during integrity_check query")
	restore := store.SetBackupSQLiteOpenerForTest(newFaultSQLiteOpener(t, func(q string) error {
		if strings.Contains(q, "PRAGMA integrity_check") {
			return injectedQueryErr
		}
		return nil
	}, nil))
	err := store.ValidateSQLiteFile(ctx, snapPath)
	restore()
	if !errors.Is(err, store.ErrBackupVerifyIncomplete) {
		t.Fatalf("query error must be ErrBackupVerifyIncomplete, got %v", err)
	}
	if errors.Is(err, store.ErrInvalidBackup) {
		t.Fatalf("query error must NOT match ErrInvalidBackup, got %v", err)
	}
	if !errors.Is(err, injectedQueryErr) {
		t.Fatalf("query error must preserve wrapped cause, got %v", err)
	}

	// 2. SQL 查询层注错（admins 计数查询）
	injectedAdminsErr := errors.New("simulated EIO during admins count query")
	restore = store.SetBackupSQLiteOpenerForTest(newFaultSQLiteOpener(t, func(q string) error {
		if strings.Contains(q, "FROM admins") {
			return injectedAdminsErr
		}
		return nil
	}, nil))
	err = store.ValidateSQLiteFile(ctx, snapPath)
	restore()
	if !errors.Is(err, store.ErrBackupVerifyIncomplete) || errors.Is(err, store.ErrInvalidBackup) || !errors.Is(err, injectedAdminsErr) {
		t.Fatalf("admins query error misclassified: %v", err)
	}

	// 3. 游标层（rows.Err()）注错 + 端到端本地 PruneAuto / 远端上传阻断 + 故障恢复免删 sidecar 复验
	if err := svc.SaveSettings(ctx, Settings{Enabled: true, Time: "04:00", Keep: 1}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	fi1, err := svc.RunAutoBackup(ctx)
	if err != nil {
		t.Fatalf("RunAutoBackup #1: %v", err)
	}
	meta1 := backupMetaPath(svc.Dir(), fi1.Name)
	if err := os.Remove(meta1); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	auto2Name := formatBackupName(now, kindAuto)
	raw1, err := os.ReadFile(filepath.Join(svc.Dir(), fi1.Name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svc.Dir(), auto2Name), raw1, 0o600); err != nil {
		t.Fatal(err)
	}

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

	injectedCursorErr := errors.New("simulated EIO during integrity_check cursor iteration")
	restore = store.SetBackupSQLiteOpenerForTest(newFaultSQLiteOpener(t, nil, func(q string, call int) error {
		// 第一行正常返回 "ok"，第二轮迭代触发游标错误（真实命中 rows.Err()）
		if strings.Contains(q, "PRAGMA integrity_check") && call == 2 {
			return injectedCursorErr
		}
		return nil
	}))

	if err := svc.PruneAuto(1); err == nil {
		restore()
		t.Fatalf("PruneAuto must refuse destructive pruning when SQL cursor errors")
	}
	// 确认未将运行时游标错误持久化为 invalid sidecar，且两份旧备份均未被删
	if _, statErr := os.Stat(meta1); !os.IsNotExist(statErr) {
		restore()
		t.Fatalf("cursor I/O error must NOT write invalid sidecar %s, stat=%v", meta1, statErr)
	}
	if _, statErr := os.Stat(filepath.Join(svc.Dir(), fi1.Name)); statErr != nil {
		restore()
		t.Fatalf("backup #1 must be preserved: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(svc.Dir(), auto2Name)); statErr != nil {
		restore()
		t.Fatalf("backup #2 must be preserved: %v", statErr)
	}
	// 远端上传同样必须失败且零 PUT/DELETE
	if _, uerr := svc.UploadLocalToRemote(ctx, fi1.Name); uerr == nil || !errors.Is(uerr, injectedCursorErr) {
		restore()
		t.Fatalf("UploadLocalToRemote expected wrapped cursor error, got %v", uerr)
	}
	if got := remoteWrites.Load(); got != 0 {
		restore()
		t.Fatalf("expected 0 remote PUT/DELETE calls on cursor error, got %d", got)
	}
	restore()

	// 4. I/O 故障恢复后，无需人工删除任何 sidecar 即可直接复验成功
	if err := svc.VerifyLegacyBackups(ctx); err != nil {
		t.Fatalf("VerifyLegacyBackups after I/O recovery: %v", err)
	}
	files, err := svc.ListContext(ctx)
	if err != nil || len(files) != 2 {
		t.Fatalf("ListContext after recovery: len=%d err=%v", len(files), err)
	}
	for _, f := range files {
		if f.VerifyState != VerifyStateVerified || f.Verified == nil || !*f.Verified {
			t.Fatalf("expected verified after I/O recovery without deleting sidecar, got %+v", f)
		}
	}

	// 5. 证实非法（删除 admins 表）仍必须归类为 ErrInvalidBackup（而非 ErrBackupVerifyIncomplete）
	badDB, err := sql.Open("sqlite", snapPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badDB.ExecContext(ctx, `DROP TABLE admins`); err != nil {
		badDB.Close()
		t.Fatal(err)
	}
	badDB.Close()
	badErr := store.ValidateSQLiteFile(ctx, snapPath)
	if !errors.Is(badErr, store.ErrInvalidBackup) || errors.Is(badErr, store.ErrBackupVerifyIncomplete) {
		t.Fatalf("missing admins table must be classified as ErrInvalidBackup, got %v", badErr)
	}
}

// TestAuditR5_17_ListDoesNotHashCachedArchivesAndVerifyRespectsContextAndQueueLimit 验证 R5-17（备份部分）：
// 1. 命中 sidecar 缓存的 ListContext 不重复读取/散列归档文件（fileSHA256ContextFn 调用次数为 0）；
// 2. 昂贵核验（readBackupMetaVerified / PruneAutoContext / VerifyLegacyBackups）绑定调用方 ctx，取消时立即中止；
// 3. 后台 verifyQueue 受上限约束，不会在大量未校验文件时无界增长。
func TestAuditR5_17_ListDoesNotHashCachedArchivesAndVerifyRespectsContextAndQueueLimit(t *testing.T) {
	now := time.Date(2026, 12, 12, 4, 0, 0, 0, time.UTC)
	svc, _, _ := newTestService(t, WithNow(func() time.Time { return now }))
	ctx := context.Background()

	fi, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	origHash := fileSHA256ContextFn
	t.Cleanup(func() { fileSHA256ContextFn = origHash })
	var hashCalls atomic.Int32
	fileSHA256ContextFn = func(c context.Context, path string) (string, error) {
		hashCalls.Add(1)
		return origHash(c, path)
	}

	// 1. 连续 5 次 ListContext 命中缓存时，不得对归档文件执行任何 SHA-256 散列
	for i := 0; i < 5; i++ {
		listed, err := svc.ListContext(ctx)
		if err != nil || len(listed) != 1 {
			t.Fatalf("ListContext #%d: len=%d err=%v", i, len(listed), err)
		}
		if listed[0].VerifyState != VerifyStateVerified || listed[0].Verified == nil || !*listed[0].Verified {
			t.Fatalf("expected cached verified state, got %+v", listed[0])
		}
	}
	if got := hashCalls.Load(); got != 0 {
		t.Fatalf("cached ListContext must not re-hash archive files, got %d hash calls", got)
	}

	// 2. 昂贵核验绑定调用方 ctx：传入已取消 ctx 立即返回 context.Canceled
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := readBackupMetaVerified(canceledCtx, svc.Dir(), fi.Name, fi.Size); !errors.Is(err, context.Canceled) {
		t.Fatalf("readBackupMetaVerified(canceled) = %v, want context.Canceled", err)
	}
	if err := svc.PruneAutoContext(canceledCtx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("PruneAutoContext(canceled) = %v, want context.Canceled", err)
	}

	// 3. 后台 verifyQueue 受 verifyQueueLimit 上限约束
	origLimit := verifyQueueLimit
	verifyQueueLimit = 3
	t.Cleanup(func() { verifyQueueLimit = origLimit })

	raw, err := os.ReadFile(filepath.Join(svc.Dir(), fi.Name))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		name := formatBackupName(now.Add(time.Duration(i)*time.Minute), kindManual)
		if err := os.WriteFile(filepath.Join(svc.Dir(), name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.ListContext(ctx); err != nil {
		t.Fatalf("ListContext with 5 unverified files: %v", err)
	}
	stStatus, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if stStatus.PendingVerifyCount != 3 {
		t.Fatalf("PendingVerifyCount = %d, want bounded limit 3", stStatus.PendingVerifyCount)
	}
}
