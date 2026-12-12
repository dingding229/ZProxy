package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/migrations"
)

var (
	// ErrInvalidBackup 表示待恢复的数据库文件未通过校验。
	ErrInvalidBackup = errors.New("store: invalid backup database")
	// ErrBackupVersionTooHigh 表示待恢复数据库的迁移版本高于当前程序支持的版本。
	ErrBackupVersionTooHigh = fmt.Errorf("%w: schema version is newer than current application", ErrInvalidBackup)
	// ErrRestoreUnavailable 表示恢复回滚或重开数据库失败，服务已进入明确的不可用状态。
	ErrRestoreUnavailable = errors.New("store: database unavailable after failed restore rollback")
)

var sqliteMagic = []byte("SQLite format 3\x00")

// DBPath 返回当前 SQLite 数据库文件路径。
func (s *Store) DBPath() string {
	return s.path
}

// VacuumInto 使用 SQLite VACUUM INTO 生成一致性快照到指定路径（目标文件不得已存在）。
func (s *Store) VacuumInto(ctx context.Context, dstPath string) error {
	if _, err := s.DB.ExecContext(ctx, `VACUUM INTO ?`, dstPath); err != nil {
		return fmt.Errorf("store: vacuum into: %w", err)
	}
	return nil
}

// DeleteAllSessions 清空所有管理员登录会话（用于数据库恢复后强制重新登录）。
func (s *Store) DeleteAllSessions(ctx context.Context) error {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		return fmt.Errorf("store: delete all sessions: %w", err)
	}
	s.restoreGen.Add(1)
	s.InvalidateTimezoneCache()
	return nil
}

// MaxMigrationVersion 返回当前程序内嵌的 SQLite 迁移脚本的最大版本号。
func MaxMigrationVersion() (int64, error) {
	entries, err := fs.ReadDir(migrations.SQLite, "sqlite")
	if err != nil {
		return 0, fmt.Errorf("store: read migrations dir: %w", err)
	}
	var maxVer int64
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(e.Name(), "_")
		if !ok {
			continue
		}
		v, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil {
			continue
		}
		if v > maxVer {
			maxVer = v
		}
	}
	return maxVer, nil
}

// allowedBackupTriggers / allowedBackupViews 对应 migrations/sqlite/*.sql 中合法的触发器与视图白名单。
// 当前所有迁移文件均未定义任何 trigger 或 view，故白名单为空。
var (
	allowedBackupTriggers = map[string]bool{}
	allowedBackupViews    = map[string]bool{}
)

// ValidateSQLiteFile 校验待恢复的 SQLite 文件：
// 1. SQLite 文件头魔数 + PRAGMA trusted_schema = OFF + 禁止非白名单 trigger/view；
// 2. PRAGMA integrity_check 通过；
// 3. goose_db_version 表存在且最大已应用版本不高于当前程序支持版本；
// 4. admins 表存在且至少有一个管理员。
func ValidateSQLiteFile(ctx context.Context, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%w: open file: %v", ErrInvalidBackup, err)
	}
	header := make([]byte, len(sqliteMagic))
	_, readErr := io.ReadFull(f, header)
	_ = f.Close()
	if readErr != nil || !bytes.Equal(header, sqliteMagic) {
		return fmt.Errorf("%w: not a valid SQLite file", ErrInvalidBackup)
	}

	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "trusted_schema(OFF)")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return fmt.Errorf("%w: open sqlite: %v", ErrInvalidBackup, err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	if _, err := db.ExecContext(ctx, `PRAGMA trusted_schema = OFF`); err != nil {
		return fmt.Errorf("%w: disable trusted_schema: %v", ErrInvalidBackup, err)
	}

	// 0. 检查是否存在非迁移白名单中的 trigger / view
	smRows, err := db.QueryContext(ctx, `SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view')`)
	if err != nil {
		return fmt.Errorf("%w: inspect sqlite_master: %v", ErrInvalidBackup, err)
	}
	for smRows.Next() {
		var objType, objName string
		if err := smRows.Scan(&objType, &objName); err != nil {
			smRows.Close()
			return fmt.Errorf("%w: scan sqlite_master: %v", ErrInvalidBackup, err)
		}
		if objType == "trigger" && !allowedBackupTriggers[objName] {
			smRows.Close()
			return fmt.Errorf("%w: disallowed trigger %q in backup database", ErrInvalidBackup, objName)
		}
		if objType == "view" && !allowedBackupViews[objName] {
			smRows.Close()
			return fmt.Errorf("%w: disallowed view %q in backup database", ErrInvalidBackup, objName)
		}
	}
	if err := smRows.Err(); err != nil {
		smRows.Close()
		return fmt.Errorf("%w: iterate sqlite_master: %v", ErrInvalidBackup, err)
	}
	smRows.Close()

	// 1. PRAGMA integrity_check
	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("%w: integrity check failed: %v", ErrInvalidBackup, err)
	}
	var results []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			rows.Close()
			return fmt.Errorf("%w: integrity check scan: %v", ErrInvalidBackup, err)
		}
		results = append(results, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("%w: integrity check rows: %v", ErrInvalidBackup, err)
	}
	rows.Close()
	if len(results) != 1 || results[0] != "ok" {
		return fmt.Errorf("%w: integrity check failed: %s", ErrInvalidBackup, strings.Join(results, "; "))
	}

	// 2. goose_db_version 检查
	var version sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&version); err != nil {
		return fmt.Errorf("%w: missing or invalid goose_db_version table: %v", ErrInvalidBackup, err)
	}
	if !version.Valid || version.Int64 <= 0 {
		return fmt.Errorf("%w: no applied migrations in goose_db_version", ErrInvalidBackup)
	}
	maxVer, err := MaxMigrationVersion()
	if err != nil {
		return err
	}
	if version.Int64 > maxVer {
		return fmt.Errorf("%w (backup=%d, supported=%d)", ErrBackupVersionTooHigh, version.Int64, maxVer)
	}

	// 3. admins 表至少包含一个管理员
	var adminCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&adminCount); err != nil {
		return fmt.Errorf("%w: missing or invalid admins table: %v", ErrInvalidBackup, err)
	}
	if adminCount < 1 {
		return fmt.Errorf("%w: admins table has no admin accounts", ErrInvalidBackup)
	}

	return nil
}

var (
	drainConnectionsTimeout = 5 * time.Second
	restoreMigrateTimeout   = 10 * time.Minute
	// 测试钩子：允许在候选库会话清理前/后注入错误以验证 H03 失败不切换。
	testCandidatePreCommitHook func(ctx context.Context, db *sql.DB) error
)

type migratedSchemaSpec struct {
	tables  map[string][]string
	indexes []string
}

var (
	expectedSchemaOnce sync.Once
	expectedSchemaSpec migratedSchemaSpec
	expectedSchemaErr  error
)

// loadExpectedSchemaFromMigrations 在内存 SQLite 上执行全部内嵌迁移脚本，
// 动态生成最新 schema 的完整表、列与显式索引清单（R2-13），避免新增迁移（00049–00052 及以后）被遗漏。
func loadExpectedSchemaFromMigrations(ctx context.Context) (migratedSchemaSpec, error) {
	expectedSchemaOnce.Do(func() {
		memDB, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			expectedSchemaErr = fmt.Errorf("store: open memory sqlite for schema spec: %w", err)
			return
		}
		defer memDB.Close()
		memDB.SetMaxOpenConns(1)

		initCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		if err := migrate(initCtx, memDB); err != nil {
			expectedSchemaErr = fmt.Errorf("store: migrate memory sqlite for schema spec: %w", err)
			return
		}

		spec := migratedSchemaSpec{
			tables: make(map[string][]string),
		}
		tRows, err := memDB.QueryContext(initCtx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'goose_db_version'`)
		if err != nil {
			expectedSchemaErr = fmt.Errorf("store: query expected tables: %w", err)
			return
		}
		var tableNames []string
		for tRows.Next() {
			var name string
			if err := tRows.Scan(&name); err != nil {
				tRows.Close()
				expectedSchemaErr = fmt.Errorf("store: scan expected table: %w", err)
				return
			}
			tableNames = append(tableNames, name)
		}
		if err := tRows.Err(); err != nil {
			tRows.Close()
			expectedSchemaErr = fmt.Errorf("store: iterate expected tables: %w", err)
			return
		}
		tRows.Close()
		sort.Strings(tableNames)

		for _, tbl := range tableNames {
			colRows, err := memDB.QueryContext(initCtx, fmt.Sprintf(`PRAGMA table_info(%q)`, tbl))
			if err != nil {
				expectedSchemaErr = fmt.Errorf("store: expected table_info %q: %w", tbl, err)
				return
			}
			var cols []string
			for colRows.Next() {
				var (
					cid     int
					name    string
					ctype   string
					notnull int
					dflt    sql.NullString
					pk      int
				)
				if err := colRows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
					colRows.Close()
					expectedSchemaErr = fmt.Errorf("store: scan expected table_info %q: %w", tbl, err)
					return
				}
				cols = append(cols, name)
			}
			if err := colRows.Err(); err != nil {
				colRows.Close()
				expectedSchemaErr = fmt.Errorf("store: iterate expected table_info %q: %w", tbl, err)
				return
			}
			colRows.Close()
			spec.tables[tbl] = cols
		}

		iRows, err := memDB.QueryContext(initCtx, `SELECT name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%'`)
		if err != nil {
			expectedSchemaErr = fmt.Errorf("store: query expected indexes: %w", err)
			return
		}
		for iRows.Next() {
			var name string
			if err := iRows.Scan(&name); err != nil {
				iRows.Close()
				expectedSchemaErr = fmt.Errorf("store: scan expected index: %w", err)
				return
			}
			spec.indexes = append(spec.indexes, name)
		}
		if err := iRows.Err(); err != nil {
			iRows.Close()
			expectedSchemaErr = fmt.Errorf("store: iterate expected indexes: %w", err)
			return
		}
		iRows.Close()
		sort.Strings(spec.indexes)

		expectedSchemaSpec = spec
	})
	return expectedSchemaSpec, expectedSchemaErr
}

// VerifyRestoredSchema 对迁移后的候选库执行结构指纹（从迁移脚本动态生成的全量表/列/索引清单）、
// PRAGMA foreign_key_check 和覆盖 00001–00052 关键结构的只读生产查询（M18/R2-13）。
func VerifyRestoredSchema(ctx context.Context, db *sql.DB) error {
	spec, err := loadExpectedSchemaFromMigrations(ctx)
	if err != nil {
		return err
	}

	// 1. 校验所有迁移定义的表与列均存在
	existingTables := make(map[string]bool)
	tRows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		return fmt.Errorf("%w: query sqlite_master tables: %v", ErrInvalidBackup, err)
	}
	for tRows.Next() {
		var name string
		if err := tRows.Scan(&name); err != nil {
			tRows.Close()
			return fmt.Errorf("%w: scan table name: %v", ErrInvalidBackup, err)
		}
		existingTables[name] = true
	}
	if err := tRows.Err(); err != nil {
		tRows.Close()
		return fmt.Errorf("%w: iterate tables: %v", ErrInvalidBackup, err)
	}
	tRows.Close()

	tableNames := make([]string, 0, len(spec.tables))
	for tbl := range spec.tables {
		tableNames = append(tableNames, tbl)
	}
	sort.Strings(tableNames)

	for _, tbl := range tableNames {
		reqCols := spec.tables[tbl]
		if !existingTables[tbl] {
			return fmt.Errorf("%w: missing required table %q", ErrInvalidBackup, tbl)
		}
		colRows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%q)`, tbl))
		if err != nil {
			return fmt.Errorf("%w: table_info %q: %v", ErrInvalidBackup, tbl, err)
		}
		existingCols := make(map[string]bool)
		for colRows.Next() {
			var (
				cid     int
				name    string
				ctype   string
				notnull int
				dflt    sql.NullString
				pk      int
			)
			if err := colRows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
				colRows.Close()
				return fmt.Errorf("%w: scan table_info %q: %v", ErrInvalidBackup, tbl, err)
			}
			existingCols[name] = true
		}
		if err := colRows.Err(); err != nil {
			colRows.Close()
			return fmt.Errorf("%w: iterate table_info %q: %v", ErrInvalidBackup, tbl, err)
		}
		colRows.Close()
		for _, col := range reqCols {
			if !existingCols[col] {
				return fmt.Errorf("%w: table %q missing required column %q", ErrInvalidBackup, tbl, col)
			}
		}
	}

	// 2. 校验所有迁移定义的显式索引均存在
	existingIndexes := make(map[string]bool)
	iRows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'index'`)
	if err != nil {
		return fmt.Errorf("%w: query sqlite_master indexes: %v", ErrInvalidBackup, err)
	}
	for iRows.Next() {
		var name string
		if err := iRows.Scan(&name); err != nil {
			iRows.Close()
			return fmt.Errorf("%w: scan index name: %v", ErrInvalidBackup, err)
		}
		existingIndexes[name] = true
	}
	if err := iRows.Err(); err != nil {
		iRows.Close()
		return fmt.Errorf("%w: iterate indexes: %v", ErrInvalidBackup, err)
	}
	iRows.Close()
	for _, idx := range spec.indexes {
		if !existingIndexes[idx] {
			return fmt.Errorf("%w: missing required index %q", ErrInvalidBackup, idx)
		}
	}

	// 3. PRAGMA foreign_key_check
	fkRows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return fmt.Errorf("%w: foreign_key_check failed: %v", ErrInvalidBackup, err)
	}
	var fkViolations []string
	for fkRows.Next() {
		var (
			table  string
			rowid  sql.NullInt64
			parent string
			fkid   int
		)
		if err := fkRows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			fkRows.Close()
			return fmt.Errorf("%w: scan foreign_key_check: %v", ErrInvalidBackup, err)
		}
		fkViolations = append(fkViolations, fmt.Sprintf("%s(rowid=%d)->%s", table, rowid.Int64, parent))
		if len(fkViolations) >= 5 {
			break
		}
	}
	if err := fkRows.Err(); err != nil {
		fkRows.Close()
		return fmt.Errorf("%w: iterate foreign_key_check: %v", ErrInvalidBackup, err)
	}
	fkRows.Close()
	if len(fkViolations) > 0 {
		return fmt.Errorf("%w: foreign_key_check violations: %s", ErrInvalidBackup, strings.Join(fkViolations, "; "))
	}

	// 4. 关键只读查询：验证核心业务表及 00049–00052 新增生产查询结构均可读（R2-13）
	readChecks := []struct {
		name  string
		query string
	}{
		{"admins", `SELECT COUNT(*) FROM (SELECT id, username, password_hash, totp_enabled, credential_version FROM admins LIMIT 1)`},
		{"users", `SELECT COUNT(*) FROM (SELECT id, name, enabled, sub_token, login_enabled, totp_enabled, credential_version FROM users LIMIT 1)`},
		{"nodes", `SELECT COUNT(*) FROM (SELECT id, name, token_hash, enabled, revision FROM nodes LIMIT 1)`},
		{"inbounds", `SELECT COUNT(*) FROM (SELECT id, node_id, tag, protocol, port, enabled FROM inbounds LIMIT 1)`},
		{"settings", `SELECT COUNT(*) FROM (SELECT key, value FROM settings LIMIT 1)`},
		{"plans", `SELECT COUNT(*) FROM (SELECT id, name, quota_bytes, period_kind FROM plans LIMIT 1)`},
		{"user_plans", `SELECT COUNT(*) FROM (SELECT id, user_id, plan_id, status FROM user_plans LIMIT 1)`},
		{"sessions", `SELECT COUNT(*) FROM sessions`},
		{"user_sessions", `SELECT COUNT(*) FROM user_sessions`},
		{"node_traffic_daily", `SELECT COUNT(*) FROM (SELECT node_id, day, rx, tx, unapportioned FROM node_traffic_daily LIMIT 1)`},
		{"user_batch_requests", `SELECT COUNT(*) FROM (SELECT request_id, fingerprint, status, response_json, created_at, updated_at, expires_at FROM user_batch_requests LIMIT 1)`},
		{"node_issued_user_scopes", `SELECT COUNT(*) FROM (SELECT node_id, inbound_tag, user_id, last_issued_at FROM node_issued_user_scopes LIMIT 1)`},
		{"node_issued_rule_scopes", `SELECT COUNT(*) FROM (SELECT node_id, rule_id, last_issued_at FROM node_issued_rule_scopes LIMIT 1)`},
	}
	for _, chk := range readChecks {
		var n int
		if err := db.QueryRowContext(ctx, chk.query).Scan(&n); err != nil {
			return fmt.Errorf("%w: verify read query %s: %v", ErrInvalidBackup, chk.name, err)
		}
	}
	return nil
}

// PrepareCandidateDB 在尚未对外开放的候选数据库文件上执行：
// 1. ValidateSQLiteFile 基础完整性校验；
// 2. 独立单连接迁移至最新 schema；
// 3. VerifyRestoredSchema（结构指纹、PRAGMA foreign_key_check、关键只读查询）（M18）；
// 4. 清空管理与门户会话并校验计数归零（H03）；
// 5. checkpoint 并关闭连接。
// 任何一步失败均返回错误，确保绝不切换有缺陷或含残留会话的候选库。
func PrepareCandidateDB(ctx context.Context, path string) error {
	if err := ValidateSQLiteFile(ctx, path); err != nil {
		return err
	}

	q := url.Values{}
	for _, p := range []string{
		"busy_timeout(5000)",
		"foreign_keys(1)",
		"trusted_schema(OFF)",
	} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return fmt.Errorf("%w: open candidate sqlite: %v", ErrInvalidBackup, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	defer func() { _ = db.Close() }()

	if _, err := db.ExecContext(ctx, `PRAGMA trusted_schema = OFF`); err != nil {
		return fmt.Errorf("%w: disable candidate trusted_schema: %v", ErrInvalidBackup, err)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return fmt.Errorf("%w: enable candidate foreign_keys: %v", ErrInvalidBackup, err)
	}

	migTimeout := restoreMigrateTimeout
	if migTimeout <= 0 {
		migTimeout = 10 * time.Minute
	}
	migCtx, migCancel := context.WithTimeout(ctx, migTimeout)
	defer migCancel()

	if err := migrate(migCtx, db); err != nil {
		return fmt.Errorf("store: migrate candidate database: %w", err)
	}
	if err := VerifyRestoredSchema(migCtx, db); err != nil {
		return err
	}
	var validAdminCount int
	if err := db.QueryRowContext(migCtx, `SELECT COUNT(*) FROM admins WHERE username <> '' AND password_hash <> ''`).Scan(&validAdminCount); err != nil {
		return fmt.Errorf("%w: verify valid admins: %v", ErrInvalidBackup, err)
	}
	if validAdminCount < 1 {
		return fmt.Errorf("%w: admins table has no valid admin accounts", ErrInvalidBackup)
	}

	// H03：在候选库上清理管理与门户会话并校验归零，任何一步失败均不切换。
	if testCandidatePreCommitHook != nil {
		if err := testCandidatePreCommitHook(migCtx, db); err != nil {
			return err
		}
	}
	if _, err := db.ExecContext(migCtx, `DELETE FROM sessions`); err != nil {
		return fmt.Errorf("store: clear candidate admin sessions: %w", err)
	}
	if _, err := db.ExecContext(migCtx, `DELETE FROM user_sessions`); err != nil {
		return fmt.Errorf("store: clear candidate portal sessions: %w", err)
	}
	var adminSessCount, portalSessCount int
	if err := db.QueryRowContext(migCtx, `SELECT COUNT(*) FROM sessions`).Scan(&adminSessCount); err != nil {
		return fmt.Errorf("store: verify candidate admin sessions cleared: %w", err)
	}
	if err := db.QueryRowContext(migCtx, `SELECT COUNT(*) FROM user_sessions`).Scan(&portalSessCount); err != nil {
		return fmt.Errorf("store: verify candidate portal sessions cleared: %w", err)
	}
	if adminSessCount != 0 || portalSessCount != 0 {
		return fmt.Errorf("store: candidate sessions not cleared (admin=%d, portal=%d)", adminSessCount, portalSessCount)
	}

	// R2-06：为候选库分配全新 db_instance_id，确保登录签发事务能区分恢复前后的两个数据库实例。
	if _, err := rotateDBInstanceID(migCtx, db); err != nil {
		return err
	}

	_, _ = db.ExecContext(migCtx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	if err := db.Close(); err != nil {
		return fmt.Errorf("store: close prepared candidate db: %w", err)
	}
	return nil
}

// ReplaceDB 暂停新连接、关闭所有现有 SQLite 连接，执行 swap 替换数据库文件，
// 在全局连接池保持暂停期间通过独立单连接完成迁移与校验，确认成功后再恢复连接池。
func (s *Store) ReplaceDB(ctx context.Context, swap func(dbPath string) error, rollback func(dbPath string) error) error {
	return s.ReplaceDBWithCommit(ctx, swap, rollback, nil, nil)
}

// ReplaceDBWithHook 在 ReplaceDB 基础上支持 beforeResume 钩子。
func (s *Store) ReplaceDBWithHook(
	ctx context.Context,
	swap func(dbPath string) error,
	rollback func(dbPath string) error,
	beforeResume func(),
) error {
	return s.ReplaceDBWithCommit(ctx, swap, rollback, nil, beforeResume)
}

// ReplaceDBWithCommit 在连接池保持暂停的同一屏障内依次执行：
// 1. swap 与独立单连接迁移/校验；
// 2. commitFn（持久写 committed journal，R2-05）：失败则立即回滚原库并返回错误，绝不开放新库；
// 3. 推进 restoreGen、更新 dbInstanceID、失效缓存并执行 beforeResume（H03）；
// 4. 开放新库连接池（committed 已落盘后若 Ping 失败不再回滚原库，直接标记不可用）。
func (s *Store) ReplaceDBWithCommit(
	ctx context.Context,
	swap func(dbPath string) error,
	rollback func(dbPath string) error,
	commitFn func() error,
	beforeResume func(),
) error {
	if s.conn == nil || s.path == "" {
		return errors.New("store: replace db not supported on this store instance")
	}

	if err := s.drainConnections(ctx, true); err != nil {
		return err
	}

	if err := swap(s.path); err != nil {
		if rbErr := s.rollbackWhilePaused(rollback); rbErr != nil {
			return fmt.Errorf("store: swap database file: %w (rollback failed: %w)", err, rbErr)
		}
		return fmt.Errorf("store: swap database file: %w", err)
	}

	// 全局连接池仍处于暂停状态，使用独立单连接且不受请求取消影响的 ctx 完成连通性与迁移校验，
	// 防止并发请求打到未迁移半成品库，也避免管理员关掉页面导致迁移中途被误取消。
	migTimeout := restoreMigrateTimeout
	if migTimeout <= 0 {
		migTimeout = 10 * time.Minute
	}
	migCtx, migCancel := context.WithTimeout(context.WithoutCancel(ctx), migTimeout)
	defer migCancel()
	newInstID, err := s.verifyAndMigrateStandalone(migCtx)
	if err != nil {
		if rbErr := s.rollbackWhilePaused(rollback); rbErr != nil {
			return fmt.Errorf("store: migrate restored database: %w (rollback failed: %w)", err, rbErr)
		}
		return fmt.Errorf("store: migrate restored database: %w", err)
	}

	// R2-05：先持久写 committed 日志再开放新库连接池；写 committed 失败时连接池仍处于暂停，安全回滚原库并报错。
	if commitFn != nil {
		if err := commitFn(); err != nil {
			if rbErr := s.rollbackWhilePaused(rollback); rbErr != nil {
				return fmt.Errorf("store: commit restore: %w (rollback failed: %w)", err, rbErr)
			}
			return fmt.Errorf("store: commit restore: %w", err)
		}
	}

	// committed 已持久落盘：先推进 restoreGen 与实例 ID，再在连接池开放前执行 beforeResume（H03）。
	s.setDBInstanceID(newInstID)
	s.restoreGen.Add(1)
	s.InvalidateTimezoneCache()
	s.InvalidateSettingsCache()
	if beforeResume != nil {
		beforeResume()
	}
	s.resumeConnections()

	pingCtx, pingCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer pingCancel()
	if err := s.DB.PingContext(pingCtx); err != nil {
		// committed 已落盘且连接池已开放，严禁回滚至旧库（会破坏提交点一致性），标记不可用待人工/重启排查。
		unavail := fmt.Errorf("%w: reopen committed db after replace: %v", ErrRestoreUnavailable, err)
		s.MarkUnavailable(unavail)
		return unavail
	}
	return nil
}

func (s *Store) verifyAndMigrateStandalone(ctx context.Context) (string, error) {
	tmpDB, err := sql.Open("sqlite", s.conn.dsn)
	if err != nil {
		return "", fmt.Errorf("open standalone db: %w", err)
	}
	tmpDB.SetMaxOpenConns(1)
	tmpDB.SetMaxIdleConns(0)
	defer func() { _ = tmpDB.Close() }()

	if err := tmpDB.PingContext(ctx); err != nil {
		return "", fmt.Errorf("ping standalone db: %w", err)
	}
	if err := migrate(ctx, tmpDB); err != nil {
		return "", err
	}
	if err := VerifyRestoredSchema(ctx, tmpDB); err != nil {
		return "", err
	}
	instID, err := ensureDBInstanceID(ctx, tmpDB)
	if err != nil {
		return "", err
	}
	if err := tmpDB.Close(); err != nil {
		return "", err
	}
	return instID, nil
}

func (s *Store) drainConnections(ctx context.Context, resumeOnFail bool) error {
	s.conn.setPaused(true)
	s.DB.SetMaxIdleConns(0)

	timeout := drainConnectionsTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for s.DB.Stats().OpenConnections > 0 {
		if time.Now().After(deadline) {
			if resumeOnFail {
				s.resumeConnections()
			}
			return errors.New("store: timed out waiting for database connections to close")
		}
		select {
		case <-ctx.Done():
			if resumeOnFail {
				s.resumeConnections()
			}
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	return nil
}

func (s *Store) resumeConnections() {
	s.restoreGen.Add(1)
	s.InvalidateTimezoneCache()
	s.conn.setPaused(false)
	s.DB.SetMaxIdleConns(defaultMaxIdleConns)
}

func (s *Store) rollbackWhilePaused(rollback func(dbPath string) error) error {
	if rollback != nil {
		if rbErr := rollback(s.path); rbErr != nil {
			unavail := fmt.Errorf("%w: rollback files: %v", ErrRestoreUnavailable, rbErr)
			s.MarkUnavailable(unavail)
			return unavail
		}
	}
	s.resumeConnections()
	bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if pingErr := s.DB.PingContext(bgCtx); pingErr != nil {
		unavail := fmt.Errorf("%w: reopen original db after rollback: %v", ErrRestoreUnavailable, pingErr)
		s.MarkUnavailable(unavail)
		return unavail
	}
	return nil
}

func (s *Store) rollbackAfterResume(rollback func(dbPath string) error) error {
	bgCtx, cancel := context.WithTimeout(context.Background(), drainConnectionsTimeout)
	defer cancel()
	if err := s.drainConnections(bgCtx, false); err != nil {
		// 排空超时：严禁在存在活跃连接时操作底层 DB/WAL/SHM，标记不可用并明确报错。
		unavail := fmt.Errorf("%w: drain connections before rollback failed: %v", ErrRestoreUnavailable, err)
		s.MarkUnavailable(unavail)
		return unavail
	}
	return s.rollbackWhilePaused(rollback)
}
