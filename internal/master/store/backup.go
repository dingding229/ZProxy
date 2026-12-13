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
	// ErrInvalidBackup 表示待恢复的数据库文件经成功读取后证实内容或结构非法。
	ErrInvalidBackup = errors.New("store: invalid backup database")
	// ErrBackupVersionTooHigh 表示待恢复数据库的迁移版本高于当前程序支持的版本。
	ErrBackupVersionTooHigh = fmt.Errorf("%w: schema version is newer than current application", ErrInvalidBackup)
	// ErrBackupVerifyIncomplete 表示备份校验因运行时 I/O、资源、锁、取消或查询异常未能完成证明（R5-11）。
	// 与 ErrInvalidBackup 严格区分，上层必须归类为 unknown 并阻断破坏性清理。
	ErrBackupVerifyIncomplete = errors.New("store: backup verification incomplete")
	// ErrRestoreUnavailable 表示恢复回滚或重开数据库失败，服务已进入明确的不可用状态。
	ErrRestoreUnavailable = errors.New("store: database unavailable after failed restore rollback")
)

// BackupVerifyErrorKind 区分「证实非法」与「无法完成证明」（R5-11）。
type BackupVerifyErrorKind int

const (
	BackupVerifyInvalid BackupVerifyErrorKind = iota + 1
	BackupVerifyIncomplete
)

// BackupVerifyError 结构化封装备份校验错误并完整保留原始错误链。
type BackupVerifyError struct {
	Kind BackupVerifyErrorKind
	Op   string
	Err  error
}

func (e *BackupVerifyError) Error() string {
	prefix := ErrBackupVerifyIncomplete.Error()
	if e.Kind == BackupVerifyInvalid {
		prefix = ErrInvalidBackup.Error()
	}
	if e.Op == "" {
		if e.Err == nil {
			return prefix
		}
		return fmt.Sprintf("%s: %v", prefix, e.Err)
	}
	if e.Err == nil {
		return fmt.Sprintf("%s: %s", prefix, e.Op)
	}
	return fmt.Sprintf("%s: %s: %v", prefix, e.Op, e.Err)
}

func (e *BackupVerifyError) Unwrap() error {
	return e.Err
}

func (e *BackupVerifyError) Is(target error) bool {
	switch e.Kind {
	case BackupVerifyInvalid:
		return target == ErrInvalidBackup
	case BackupVerifyIncomplete:
		return target == ErrBackupVerifyIncomplete
	default:
		return false
	}
}

type sqliteErrorCoder interface {
	Code() int
}

// classifyBackupSQLiteErr 将底层 SQLite / 查询 / 游标错误结构化分类为：
// - BackupVerifyInvalid：明确证实文件非 SQLite、损坏或缺少必要表/列/约束；
// - BackupVerifyIncomplete：I/O、锁、内存/磁盘、ctx 取消/超时或任意未知运行时错误（不得记为永久损坏）。
func classifyBackupSQLiteErr(op string, err error) error {
	if err == nil {
		return nil
	}
	var bve *BackupVerifyError
	if errors.As(err, &bve) || errors.Is(err, ErrBackupVersionTooHigh) {
		return err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &BackupVerifyError{Kind: BackupVerifyIncomplete, Op: op, Err: err}
	}
	const (
		sqliteCodeError   = 1
		sqliteCodeCorrupt = 11
		sqliteCodeNotADB  = 26
	)
	var coder sqliteErrorCoder
	if errors.As(err, &coder) {
		primary := coder.Code() & 0xff
		if primary == sqliteCodeCorrupt || primary == sqliteCodeNotADB {
			return &BackupVerifyError{Kind: BackupVerifyInvalid, Op: op, Err: err}
		}
		if primary == sqliteCodeError {
			msg := strings.ToLower(err.Error())
			if strings.Contains(msg, "no such table") ||
				strings.Contains(msg, "no such column") ||
				strings.Contains(msg, "on conflict clause does not match") ||
				strings.Contains(msg, "malformed") ||
				strings.Contains(msg, "file is not a database") {
				return &BackupVerifyError{Kind: BackupVerifyInvalid, Op: op, Err: err}
			}
		}
		return &BackupVerifyError{Kind: BackupVerifyIncomplete, Op: op, Err: err}
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "database disk image is malformed") ||
		strings.Contains(msg, "file is not a database") ||
		strings.Contains(msg, "no such table") ||
		strings.Contains(msg, "no such column") ||
		strings.Contains(msg, "on conflict clause does not match") {
		return &BackupVerifyError{Kind: BackupVerifyInvalid, Op: op, Err: err}
	}
	return &BackupVerifyError{Kind: BackupVerifyIncomplete, Op: op, Err: err}
}

var (
	backupSQLiteOpenerMu sync.RWMutex
	backupSQLiteOpener   = func(dsn string) (*sql.DB, error) {
		return sql.Open("sqlite", dsn)
	}
)

func openBackupSQLiteDB(dsn string) (*sql.DB, error) {
	backupSQLiteOpenerMu.RLock()
	fn := backupSQLiteOpener
	backupSQLiteOpenerMu.RUnlock()
	return fn(dsn)
}

// SetBackupSQLiteOpenerForTest 仅用于测试在真实 SQL 查询/游标层注入故障（R5-11）。
func SetBackupSQLiteOpenerForTest(fn func(dsn string) (*sql.DB, error)) func() {
	backupSQLiteOpenerMu.Lock()
	prev := backupSQLiteOpener
	if fn != nil {
		backupSQLiteOpener = fn
	}
	backupSQLiteOpenerMu.Unlock()
	return func() {
		backupSQLiteOpenerMu.Lock()
		backupSQLiteOpener = prev
		backupSQLiteOpenerMu.Unlock()
	}
}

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
		return &BackupVerifyError{Kind: BackupVerifyIncomplete, Op: "open file", Err: err}
	}
	header := make([]byte, len(sqliteMagic))
	_, readErr := io.ReadFull(f, header)
	_ = f.Close()
	if readErr != nil {
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			return &BackupVerifyError{Kind: BackupVerifyInvalid, Op: "not a valid SQLite file", Err: readErr}
		}
		return &BackupVerifyError{Kind: BackupVerifyIncomplete, Op: "read sqlite header", Err: readErr}
	}
	if !bytes.Equal(header, sqliteMagic) {
		return fmt.Errorf("%w: not a valid SQLite file", ErrInvalidBackup)
	}

	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "trusted_schema(OFF)")
	db, err := openBackupSQLiteDB("file:" + path + "?" + q.Encode())
	if err != nil {
		return classifyBackupSQLiteErr("open sqlite", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if _, err := db.ExecContext(ctx, `PRAGMA trusted_schema = OFF`); err != nil {
		return classifyBackupSQLiteErr("disable trusted_schema", err)
	}

	// 0. 检查是否存在非迁移白名单中的 trigger / view
	smRows, err := db.QueryContext(ctx, `SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view')`)
	if err != nil {
		return classifyBackupSQLiteErr("inspect sqlite_master", err)
	}
	for smRows.Next() {
		var objType, objName string
		if err := smRows.Scan(&objType, &objName); err != nil {
			smRows.Close()
			return classifyBackupSQLiteErr("scan sqlite_master", err)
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
		return classifyBackupSQLiteErr("iterate sqlite_master", err)
	}
	smRows.Close()

	// 1. PRAGMA integrity_check
	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return classifyBackupSQLiteErr("integrity check query", err)
	}
	var results []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			rows.Close()
			return classifyBackupSQLiteErr("integrity check scan", err)
		}
		results = append(results, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return classifyBackupSQLiteErr("integrity check rows", err)
	}
	rows.Close()
	if len(results) != 1 || results[0] != "ok" {
		return fmt.Errorf("%w: integrity check failed: %s", ErrInvalidBackup, strings.Join(results, "; "))
	}

	// 2. goose_db_version 检查
	var version sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT MAX(version_id) FROM goose_db_version WHERE is_applied = 1`).Scan(&version); err != nil {
		return classifyBackupSQLiteErr("query goose_db_version", err)
	}
	if !version.Valid || version.Int64 <= 0 {
		return fmt.Errorf("%w: no applied migrations in goose_db_version", ErrInvalidBackup)
	}
	maxVer, err := MaxMigrationVersion()
	if err != nil {
		return &BackupVerifyError{Kind: BackupVerifyIncomplete, Op: "load max migration version", Err: err}
	}
	if version.Int64 > maxVer {
		return fmt.Errorf("%w (backup=%d, supported=%d)", ErrBackupVersionTooHigh, version.Int64, maxVer)
	}
	if version.Int64 < maxVer {
		return fmt.Errorf("%w: schema version is older than current application (backup=%d, required=%d)", ErrInvalidBackup, version.Int64, maxVer)
	}

	// 3. admins 表至少包含一个管理员
	var adminCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admins`).Scan(&adminCount); err != nil {
		return classifyBackupSQLiteErr("query admins count", err)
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

type tableSchemaSpec struct {
	columns       []string
	pkCols        []string
	uniqueColSets []string // 每个唯一约束/唯一索引的有序规范化列签名（col1,col2）
	foreignKeys   []string // 每个外键约束的规范化签名（fromCols->parentTable(toCols)）
}

type indexSchemaSpec struct {
	table   string
	unique  bool
	partial bool
	columns []string
}

type idxMeta struct {
	unique  bool
	partial bool
}

type migratedSchemaSpec struct {
	tables  map[string]tableSchemaSpec
	indexes map[string]indexSchemaSpec
}

var (
	expectedSchemaMu     sync.Mutex
	expectedSchemaLoaded bool
	expectedSchemaSpec   migratedSchemaSpec
	// 测试钩子：用于在 loadExpectedSchemaFromMigrations 中注入一次性失败，验证失败结果不被缓存（N19）。
	testExpectedSchemaHook func() error
)

func inspectIndexColumns(ctx context.Context, db *sql.DB, idxName string) ([]string, error) {
	rows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA index_info(%q)`, idxName))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type idxCol struct {
		seqno int
		name  string
	}
	var list []idxCol
	for rows.Next() {
		var (
			seqno int
			cid   int
			name  sql.NullString
		)
		if err := rows.Scan(&seqno, &cid, &name); err != nil {
			return nil, err
		}
		colName := name.String
		if !name.Valid {
			colName = fmt.Sprintf("<expr:%d>", cid)
		}
		list = append(list, idxCol{seqno: seqno, name: colName})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].seqno < list[j].seqno })
	cols := make([]string, len(list))
	for i, c := range list {
		cols[i] = c.name
	}
	return cols, nil
}

func inspectTableSchema(ctx context.Context, db *sql.DB, tbl string) (tableSchemaSpec, map[string]idxMeta, error) {
	colRows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%q)`, tbl))
	if err != nil {
		return tableSchemaSpec{}, nil, fmt.Errorf("table_info %q: %w", tbl, err)
	}
	type pkEntry struct {
		ord  int
		name string
	}
	var (
		cols   []string
		pkList []pkEntry
	)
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
			return tableSchemaSpec{}, nil, fmt.Errorf("scan table_info %q: %w", tbl, err)
		}
		cols = append(cols, name)
		if pk > 0 {
			pkList = append(pkList, pkEntry{ord: pk, name: name})
		}
	}
	if err := colRows.Err(); err != nil {
		colRows.Close()
		return tableSchemaSpec{}, nil, fmt.Errorf("iterate table_info %q: %w", tbl, err)
	}
	colRows.Close()

	sort.Slice(pkList, func(i, j int) bool { return pkList[i].ord < pkList[j].ord })
	pkCols := make([]string, len(pkList))
	for i, p := range pkList {
		pkCols[i] = p.name
	}

	// 收集唯一约束与唯一索引（覆盖表级 UNIQUE/PK 与显式非条件 CREATE UNIQUE INDEX，R4-M09）
	idxMetaMap := make(map[string]idxMeta)
	uniqueSet := make(map[string]struct{})
	ilRows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA index_list(%q)`, tbl))
	if err != nil {
		return tableSchemaSpec{}, nil, fmt.Errorf("index_list %q: %w", tbl, err)
	}
	type rawIdx struct {
		name    string
		unique  bool
		partial bool
	}
	var rawIdxs []rawIdx
	for ilRows.Next() {
		var (
			seq     int
			name    string
			unique  int
			origin  string
			partial int
		)
		if err := ilRows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			ilRows.Close()
			return tableSchemaSpec{}, nil, fmt.Errorf("scan index_list %q: %w", tbl, err)
		}
		ri := rawIdx{name: name, unique: unique != 0, partial: partial != 0}
		rawIdxs = append(rawIdxs, ri)
		idxMetaMap[name] = idxMeta{unique: ri.unique, partial: ri.partial}
	}
	if err := ilRows.Err(); err != nil {
		ilRows.Close()
		return tableSchemaSpec{}, nil, fmt.Errorf("iterate index_list %q: %w", tbl, err)
	}
	ilRows.Close()

	for _, ri := range rawIdxs {
		// 条件唯一索引（partial=1）不能满足全表 ON CONFLICT 唯一约束，不计入全表 uniqueSet（R4-M09）
		if !ri.unique || ri.partial {
			continue
		}
		idxCols, err := inspectIndexColumns(ctx, db, ri.name)
		if err != nil {
			return tableSchemaSpec{}, nil, fmt.Errorf("index_info %q on %q: %w", ri.name, tbl, err)
		}
		if len(idxCols) > 0 {
			uniqueSet[strings.Join(idxCols, ",")] = struct{}{}
		}
	}
	uniqueColSets := make([]string, 0, len(uniqueSet))
	for sig := range uniqueSet {
		uniqueColSets = append(uniqueColSets, sig)
	}
	sort.Strings(uniqueColSets)

	// 收集外键定义（按 id 分组、按 seq 排序）
	fkRows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA foreign_key_list(%q)`, tbl))
	if err != nil {
		return tableSchemaSpec{}, nil, fmt.Errorf("foreign_key_list %q: %w", tbl, err)
	}
	type fkPart struct {
		seq    int
		parent string
		from   string
		to     string
	}
	fkGroups := make(map[int][]fkPart)
	for fkRows.Next() {
		var (
			id       int
			seq      int
			parent   string
			fromCol  string
			toCol    sql.NullString
			onUpdate string
			onDelete string
			match    string
		)
		if err := fkRows.Scan(&id, &seq, &parent, &fromCol, &toCol, &onUpdate, &onDelete, &match); err != nil {
			fkRows.Close()
			return tableSchemaSpec{}, nil, fmt.Errorf("scan foreign_key_list %q: %w", tbl, err)
		}
		fkGroups[id] = append(fkGroups[id], fkPart{seq: seq, parent: parent, from: fromCol, to: toCol.String})
	}
	if err := fkRows.Err(); err != nil {
		fkRows.Close()
		return tableSchemaSpec{}, nil, fmt.Errorf("iterate foreign_key_list %q: %w", tbl, err)
	}
	fkRows.Close()

	fkSet := make(map[string]struct{}, len(fkGroups))
	for _, parts := range fkGroups {
		sort.Slice(parts, func(i, j int) bool { return parts[i].seq < parts[j].seq })
		fromCols := make([]string, len(parts))
		toCols := make([]string, len(parts))
		for i, p := range parts {
			fromCols[i] = p.from
			toCols[i] = p.to
		}
		sig := fmt.Sprintf("(%s)->%s(%s)", strings.Join(fromCols, ","), parts[0].parent, strings.Join(toCols, ","))
		fkSet[sig] = struct{}{}
	}
	foreignKeys := make([]string, 0, len(fkSet))
	for sig := range fkSet {
		foreignKeys = append(foreignKeys, sig)
	}
	sort.Strings(foreignKeys)

	return tableSchemaSpec{
		columns:       cols,
		pkCols:        pkCols,
		uniqueColSets: uniqueColSets,
		foreignKeys:   foreignKeys,
	}, idxMetaMap, nil
}

func inspectDatabaseSchema(ctx context.Context, db *sql.DB) (migratedSchemaSpec, error) {
	spec := migratedSchemaSpec{
		tables:  make(map[string]tableSchemaSpec),
		indexes: make(map[string]indexSchemaSpec),
	}
	tRows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name <> 'goose_db_version'`)
	if err != nil {
		return migratedSchemaSpec{}, fmt.Errorf("query sqlite_master tables: %w", err)
	}
	var tableNames []string
	for tRows.Next() {
		var name string
		if err := tRows.Scan(&name); err != nil {
			tRows.Close()
			return migratedSchemaSpec{}, fmt.Errorf("scan table name: %w", err)
		}
		tableNames = append(tableNames, name)
	}
	if err := tRows.Err(); err != nil {
		tRows.Close()
		return migratedSchemaSpec{}, fmt.Errorf("iterate tables: %w", err)
	}
	tRows.Close()
	sort.Strings(tableNames)

	allIdxMeta := make(map[string]idxMeta)
	for _, tbl := range tableNames {
		tSpec, idxMetas, err := inspectTableSchema(ctx, db, tbl)
		if err != nil {
			return migratedSchemaSpec{}, err
		}
		spec.tables[tbl] = tSpec
		for k, v := range idxMetas {
			allIdxMeta[k] = v
		}
	}

	iRows, err := db.QueryContext(ctx, `SELECT name, tbl_name FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return migratedSchemaSpec{}, fmt.Errorf("query sqlite_master indexes: %w", err)
	}
	type rawExplicitIdx struct {
		name  string
		table string
	}
	var explicitIdxs []rawExplicitIdx
	for iRows.Next() {
		var name, tblName string
		if err := iRows.Scan(&name, &tblName); err != nil {
			iRows.Close()
			return migratedSchemaSpec{}, fmt.Errorf("scan index name: %w", err)
		}
		explicitIdxs = append(explicitIdxs, rawExplicitIdx{name: name, table: tblName})
	}
	if err := iRows.Err(); err != nil {
		iRows.Close()
		return migratedSchemaSpec{}, fmt.Errorf("iterate indexes: %w", err)
	}
	iRows.Close()

	for _, ei := range explicitIdxs {
		cols, err := inspectIndexColumns(ctx, db, ei.name)
		if err != nil {
			return migratedSchemaSpec{}, fmt.Errorf("index_info %q: %w", ei.name, err)
		}
		meta := allIdxMeta[ei.name]
		spec.indexes[ei.name] = indexSchemaSpec{
			table:   ei.table,
			unique:  meta.unique,
			partial: meta.partial,
			columns: cols,
		}
	}
	return spec, nil
}

// loadExpectedSchemaFromMigrations 在内存 SQLite 上执行全部内嵌迁移脚本，
// 动态生成最新 schema 的完整表、列、主键顺序、唯一约束、外键及显式索引列清单（R2-13/N19）。
// 仅在生成成功时缓存结果，避免瞬时错误被永久缓存。
func loadExpectedSchemaFromMigrations(ctx context.Context) (migratedSchemaSpec, error) {
	expectedSchemaMu.Lock()
	defer expectedSchemaMu.Unlock()

	if expectedSchemaLoaded {
		return expectedSchemaSpec, nil
	}
	if testExpectedSchemaHook != nil {
		if err := testExpectedSchemaHook(); err != nil {
			return migratedSchemaSpec{}, err
		}
	}

	memDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return migratedSchemaSpec{}, fmt.Errorf("store: open memory sqlite for schema spec: %w", err)
	}
	defer memDB.Close()
	memDB.SetMaxOpenConns(1)

	initCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if err := migrate(initCtx, memDB); err != nil {
		return migratedSchemaSpec{}, fmt.Errorf("store: migrate memory sqlite for schema spec: %w", err)
	}
	spec, err := inspectDatabaseSchema(initCtx, memDB)
	if err != nil {
		return migratedSchemaSpec{}, fmt.Errorf("store: inspect expected schema: %w", err)
	}
	expectedSchemaSpec = spec
	expectedSchemaLoaded = true
	return expectedSchemaSpec, nil
}

// VerifyRestoredSchema 对迁移后的候选库执行结构等价校验（从内嵌迁移动态生成的表、列、主键顺序、
// 唯一约束、外键约束及显式索引列清单）、PRAGMA foreign_key_check 和关键只读查询（M18/R2-13/N19）。
func VerifyRestoredSchema(ctx context.Context, db *sql.DB) error {
	expected, err := loadExpectedSchemaFromMigrations(ctx)
	if err != nil {
		return err
	}
	actual, err := inspectDatabaseSchema(ctx, db)
	if err != nil {
		return classifyBackupSQLiteErr("inspect candidate schema", err)
	}

	// 1. 校验所有迁移定义的表、列、主键顺序、唯一约束与外键约束
	tableNames := make([]string, 0, len(expected.tables))
	for tbl := range expected.tables {
		tableNames = append(tableNames, tbl)
	}
	sort.Strings(tableNames)

	for _, tbl := range tableNames {
		expTbl := expected.tables[tbl]
		actTbl, ok := actual.tables[tbl]
		if !ok {
			return fmt.Errorf("%w: missing required table %q", ErrInvalidBackup, tbl)
		}
		actCols := make(map[string]bool, len(actTbl.columns))
		for _, c := range actTbl.columns {
			actCols[c] = true
		}
		for _, col := range expTbl.columns {
			if !actCols[col] {
				return fmt.Errorf("%w: table %q missing required column %q", ErrInvalidBackup, tbl, col)
			}
		}
		// 比较主键列及顺序（N19：例如 00053/00054 计费桶复合主键）
		if strings.Join(expTbl.pkCols, ",") != strings.Join(actTbl.pkCols, ",") {
			return fmt.Errorf("%w: table %q primary key mismatch (got [%s], want [%s])",
				ErrInvalidBackup, tbl, strings.Join(actTbl.pkCols, ","), strings.Join(expTbl.pkCols, ","))
		}
		// 比较唯一约束/唯一索引列集合（N19）
		actUniq := make(map[string]bool, len(actTbl.uniqueColSets))
		for _, u := range actTbl.uniqueColSets {
			actUniq[u] = true
		}
		for _, u := range expTbl.uniqueColSets {
			if !actUniq[u] {
				return fmt.Errorf("%w: table %q missing required unique constraint on (%s)", ErrInvalidBackup, tbl, u)
			}
		}
		// 比较必要外键约束（N19）
		actFKs := make(map[string]bool, len(actTbl.foreignKeys))
		for _, fk := range actTbl.foreignKeys {
			actFKs[fk] = true
		}
		for _, fk := range expTbl.foreignKeys {
			if !actFKs[fk] {
				return fmt.Errorf("%w: table %q missing required foreign key %s", ErrInvalidBackup, tbl, fk)
			}
		}
	}

	// 2. 校验所有迁移定义的显式索引及其所属表、唯一性与列顺序（N19）
	idxNames := make([]string, 0, len(expected.indexes))
	for idx := range expected.indexes {
		idxNames = append(idxNames, idx)
	}
	sort.Strings(idxNames)
	for _, idx := range idxNames {
		expIdx := expected.indexes[idx]
		actIdx, ok := actual.indexes[idx]
		if !ok {
			return fmt.Errorf("%w: missing required index %q", ErrInvalidBackup, idx)
		}
		if actIdx.table != expIdx.table {
			return fmt.Errorf("%w: index %q table mismatch (got %q, want %q)", ErrInvalidBackup, idx, actIdx.table, expIdx.table)
		}
		if expIdx.unique && !actIdx.unique {
			return fmt.Errorf("%w: index %q must be unique", ErrInvalidBackup, idx)
		}
		if actIdx.partial != expIdx.partial {
			return fmt.Errorf("%w: index %q partial flag mismatch (got %v, want %v)", ErrInvalidBackup, idx, actIdx.partial, expIdx.partial)
		}
		if strings.Join(actIdx.columns, ",") != strings.Join(expIdx.columns, ",") {
			return fmt.Errorf("%w: index %q columns mismatch (got [%s], want [%s])",
				ErrInvalidBackup, idx, strings.Join(actIdx.columns, ","), strings.Join(expIdx.columns, ","))
		}
	}

	// 3. PRAGMA foreign_key_check
	fkRows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return classifyBackupSQLiteErr("foreign_key_check query", err)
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
			return classifyBackupSQLiteErr("scan foreign_key_check", err)
		}
		fkViolations = append(fkViolations, fmt.Sprintf("%s(rowid=%d)->%s", table, rowid.Int64, parent))
		if len(fkViolations) >= 5 {
			break
		}
	}
	if err := fkRows.Err(); err != nil {
		fkRows.Close()
		return classifyBackupSQLiteErr("iterate foreign_key_check", err)
	}
	fkRows.Close()
	if len(fkViolations) > 0 {
		return fmt.Errorf("%w: foreign_key_check violations: %s", ErrInvalidBackup, strings.Join(fkViolations, "; "))
	}

	// 4. 关键只读查询：验证核心业务表及 00049–00053 新增生产查询结构均可读（R2-13/N19）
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
		{"user_plan_usage_buckets", `SELECT COUNT(*) FROM (SELECT * FROM user_plan_usage_buckets LIMIT 1)`},
	}
	for _, chk := range readChecks {
		var n int
		if err := db.QueryRowContext(ctx, chk.query).Scan(&n); err != nil {
			return classifyBackupSQLiteErr("verify read query "+chk.name, err)
		}
	}

	// 5. 预编译关键生产 UPSERT 语句（仅 Prepare 不执行），确保 ON CONFLICT 目标与实际 PK/UNIQUE 约束严格匹配（R4-M09）
	upsertChecks := []struct {
		name string
		sql  string
	}{
		{"user_plan_usage_buckets", `INSERT INTO user_plan_usage_buckets (user_plan_id, period_start, node_id, hour, terms_version, up_bytes, down_bytes, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_plan_id, period_start, node_id, hour, terms_version) DO UPDATE SET up_bytes = excluded.up_bytes`},
		{"user_plan_usage", `INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, reset_before_hour, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_plan_id, period_start) DO UPDATE SET used_bytes = used_bytes + excluded.used_bytes`},
		{"traffic_hourly", `INSERT INTO traffic_hourly (user_id, inbound_id, hour, up, down) VALUES (?, ?, ?, ?, ?) ON CONFLICT(user_id, inbound_id, hour) DO UPDATE SET up = up + excluded.up`},
		{"node_traffic_daily", `INSERT INTO node_traffic_daily (node_id, day, rx, tx, unapportioned) VALUES (?, ?, ?, ?, ?) ON CONFLICT(node_id, day) DO UPDATE SET rx = rx + excluded.rx`},
	}
	for _, chk := range upsertChecks {
		stmt, err := db.PrepareContext(ctx, chk.sql)
		if err != nil {
			return classifyBackupSQLiteErr("prepare critical upsert "+chk.name, err)
		}
		_ = stmt.Close()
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
	db, err := openBackupSQLiteDB("file:" + path + "?" + q.Encode())
	if err != nil {
		return classifyBackupSQLiteErr("open candidate sqlite", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer func() { _ = db.Close() }()

	if _, err := db.ExecContext(ctx, `PRAGMA trusted_schema = OFF`); err != nil {
		return classifyBackupSQLiteErr("disable candidate trusted_schema", err)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return classifyBackupSQLiteErr("enable candidate foreign_keys", err)
	}

	migTimeout := restoreMigrateTimeout
	if migTimeout <= 0 {
		migTimeout = 10 * time.Minute
	}
	migCtx, migCancel := context.WithTimeout(ctx, migTimeout)
	defer migCancel()

	if err := migrate(migCtx, db); err != nil {
		return classifyBackupSQLiteErr("migrate candidate database", err)
	}
	if err := VerifyRestoredSchema(migCtx, db); err != nil {
		return err
	}
	var validAdminCount int
	if err := db.QueryRowContext(migCtx, `SELECT COUNT(*) FROM admins WHERE username <> '' AND password_hash <> ''`).Scan(&validAdminCount); err != nil {
		return classifyBackupSQLiteErr("verify valid admins", err)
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
	tmpDB.SetMaxIdleConns(1)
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
