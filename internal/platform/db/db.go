// Package db 提供 SQLite 连接、迁移和共享设置，不依赖业务模块。
package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"zproxy/migrations"
)

const (
	defaultMaxOpenConns      = 4
	defaultMaxIdleConns      = 2
	defaultConnMaxIdleTime   = 2 * time.Minute
	defaultCleanupBatchSize  = 1000
	defaultCleanupBatchYield = 25 * time.Millisecond
	settingsCacheTTL         = 2 * time.Second
	SettingDBInstanceID      = "db_instance_id"
)

type cachedSetting struct {
	val       string
	expiresAt time.Time
}

type Database struct {
	DB   *sql.DB
	path string
	conn *sqliteConnector

	tzMu     sync.RWMutex
	tzGen    uint64
	tzLoaded bool
	tzLoc    *time.Location
	// OnTimezoneInvalidated 仅在首次使用前设置，供上层同步清理依赖时区的缓存。
	OnTimezoneInvalidated func()
	tzLoadHook            func() // 仅测试用：在读取数据库后、回填缓存前触发屏障

	settingsMu    sync.RWMutex
	settingsGen   uint64
	settingsCache map[string]cachedSetting

	restoreGen   atomic.Uint64
	dbInstanceID atomic.Value // string，标识当前数据库实例，用于区分两个不同库（R2-06）
}

// RestoreGeneration 返回数据库文件替换/恢复的递增代次，供上层内存缓存（如会话缓存）自动感知失效。
func (s *Database) RestoreGeneration() uint64 {
	if s == nil {
		return 0
	}
	return s.restoreGen.Load()
}

// ErrDBInstanceMismatch 表示写事务执行时数据库实例 ID 与发起操作时不一致（N07）。
var ErrDBInstanceMismatch = errors.New("store: database instance id mismatch")

func VerifyDBInstanceTx(ctx context.Context, tx *sql.Tx, expectedDBInstanceID string) error {
	if expectedDBInstanceID == "" {
		return nil
	}
	var curInstID string
	err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, SettingDBInstanceID).Scan(&curInstID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDBInstanceMismatch
	}
	if err != nil {
		return fmt.Errorf("store: check db_instance_id: %w", err)
	}
	if curInstID != expectedDBInstanceID {
		return ErrDBInstanceMismatch
	}
	return nil
}

// CurrentDBInstanceID 返回当前已打开数据库的实例 ID（R2-06）。
func (s *Database) CurrentDBInstanceID() string {
	if s == nil {
		return ""
	}
	v, _ := s.dbInstanceID.Load().(string)
	return v
}

func (s *Database) SetDBInstanceID(id string) {
	if s == nil {
		return
	}
	s.dbInstanceID.Store(id)
}

func newDBInstanceID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("store: generate db_instance_id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// EnsureDBInstanceID 确保 db 的 settings 表中存在非空 db_instance_id 并返回其值。
func EnsureDBInstanceID(ctx context.Context, db *sql.DB) (string, error) {
	var id string
	err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, SettingDBInstanceID).Scan(&id)
	if err == nil && id != "" {
		return id, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("store: read db_instance_id: %w", err)
	}
	gen, err := newDBInstanceID()
	if err != nil {
		return "", err
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = CASE WHEN value = '' THEN excluded.value ELSE value END`,
		SettingDBInstanceID, gen,
	); err != nil {
		return "", fmt.Errorf("store: persist db_instance_id: %w", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, SettingDBInstanceID).Scan(&id); err != nil {
		return "", fmt.Errorf("store: reload db_instance_id: %w", err)
	}
	return id, nil
}

// RotateDBInstanceID 为恢复后的候选库分配全新 db_instance_id，即使恢复的是同一库的旧备份也能区分两次实例（R2-06）。
func RotateDBInstanceID(ctx context.Context, db *sql.DB) (string, error) {
	gen, err := newDBInstanceID()
	if err != nil {
		return "", err
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		SettingDBInstanceID, gen,
	); err != nil {
		return "", fmt.Errorf("store: rotate db_instance_id: %w", err)
	}
	return gen, nil
}

type sqliteConnector struct {
	dsn    string
	driver driver.Driver

	mu             sync.RWMutex
	paused         bool
	unavailableErr error
}

func (c *sqliteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.unavailableErr != nil {
		return nil, c.unavailableErr
	}
	if c.paused {
		return nil, errors.New("store: database is temporarily unavailable during restore")
	}
	return c.driver.Open(c.dsn)
}

func (c *sqliteConnector) Driver() driver.Driver {
	return c.driver
}

func (c *sqliteConnector) setPaused(p bool) {
	c.mu.Lock()
	c.paused = p
	c.mu.Unlock()
}

func (c *sqliteConnector) markUnavailable(err error) {
	c.mu.Lock()
	c.paused = true
	c.unavailableErr = err
	c.mu.Unlock()
}

func (c *sqliteConnector) unavailableError() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.unavailableErr
}

// UnavailableError 返回数据库是否因恢复/回滚失败进入不可用状态。
func (s *Database) UnavailableError() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.unavailableError()
}

// MarkUnavailable 将数据库标记为不可用状态（阻止后续连接继续使用损坏库）。
func (s *Database) MarkUnavailable(err error) {
	if s == nil || s.conn == nil {
		return
	}
	if err == nil {
		err = ErrRestoreUnavailable
	}
	s.conn.markUnavailable(err)
	if s.DB != nil {
		s.DB.SetMaxIdleConns(0)
	}
}

// Open 打开数据库并执行迁移。
func Open(ctx context.Context, path string) (*Database, error) {
	fromTemplate, err := maybeInitFromTestTemplate(path)
	if err != nil {
		return nil, fmt.Errorf("store: init test template: %w", err)
	}
	return openRaw(ctx, path, !fromTemplate)
}

func openRaw(ctx context.Context, path string, runMigrate bool) (*Database, error) {
	q := url.Values{}
	for _, p := range []string{
		"journal_mode(WAL)",
		"busy_timeout(15000)",
		"foreign_keys(1)",
		"synchronous(FULL)",
		"temp_store(MEMORY)",
		"cache_size(-4000)",
	} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	dsn := "file:" + path + "?" + q.Encode()
	baseDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	drv := baseDB.Driver()
	_ = baseDB.Close()

	conn := &sqliteConnector{dsn: dsn, driver: drv}
	db := sql.OpenDB(conn)
	db.SetMaxOpenConns(defaultMaxOpenConns)
	db.SetMaxIdleConns(defaultMaxIdleConns)
	db.SetConnMaxIdleTime(defaultConnMaxIdleTime)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	if runMigrate {
		if err := Migrate(ctx, db); err != nil {
			db.Close()
			return nil, err
		}
	}
	instID, err := EnsureDBInstanceID(ctx, db)
	if err != nil {
		db.Close()
		return nil, err
	}
	st := &Database{DB: db, path: path, conn: conn}
	st.SetDBInstanceID(instID)
	return st, nil
}

func Migrate(ctx context.Context, db *sql.DB) error {
	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		return err
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, db, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		return fmt.Errorf("store: goose: %w", err)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return nil
}

func (s *Database) Close() error { return s.DB.Close() }

// ShrinkMemory 在空闲或定时维护时执行被动 WAL checkpoint、更新统计信息并释放 SQLite 空闲页缓存。
func (s *Database) ShrinkMemory(ctx context.Context) {
	if s == nil || s.DB == nil {
		return
	}
	_, _ = s.DB.ExecContext(ctx, `PRAGMA optimize`)
	_, _ = s.DB.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`)
	_, _ = s.DB.ExecContext(ctx, `PRAGMA shrink_memory`)
}

// DBPath 返回当前 SQLite 数据库文件路径。
func (s *Database) DBPath() string {
	return s.path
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

// OpenStandalone 使用相同 DSN 创建独立连接池，供暂停主池后验证候选库。
func (s *Database) OpenStandalone() (*sql.DB, error) {
	return sql.Open("sqlite", s.conn.dsn)
}

func (s *Database) CanReplace() bool { return s != nil && s.conn != nil && s.path != "" }

func (s *Database) PausePool() {
	s.conn.setPaused(true)
	s.DB.SetMaxIdleConns(0)
}

func (s *Database) ResumePool() {
	s.conn.setPaused(false)
	s.DB.SetMaxIdleConns(defaultMaxIdleConns)
}

func (s *Database) AdvanceRestoreGeneration() { s.restoreGen.Add(1) }

// Now 返回当前 Unix 秒。
func Now() int64 { return time.Now().Unix() }
