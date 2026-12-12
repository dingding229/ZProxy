// Package store 封装 SQLite 访问。所有 SQL 集中在本包，按领域分文件
// （admins.go / users.go / nodes.go / inbounds.go / traffic.go / audit.go / settings.go）。
package store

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
	SettingAuthEpoch         = "auth_epoch"
	SettingDBInstanceID      = "db_instance_id"
)

type cachedSetting struct {
	val       string
	expiresAt time.Time
}

type Store struct {
	DB   *sql.DB
	path string
	conn *sqliteConnector

	tzMu       sync.RWMutex
	tzGen      uint64
	tzLoaded   bool
	tzLoc      *time.Location
	tzLoadHook func() // 仅测试用：在读取数据库后、回填缓存前触发屏障

	onlineIPMu     sync.RWMutex
	onlineIPGen    uint64
	onlineIPLoaded bool
	onlineIPMap    map[int64]EffectiveOnlineIPLimit

	settingsMu    sync.RWMutex
	settingsGen   uint64
	settingsCache map[string]cachedSetting

	restoreGen   atomic.Uint64
	dbInstanceID atomic.Value // string，标识当前数据库实例，用于区分两个不同库（R2-06）
}

// RestoreGeneration 返回数据库文件替换/恢复的递增代次，供上层内存缓存（如会话缓存）自动感知失效。
func (s *Store) RestoreGeneration() uint64 {
	if s == nil {
		return 0
	}
	return s.restoreGen.Load()
}

// ErrDBInstanceMismatch 表示写事务执行时数据库实例 ID 与发起操作时不一致（N07）。
var ErrDBInstanceMismatch = errors.New("store: database instance id mismatch")

func verifyDBInstanceTx(ctx context.Context, tx *sql.Tx, expectedDBInstanceID string) error {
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
func (s *Store) CurrentDBInstanceID() string {
	if s == nil {
		return ""
	}
	v, _ := s.dbInstanceID.Load().(string)
	return v
}

func (s *Store) setDBInstanceID(id string) {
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

// ensureDBInstanceID 确保 db 的 settings 表中存在非空 db_instance_id 并返回其值。
func ensureDBInstanceID(ctx context.Context, db *sql.DB) (string, error) {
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

// rotateDBInstanceID 为恢复后的候选库分配全新 db_instance_id，即使恢复的是同一库的旧备份也能区分两次实例（R2-06）。
func rotateDBInstanceID(ctx context.Context, db *sql.DB) (string, error) {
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
func (s *Store) UnavailableError() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.unavailableError()
}

// MarkUnavailable 将数据库标记为不可用状态（阻止后续连接继续使用损坏库）。
func (s *Store) MarkUnavailable(err error) {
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
func Open(ctx context.Context, path string) (*Store, error) {
	fromTemplate, err := maybeInitFromTestTemplate(path)
	if err != nil {
		return nil, fmt.Errorf("store: init test template: %w", err)
	}
	return openRaw(ctx, path, !fromTemplate)
}

func openRaw(ctx context.Context, path string, runMigrate bool) (*Store, error) {
	q := url.Values{}
	for _, p := range []string{
		"journal_mode(WAL)",
		"busy_timeout(5000)",
		"foreign_keys(1)",
		"synchronous(NORMAL)",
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
		if err := migrate(ctx, db); err != nil {
			db.Close()
			return nil, err
		}
	}
	instID, err := ensureDBInstanceID(ctx, db)
	if err != nil {
		db.Close()
		return nil, err
	}
	st := &Store{DB: db, path: path, conn: conn}
	st.setDBInstanceID(instID)
	return st, nil
}

func migrate(ctx context.Context, db *sql.DB) error {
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

func (s *Store) Close() error { return s.DB.Close() }

// ShrinkMemory 在空闲或定时维护时执行被动 WAL checkpoint、更新统计信息并释放 SQLite 空闲页缓存。
func (s *Store) ShrinkMemory(ctx context.Context) {
	if s == nil || s.DB == nil {
		return
	}
	_, _ = s.DB.ExecContext(ctx, `PRAGMA optimize`)
	_, _ = s.DB.ExecContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`)
	_, _ = s.DB.ExecContext(ctx, `PRAGMA shrink_memory`)
}

// InvalidateSettingsCache 清空系统设置内存缓存并递增版本号。
func (s *Store) InvalidateSettingsCache() {
	if s == nil {
		return
	}
	s.settingsMu.Lock()
	s.settingsGen++
	s.settingsCache = nil
	s.settingsMu.Unlock()
}

func bumpAuthEpochTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, '1')
		 ON CONFLICT(key) DO UPDATE SET value = CAST(COALESCE(NULLIF(value, ''), '0') AS INTEGER) + 1`,
		SettingAuthEpoch,
	); err != nil {
		return fmt.Errorf("store: bump auth_epoch: %w", err)
	}
	return nil
}

// BumpAuthEpoch 递增 settings 中的 auth_epoch，用于 CLI 跨进程修改管理员凭据/TOTP/设置后通知运行中主控失效缓存。
func (s *Store) BumpAuthEpoch(ctx context.Context) error {
	if s == nil || s.DB == nil {
		return nil
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, '1')
		 ON CONFLICT(key) DO UPDATE SET value = CAST(COALESCE(NULLIF(value, ''), '0') AS INTEGER) + 1`,
		SettingAuthEpoch,
	)
	if err != nil {
		return fmt.Errorf("store: bump auth_epoch: %w", err)
	}
	s.InvalidateSettingsCache()
	return nil
}

// ReadAuthEpoch 直查数据库读取当前 auth_epoch（不走 settings 内存缓存，供会话缓存跨进程失效检测使用）。
func (s *Store) ReadAuthEpoch(ctx context.Context) (string, error) {
	if s == nil || s.DB == nil {
		return "", nil
	}
	var val string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, SettingAuthEpoch).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store: read auth_epoch: %w", err)
	}
	return val, nil
}

// InvalidateTimezoneCache 先清空系统设置缓存，再递增时区版本号清空时区与在线 IP 限制缓存（防止并发读旧值回填覆盖）。
func (s *Store) InvalidateTimezoneCache() {
	if s == nil {
		return
	}
	s.InvalidateSettingsCache()
	s.tzMu.Lock()
	s.tzGen++
	s.tzLoaded = false
	s.tzLoc = nil
	s.tzMu.Unlock()
	s.InvalidateOnlineIPLimitsCache()
}

func (s *Store) onSettingWritten(key string) {
	if key == "timezone" {
		s.InvalidateTimezoneCache()
		return
	}
	s.settingsMu.Lock()
	s.settingsGen++
	if s.settingsCache != nil {
		delete(s.settingsCache, key)
	}
	s.settingsMu.Unlock()
}

// deleteBatched 按 rowid 分批删除过期行，批间短暂让出 SQLite 写锁，避免大表清理长时间阻塞并发写入。
func (s *Store) deleteBatched(ctx context.Context, table, whereClause string, args ...any) (int64, error) {
	query := `DELETE FROM ` + table + ` WHERE rowid IN (SELECT rowid FROM ` + table + ` WHERE ` + whereClause + ` LIMIT ?)`
	qArgs := make([]any, len(args)+1)
	copy(qArgs, args)
	qArgs[len(args)] = defaultCleanupBatchSize

	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := s.DB.ExecContext(ctx, query, qArgs...)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < defaultCleanupBatchSize {
			return total, nil
		}
		timer := time.NewTimer(defaultCleanupBatchYield)
		select {
		case <-ctx.Done():
			timer.Stop()
			return total, ctx.Err()
		case <-timer.C:
		}
	}
}

// Now 是全库统一的时间来源（unix 秒），测试可替换。
var Now = func() int64 { return time.Now().Unix() }
