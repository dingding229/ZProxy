// Package store 封装 SQLite 访问。所有 SQL 集中在本包，按领域分文件
// （admins.go / users.go / nodes.go / inbounds.go / traffic.go / audit.go / settings.go）。
package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"sync"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"zproxy/migrations"
)

type Store struct {
	DB   *sql.DB
	path string
	conn *sqliteConnector
}

type sqliteConnector struct {
	dsn    string
	driver driver.Driver

	mu     sync.RWMutex
	paused bool
}

func (c *sqliteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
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
		"cache_size(-16000)",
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
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxIdleTime(5 * time.Minute)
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
	return &Store{DB: db, path: path, conn: conn}, nil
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

// Now 是全库统一的时间来源（unix 秒），测试可替换。
var Now = func() int64 { return time.Now().Unix() }
