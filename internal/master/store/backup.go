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
	"strconv"
	"strings"
	"time"

	"zproxy/migrations"
)

var (
	// ErrInvalidBackup 表示待恢复的数据库文件未通过校验。
	ErrInvalidBackup = errors.New("store: invalid backup database")
	// ErrBackupVersionTooHigh 表示待恢复数据库的迁移版本高于当前程序支持的版本。
	ErrBackupVersionTooHigh = fmt.Errorf("%w: schema version is newer than current application", ErrInvalidBackup)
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
)

// ReplaceDB 暂停新连接、关闭所有现有 SQLite 连接，执行 swap 替换数据库文件，
// 在全局连接池保持暂停期间通过独立单连接完成迁移与校验，确认成功后再恢复连接池。
// 若 swap 或迁移失败，则调用 rollback 恢复原文件并重新打开原库；若恢复后排空超时则中止回滚并明确报错。
func (s *Store) ReplaceDB(ctx context.Context, swap func(dbPath string) error, rollback func(dbPath string) error) error {
	if s.conn == nil || s.path == "" {
		return errors.New("store: replace db not supported on this store instance")
	}

	if err := s.drainConnections(ctx, true); err != nil {
		return err
	}

	if err := swap(s.path); err != nil {
		if rollback != nil {
			_ = rollback(s.path)
		}
		s.resumeConnections()
		_ = s.DB.PingContext(context.Background())
		return fmt.Errorf("store: swap database file: %w", err)
	}

	// 全局连接池仍处于暂停状态，使用独立单连接且不受请求取消影响的 ctx 完成连通性与迁移，
	// 防止并发请求打到未迁移半成品库，也避免管理员关掉页面导致迁移中途被误取消。
	migTimeout := restoreMigrateTimeout
	if migTimeout <= 0 {
		migTimeout = 10 * time.Minute
	}
	migCtx, migCancel := context.WithTimeout(context.WithoutCancel(ctx), migTimeout)
	defer migCancel()
	if err := s.verifyAndMigrateStandalone(migCtx); err != nil {
		if rbErr := s.rollbackWhilePaused(rollback); rbErr != nil {
			return fmt.Errorf("store: migrate restored database: %w (rollback failed: %v)", err, rbErr)
		}
		return fmt.Errorf("store: migrate restored database: %w", err)
	}

	s.resumeConnections()

	pingCtx, pingCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer pingCancel()
	if err := s.DB.PingContext(pingCtx); err != nil {
		if rbErr := s.rollbackAfterResume(rollback); rbErr != nil {
			return fmt.Errorf("store: reopen after replace: %w (rollback aborted: %v)", err, rbErr)
		}
		return fmt.Errorf("store: reopen after replace: %w", err)
	}
	s.restoreGen.Add(1)
	s.InvalidateTimezoneCache()
	return nil
}

func (s *Store) verifyAndMigrateStandalone(ctx context.Context) error {
	tmpDB, err := sql.Open("sqlite", s.conn.dsn)
	if err != nil {
		return fmt.Errorf("open standalone db: %w", err)
	}
	tmpDB.SetMaxOpenConns(1)
	tmpDB.SetMaxIdleConns(0)
	defer func() { _ = tmpDB.Close() }()

	if err := tmpDB.PingContext(ctx); err != nil {
		return fmt.Errorf("ping standalone db: %w", err)
	}
	if err := migrate(ctx, tmpDB); err != nil {
		return err
	}
	return tmpDB.Close()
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
	s.InvalidateTimezoneCache()
	s.conn.setPaused(false)
	s.DB.SetMaxIdleConns(defaultMaxIdleConns)
}

func (s *Store) rollbackWhilePaused(rollback func(dbPath string) error) error {
	var rbErr error
	if rollback != nil {
		rbErr = rollback(s.path)
	}
	s.resumeConnections()
	bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.DB.PingContext(bgCtx)
	return rbErr
}

func (s *Store) rollbackAfterResume(rollback func(dbPath string) error) error {
	// 任何返回路径都必须恢复连接池，避免排空超时后主控所有请求永久不可用直到重启。
	defer s.resumeConnections()

	bgCtx, cancel := context.WithTimeout(context.Background(), drainConnectionsTimeout)
	defer cancel()
	if err := s.drainConnections(bgCtx, false); err != nil {
		// 排空超时：严禁在存在活跃连接时操作底层 DB/WAL/SHM，中止回滚并明确报错。
		return fmt.Errorf("drain connections before rollback failed: %w", err)
	}
	var rbErr error
	if rollback != nil {
		rbErr = rollback(s.path)
	}
	s.resumeConnections()
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer pingCancel()
	_ = s.DB.PingContext(pingCtx)
	return rbErr
}
