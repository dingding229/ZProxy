// Package store 保留主控业务仓储和共享数据库层的兼容入口。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"zproxy/internal/platform/db"
)

const (
	SettingAuthEpoch    = "auth_epoch"
	SettingDBInstanceID = db.SettingDBInstanceID
	DefaultTimezone     = db.DefaultTimezone
)

var (
	Now                   = db.Now // 保留测试替换时钟的入口。
	ErrDBInstanceMismatch = db.ErrDBInstanceMismatch
)

type Store struct {
	*db.Database

	onlineIPMu     sync.RWMutex
	onlineIPGen    uint64
	onlineIPLoaded bool
	onlineIPMap    map[int64]EffectiveOnlineIPLimit
}

func Open(ctx context.Context, path string) (*Store, error) {
	base, err := db.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	s := &Store{Database: base}
	base.OnTimezoneInvalidated = s.InvalidateOnlineIPLimitsCache
	return s, nil
}

func verifyDBInstanceTx(ctx context.Context, tx *sql.Tx, expectedDBInstanceID string) error {
	return db.VerifyDBInstanceTx(ctx, tx, expectedDBInstanceID)
}

func (s *Store) deleteBatched(ctx context.Context, table, whereClause string, args ...any) (int64, error) {
	return s.Database.DeleteBatched(ctx, table, whereClause, args...)
}

func (s *Store) onSettingWritten(key string) { s.Database.SettingWritten(key) }

// 保留原有方法对 nil 接收者的支持。
func (s *Store) base() *db.Database {
	if s == nil {
		return nil
	}
	return s.Database
}

func (s *Store) CurrentDBInstanceID() string      { return s.base().CurrentDBInstanceID() }
func (s *Store) RestoreGeneration() uint64        { return s.base().RestoreGeneration() }
func (s *Store) UnavailableError() error          { return s.base().UnavailableError() }
func (s *Store) MarkUnavailable(err error)        { s.base().MarkUnavailable(err) }
func (s *Store) ShrinkMemory(ctx context.Context) { s.base().ShrinkMemory(ctx) }
func (s *Store) InvalidateSettingsCache()         { s.base().InvalidateSettingsCache() }
func (s *Store) InvalidateTimezoneCache()         { s.base().InvalidateTimezoneCache() }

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
