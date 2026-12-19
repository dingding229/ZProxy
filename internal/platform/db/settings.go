package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

const DefaultTimezone = "Asia/Shanghai"

// InvalidateSettingsCache 清空系统设置内存缓存并递增版本号。
func (s *Database) InvalidateSettingsCache() {
	if s == nil {
		return
	}
	s.settingsMu.Lock()
	s.settingsGen++
	s.settingsCache = nil
	s.settingsMu.Unlock()
}

// InvalidateTimezoneCache 先清空系统设置缓存，再递增时区版本号清空时区缓存并通知上层（防止并发读旧值回填覆盖）。
func (s *Database) InvalidateTimezoneCache() {
	if s == nil {
		return
	}
	s.InvalidateSettingsCache()
	s.tzMu.Lock()
	s.tzGen++
	s.tzLoaded = false
	s.tzLoc = nil
	s.tzMu.Unlock()
	if s.OnTimezoneInvalidated != nil {
		s.OnTimezoneInvalidated()
	}
}

func (s *Database) SettingWritten(key string) {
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

const maxSettingsCacheEntries = 512

func (s *Database) GetSetting(ctx context.Context, key string) (string, error) {
	cacheable := key != ""
	var gen uint64
	now := time.Now()
	if cacheable {
		s.settingsMu.RLock()
		if s.settingsCache != nil {
			if ent, ok := s.settingsCache[key]; ok && now.Before(ent.expiresAt) {
				s.settingsMu.RUnlock()
				return ent.val, nil
			}
		}
		gen = s.settingsGen
		s.settingsMu.RUnlock()
	}

	var val string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		val = ""
	} else if err != nil {
		return "", fmt.Errorf("store: get setting %q: %w", key, err)
	}

	if cacheable {
		s.settingsMu.Lock()
		if s.settingsGen == gen {
			if s.settingsCache == nil {
				s.settingsCache = make(map[string]cachedSetting, 32)
			}
			if len(s.settingsCache) >= maxSettingsCacheEntries {
				clear(s.settingsCache)
			}
			s.settingsCache[key] = cachedSetting{
				val:       val,
				expiresAt: now.Add(settingsCacheTTL),
			}
		}
		s.settingsMu.Unlock()
	}
	return val, nil
}

func (s *Database) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, value,
	)
	if err != nil {
		return fmt.Errorf("store: set setting %q: %w", key, err)
	}
	s.SettingWritten(key)
	return nil
}

// SetSettingsAtomic 原子写入多个设置项，不记录历史。
func (s *Database) SetSettingsAtomic(ctx context.Context, pairs map[string]string) error {
	return s.writeSettings(ctx, pairs, "set settings atomic", nil)
}

// SettingsChange 在当前写事务中执行，返回错误则设置与上层变更记录一起回滚。
type SettingsChange func(tx *sql.Tx, before, after map[string]string) error

func (s *Database) SetSettingsBatch(ctx context.Context, updates map[string]string, onChange SettingsChange) error {
	return s.writeSettings(ctx, updates, "set settings batch", onChange)
}

func (s *Database) writeSettings(ctx context.Context, updates map[string]string, operation string, onChange SettingsChange) error {
	if len(updates) == 0 {
		return nil
	}
	keys := make([]string, 0, len(updates))
	for k := range updates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	err := s.WithTx(ctx, operation, func(tx *sql.Tx) error {
		var before, after map[string]string
		if onChange != nil {
			before = make(map[string]string, len(keys))
			after = make(map[string]string, len(keys))
		}
		changed := false
		for _, k := range keys {
			if onChange != nil {
				var oldVal string
				err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, k).Scan(&oldVal)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("store: read setting %q before update: %w", k, err)
				}
				before[k], after[k] = oldVal, updates[k]
				changed = changed || oldVal != updates[k]
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
				k, updates[k],
			); err != nil {
				return fmt.Errorf("store: set setting %q: %w", k, err)
			}
		}
		if changed {
			return onChange(tx, before, after)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, k := range keys {
		s.SettingWritten(k)
	}
	return nil
}

// LoadTimezone 加载配置的时区（默认 Asia/Shanghai），直查数据库并由 tzMu/tzGen 单一权威缓存，
// 避免与 settingsCache 双层缓存交错失效导致旧值回填；库里无 timezone 行时同样缓存默认值。
func (s *Database) LoadTimezone(ctx context.Context) *time.Location {
	s.tzMu.RLock()
	if s.tzLoaded && s.tzLoc != nil {
		loc := s.tzLoc
		s.tzMu.RUnlock()
		return loc
	}
	gen := s.tzGen
	hook := s.tzLoadHook
	s.tzMu.RUnlock()

	var tzName string
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'timezone'`).Scan(&tzName)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
		tzName = ""
	}
	if err != nil || tzName == "" {
		tzName = DefaultTimezone
	}
	loc, lerr := time.LoadLocation(tzName)
	if lerr != nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	if hook != nil {
		hook()
	}
	if err == nil {
		s.tzMu.Lock()
		if s.tzGen == gen {
			s.tzLoaded = true
			s.tzLoc = loc
		}
		s.tzMu.Unlock()
	}
	return loc
}

// GetAllSettings 读取 settings 表全部键值对（供诊断包脱敏导出使用）。
func (s *Database) GetAllSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT key, value FROM settings ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("settings: list all: %w", err)
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("settings: scan: %w", err)
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SetMaxIntSetting 按整数比较十进制设置，保证并发保存版本水位时只增不减。
func (s *Database) SetMaxIntSetting(ctx context.Context, key, value string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = CASE
		   WHEN CAST(excluded.value AS INTEGER) > CAST(settings.value AS INTEGER) THEN excluded.value
		   ELSE settings.value
		 END`, key, value)
	if err == nil {
		s.SettingWritten(key)
	}
	return err
}
