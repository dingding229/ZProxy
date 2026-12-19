package db

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func openTimezoneDB(t *testing.T) *Database {
	t.Helper()
	st, err := Open(t.Context(), filepath.Join(t.TempDir(), "tz.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestDefaultTimezoneCached(t *testing.T) {
	st := openTimezoneDB(t)
	st.LoadTimezone(t.Context())
	st.tzMu.RLock()
	cached := st.tzLoaded
	st.tzMu.RUnlock()
	if !cached {
		t.Fatalf("expected default timezone to be cached when row is absent")
	}
}

func TestM07TimezoneCacheBarrierNoStaleBackfill(t *testing.T) {
	ctx := context.Background()
	st := openTimezoneDB(t)

	if err := st.SetSetting(ctx, "timezone", "America/New_York"); err != nil {
		t.Fatal(err)
	}
	// 先预热 settingsCache 再清空 tzLoaded，模拟旧双层缓存竞态窗口
	if _, err := st.GetSetting(ctx, "timezone"); err != nil {
		t.Fatal(err)
	}
	st.tzMu.Lock()
	st.tzLoaded = false
	st.tzLoc = nil
	entered := make(chan struct{})
	release := make(chan struct{})
	st.tzLoadHook = func() {
		close(entered)
		<-release
	}
	st.tzMu.Unlock()

	done := make(chan *time.Location, 1)
	go func() {
		done <- st.LoadTimezone(ctx)
	}()

	<-entered
	// 并发写入新时区（触发 InvalidateTimezoneCache）
	if err := st.SetSetting(ctx, "timezone", "Asia/Tokyo"); err != nil {
		t.Fatal(err)
	}
	st.tzMu.Lock()
	st.tzLoadHook = nil
	st.tzMu.Unlock()
	close(release)
	<-done

	got := st.LoadTimezone(ctx)
	if got.String() != "Asia/Tokyo" {
		t.Fatalf("expected Asia/Tokyo after concurrent invalidation, got %s (stale backfill!)", got.String())
	}
}

func TestSettingsRollbackBeforeInvalidation(t *testing.T) {
	st := openTimezoneDB(t)
	ctx := t.Context()
	if err := st.SetSettingsAtomic(ctx, map[string]string{"timezone": "UTC", "demo": "old"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetSetting(ctx, "demo"); err != nil {
		t.Fatal(err)
	}
	st.LoadTimezone(ctx)
	invalidations := 0
	st.OnTimezoneInvalidated = func() { invalidations++ }
	rejected := errors.New("reject change")
	updates := map[string]string{"timezone": "Asia/Shanghai", "demo": "new"}
	err := st.SetSettingsBatch(ctx, updates, func(tx *sql.Tx, before, after map[string]string) error {
		if before["demo"] != "old" || after["demo"] != "new" {
			t.Fatal("wrong change snapshot")
		}
		var v string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'demo'`).Scan(&v); err != nil || v != "new" {
			t.Fatalf("callback must observe transaction writes: %q %v", v, err)
		}
		return rejected
	})
	if !errors.Is(err, rejected) || invalidations != 0 {
		t.Fatalf("rollback: %v invalidations=%d", err, invalidations)
	}
	rows, err := st.GetAllSettings(ctx)
	if err != nil || rows["demo"] != "old" || rows["timezone"] != "UTC" {
		t.Fatalf("partial commit: %v", err)
	}
	if err := st.SetSettingsAtomic(ctx, updates); err != nil {
		t.Fatal(err)
	}
	v, err := st.GetSetting(ctx, "demo")
	if err != nil || v != "new" || invalidations != 1 || st.LoadTimezone(ctx).String() == "UTC" {
		t.Fatalf("stale cache after commit: %v", err)
	}
}
