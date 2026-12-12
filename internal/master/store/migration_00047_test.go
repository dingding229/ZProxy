package store

import (
	"context"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/pressly/goose/v3"

	"zproxy/migrations"
)

func TestMigration00047TrustedProxiesCloudflareUpgrade(t *testing.T) {
	ctx := context.Background()

	openAt46 := func(t *testing.T) (*Store, *goose.Provider) {
		t.Helper()
		st, err := Open(ctx, filepath.Join(t.TempDir(), "upgrade.db"))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })

		sub, err := fs.Sub(migrations.SQLite, "sqlite")
		if err != nil {
			t.Fatalf("fs.Sub: %v", err)
		}
		p, err := goose.NewProvider(goose.DialectSQLite3, st.DB, sub, goose.WithAllowOutofOrder(true))
		if err != nil {
			t.Fatalf("goose provider: %v", err)
		}
		if _, err := p.DownTo(ctx, 46); err != nil {
			t.Fatalf("down to 46: %v", err)
		}
		return st, p
	}

	t.Run("fresh install without admin keeps cloudflare off", func(t *testing.T) {
		st, err := Open(ctx, filepath.Join(t.TempDir(), "fresh.db"))
		if err != nil {
			t.Fatalf("open fresh: %v", err)
		}
		defer st.Close()

		got, err := st.GetSetting(ctx, "trusted_proxies_cloudflare")
		if err != nil {
			t.Fatalf("get setting: %v", err)
		}
		if got != "" {
			t.Fatalf("fresh install: got trusted_proxies_cloudflare=%q, want empty", got)
		}
	})

	t.Run("legacy db with admin and no trusted_proxies_auto row enables cloudflare", func(t *testing.T) {
		st, p := openAt46(t)
		if _, err := st.CreateAdmin(ctx, "admin", "hash"); err != nil {
			t.Fatalf("create admin: %v", err)
		}
		// 确保 settings 中没有 trusted_proxies_auto 行
		if _, err := st.DB.ExecContext(ctx, `DELETE FROM settings WHERE key = 'trusted_proxies_auto'`); err != nil {
			t.Fatalf("delete setting: %v", err)
		}
		if _, err := p.UpTo(ctx, 47); err != nil {
			t.Fatalf("up to 47: %v", err)
		}
		got, err := st.GetSetting(ctx, "trusted_proxies_cloudflare")
		if err != nil {
			t.Fatalf("get setting: %v", err)
		}
		if got != "true" {
			t.Fatalf("legacy db without auto row: got trusted_proxies_cloudflare=%q, want %q", got, "true")
		}
	})

	t.Run("legacy db with admin and trusted_proxies_auto=false keeps cloudflare off", func(t *testing.T) {
		st, p := openAt46(t)
		if _, err := st.CreateAdmin(ctx, "admin", "hash"); err != nil {
			t.Fatalf("create admin: %v", err)
		}
		if err := st.SetSetting(ctx, "trusted_proxies_auto", "false"); err != nil {
			t.Fatalf("set trusted_proxies_auto=false: %v", err)
		}
		if _, err := p.UpTo(ctx, 47); err != nil {
			t.Fatalf("up to 47: %v", err)
		}
		got, err := st.GetSetting(ctx, "trusted_proxies_cloudflare")
		if err != nil {
			t.Fatalf("get setting: %v", err)
		}
		if got != "" {
			t.Fatalf("legacy db with auto=false: got trusted_proxies_cloudflare=%q, want empty", got)
		}
	})

	t.Run("legacy db with admin and trusted_proxies_auto=true enables cloudflare", func(t *testing.T) {
		st, p := openAt46(t)
		if _, err := st.CreateAdmin(ctx, "admin", "hash"); err != nil {
			t.Fatalf("create admin: %v", err)
		}
		if err := st.SetSetting(ctx, "trusted_proxies_auto", "true"); err != nil {
			t.Fatalf("set trusted_proxies_auto=true: %v", err)
		}
		if _, err := p.UpTo(ctx, 47); err != nil {
			t.Fatalf("up to 47: %v", err)
		}
		got, err := st.GetSetting(ctx, "trusted_proxies_cloudflare")
		if err != nil {
			t.Fatalf("get setting: %v", err)
		}
		if got != "true" {
			t.Fatalf("legacy db with auto=true: got trusted_proxies_cloudflare=%q, want %q", got, "true")
		}
	})
}
