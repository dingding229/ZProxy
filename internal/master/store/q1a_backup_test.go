package store_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"zproxy/internal/master/store"
)

func TestValidateSQLiteFileRejectsTriggersAndViews(t *testing.T) {
	ctx := context.Background()

	makeBaseDB := func(t *testing.T) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "backup.db")
		st, err := store.Open(ctx, p)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		if _, err := st.CreateAdmin(ctx, "admin", "hash"); err != nil {
			t.Fatalf("create admin: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		return p
	}

	t.Run("valid db passes", func(t *testing.T) {
		p := makeBaseDB(t)
		if err := store.ValidateSQLiteFile(ctx, p); err != nil {
			t.Fatalf("expected valid db to pass, got %v", err)
		}
	})

	t.Run("disallowed trigger rejected", func(t *testing.T) {
		p := makeBaseDB(t)
		db, err := sql.Open("sqlite", p)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		_, err = db.ExecContext(ctx, `CREATE TRIGGER evil_trig AFTER INSERT ON settings BEGIN SELECT 1; END;`)
		_ = db.Close()
		if err != nil {
			t.Fatalf("create trigger: %v", err)
		}
		err = store.ValidateSQLiteFile(ctx, p)
		if !errors.Is(err, store.ErrInvalidBackup) {
			t.Fatalf("expected ErrInvalidBackup for trigger, got %v", err)
		}
	})

	t.Run("disallowed view rejected", func(t *testing.T) {
		p := makeBaseDB(t)
		db, err := sql.Open("sqlite", p)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		_, err = db.ExecContext(ctx, `CREATE VIEW evil_view AS SELECT * FROM admins;`)
		_ = db.Close()
		if err != nil {
			t.Fatalf("create view: %v", err)
		}
		err = store.ValidateSQLiteFile(ctx, p)
		if !errors.Is(err, store.ErrInvalidBackup) {
			t.Fatalf("expected ErrInvalidBackup for view, got %v", err)
		}
	})
}
