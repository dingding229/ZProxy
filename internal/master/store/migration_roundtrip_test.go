package store

import (
	"context"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/pressly/goose/v3"

	"zproxy/migrations"
)

func TestMigrationRoundtrip(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "roundtrip.db"))
	if err != nil {
		t.Fatalf("open & initial up: %v", err)
	}
	defer st.Close()

	sub, err := fs.Sub(migrations.SQLite, "sqlite")
	if err != nil {
		t.Fatalf("fs.Sub: %v", err)
	}
	p, err := goose.NewProvider(goose.DialectSQLite3, st.DB, sub, goose.WithAllowOutofOrder(true))
	if err != nil {
		t.Fatalf("goose provider: %v", err)
	}

	// 1. 逐版本回退一步再前进，确认每个单独迁移的 Down/Up 均可独立可逆。
	sources := p.ListSources()
	for i := len(sources) - 1; i >= 0; i-- {
		res, err := p.Down(ctx)
		if err != nil {
			t.Fatalf("step down at version %d (%s): %v", sources[i].Version, sources[i].Path, err)
		}
		if res == nil {
			t.Fatalf("unexpected nil result on Down at index %d", i)
		}
		if _, err := p.UpByOne(ctx); err != nil {
			t.Fatalf("step re-up at version %d (%s): %v", sources[i].Version, sources[i].Path, err)
		}
		if _, err := p.Down(ctx); err != nil {
			t.Fatalf("step down second pass at version %d (%s): %v", sources[i].Version, sources[i].Path, err)
		}
	}

	// 2. 确认回滚到版本 0 后无任何残留业务表。
	rows, err := st.DB.QueryContext(ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != 'goose_db_version'`)
	if err != nil {
		t.Fatalf("list remaining tables: %v", err)
	}
	var leftover []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatalf("scan table name: %v", err)
		}
		leftover = append(leftover, name)
	}
	rows.Close()
	if len(leftover) > 0 {
		t.Fatalf("tables left over after DownTo(0): %v", leftover)
	}

	// 3. 从 0 重新完整 Up 到最新版本。
	if _, err := p.Up(ctx); err != nil {
		t.Fatalf("re-up after down to 0: %v", err)
	}
}
