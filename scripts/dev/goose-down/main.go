//go:build ignore

// 将指定 SQLite 数据库通过官方 goose DownTo 回退到目标迁移版本（供 e2e 升级兼容性测试复用）。
package main

import (
	"database/sql"
	"flag"
	"fmt"
	"os"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"zproxy/migrations"
)

func main() {
	var dbPath string
	var version int64
	flag.StringVar(&dbPath, "db", "", "path to sqlite db file")
	flag.Int64Var(&version, "version", 0, "target goose migration version")
	flag.Parse()

	if dbPath == "" || version < 0 {
		fmt.Fprintln(os.Stderr, "usage: goose-down -db <path> -version <n>")
		os.Exit(2)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open sqlite %s: %v\n", dbPath, err)
		os.Exit(1)
	}
	defer db.Close()

	goose.SetBaseFS(migrations.SQLite)
	if err := goose.SetDialect("sqlite3"); err != nil {
		fmt.Fprintf(os.Stderr, "set goose dialect: %v\n", err)
		os.Exit(1)
	}
	if err := goose.DownTo(db, "sqlite", version); err != nil {
		fmt.Fprintf(os.Stderr, "goose down-to %d (%s): %v\n", version, dbPath, err)
		os.Exit(1)
	}
}
