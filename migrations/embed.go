// Package migrations 嵌入 goose 迁移脚本。
package migrations

import "embed"

//go:embed sqlite/*.sql
var SQLite embed.FS
