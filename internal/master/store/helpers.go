package store

import (
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var defaultCST = time.FixedZone("CST", 8*3600)

// defaultLocation 在未指定时区时回退到东八区（CST）。
func defaultLocation(loc *time.Location) *time.Location {
	if loc == nil {
		return defaultCST
	}
	return loc
}

// sqlPlaceholders 返回 n 个逗号分隔的 SQL 占位符（"?,?,?"）。
func sqlPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	s := strings.Repeat("?,", n)
	return s[:len(s)-1]
}

// dedupPositiveIDs 过滤非正 ID、去重并升序排列。
func dedupPositiveIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[int64]struct{}, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// int64Args 将 int64 切片转换为 database/sql 参数切片。
func int64Args(ids []int64) []any {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	return args
}

// truncateUTF8 在不超过 maxBytes 字节的前提下按合法 UTF-8 rune 边界截断字符串，避免切碎多字节中文字符（FA-D L8）。
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}
