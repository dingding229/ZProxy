// Package logx 统一初始化 slog：文件输出 JSON（按大小切分），标准错误输出文本。
package logx

import (
	"io"
	"log/slog"
	"os"
	"strings"

	"gopkg.in/natefinch/lumberjack.v2"
)

type Config struct {
	Level      string `yaml:"level"`       // debug|info|warn|error，默认 info
	File       string `yaml:"file"`        // 为空则只输出到 stderr
	MaxSizeMB  int    `yaml:"max_size_mb"` // 默认 50
	MaxBackups int    `yaml:"max_backups"` // 默认 5
	MaxAgeDays int    `yaml:"max_age_days"`
}

// ParseLevel 解析日志级别，未知值回退 info。
func ParseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// New 创建 logger。返回的 io.Closer 在退出时关闭日志文件。
func New(c Config) (*slog.Logger, io.Closer) {
	level := new(slog.LevelVar)
	level.Set(ParseLevel(c.Level))
	opts := &slog.HandlerOptions{Level: level}

	stderr := slog.NewTextHandler(os.Stderr, opts)
	if c.File == "" {
		return slog.New(stderr), io.NopCloser(nil)
	}
	if c.MaxSizeMB <= 0 {
		c.MaxSizeMB = 50
	}
	if c.MaxBackups <= 0 {
		c.MaxBackups = 5
	}
	lj := &lumberjack.Logger{
		Filename:   c.File,
		MaxSize:    c.MaxSizeMB,
		MaxBackups: c.MaxBackups,
		MaxAge:     c.MaxAgeDays,
		Compress:   true,
	}
	return slog.New(fanout{slog.NewJSONHandler(lj, opts), stderr}), lj
}
