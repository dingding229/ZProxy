// Package logx 统一初始化 slog：支持 stdout 或文件（lumberjack 按大小/份数/天数轮转），
// 以及 json / text 两种格式。
package logx

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/natefinch/lumberjack.v2"
)

const (
	OutputStdout = "stdout"
	OutputFile   = "file"

	FormatJSON = "json"
	FormatText = "text"

	DefaultMasterLogFile = "/var/log/zproxy/master.log"
)

type Config struct {
	Level      string `yaml:"level"`        // debug|info|warn|error，默认 info
	Output     string `yaml:"output"`       // stdout|file，默认 stdout（若仅设置了 file 则兼容为 file）
	Format     string `yaml:"format"`       // json|text，默认 json
	File       string `yaml:"file"`         // output=file 时的路径，默认 /var/log/zproxy/master.log
	MaxSizeMB  int    `yaml:"max_size_mb"`  // 默认 50
	MaxBackups int    `yaml:"max_backups"`  // 默认 5
	MaxAgeDays int    `yaml:"max_age_days"` // 默认 30
}

// ParseLevel 解析日志级别，未知值回退 info。
func ParseLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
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

func newHandler(w io.Writer, format string, opts *slog.HandlerOptions) slog.Handler {
	if strings.EqualFold(strings.TrimSpace(format), FormatText) {
		return slog.NewTextHandler(w, opts)
	}
	return slog.NewJSONHandler(w, opts)
}

// NewWithWriter 使用自定义输出创建 logger（供测试捕获日志使用）。
func NewWithWriter(c Config, w io.Writer) *slog.Logger {
	level := new(slog.LevelVar)
	level.Set(ParseLevel(c.Level))
	opts := &slog.HandlerOptions{Level: level}
	return slog.New(newHandler(w, c.Format, opts))
}

// New 创建 logger。返回的 io.Closer 在退出时关闭日志文件。
func New(c Config) (*slog.Logger, io.Closer) {
	level := new(slog.LevelVar)
	level.Set(ParseLevel(c.Level))
	opts := &slog.HandlerOptions{Level: level}

	out := strings.ToLower(strings.TrimSpace(c.Output))
	if out == "" {
		if strings.TrimSpace(c.File) != "" {
			out = OutputFile
		} else {
			out = OutputStdout
		}
	}

	if out != OutputFile {
		return slog.New(newHandler(os.Stdout, c.Format, opts)), io.NopCloser(nil)
	}

	filePath := strings.TrimSpace(c.File)
	if filePath == "" {
		filePath = DefaultMasterLogFile
	}
	if dir := filepath.Dir(filePath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	if c.MaxSizeMB <= 0 {
		c.MaxSizeMB = 50
	}
	if c.MaxBackups <= 0 {
		c.MaxBackups = 5
	}
	if c.MaxAgeDays <= 0 {
		c.MaxAgeDays = 30
	}
	lj := &lumberjack.Logger{
		Filename:   filePath,
		MaxSize:    c.MaxSizeMB,
		MaxBackups: c.MaxBackups,
		MaxAge:     c.MaxAgeDays,
		Compress:   true,
	}
	return slog.New(fanout{newHandler(lj, c.Format, opts), newHandler(os.Stderr, c.Format, opts)}), lj
}
