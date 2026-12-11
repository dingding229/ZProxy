// Package logx 统一初始化 slog：支持 stdout 或文件（lumberjack 按大小/份数/天数轮转），
// 以及 json / text 两种格式，并内置统一脱敏与动态日志级别控制。
package logx

import (
	"fmt"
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

	MasterLogMaxSizeMB  = 20
	MasterLogMaxBackups = 10
	MasterLogMaxAgeDays = 30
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
	opts := &slog.HandlerOptions{Level: level, ReplaceAttr: ReplaceAttr}
	return slog.New(newHandler(w, c.Format, opts))
}

// New 创建 logger。返回的 io.Closer 在退出时关闭日志文件。
func New(c Config) (*slog.Logger, io.Closer) {
	logger, _, _, closer := NewControlled(c)
	return logger, closer
}

// NewControlled 创建带动态级别与动态扇出控制器的 logger。
func NewControlled(c Config) (*slog.Logger, *slog.LevelVar, *DynamicFanout, io.Closer) {
	level := new(slog.LevelVar)
	level.Set(ParseLevel(c.Level))
	opts := &slog.HandlerOptions{Level: level, ReplaceAttr: ReplaceAttr}

	out := strings.ToLower(strings.TrimSpace(c.Output))
	if out == "" {
		if strings.TrimSpace(c.File) != "" {
			out = OutputFile
		} else {
			out = OutputStdout
		}
	}

	if out != OutputFile {
		df := NewDynamicFanout(newHandler(os.Stdout, c.Format, opts))
		return slog.New(df), level, df, io.NopCloser(nil)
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
	df := NewDynamicFanout(newHandler(lj, c.Format, opts), newHandler(os.Stderr, c.Format, opts))
	return slog.New(df), level, df, lj
}

// NewMaster 初始化主控日志：始终同时写标准输出与 <data_dir>/logs/master.log（JSON，20MB×10 份、30 天、压缩）。
// 目录权限 0700、文件权限 0600；若日志文件创建失败只打印警告，不影响主控启动。
func NewMaster(c Config, dataDir string) (*slog.Logger, *slog.LevelVar, *DynamicFanout, io.Closer) {
	level := new(slog.LevelVar)
	level.Set(ParseLevel(c.Level))
	opts := &slog.HandlerOptions{Level: level, ReplaceAttr: ReplaceAttr}

	stdoutHandler := newHandler(os.Stdout, c.Format, opts)

	filePath := strings.TrimSpace(c.File)
	if filePath == "" && strings.TrimSpace(dataDir) != "" {
		filePath = filepath.Join(dataDir, "logs", "master.log")
	}
	if filePath == "" {
		df := NewDynamicFanout(stdoutHandler)
		return slog.New(df), level, df, io.NopCloser(nil)
	}

	var fileWarn error
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fileWarn = fmt.Errorf("create log dir %s: %w", dir, err)
	} else {
		_ = os.Chmod(dir, 0o700)
		f, err := os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fileWarn = fmt.Errorf("open log file %s: %w", filePath, err)
		} else {
			_ = f.Chmod(0o600)
			_ = f.Close()
		}
	}

	if fileWarn != nil {
		df := NewDynamicFanout(stdoutHandler)
		logger := slog.New(df)
		logger.Warn("master log file unavailable; falling back to stdout only", "file", filePath, "err", fileWarn)
		return logger, level, df, io.NopCloser(nil)
	}

	maxSize := c.MaxSizeMB
	if maxSize <= 0 {
		maxSize = MasterLogMaxSizeMB
	}
	maxBackups := c.MaxBackups
	if maxBackups <= 0 {
		maxBackups = MasterLogMaxBackups
	}
	maxAge := c.MaxAgeDays
	if maxAge <= 0 {
		maxAge = MasterLogMaxAgeDays
	}
	lj := &lumberjack.Logger{
		Filename:   filePath,
		MaxSize:    maxSize,
		MaxBackups: maxBackups,
		MaxAge:     maxAge,
		Compress:   true,
	}
	// 文件始终写 JSON 方便面板解析与诊断包读取
	fileHandler := slog.NewJSONHandler(lj, opts)
	df := NewDynamicFanout(stdoutHandler, fileHandler)
	return slog.New(df), level, df, lj
}
