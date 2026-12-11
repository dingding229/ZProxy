// Package safego 提供带堆栈记录的统一 panic 恢复辅助函数，用于隔离后台协程与单连接处理中的异常。
package safego

import (
	"log/slog"
	"runtime/debug"
)

// LogPanic 记录已通过 recover() 捕获的 panic 值与堆栈（用于需先清理资源再记录的场景）。
func LogPanic(log *slog.Logger, name string, r any, attrs ...any) {
	if r == nil {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	fields := make([]any, 0, len(attrs)+6)
	fields = append(fields, "task", name, "panic", r, "stack", string(debug.Stack()))
	fields = append(fields, attrs...)
	log.Error("recovered from panic", fields...)
}

// Recover 在 defer 中调用：捕获 panic 并记录错误与堆栈（不打印敏感业务字段），防止单次异常拖垮整进程。
func Recover(log *slog.Logger, name string, attrs ...any) {
	if r := recover(); r != nil {
		LogPanic(log, name, r, attrs...)
	}
}

// Run 同步执行 fn 并捕获其中的 panic。
func Run(log *slog.Logger, name string, fn func(), attrs ...any) {
	defer Recover(log, name, attrs...)
	fn()
}

// Go 启动受 panic 保护的 goroutine。
func Go(log *slog.Logger, name string, fn func(), attrs ...any) {
	go func() {
		defer Recover(log, name, attrs...)
		fn()
	}()
}
