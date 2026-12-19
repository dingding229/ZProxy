// Package errlog 保留 B1 迁移前的调用入口。新代码使用 mod/ops。
package errlog

import (
	"context"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
)

// Deprecated: 使用 mod/ops。
type Entry = ops.Entry

// Deprecated: 使用 mod/ops。
type Stats = ops.Stats

// Deprecated: 使用 mod/ops。
type Option = ops.CollectorOption

// Deprecated: 使用 mod/ops。
type Collector = ops.Collector

// Deprecated: 使用 mod/ops。
const (
	DefaultFlushInterval = ops.DefaultFlushInterval
	DefaultMaxBuffer     = ops.DefaultMaxBuffer
	DefaultMaxDetail     = ops.DefaultMaxDetail
)

// Deprecated: 使用 mod/ops。
func WithSkipCollector(ctx context.Context) context.Context {
	return ops.WithSkipCollector(ctx)
}

// Deprecated: 使用 mod/ops。
func WithMaxBuffer(n int) Option {
	return ops.WithMaxBuffer(n)
}

// Deprecated: 使用 mod/ops。
func WithNow(fn func() time.Time) Option {
	return ops.WithCollectorNow(fn)
}

// Deprecated: 使用 mod/ops。
func WithAlertEmitter(fn func(ctx context.Context, ev alerts.Event)) Option {
	return ops.WithAlertEmitter(fn)
}

// Deprecated: 使用 mod/ops。
func New(st *store.Store, opts ...Option) *Collector {
	return ops.NewCollector(st.OpsRepository(), opts...)
}
