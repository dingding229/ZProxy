package logx

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
)

// fanout 把一条日志写到多个 handler。
type fanout []slog.Handler

func (f fanout) Enabled(ctx context.Context, l slog.Level) bool {
	for _, h := range f {
		if h.Enabled(ctx, l) {
			return true
		}
	}
	return false
}

func (f fanout) Handle(ctx context.Context, r slog.Record) error {
	return dispatchHandlers(ctx, f, r)
}

func (f fanout) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make(fanout, len(f))
	for i, h := range f {
		out[i] = h.WithAttrs(attrs)
	}
	return out
}

func (f fanout) WithGroup(name string) slog.Handler {
	out := make(fanout, len(f))
	for i, h := range f {
		out[i] = h.WithGroup(name)
	}
	return out
}

// dispatchHandlers 零分配快速分发：
// - 0 个启用：直接返回 nil（0 alloc）
// - 1 个启用：直接传 r，不 Clone（0 alloc）
// - >1 个启用：逐个 Clone 分发，无错误时不分配 errs 切片
func dispatchHandlers(ctx context.Context, hs []slog.Handler, r slog.Record) error {
	n := len(hs)
	if n == 0 {
		return nil
	}
	if n == 1 {
		if hs[0].Enabled(ctx, r.Level) {
			return hs[0].Handle(ctx, r)
		}
		return nil
	}
	first := -1
	enabledCount := 0
	for i, h := range hs {
		if h.Enabled(ctx, r.Level) {
			if first < 0 {
				first = i
			}
			enabledCount++
		}
	}
	if enabledCount == 0 {
		return nil
	}
	if enabledCount == 1 {
		return hs[first].Handle(ctx, r)
	}
	var firstErr error
	var extraErrs []error
	for i := first; i < n; i++ {
		h := hs[i]
		if !h.Enabled(ctx, r.Level) {
			continue
		}
		if err := h.Handle(ctx, r.Clone()); err != nil {
			if firstErr == nil {
				firstErr = err
			} else {
				if extraErrs == nil {
					extraErrs = []error{firstErr, err}
				} else {
					extraErrs = append(extraErrs, err)
				}
			}
		}
	}
	if extraErrs != nil {
		return errors.Join(extraErrs...)
	}
	return firstErr
}

// DynamicFanout 支持运行时安全追加额外 slog.Handler（如问题库收集器、Agent 错误上报器），
// 读路径使用 atomic.Pointer 无锁分发。
type DynamicFanout struct {
	mu       sync.Mutex
	handlers atomic.Pointer[[]slog.Handler]
}

// NewDynamicFanout 创建一个包含初始 handler 的动态扇出处理器。
func NewDynamicFanout(initial ...slog.Handler) *DynamicFanout {
	df := &DynamicFanout{}
	cp := make([]slog.Handler, 0, len(initial))
	for _, h := range initial {
		if h != nil {
			cp = append(cp, h)
		}
	}
	df.handlers.Store(&cp)
	return df
}

// Add 运行时追加一个 handler。
func (d *DynamicFanout) Add(h slog.Handler) {
	if d == nil || h == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var cur []slog.Handler
	if p := d.handlers.Load(); p != nil {
		cur = *p
	}
	next := make([]slog.Handler, len(cur)+1)
	copy(next, cur)
	next[len(cur)] = h
	d.handlers.Store(&next)
}

func (d *DynamicFanout) load() []slog.Handler {
	if d == nil {
		return nil
	}
	p := d.handlers.Load()
	if p == nil {
		return nil
	}
	return *p
}

func (d *DynamicFanout) Enabled(ctx context.Context, l slog.Level) bool {
	for _, h := range d.load() {
		if h.Enabled(ctx, l) {
			return true
		}
	}
	return false
}

func (d *DynamicFanout) Handle(ctx context.Context, r slog.Record) error {
	return dispatchHandlers(ctx, d.load(), r)
}

func (d *DynamicFanout) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return d
	}
	return &dynamicFanoutChild{
		parent: d,
		ops:    []fanoutOp{{attrs: append([]slog.Attr(nil), attrs...)}},
	}
}

func (d *DynamicFanout) WithGroup(name string) slog.Handler {
	if name == "" {
		return d
	}
	return &dynamicFanoutChild{
		parent: d,
		ops:    []fanoutOp{{group: name}},
	}
}

type fanoutOp struct {
	group string
	attrs []slog.Attr
}

type derivedCache struct {
	base     *[]slog.Handler
	handlers []slog.Handler
}

type dynamicFanoutChild struct {
	parent *DynamicFanout
	ops    []fanoutOp
	cache  atomic.Pointer[derivedCache]
}

func (c *dynamicFanoutChild) loadDerived() []slog.Handler {
	if c == nil || c.parent == nil {
		return nil
	}
	base := c.parent.handlers.Load()
	if base == nil {
		return nil
	}
	if cur := c.cache.Load(); cur != nil && cur.base == base {
		return cur.handlers
	}
	src := *base
	derived := make([]slog.Handler, len(src))
	for i, h := range src {
		for _, op := range c.ops {
			if op.group != "" {
				h = h.WithGroup(op.group)
			} else if len(op.attrs) > 0 {
				h = h.WithAttrs(op.attrs)
			}
		}
		derived[i] = h
	}
	c.cache.Store(&derivedCache{base: base, handlers: derived})
	return derived
}

func (c *dynamicFanoutChild) Enabled(ctx context.Context, l slog.Level) bool {
	for _, h := range c.loadDerived() {
		if h.Enabled(ctx, l) {
			return true
		}
	}
	return false
}

func (c *dynamicFanoutChild) Handle(ctx context.Context, r slog.Record) error {
	return dispatchHandlers(ctx, c.loadDerived(), r)
}

func (c *dynamicFanoutChild) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return c
	}
	nextOps := make([]fanoutOp, len(c.ops)+1)
	copy(nextOps, c.ops)
	nextOps[len(c.ops)] = fanoutOp{attrs: append([]slog.Attr(nil), attrs...)}
	return &dynamicFanoutChild{parent: c.parent, ops: nextOps}
}

func (c *dynamicFanoutChild) WithGroup(name string) slog.Handler {
	if name == "" {
		return c
	}
	nextOps := make([]fanoutOp, len(c.ops)+1)
	copy(nextOps, c.ops)
	nextOps[len(c.ops)] = fanoutOp{group: name}
	return &dynamicFanoutChild{parent: c.parent, ops: nextOps}
}
