// Package logreport 收集 Agent 的 Warn/Error 日志，按指纹内存聚合（断线最多缓 200 条），供定期分批上报给主控。
package logreport

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/logx"
	"zproxy/internal/wire"
)

const (
	DefaultMaxEntries    = 200
	MaxDetailBytes       = 2048      // 上报前截断到 2KB，防止单条过大
	MaxBatchEncodedBytes = 128 << 10 // 单条 log.report 消息编码后 ≤128KB
	envelopeOverhead     = 128       // Envelope + LogReport 外壳预留字节
)

// Collector 实现 slog.Handler 并在内存中聚合 Agent Warn/Error 日志。
type Collector struct {
	maxEntries int
	now        func() time.Time

	mu      sync.Mutex
	entries map[string]*wire.LogReportItem
	dropped atomic.Uint64
}

// New 创建 Agent 错误日志收集器。
func New(maxEntries int) *Collector {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	return &Collector{
		maxEntries: maxEntries,
		now:        time.Now,
		entries:    make(map[string]*wire.LogReportItem),
	}
}

// Record 直接记录一条已构造的 LogReportItem（如看门狗卡死上报）。
func (c *Collector) Record(it wire.LogReportItem) {
	if c == nil {
		return
	}
	lvl := strings.ToLower(strings.TrimSpace(it.Level))
	if lvl != "error" {
		lvl = "warn"
	}
	msg := logx.TruncateUTF8(logx.RedactString(strings.TrimSpace(it.Message)), 512)
	if msg == "" {
		msg = "(empty)"
	}
	comp := logx.TruncateUTF8(strings.TrimSpace(it.Component), 128)
	detail := logx.TruncateUTF8(logx.RedactString(it.Detail), MaxDetailBytes)
	cnt := it.Count
	if cnt <= 0 {
		cnt = 1
	}
	nowUnix := c.now().Unix()
	firstAt := it.FirstAt
	if firstAt <= 0 {
		firstAt = nowUnix
	}
	lastAt := it.LastAt
	if lastAt <= 0 {
		lastAt = firstAt
	}

	fp := logx.Fingerprint("agent", 0, comp, msg)

	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, ok := c.entries[fp]; ok {
		cur.Count += cnt
		if firstAt < cur.FirstAt {
			cur.FirstAt = firstAt
		}
		if lastAt >= cur.LastAt {
			cur.LastAt = lastAt
			cur.Message = msg
			if detail != "" {
				cur.Detail = detail
			}
		}
		if lvl == "error" {
			cur.Level = "error"
		}
		return
	}
	if len(c.entries) >= c.maxEntries {
		c.dropped.Add(uint64(cnt))
		return
	}
	c.entries[fp] = &wire.LogReportItem{
		Level:     lvl,
		Component: comp,
		Message:   msg,
		Count:     cnt,
		FirstAt:   firstAt,
		LastAt:    lastAt,
		Detail:    detail,
	}
}

// Drain 取出当前全部待上报条目并清空缓冲。
func (c *Collector) Drain() ([]wire.LogReportItem, uint64) {
	items, dropped, _ := c.DrainBatch(0)
	return items, dropped
}

// DrainBatch 按单条消息编码上限（maxEncodedBytes，≤0 表示不限）取出一批待上报条目；
// 超出上限的条目保留在缓冲中，留待下个周期上报。空闲时零分配返回。
func (c *Collector) DrainBatch(maxEncodedBytes int) ([]wire.LogReportItem, uint64, bool) {
	if c == nil {
		return nil, 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) == 0 {
		d := c.dropped.Swap(0)
		return nil, d, false
	}

	if maxEncodedBytes <= 0 {
		out := make([]wire.LogReportItem, 0, len(c.entries))
		for _, it := range c.entries {
			out = append(out, *it)
		}
		c.entries = make(map[string]*wire.LogReportItem)
		return out, c.dropped.Swap(0), false
	}

	budget := maxEncodedBytes - envelopeOverhead
	if budget < 1024 {
		budget = 1024
	}
	out := make([]wire.LogReportItem, 0, min(len(c.entries), 64))
	keys := make([]string, 0, min(len(c.entries), 64))
	used := 0

	for k, it := range c.entries {
		item := *it
		item.Detail = logx.TruncateUTF8(item.Detail, MaxDetailBytes)
		encoded, err := json.Marshal(item)
		if err != nil {
			continue
		}
		need := len(encoded) + 1 // 逗号分隔符
		if len(out) > 0 && used+need > budget {
			break
		}
		out = append(out, item)
		keys = append(keys, k)
		used += need
	}
	for _, k := range keys {
		delete(c.entries, k)
	}
	hasMore := len(c.entries) > 0
	return out, c.dropped.Swap(0), hasMore
}

// Requeue 在发送失败时将条目放回缓冲（遵守上限 200）。
func (c *Collector) Requeue(items []wire.LogReportItem, dropped uint64) {
	if c == nil {
		return
	}
	if dropped > 0 {
		c.dropped.Add(dropped)
	}
	for _, it := range items {
		c.Record(it)
	}
}

// Handler 返回可挂载到 logx.DynamicFanout 的 slog.Handler。
func (c *Collector) Handler() slog.Handler {
	return &slogHandler{c: c}
}

type slogHandler struct {
	c      *Collector
	attrs  []slog.Attr
	groups []string
}

func (h *slogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return h.c != nil && level >= slog.LevelWarn
}

func (h *slogHandler) Handle(_ context.Context, r slog.Record) error {
	if h.c == nil || r.Level < slog.LevelWarn {
		return nil
	}
	lvl := "warn"
	if r.Level >= slog.LevelError {
		lvl = "error"
	}
	var (
		component  string
		errSummary string
		detailMap  = make(map[string]any)
		stackText  string
	)
	collect := func(a slog.Attr) {
		a = logx.ReplaceAttr(h.groups, a)
		if a.Key == "" {
			return
		}
		v := valueString(a.Value)
		switch a.Key {
		case "component", "op", "module":
			if component == "" {
				component = v
			}
			detailMap[a.Key] = v
		case "err", "error":
			if errSummary == "" {
				errSummary = v
			}
			detailMap[a.Key] = v
		case "stack":
			stackText = v
		default:
			detailMap[a.Key] = v
		}
	}
	for _, a := range h.attrs {
		collect(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		collect(a)
		return true
	})

	msg := strings.TrimSpace(r.Message)
	if errSummary != "" && !strings.Contains(msg, errSummary) {
		msg = msg + ": " + logx.TruncateUTF8(errSummary, 200)
	}

	var detailStr string
	if len(detailMap) > 0 {
		if b, err := json.Marshal(detailMap); err == nil {
			detailStr = string(b)
		}
	}
	if stackText != "" {
		if detailStr != "" {
			detailStr += "\n\n" + stackText
		} else {
			detailStr = stackText
		}
	}
	ts := r.Time.Unix()
	if ts <= 0 {
		ts = h.c.now().Unix()
	}
	h.c.Record(wire.LogReportItem{
		Level:     lvl,
		Component: component,
		Message:   msg,
		Count:     1,
		FirstAt:   ts,
		LastAt:    ts,
		Detail:    detailStr,
	})
	return nil
}

func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, len(h.attrs)+len(attrs))
	copy(merged, h.attrs)
	copy(merged[len(h.attrs):], attrs)
	return &slogHandler{c: h.c, attrs: merged, groups: append([]string(nil), h.groups...)}
}

func (h *slogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	g := make([]string, len(h.groups)+1)
	copy(g, h.groups)
	g[len(h.groups)] = name
	return &slogHandler{c: h.c, attrs: append([]slog.Attr(nil), h.attrs...), groups: g}
}

func valueString(v slog.Value) string {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return strconv.FormatInt(v.Int64(), 10)
	case slog.KindUint64:
		return strconv.FormatUint(v.Uint64(), 10)
	case slog.KindBool:
		return strconv.FormatBool(v.Bool())
	case slog.KindFloat64:
		return strconv.FormatFloat(v.Float64(), 'f', -1, 64)
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().Format(time.RFC3339)
	default:
		return fmt.Sprint(v.Any())
	}
}
