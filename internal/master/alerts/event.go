// Package alerts 提供告警事件发射接口桩（正式实现由 w2 V9A 提供，合并时以 w2 为准）。
package alerts

import (
	"context"
	"log/slog"
	"sync"
)

// 事件类型常量（与 V9-batch.md V9A/V9B/V9C 约定一致）。
const (
	EventOnlineIPExceeded = "online_ip_exceeded"
	EventAccessRuleHit    = "access_rule_hit"
)

// Event 表示一条待发送的告警事件。
type Event struct {
	Type     string         `json:"type"`
	Severity string         `json:"severity"` // info | warning | critical
	Subject  string         `json:"subject"`
	Message  string         `json:"message"`
	Fields   map[string]any `json:"fields,omitempty"`
}

var (
	emitterMu sync.RWMutex
	emitterFn func(ctx context.Context, ev Event)
)

// SetEmitter 允许在运行期或单元测试中注册实际告警发射器。
func SetEmitter(fn func(ctx context.Context, ev Event)) {
	emitterMu.Lock()
	emitterFn = fn
	emitterMu.Unlock()
}

// Emit 发射一条告警事件；未注册实际分发器时仅记录结构化调试日志。
func Emit(ctx context.Context, ev Event) {
	emitterMu.RLock()
	fn := emitterFn
	emitterMu.RUnlock()
	if fn != nil {
		fn(ctx, ev)
		return
	}
	slog.Default().Debug("alert event emitted (stub)",
		"type", ev.Type,
		"severity", ev.Severity,
		"subject", ev.Subject,
		"message", ev.Message,
	)
}
