package alerts

import (
	"context"
	"sync"
)

// Severity 表示告警级别。
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// 事件类型常量：覆盖 V9-batch.md 中 V9A 列出的全部事件，并包含 V9B / V9C 事件。
const (
	EventNodeOffline           = "node_offline"
	EventNodeRecovered         = "node_recovered"
	EventConfigApplyFailed     = "config_apply_failed"
	EventKernelCrash           = "kernel_crash"
	EventUserTraffic           = "user_traffic"
	EventUserExpiring          = "user_expiring"
	EventUserExpired           = "user_expired"
	EventNodeQuota             = "node_quota"
	EventCertExpiring          = "cert_expiring"
	EventCertRenewFailed       = "cert_renew_failed"
	EventProbeFailed           = "probe_failed"
	EventOnlineIPExceeded      = "online_ip_exceeded"
	EventAccessRuleHit         = "access_rule_hit"
	EventAdminLoginNewIP       = "admin_login_new_ip"
	EventAdminLoginFailed      = "admin_login_failed"
	EventAdminPathChanged      = "admin_path_changed"
	EventMasterUpdateAvailable = "master_update_available"
	EventSubscriptionLeak      = "subscription_leak"
	EventBackupUploadFailed    = "backup_upload_failed"
	EventIPBlockAutoBan        = "ip_block_auto_ban"
	EventPortGuardAlert        = "port_guard_alert"
)

// Subject 描述告警关联的对象（类型 + ID + 名称）。
type Subject struct {
	Kind string `json:"kind"` // node | user | cert | probe | admin | system
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Event 是告警通知的统一事件结构。
type Event struct {
	Type       string            `json:"type"`
	Severity   Severity          `json:"severity"`
	Subject    Subject           `json:"subject"`
	Message    string            `json:"message"`
	Fields     map[string]string `json:"fields,omitempty"`
	IsRecovery bool              `json:"is_recovery,omitempty"`
	DedupKey   string            `json:"dedup_key,omitempty"`
}

// Emitter 是告警事件的接收处理器接口。
type Emitter interface {
	Emit(ctx context.Context, ev Event)
}

var (
	defaultMu      sync.RWMutex
	defaultEmitter Emitter
)

// SetDefault 注册全局默认告警分发器（传入 nil 可清空，便于测试隔离）。
func SetDefault(e Emitter) {
	defaultMu.Lock()
	defaultEmitter = e
	defaultMu.Unlock()
}

// Emit 向全局默认告警分发器发送事件；未注册时静默忽略。
func Emit(ctx context.Context, ev Event) {
	defaultMu.RLock()
	e := defaultEmitter
	defaultMu.RUnlock()
	if e != nil {
		e.Emit(ctx, ev)
	}
}
