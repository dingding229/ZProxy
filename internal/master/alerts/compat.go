// Package alerts 保留 B1 迁移前的调用入口。新代码使用 mod/ops。
package alerts

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
)

// Deprecated: 使用 mod/ops。
type Severity = ops.Severity

// Deprecated: 使用 mod/ops。
type Subject = ops.Subject

// Deprecated: 使用 mod/ops。
type Event = ops.Event

// Deprecated: 使用 mod/ops。
type Emitter = ops.Emitter

// Deprecated: 使用 mod/ops。
const (
	SeverityInfo               = ops.SeverityInfo
	SeverityWarning            = ops.SeverityWarning
	SeverityCritical           = ops.SeverityCritical
	EventNodeOffline           = ops.EventNodeOffline
	EventNodeRecovered         = ops.EventNodeRecovered
	EventConfigApplyFailed     = ops.EventConfigApplyFailed
	EventKernelCrash           = ops.EventKernelCrash
	EventUserTraffic           = ops.EventUserTraffic
	EventUserExpiring          = ops.EventUserExpiring
	EventUserExpired           = ops.EventUserExpired
	EventNodeQuota             = ops.EventNodeQuota
	EventCertExpiring          = ops.EventCertExpiring
	EventCertRenewFailed       = ops.EventCertRenewFailed
	EventProbeFailed           = ops.EventProbeFailed
	EventOnlineIPExceeded      = ops.EventOnlineIPExceeded
	EventAccessRuleHit         = ops.EventAccessRuleHit
	EventAdminLoginNewIP       = ops.EventAdminLoginNewIP
	EventAdminLoginFailed      = ops.EventAdminLoginFailed
	EventAdminPathChanged      = ops.EventAdminPathChanged
	EventMasterUpdateAvailable = ops.EventMasterUpdateAvailable
	EventSubscriptionLeak      = ops.EventSubscriptionLeak
	EventBackupUploadFailed    = ops.EventBackupUploadFailed
	EventIPBlockAutoBan        = ops.EventIPBlockAutoBan
	EventPortGuardAlert        = ops.EventPortGuardAlert
)

// Deprecated: 使用 mod/ops。
func SetDefault(e Emitter) {
	ops.SetDefault(e)
}

// Deprecated: 使用 mod/ops。
func Emit(ctx context.Context, ev Event) {
	ops.Emit(ctx, ev)
}

// Deprecated: 使用 mod/ops。
func DefaultService() *Service {
	return ops.DefaultService()
}

// Deprecated: 使用 mod/ops。
type EventSpec = ops.EventSpec

// Deprecated: 使用 mod/ops。
type RuleView = ops.RuleView

// Deprecated: 使用 mod/ops。
type ThresholdConfig = ops.ThresholdConfig

// Deprecated: 使用 mod/ops。
func AllEventSpecs() []EventSpec {
	return ops.AllEventSpecs()
}

// Deprecated: 使用 mod/ops。
func LookupEventSpec(eventType string) (EventSpec, bool) {
	return ops.LookupEventSpec(eventType)
}

// Deprecated: 使用 mod/ops。
func ValidateThreshold(spec EventSpec, raw json.RawMessage) (json.RawMessage, error) {
	return ops.ValidateThreshold(spec, raw)
}

// Deprecated: 使用 mod/ops。
type TelegramConfig = ops.TelegramConfig

// Deprecated: 使用 mod/ops。
type WebhookConfig = ops.WebhookConfig

// Deprecated: 使用 mod/ops。
type WebhookPayload = ops.WebhookPayload

// Deprecated: 使用 mod/ops。
const (
	DefaultTelegramAPIBase = ops.DefaultTelegramAPIBase
	SignatureHeader        = ops.SignatureHeader
)

// Deprecated: 使用 mod/ops。
func SignWebhookPayload(secret string, body []byte) string {
	return ops.SignWebhookPayload(secret, body)
}

// Deprecated: 使用 mod/ops。
func MaskSecret(hasSecret bool) string {
	return ops.MaskSecret(hasSecret)
}

// Deprecated: 使用 mod/ops。
type ChannelView = ops.ChannelView

// Deprecated: 使用 mod/ops。
type ChannelInput = ops.ChannelInput

// Deprecated: 使用 mod/ops。
type RuleUpdateInput = ops.RuleUpdateInput

// Deprecated: 使用 mod/ops。
type TestResult = ops.TestResult

// Deprecated: 使用 mod/ops。
type Option = ops.Option

// Deprecated: 使用 mod/ops。
type Service = ops.Service

// Deprecated: 使用 mod/ops。
const (
	AlertKeyPurpose = ops.AlertKeyPurpose
)

// Deprecated: 使用 mod/ops。
var (
	ErrChannelNeedsReentry = ops.ErrChannelNeedsReentry
	ErrUnknownEventType    = ops.ErrUnknownEventType
)

// Deprecated: 使用 mod/ops。
func WithNow(fn func() time.Time) Option {
	return ops.WithNow(fn)
}

// Deprecated: 使用 mod/ops。
func WithHTTPClient(c *http.Client) Option {
	return ops.WithHTTPClient(c)
}

// Deprecated: 使用 mod/ops。
func WithRetryBaseDelay(d time.Duration) Option {
	return ops.WithRetryBaseDelay(d)
}

// Deprecated: 使用 mod/ops。
func WithSyncDispatch(syncMode bool) Option {
	return ops.WithSyncDispatch(syncMode)
}

// Deprecated: 使用 mod/ops。
func WithIsNodeOnline(fn func(nodeID int64) bool) Option {
	return ops.WithIsNodeOnline(fn)
}

// Deprecated: 使用 mod/ops。
func NewService(st *store.Store, dataDir string, log *slog.Logger, opts ...Option) *Service {
	return ops.NewService(st.OpsRepository(), st, ops.SecretCodec{
		LoadOrCreateSecretKey: auth.LoadOrCreateSecretKey,
		DeriveSubKey:          auth.DeriveSubKey,
		EncryptSecret:         auth.EncryptSecret,
		DecryptSecret:         auth.DecryptSecret,
	}, dataDir, log, opts...)
}

// Deprecated: 使用 mod/ops。
const (
	EventSystemError = ops.EventSystemError
)
