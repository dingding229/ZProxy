package store

import (
	"context"

	"zproxy/internal/master/mod/ops"
)

// OpsRepository 为兼容入口和主控组装提供相同的数据库及可替换时钟。
func (s *Store) OpsRepository() *ops.Repository {
	if s == nil {
		return nil
	}
	return ops.NewRepository(s.Database, func() int64 { return Now() })
}

// Deprecated: 使用 mod/ops。
type AuditLog = ops.AuditLog

// Deprecated: 使用 mod/ops。
func (s *Store) CreateAuditLog(ctx context.Context, actor, action, target string, detail any, ip string) error {
	return s.OpsRepository().CreateAuditLog(ctx, actor, action, target, detail, ip)
}

// Deprecated: 使用 mod/ops。
func (s *Store) ListAuditLogs(ctx context.Context, limit int, beforeID int64) ([]AuditLog, error) {
	return s.OpsRepository().ListAuditLogs(ctx, limit, beforeID)
}

// Deprecated: 使用 mod/ops。
type Event = ops.StoredEvent

// Deprecated: 使用 mod/ops。
type EventFilter = ops.EventFilter

// Deprecated: 使用 mod/ops。
const (
	EventPlanQuota80        = ops.EventPlanQuota80
	EventPlanQuota100       = ops.EventPlanQuota100
	EventPlanExpiringSoon   = ops.EventPlanExpiringSoon
	EventPlanExpired        = ops.EventPlanExpired
	EventPlanStatusChanged  = ops.EventPlanStatusChanged
	EventInboundCertSkipped = ops.EventInboundCertSkipped
)

// Deprecated: 使用 mod/ops。
func (s *Store) CreateEvent(ctx context.Context, evType string, userID, userPlanID, nodeID int64, payload any) error {
	return s.OpsRepository().CreateEvent(ctx, evType, userID, userPlanID, nodeID, payload)
}

// Deprecated: 使用 mod/ops。
func (s *Store) CreateEventForInstance(ctx context.Context, expectedDBInstanceID, evType string, userID, userPlanID, nodeID int64, payload any) error {
	return s.OpsRepository().CreateEventForInstance(ctx, expectedDBInstanceID, evType, userID, userPlanID, nodeID, payload)
}

// Deprecated: 使用 mod/ops。
func (s *Store) ListEvents(ctx context.Context, f EventFilter) ([]Event, int, error) {
	return s.OpsRepository().ListEvents(ctx, f)
}

// Deprecated: 使用 mod/ops。
type AlertChannel = ops.AlertChannel

// Deprecated: 使用 mod/ops。
type AlertRule = ops.AlertRule

// Deprecated: 使用 mod/ops。
type AlertDelivery = ops.AlertDelivery

// Deprecated: 使用 mod/ops。
type AlertDeliveryFilter = ops.AlertDeliveryFilter

// Deprecated: 使用 mod/ops。
const (
	AlertChannelTelegram = ops.AlertChannelTelegram
	AlertChannelWebhook  = ops.AlertChannelWebhook
	AlertDeliverySent    = ops.AlertDeliverySent
	AlertDeliveryFailed  = ops.AlertDeliveryFailed
)

// Deprecated: 使用 mod/ops。
type ErrorLog = ops.ErrorLog

// Deprecated: 使用 mod/ops。
type ErrorLogUpsert = ops.ErrorLogUpsert

// Deprecated: 使用 mod/ops。
type ErrorLogUpsertResult = ops.ErrorLogUpsertResult

// Deprecated: 使用 mod/ops。
type ErrorLogFilter = ops.ErrorLogFilter

// Deprecated: 使用 mod/ops。
const (
	ErrorSourceMaster              = ops.ErrorSourceMaster
	ErrorSourceAgent               = ops.ErrorSourceAgent
	ErrorSourceWeb                 = ops.ErrorSourceWeb
	ErrorLogRetentionDays          = ops.ErrorLogRetentionDays
	ErrorLogMaxRows                = ops.ErrorLogMaxRows
	ErrorLogMaxDetailSize          = ops.ErrorLogMaxDetailSize
	SettingErrorLogAutoResolveDays = ops.SettingErrorLogAutoResolveDays
	DefaultErrorLogAutoResolveDays = ops.DefaultErrorLogAutoResolveDays
)

// Deprecated: 使用 mod/ops。
func (s *Store) UpsertErrorLogs(ctx context.Context, items []ErrorLogUpsert) ([]ErrorLogUpsertResult, error) {
	return s.OpsRepository().UpsertErrorLogs(ctx, items)
}

// Deprecated: 使用 mod/ops。
func (s *Store) ListErrorLogs(ctx context.Context, f ErrorLogFilter) ([]ErrorLog, int, error) {
	return s.OpsRepository().ListErrorLogs(ctx, f)
}

// Deprecated: 使用 mod/ops。
func (s *Store) ResolveErrorLog(ctx context.Context, id int64, resolved bool) error {
	return s.OpsRepository().ResolveErrorLog(ctx, id, resolved)
}

// Deprecated: 使用 mod/ops。
func (s *Store) LoadErrorLogAutoResolveDays(ctx context.Context) int {
	return s.OpsRepository().LoadErrorLogAutoResolveDays(ctx)
}
