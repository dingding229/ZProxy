// Package ops owns audit records, operational events, the issue collector and alert delivery.
package ops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/platform/db"
)

// Repository 复用主控连接、恢复屏障及测试时钟，不持有独立连接池。
type Repository struct {
	base *db.Database
	now  func() int64
}

func NewRepository(base *db.Database, now func() int64) *Repository {
	if base == nil {
		return nil
	}
	if now == nil {
		now = db.Now
	}
	return &Repository{base: base, now: now}
}

// InsertAuditTx 和 InsertEventTx 不提交或回滚事务；这些操作由业务调用者负责。
func InsertAuditTx(ctx context.Context, tx *sql.Tx, actor, action, target string, detail any, ip string, at int64) error {
	return insertAuditTx(ctx, tx, actor, action, target, detail, ip, at)
}

// InsertEventTx 保留调用方选择的序列化方式和业务时间戳。
func InsertEventTx(ctx context.Context, tx *sql.Tx, eventType string, userID, planID, nodeID int64, payloadJSON string, at int64) error {
	return insertEventTx(ctx, tx, eventType, userID, planID, nodeID, payloadJSON, at)
}

// NodeOfflineCheckInfo 是节点离线巡检所需的轻量投影（避免每 15 秒反序列化 sysinfo_json）。
type NodeOfflineCheckInfo struct {
	ID         int64
	Name       string
	Enabled    bool
	LastSeenAt int64
}

// MonitorReader 只提供巡检需要的投影，不允许告警服务修改节点、证书或探测配置。
type MonitorReader interface {
	ListNodeOfflineCheckInfo(context.Context) ([]NodeOfflineCheckInfo, error)
	AlertCertificates(context.Context) ([]CertificateExpiry, error)
	AlertQuotaNode(context.Context, int64) (QuotaNode, error)
	AlertProbeName(context.Context, int64) (string, error)
}

type CertificateExpiry struct {
	ID       int64
	Name     string
	NotAfter int64
}

type QuotaNode struct {
	ID         int64
	Name       string
	QuotaBytes int64
	// 在同一份节点快照上按需汇总，未启用额度时不查询流量。
	Summary func(context.Context, time.Time) (QuotaSummary, error)
}

type QuotaSummary struct{ PeriodStart, UsedBytes, QuotaBytes int64 }

// SecretCodec 由组装层注入现有密钥管理实现，保持原有密钥用途、编码及错误。
type SecretCodec struct {
	LoadOrCreateSecretKey func(string) ([]byte, error)
	DeriveSubKey          func([]byte, string) []byte
	EncryptSecret         func([]byte, []byte) (string, error)
	DecryptSecret         func([]byte, string) ([]byte, error)
}

// HTTPHooks 复用主控原有的请求解码、身份、限额、响应、日志及审计上下文。
type HTTPHooks struct {
	Session               func(context.Context) (username, tokenHash string, ok bool)
	ClientIP              func(*http.Request) string
	RequestID             func(*http.Request) string
	DecodeJSON            func(*http.Request, any) error
	DecodeOptionalJSON    func(*http.Request, any) error
	WriteJSON             func(http.ResponseWriter, int, any)
	WriteError            func(http.ResponseWriter, int, string, string)
	ServerError           func(http.ResponseWriter, *http.Request, string, error, ...any)
	Cursor                func(*http.Request, int) (int, int64, string)
	MaxOffset, MaxKeyword int
	Audit                 func(context.Context, string, string, string, any, string)
	RecordAudit           func(*http.Request, string, string, map[string]any)
	Collector             func() *Collector
	Now                   func() int64
}

type HTTP struct {
	HTTPHooks
	store            *Repository
	alerts           *Service
	log              *slog.Logger
	clientErrLimiter *clientErrorLimiter
}

func NewHTTP(repo *Repository, alerts *Service, log *slog.Logger, hooks HTTPHooks) *HTTP {
	return &HTTP{HTTPHooks: hooks, store: repo, alerts: alerts, log: log, clientErrLimiter: newClientErrorLimiter()}
}

type AuditLog struct {
	ID         int64
	Actor      string
	Action     string
	Target     string
	DetailJSON string
	IP         string
	CreatedAt  int64
}

type StoredEvent struct {
	ID         int64           `json:"id"`
	Type       string          `json:"type"`
	UserID     int64           `json:"user_id"`
	UserPlanID int64           `json:"user_plan_id"`
	NodeID     int64           `json:"node_id"`
	Payload    json.RawMessage `json:"payload"`
	CreatedAt  int64           `json:"created_at"`
}

type EventFilter struct {
	Type   string
	UserID int64
	NodeID int64
	Limit  int
	Offset int
}

const (
	EventPlanQuota80        = "plan.quota_80"
	EventPlanQuota100       = "plan.quota_100"
	EventPlanExpiringSoon   = "plan.expiring_soon"
	EventPlanExpired        = "plan.expired"
	EventPlanStatusChanged  = "plan.status_changed"
	EventInboundCertSkipped = "inbound.cert_skipped"
)

type AlertChannel struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Type         string          `json:"type"`
	Enabled      bool            `json:"enabled"`
	ConfigJSON   json.RawMessage `json:"config_json"`
	SecretEnc    string          `json:"-"`
	NeedsReentry bool            `json:"needs_reentry"`
	CreatedAt    int64           `json:"created_at"`
	UpdatedAt    int64           `json:"updated_at"`
}

type AlertRule struct {
	EventType       string          `json:"event_type"`
	Enabled         bool            `json:"enabled"`
	ChannelIDs      []int64         `json:"channel_ids"`
	ThresholdJSON   json.RawMessage `json:"threshold_json"`
	CooldownMinutes int             `json:"cooldown_minutes"`
	UpdatedAt       int64           `json:"updated_at"`
}

type AlertDelivery struct {
	ID          int64           `json:"id"`
	EventType   string          `json:"event_type"`
	Severity    string          `json:"severity"`
	SubjectKind string          `json:"subject_kind"`
	SubjectID   string          `json:"subject_id"`
	SubjectName string          `json:"subject_name"`
	Message     string          `json:"message"`
	PayloadJSON json.RawMessage `json:"payload_json"`
	DedupKey    string          `json:"dedup_key"`
	ChannelID   int64           `json:"channel_id"`
	ChannelName string          `json:"channel_name"`
	ChannelType string          `json:"channel_type"`
	Status      string          `json:"status"`
	Attempts    int             `json:"attempts"`
	Error       string          `json:"error"`
	CreatedAt   int64           `json:"created_at"`
}

type AlertDeliveryFilter struct {
	EventType string
	ChannelID int64
	Status    string
	Limit     int
	Offset    int
}

const (
	AlertChannelTelegram = "telegram"
	AlertChannelWebhook  = "webhook"

	AlertDeliverySent   = "sent"
	AlertDeliveryFailed = "failed"
)

// ErrorLog 表示问题库中的一条聚合错误/警告记录。
type ErrorLog struct {
	ID                   int64  `json:"id"`
	Source               string `json:"source"`
	NodeID               int64  `json:"node_id"`
	NodeName             string `json:"node_name,omitempty"`
	Level                string `json:"level"`
	Component            string `json:"component"`
	Message              string `json:"message"`
	Fingerprint          string `json:"fingerprint"`
	Count                int64  `json:"count"`
	FirstAt              int64  `json:"first_at"`
	LastAt               int64  `json:"last_at"`
	LastRequestID        string `json:"last_request_id"`
	Detail               string `json:"detail"`
	ResolvedAt           int64  `json:"resolved_at"`
	MasterVersion        string `json:"master_version,omitempty"`
	AgentVersion         string `json:"agent_version,omitempty"`
	CurrentAgentVersion  string `json:"-"`
	ResolutionReason     string `json:"resolution_reason,omitempty"`
	OccurredInOldVersion string `json:"occurred_in_old_version,omitempty"`
}

// ErrorLogUpsert 是批量写入/聚合问题库的输入项。
type ErrorLogUpsert struct {
	Source        string
	NodeID        int64
	Level         string
	Component     string
	Message       string
	Fingerprint   string
	Count         int64
	FirstAt       int64
	LastAt        int64
	LastRequestID string
	Detail        string
	MasterVersion string
	AgentVersion  string
}

// ErrorLogUpsertResult 返回写入后的聚合状态，供告警判定使用。
type ErrorLogUpsertResult struct {
	ID          int64
	Fingerprint string
	IsNew       bool
	Count       int64
}

// ErrorLogFilter 是查询问题库的筛选条件。
type ErrorLogFilter struct {
	Source   string // "" | master | agent | web
	Level    string // "" | warn | error
	NodeID   int64  // 0 表示不限
	Resolved string // "" | all | unresolved | resolved
	Query    string // 关键字（匹配 message / component / last_request_id）
	Limit    int
	Offset   int
}

const (
	ErrorSourceMaster = "master"
	ErrorSourceAgent  = "agent"
	ErrorSourceWeb    = "web"

	ErrorLogRetentionDays          = 30
	ErrorLogMaxRows                = 5000
	ErrorLogMaxDetailSize          = 8192
	SettingErrorLogAutoResolveDays = "error_logs_auto_resolve_days"
	DefaultErrorLogAutoResolveDays = 7
)

// Severity 表示告警级别。
type Severity string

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

// EventSystemError 系统错误告警事件类型（LOG1）。
const EventSystemError = "system_error"

// EventSpec 描述单类事件的静态元数据与默认规则配置。
type EventSpec struct {
	Type            string          `json:"event_type"`
	Category        string          `json:"category"` // node | user | cert | probe | security | access
	Label           string          `json:"label"`
	Description     string          `json:"description"`
	DefaultEnabled  bool            `json:"default_enabled"`
	DefaultCooldown int             `json:"default_cooldown_minutes"`
	DefaultThresh   json.RawMessage `json:"default_threshold"`
	IsRecovery      bool            `json:"is_recovery"`
	ThresholdKind   string          `json:"threshold_kind"` // none | minutes | percents | days | consecutive | login_failed
}

// RuleView 是返回给前端的完整事件规则视图（合并默认元数据与持久化配置）。
type RuleView struct {
	EventType       string          `json:"event_type"`
	Category        string          `json:"category"`
	Label           string          `json:"label"`
	Description     string          `json:"description"`
	IsRecovery      bool            `json:"is_recovery"`
	ThresholdKind   string          `json:"threshold_kind"`
	Enabled         bool            `json:"enabled"`
	ChannelIDs      []int64         `json:"channel_ids"`
	Threshold       json.RawMessage `json:"threshold"`
	CooldownMinutes int             `json:"cooldown_minutes"`
	UpdatedAt       int64           `json:"updated_at"`
}

// ThresholdConfig 解析各类型阈值配置。
type ThresholdConfig struct {
	Minutes       int   `json:"minutes,omitempty"`
	Percents      []int `json:"percents,omitempty"`
	Days          int   `json:"days,omitempty"`
	Consecutive   int   `json:"consecutive,omitempty"`
	Count         int   `json:"count,omitempty"`
	WindowMinutes int   `json:"window_minutes,omitempty"`
}

// AllEventSpecs 返回按界面展示顺序排列的全部事件元数据。
func AllEventSpecs() []EventSpec {
	return allEventSpecs()
}

// LookupEventSpec 查询指定事件类型的静态定义。
func LookupEventSpec(eventType string) (EventSpec, bool) {
	return lookupEventSpec(eventType)
}

// ValidateThreshold 校验并规范化指定事件类型的阈值 JSON。
func ValidateThreshold(spec EventSpec, raw json.RawMessage) (json.RawMessage, error) {
	return validateThreshold(spec, raw)
}

// TelegramConfig 保存 Telegram Bot 渠道的非敏感配置（bot_token 单独加密存储）。
type TelegramConfig struct {
	ChatID     string `json:"chat_id"`
	APIBaseURL string `json:"api_base_url,omitempty"`
}

// WebhookConfig 保存通用 Webhook 渠道的非敏感配置（secret 单独加密存储）。
type WebhookConfig struct {
	URL string `json:"url"`
}

// WebhookPayload 是发送给 Webhook 的标准 JSON 负载。
type WebhookPayload struct {
	Event      string            `json:"event"`
	Severity   Severity          `json:"severity"`
	IsRecovery bool              `json:"is_recovery"`
	Subject    Subject           `json:"subject"`
	Message    string            `json:"message"`
	Fields     map[string]string `json:"fields,omitempty"`
	Timestamp  int64             `json:"timestamp"`
}

const (
	DefaultTelegramAPIBase = "https://api.telegram.org"
	SignatureHeader        = "X-ZProxy-Signature"
)

// SignWebhookPayload 计算 Webhook HMAC-SHA256 签名头值（sha256=<hex>）。
func SignWebhookPayload(secret string, body []byte) string {
	return signWebhookPayload(secret, body)
}

// MaskSecret 对敏感凭据做脱敏展示，日志与 API 均不得暴露明文。
func MaskSecret(hasSecret bool) string {
	return maskSecret(hasSecret)
}

// ChannelView 是返回给 API/前端的安全渠道视图（不包含明文或密文凭据）。
type ChannelView struct {
	ID           int64           `json:"id"`
	Name         string          `json:"name"`
	Type         string          `json:"type"`
	Enabled      bool            `json:"enabled"`
	Config       json.RawMessage `json:"config"`
	HasSecret    bool            `json:"has_secret"`
	SecretMasked string          `json:"secret_masked"`
	NeedsReentry bool            `json:"needs_reentry"`
	CreatedAt    int64           `json:"created_at"`
	UpdatedAt    int64           `json:"updated_at"`
}

// ChannelInput 是创建/更新渠道的请求输入。
type ChannelInput struct {
	Name        string          `json:"name"`
	Type        string          `json:"type"`
	Enabled     *bool           `json:"enabled,omitempty"`
	Config      json.RawMessage `json:"config"`
	Secret      string          `json:"secret,omitempty"`
	ClearSecret bool            `json:"clear_secret,omitempty"`
}

// RuleUpdateInput 是更新单条告警规则的请求输入。
type RuleUpdateInput struct {
	Enabled         *bool           `json:"enabled,omitempty"`
	ChannelIDs      []int64         `json:"channel_ids,omitempty"`
	Threshold       json.RawMessage `json:"threshold,omitempty"`
	CooldownMinutes *int            `json:"cooldown_minutes,omitempty"`
}

// TestResult 是测试渠道发送的返回结果。
type TestResult struct {
	OK       bool   `json:"ok"`
	Status   string `json:"status"`
	Attempts int    `json:"attempts"`
	Error    string `json:"error,omitempty"`
}

type Option func(*Service)

type Service struct {
	store           *Repository
	reader          MonitorReader
	codec           SecretCodec
	dataDir         string
	log             *slog.Logger
	now             func() time.Time
	httpClient      *http.Client
	telegramBaseURL string
	retryBaseDelay  time.Duration
	maxRetries      int
	syncDispatch    bool
	isNodeOnline    func(nodeID int64) bool

	keyMu           sync.Mutex
	masterKey       []byte
	masterKeyPinned bool
	alertKey        []byte

	ruleMu          sync.RWMutex
	ruleGen         uint64
	ruleCache       map[string]RuleView
	ruleCacheLoaded bool
	ruleLoadHook    func() // 仅测试用：在 ListRules 返回后、回填缓存前触发屏障

	dedupMu  sync.Mutex
	lastSent map[string]int64

	// 监控状态
	monMu             sync.Mutex
	offlineSince      map[int64]int64
	alertedOffline    map[int64]bool
	seenOnline        map[int64]bool
	probeFailCounts   map[string]int
	loginFailAttempts map[[32]byte][]int64

	baseCtx    context.Context
	baseCancel context.CancelFunc
	wg         sync.WaitGroup
	monWg      sync.WaitGroup
}

const (
	AlertKeyPurpose = "zproxy-alert-channel-v1"
)

var (
	ErrChannelNeedsReentry = errors.New("alerts: channel secret requires re-entry")
	ErrUnknownEventType    = errors.New("alerts: unknown event type")
)

func WithNow(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

func WithHTTPClient(c *http.Client) Option {
	return func(s *Service) {
		if c != nil {
			s.httpClient = c
		}
	}
}

func WithRetryBaseDelay(d time.Duration) Option {
	return func(s *Service) {
		if d >= 0 {
			s.retryBaseDelay = d
		}
	}
}

func WithSyncDispatch(syncMode bool) Option {
	return func(s *Service) {
		s.syncDispatch = syncMode
	}
}

func WithIsNodeOnline(fn func(nodeID int64) bool) Option {
	return func(s *Service) {
		s.isNodeOnline = fn
	}
}

func NewService(st *Repository, reader MonitorReader, codec SecretCodec, dataDir string, log *slog.Logger, opts ...Option) *Service {
	return newService(st, reader, codec, dataDir, log, opts...)
}

// DefaultService 返回当前注册为默认分发器的 *Service（未注册或非 *Service 时返回 nil）。
func DefaultService() *Service {
	defaultMu.RLock()
	e := defaultEmitter
	defaultMu.RUnlock()
	if svc, ok := e.(*Service); ok {
		return svc
	}
	return nil
}

// Entry 表示一条待聚合入库的问题记录。
type Entry struct {
	Source        string
	NodeID        int64
	NodeName      string
	AgentVersion  string
	Level         string // warn | error
	Component     string
	Message       string
	Fingerprint   string
	Count         int64
	FirstAt       int64
	LastAt        int64
	LastRequestID string
	Detail        string
}

// Stats 返回收集器的内部运行统计。
type Stats struct {
	Dropped     uint64 `json:"dropped"`
	WriteErrors uint64 `json:"write_errors"`
	Buffered    int    `json:"buffered"`
}

// CollectorOption 配置 Collector。
type CollectorOption func(*Collector)

// Collector 聚合来自主控 slog、Agent 上报与前端上报的 Warn/Error 并批量写入 error_logs。
type Collector struct {
	store         *Repository
	flushInterval time.Duration
	maxBuffer     int
	now           func() time.Time
	emitAlert     func(ctx context.Context, ev Event)

	mu          sync.Mutex
	buf         map[string]*Entry
	flushMu     sync.Mutex // 串行化后台 flush / FlushNow / Close
	dropped     atomic.Uint64
	writeErrors atomic.Uint64
	lastErrAt   atomic.Int64
	paused      atomic.Bool
	closed      atomic.Bool

	alertMu         sync.Mutex
	recentHits      map[string]*burstRing
	lastAlertDay    map[string]int32 // YYYYMMDD 整数，避免字符串分配
	lastRecentPrune time.Time
	lastAlertPrune  time.Time

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
	notifyCh chan struct{}
	started  atomic.Bool
}

const (
	DefaultFlushInterval = 5 * time.Second
	DefaultMaxBuffer     = 1024
	DefaultMaxDetail     = ErrorLogMaxDetailSize
)

// WithSkipCollector 标记该上下文中的日志不再触发问题库入库（防止递归或去重）。
func WithSkipCollector(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, skipCollectorKey{}, true)
}

func WithMaxBuffer(n int) CollectorOption {
	return func(c *Collector) {
		if n > 0 {
			c.maxBuffer = n
		}
	}
}

func WithCollectorNow(fn func() time.Time) CollectorOption {
	return func(c *Collector) {
		if fn != nil {
			c.now = fn
		}
	}
}

func WithAlertEmitter(fn func(ctx context.Context, ev Event)) CollectorOption {
	return func(c *Collector) {
		c.emitAlert = fn
	}
}

// NewCollector 创建一个问题库收集器。
func NewCollector(st *Repository, opts ...CollectorOption) *Collector {
	return newCollector(st, opts...)
}
