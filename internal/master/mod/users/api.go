// Package users 管理用户、用户端口、批量操作与门户身份。
package users

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"zproxy/internal/master/config"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/mod/auth"
	"zproxy/internal/master/mod/ops"
	"zproxy/internal/platform/db"
	"zproxy/internal/wire"
)

type User struct {
	ID                int64
	Name              string
	Enabled           bool
	SubToken          string
	SubEntries        string // direct | relay | both
	UUID              string
	SSKey             string
	AnyTLSPass        string
	SocksUser         string
	SocksPass         string
	SnellPSK          string
	ShadowTLSPass     string
	Note              string
	MaxOnlineIPs      *int   // nil=继承套餐, 0=不限, >0=用户覆盖上限（V9B）
	OnlineIPAction    string // ""=继承套餐 | alert | reject（V9B）
	PasswordHash      string
	LoginEnabled      bool
	TOTPSecretEnc     string
	TOTPEnabled       bool
	CredentialVersion int64
	ExtSourcesAllowed string // inherit | allow | deny
	ExtMergeEnabled   bool
	ExtMergePosition  string // before | after
	LastActiveAt      int64
	CreatedAt         int64
	UpdatedAt         int64
}

var ErrPortRangeExhausted = errors.New("store: port range exhausted")

const (
	ExtSourcesAllowedInherit = "inherit"
	ExtMergePositionAfter    = "after"
	SubEntriesBoth           = "both"
)

type Repository struct {
	*db.Database
	Now func() int64
	TxHooks
	InvalidateOnlineIPLimitsCache func()
	ValidExtSourcesAllowed        func(string) bool
	ValidExtMergePosition         func(string) bool
}

// TxHooks 的写回调只使用调用方传入的事务，不单独提交。
type TxHooks struct {
	BumpNodes               func(context.Context, *sql.Tx, []int64, int64) ([]int64, error)
	BumpRelays              func(context.Context, *sql.Tx, []int64, int64) ([]int64, error)
	AuthorizedUsers         func(context.Context, *sql.Tx, int64) ([]int64, error)
	ClearAccessRules        func(context.Context, *sql.Tx, int64) error
	ClearSubFetchIPs        func(context.Context, *sql.Tx, int64) error
	AuthorizedSQL, ScopeSQL func(string, string) string
}

func SyncInboundUserPortsTx(ctx context.Context, tx *sql.Tx, h TxHooks, id int64) error {
	return (&Repository{TxHooks: h}).syncInboundUserPortsTx(ctx, tx, id)
}

func SyncInboundUserPortsWithDiffTx(ctx context.Context, tx *sql.Tx, h TxHooks, id int64) (bool, error) {
	return (&Repository{TxHooks: h}).syncInboundUserPortsWithDiffTx(ctx, tx, id)
}

func SyncAllRangeInboundsTx(ctx context.Context, tx *sql.Tx, h TxHooks, now func() int64) error {
	return (&Repository{TxHooks: h, Now: now}).syncAllRangeInboundsTx(ctx, tx)
}

// ClearCandidateSessions 清理待恢复数据库中的会话。
func ClearCandidateSessions(ctx context.Context, candidate *sql.DB) error {
	return clearCandidateSessions(ctx, candidate)
}

// 以下为跨域只读投影和批量操作入参。套餐的持久化和计算仍由原领域实现。
type Plan struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	QuotaBytes     int64   `json:"quota_bytes"`
	PeriodKind     string  `json:"period_kind"`
	PeriodDays     int     `json:"period_days"`
	ResetDay       int     `json:"reset_day"`
	CountMode      string  `json:"count_mode"`
	Multiplier     float64 `json:"multiplier"`
	RateMbps       float64 `json:"rate_mbps"`
	MaxConns       int     `json:"max_conns"`
	MaxOnlineIPs   int     `json:"max_online_ips"`
	OnlineIPAction string  `json:"online_ip_action"`
	DurationDays   int     `json:"duration_days"`
	Sort           int     `json:"sort"`
	Note           string  `json:"note"`
	SubNodeIDs     []int64 `json:"sub_node_ids"`
	UserCount      int     `json:"user_count"`
	CreatedAt      int64   `json:"created_at"`
	UpdatedAt      int64   `json:"updated_at"`
}

type UserPlan struct {
	ID              int64   `json:"id"`
	UserID          int64   `json:"user_id"`
	PlanID          int64   `json:"plan_id"`
	PlanName        string  `json:"plan_name"`
	QuotaBytes      int64   `json:"quota_bytes"`
	PeriodKind      string  `json:"period_kind"`
	PeriodDays      int     `json:"period_days"`
	ResetDay        int     `json:"reset_day"`
	CountMode       string  `json:"count_mode"`
	Multiplier      float64 `json:"multiplier"`
	RateMbps        float64 `json:"rate_mbps"`
	MaxConns        int     `json:"max_conns"`
	StartsAt        int64   `json:"starts_at"`
	ExpiresAt       int64   `json:"expires_at"`
	Priority        int     `json:"priority"`
	Status          string  `json:"status"`
	Warned80        bool    `json:"warned_80"`
	Warned100       bool    `json:"warned_100"`
	WarnedExpiring  bool    `json:"warned_expiring"`
	LastPeriodStart int64   `json:"last_period_start"`
	DeactivatedAt   int64   `json:"deactivated_at"`
	Note            string  `json:"note"`
	CreatedAt       int64   `json:"created_at"`
	UpdatedAt       int64   `json:"updated_at"`

	// 当前周期用量（查询时按当前周期实时填充）
	PeriodStart int64 `json:"period_start"`
	PeriodEnd   int64 `json:"period_end"`
	UsedBytes   int64 `json:"used_bytes"`
	ExtraBytes  int64 `json:"extra_bytes"`
}

type UserPlanSummary struct {
	ID          int64  `json:"id"`
	PlanID      int64  `json:"plan_id"`
	PlanName    string `json:"plan_name"`
	UsedBytes   int64  `json:"used_bytes"`
	QuotaBytes  int64  `json:"quota_bytes"`
	ExtraBytes  int64  `json:"extra_bytes"`
	ExpiresAt   int64  `json:"expires_at"`
	Status      string `json:"status"`
	Priority    int    `json:"priority"`
	PeriodStart int64  `json:"period_start"`
	PeriodEnd   int64  `json:"period_end"`
}

type CreateUserPlanRequest struct {
	UserID       int64
	PlanID       int64
	StartsAt     int64  // 0 表示 Now()
	ExpiresAt    *int64 // nil 表示按模板 duration_days 计算；0 表示永久
	DurationDays *int   // 可选覆盖默认时长
	Priority     int
	Note         string
}

type TrafficPoint struct {
	Time int64 `json:"time"`
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type TrafficPair struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

type UserOnlineNode struct {
	NodeID int64    `json:"node_id"`
	Conns  int      `json:"conns"`
	IPs    []string `json:"ips"`
}

type SubTarget struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Implemented bool   `json:"implemented"`
	URL         string `json:"url"`
}

type OnlineSummary struct {
	Online bool
	Conns  int
}

type VisitorIP struct {
	IP       string
	LastSeen int64
}

type Reader interface {
	ListNodeIDsAffectedByUserOutbound(context.Context, int64) ([]int64, error)
	HasUserSubOrder(context.Context, int64) (bool, error)
	GetUserTotalTraffic(context.Context, int64) (int64, int64, error)
	GetPlan(context.Context, int64) (Plan, error)
	ListUserPlans(context.Context, int64, int64, *time.Location) ([]UserPlan, error)
	GetUserPlanSummaries(context.Context, int64, *time.Location) (map[int64][]UserPlanSummary, error)
	UserTrafficTotals(context.Context, int64, int64) (map[int64]TrafficPair, map[int64]TrafficPair, error)
	QueryTrafficSeries(context.Context, int64, int64, int64, int64, int64, string) ([]TrafficPoint, error)
	ComputeAllUsersSubRisk(context.Context) (map[int64]string, error)
	ComputeUserSubRisk(context.Context, int64) (string, error)
	InboundProtocol(context.Context, int64) (string, error)
}

type PlanActions interface {
	BatchRenewUserPlans(context.Context, []UserPlan, int, int64, *time.Location) ([]UserPlan, []int64, error)
	BatchAddUserPlanTraffic(context.Context, []UserPlan, int64, int64, *time.Location) ([]UserPlan, []int64, error)
	BatchResetUserPlanUsage(context.Context, []UserPlan, int64, *time.Location) ([]UserPlan, []int64, error)
	ChangeUserPlans(context.Context, int64, []UserPlan, Plan, bool, int64, *time.Location) (UserPlan, []int64, error)
	CreateUserPlan(context.Context, CreateUserPlanRequest, *time.Location) (UserPlan, []int64, error)
	CheckAddTrafficOverflow(UserPlan, int64) error
	CalcChangedPlanExpiry([]UserPlan, Plan, bool, int64) (int64, error)
}

type Transport interface {
	NotifyConfigChanged(int64)
	Send(int64, wire.Type, any) error
	ReconcileOnlineIPPolicies(context.Context)
	OnlineUsersSummary() map[int64]OnlineSummary
	UserOnlineNodes(int64) []UserOnlineNode
}

type HTTP struct {
	ops.HTTPHooks
	Reader    Reader
	Plans     PlanActions
	Store     *Repository
	Auth      *auth.Service
	Config    *config.Config
	Log       *slog.Logger
	Hub       Transport
	Geo       *ipgeo.Service
	BaseCtx   context.Context
	Batch     func() *BatchManager
	SetBatch  func(*BatchManager)
	Portal    *PortalManager
	Evaluator interface {
		EvaluateUsers(context.Context, []int64)
	}
	AdminPath, PortalPath                                                         func() string
	StatusPageEnabled                                                             func() bool
	Acquire                                                                       func(string) (func(), bool)
	ParseIDParam                                                                  func(*http.Request, string) (int64, error)
	IsClientDisconnect                                                            func(*http.Request, error) bool
	ServerErrorWithCode                                                           func(http.ResponseWriter, *http.Request, int, string, string, string, error, ...any)
	AuditLogin429                                                                 func(context.Context, string, string, string, string, string, string)
	AuditLoginFailure                                                             func(context.Context, string, string, string, string, string, map[string]any)
	AuditUserPlanAction                                                           func(context.Context, string, string, int64, string, map[string]any, string)
	ValidateOnlineIPAction                                                        func(string, bool) (string, bool)
	ValidSubEntries                                                               func(string) bool
	DayStartUnix, MonthStartUnix                                                  func(int64, *time.Location) int64
	CalcExpiryFromBase                                                            func(int64, int) (int64, error)
	ErrTrafficOverflow, ErrLimitExceeded, ErrUserPlanConflict, ErrInvalidUserPlan error
	MaxBatchTrafficBytes                                                          int64
	PlanStatusActive, PlanStatusExpired, SubRiskNone                              string
	ApplyChange, NotifyBumpedNodes                                                func(context.Context, ...int64)
	SchedulePlanAccessRulesPush                                                   func()
	LoadUserPlanSummariesForDetail                                                func(context.Context, int64) []UserPlanSummary
	Visitors                                                                      func(context.Context) (func([]string) []string, error)
	OnlineVisitors                                                                func(context.Context, int64) ([]VisitorIP, error)
	BuildUserSubURL                                                               func(*http.Request, string) string
	Targets                                                                       func(string) []SubTarget
	Preview                                                                       func(context.Context, User, string) (string, any, error)
	ClearUserAlertCooldown                                                        func(int64)
}

func (s *HTTP) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/inbounds/{id}/socks-accounts", s.handleListInboundSocksAccounts)
	mux.HandleFunc("GET /api/users", s.handleListUsers)
	mux.HandleFunc("POST /api/users", s.HandleCreateUser)
	mux.HandleFunc("POST /api/users/batch", s.HandleBatchUsers)
	mux.HandleFunc("GET /api/users/{id}", s.handleGetUser)
	mux.HandleFunc("PUT /api/users/{id}", s.HandleUpdateUser)
	mux.HandleFunc("DELETE /api/users/{id}", s.handleDeleteUser)
	mux.HandleFunc("PUT /api/users/{id}/socks-credentials", s.handleUpdateUserSocksCredentials)
	mux.HandleFunc("POST /api/users/{id}/reset-credentials", s.handleResetUserCredentials)
	mux.HandleFunc("POST /api/users/{id}/reset-sub-token", s.HandleResetUserSubToken)
}

// FailureCounts 在同一把锁下读取账号与来源的失败计数桶数量。
func (p *PortalManager) FailureCounts() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.fails), len(p.globalFails)
}

func (m *BatchManager) CacheState() (bool, int) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	return m.maintaining, len(m.entries)
}

func (m *BatchManager) LockExecution()   { m.execMu.Lock() }
func (m *BatchManager) UnlockExecution() { m.execMu.Unlock() }

// SetCapacity 和 SetClock 仅可在没有请求执行时配置。
func (m *BatchManager) SetCapacity(n int)             { m.maxCap = n }
func (m *BatchManager) SetClock(now func() time.Time) { m.now = now }

// UserColumns 与 ScanUser 供尚未迁移的授权和订阅查询使用。
const UserColumns = `id, name, enabled, sub_token, sub_entries, uuid, ss_key, anytls_pass,
	socks_user, socks_pass, snell_psk, shadowtls_pass, note, max_online_ips, online_ip_action, password_hash, login_enabled, totp_secret_enc, totp_enabled, credential_version, ext_sources_allowed, ext_merge_enabled, ext_merge_position, last_active_at, created_at, updated_at`

type PortalManager struct {
	dataDir                 string
	BcryptCost              int
	limiter                 *auth.RateLimiter
	sensitiveLimiter        *auth.RateLimiter
	dummyHash               string
	mu                      sync.Mutex
	totpKey                 []byte
	totpKeyErr              error
	pendingLogin            map[string]portalPendingLogin
	pendingTOTP             map[int64]portalPendingTOTP
	fails                   map[[32]byte]portalFailState // 定长 SHA-256 键（username + "\x00" + ip，H14）
	globalFails             map[[32]byte]portalFailState // 定长 SHA-256 键（username，分布式暴力破解兜底，H14）
	inFlight                map[string]int               // key: ip (限制并发 bcrypt 突刺)
	lastStep                map[int64]int64
	AfterPasswordVerifyHook func() // 仅测试用：用于验证 M02 门户登录与凭据变更并发交错
}

type PortalAuthHandler func(w http.ResponseWriter, r *http.Request, user User, sess UserSession)

const (
	PortalSessionCookieName = "zproxy_portal_session"
	portalSessionTTL        = 7 * 24 * time.Hour
	portalPendingTTL        = 5 * time.Minute
	portalTOTPSetupTTL      = 10 * time.Minute
	PortalMaxFails          = 5
	portalGlobalMaxFails    = 50
	portalLockoutDuration   = 15 * time.Minute
	portalMinPasswordLen    = 8
	portalMaxPasswordLen    = 72
	portalMaxUsernameBytes  = maxUserNameLen * 4 // 128 runes * 4 bytes UTF-8 = 512 bytes (H14)
	portalMaxPendingLogin   = 4096
	portalMaxPendingTOTP    = 4096
	portalMaxFailEntries    = 16384
)

func NewPortalManager(dataDir string, bcryptCost int) *PortalManager {
	return newPortalManager(dataDir, bcryptCost)
}

type BatchUsersResponse struct {
	BatchID string            `json:"batch_id"`
	Summary batchSummary      `json:"summary"`
	Results []batchUserResult `json:"results"`
}

type BatchManager struct {
	execMu             sync.Mutex
	cacheMu            sync.Mutex
	entries            map[string]*batchIdempotencyEntry
	cacheGen           uint64
	maintaining        bool
	now                func() time.Time
	execTimeout        time.Duration
	maxCap             int
	BeforeExecLockHook func() // 仅测试用：在获取执行锁前触发（R2-06）
}

const (
	maxBatchUserIDs        = 500
	BatchIdempotencyTTL    = 10 * time.Minute
	batchIdempotencyMaxCap = 1000
	batchExecTimeout       = 2 * time.Minute
)

func NewBatchManager() *BatchManager {
	return newBatchManager()
}

type UserDetailDTO struct {
	ID                 int64             `json:"id"`
	Name               string            `json:"name"`
	Enabled            bool              `json:"enabled"`
	SubToken           string            `json:"sub_token"`
	SubEntries         string            `json:"sub_entries"`
	UUID               string            `json:"uuid"`
	SSKey              string            `json:"ss_key"`
	AnyTLSPass         string            `json:"anytls_pass"`
	SocksUser          string            `json:"socks_user"`
	SocksPass          string            `json:"socks_pass"`
	SnellPSK           string            `json:"snell_psk"`
	ShadowTLSPass      string            `json:"shadowtls_pass"`
	Note               string            `json:"note"`
	MaxOnlineIPs       *int              `json:"max_online_ips"`
	OnlineIPAction     string            `json:"online_ip_action"`
	LoginEnabled       bool              `json:"login_enabled"`
	HasPassword        bool              `json:"has_password"`
	TOTPEnabled        bool              `json:"totp_enabled"`
	ExtSourcesAllowed  string            `json:"ext_sources_allowed"`
	ExtMergeEnabled    bool              `json:"ext_merge_enabled"`
	ExtMergePosition   string            `json:"ext_merge_position"`
	SubOrderCustomized bool              `json:"sub_order_customized"`
	CreatedAt          int64             `json:"created_at"`
	UpdatedAt          int64             `json:"updated_at"`
	LastActiveAt       int64             `json:"last_active_at"`
	Online             bool              `json:"online"`
	OnlineConns        int               `json:"online_conns"`
	OnlineNodes        []UserOnlineNode  `json:"online_nodes"`
	TodayUp            int64             `json:"today_up"`
	TodayDown          int64             `json:"today_down"`
	MonthUp            int64             `json:"month_up"`
	MonthDown          int64             `json:"month_down"`
	SubRisk            string            `json:"sub_risk"`
	Plans              []UserPlanSummary `json:"plans"`
}

// UserBatchRequest 表示持久化的用户批量操作幂等记录。
type UserBatchRequest struct {
	RequestID    string
	Fingerprint  string
	Status       string
	ResponseJSON string
	CreatedAt    int64
	UpdatedAt    int64
	ExpiresAt    int64
}

const (
	BatchReqStatusInProgress = "in_progress"
	BatchReqStatusCompleted  = "completed"
	BatchReqStatusUnknown    = "unknown"
)

// ErrBatchIdempotencyCapacity 表示未过期的幂等记录数已达上限，无法为新批量请求保证幂等性。
var ErrBatchIdempotencyCapacity = errors.New("store: batch idempotency capacity exceeded")

type UserSession struct {
	ID         int64
	TokenHash  string
	UserID     int64
	IP         string
	UserAgent  string
	CreatedAt  int64
	ExpiresAt  int64
	LastSeenAt int64
}

// UserPort 表示端口范围类入站（SS2022 chacha20、Snell）中单个用户的独占端口分配。
type UserPort struct {
	UserID   int64  `json:"user_id"`
	UserName string `json:"user_name"`
	Port     int    `json:"port"`
}

// UserPortReconcileResult 记录全量端口范围入站 user_ports 对账结果。
type UserPortReconcileResult struct {
	Reclaimed     int
	Allocated     int
	AffectedNodes []int64
}

// InboundPortRange 判断入站是否使用逐用户端口范围；若是则返回 [start, end] 与 true。
func InboundPortRange(protocol, settingsJSON string) (start, end int, ok bool) {
	return inboundPortRange(protocol, settingsJSON)
}

// InboundSocksAccount 表示某 Socks5 入站下已授权用户的 Socks5 账号信息。
type InboundSocksAccount struct {
	UserID    int64  `json:"user_id"`
	UserName  string `json:"user_name"`
	Enabled   bool   `json:"enabled"`
	SocksUser string `json:"socks_user"`
	SocksPass string `json:"socks_pass"`
}

// UserIDName 是仅含 ID 与名称的轻量用户投影（供 stats/overview 等不需凭据列的查询使用）。
type UserIDName struct {
	ID   int64
	Name string
}

// ErrSocksUserConflict 表示 Socks5 用户名与其他用户冲突（含不区分大小写重复）。
var ErrSocksUserConflict = errors.New("store: socks5 username conflict")

func ScanUser(scan func(dest ...any) error) (User, error) {
	var u User
	var enabled, loginEnabled, totpEnabled, extMergeEnabled int
	var maxOnlineIPs sql.NullInt64
	err := scan(
		&u.ID, &u.Name, &enabled, &u.SubToken, &u.SubEntries, &u.UUID, &u.SSKey,
		&u.AnyTLSPass, &u.SocksUser, &u.SocksPass, &u.SnellPSK, &u.ShadowTLSPass, &u.Note,
		&maxOnlineIPs, &u.OnlineIPAction, &u.PasswordHash, &loginEnabled, &u.TOTPSecretEnc, &totpEnabled,
		&u.CredentialVersion, &u.ExtSourcesAllowed, &extMergeEnabled, &u.ExtMergePosition, &u.LastActiveAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return User{}, err
	}
	u.Enabled = enabled != 0
	if maxOnlineIPs.Valid {
		v := int(maxOnlineIPs.Int64)
		u.MaxOnlineIPs = &v
	}
	u.LoginEnabled = loginEnabled != 0
	u.TOTPEnabled = totpEnabled != 0
	u.ExtMergeEnabled = extMergeEnabled != 0
	if u.ExtSourcesAllowed == "" {
		u.ExtSourcesAllowed = ExtSourcesAllowedInherit
	}
	if u.ExtMergePosition == "" {
		u.ExtMergePosition = ExtMergePositionAfter
	}
	if u.SubEntries == "" {
		u.SubEntries = SubEntriesBoth
	}
	return u, nil
}
