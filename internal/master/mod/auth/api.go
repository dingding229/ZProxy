// Package auth 管理管理员身份、认证凭据、会话与管理端访问控制。
package auth

import (
	"context"
	"database/sql"
	"errors"
	"hash"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/bcrypt"
	"zproxy/internal/master/config"
	"zproxy/internal/master/mod/ops"
	"zproxy/internal/platform/db"
)

type Repository struct {
	*db.Database
	Now                       func() int64
	BumpAuthEpochTx           func(context.Context, *sql.Tx) error
	BumpAuthEpoch             func(context.Context) error
	ReadAuthEpoch             func(context.Context) (string, error)
	DeleteExpiredUserSessions func(context.Context, int64) error
	CreateAuditLog            func(context.Context, string, string, string, any, string) error
}

// ClearCandidateSessions 清理待恢复数据库中的会话。
func ClearCandidateSessions(ctx context.Context, candidate *sql.DB) error {
	return clearCandidateSessions(ctx, candidate)
}

// HTTP 只使用组装层提供的恢复屏障、路径状态和通用请求处理方法。
type HTTP struct {
	ops.HTTPHooks
	Store                                          *Repository
	Auth                                           *Service
	Config                                         *config.Config
	Alerts                                         *ops.Service
	SensitiveLimiter                               *RateLimiter
	LoginAudit                                     *LoginAuditThrottler
	Path                                           *atomic.Value
	PortalPath                                     func() string
	StatusPageEnabled                              func() bool
	Fake404                                        func(http.ResponseWriter, *http.Request)
	MatchPathPrefix                                func(string, string) bool
	AgentIPListPathPrefix, PortalSessionCookieName string
	PreReadBoundedBody                             func(http.ResponseWriter, *http.Request) bool
	Acquire                                        func(string) (func(), bool)
	AfterAuth                                      func()
	SetRequestAdminName                            func(*http.Request, string)
	WithHistory                                    func(context.Context, string, string) context.Context
}

func (s *HTTP) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth/setup", s.handleGetSetupStatus)
	mux.HandleFunc("POST /api/auth/setup", s.handleSetupAdmin)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/me", s.handleMe)
	mux.HandleFunc("PUT /api/auth/password", s.handleChangePassword)
	mux.HandleFunc("GET /api/auth/sessions", s.handleListSessions)
	mux.HandleFunc("DELETE /api/auth/sessions/{id}", s.handleRevokeSession)
	mux.HandleFunc("POST /api/auth/sessions/revoke-others", s.handleRevokeOtherSessions)
	s.registerAuthTOTPRoutes(mux)
}

func NewDefaultLoginAuditThrottler() *LoginAuditThrottler {
	return newLoginAuditThrottler(loginAuditThrottleWindow, loginAuditThrottleMaxKeys)
}

func ReservedAdminPath(p string) bool { _, ok := reservedAdminPaths[p]; return ok }
func MatchesAdminPath(p string) bool  { return adminPathRe.MatchString(p) }
func ReleaseBeforeWrite(w http.ResponseWriter, release func()) http.ResponseWriter {
	return &releaseBeforeWriteRW{ResponseWriter: w, release: release}
}

type Option func(*Service)

type Service struct {
	store        *Repository
	cfg          *config.Config
	cookiePathMu sync.RWMutex
	cookiePath   string
	log          *slog.Logger
	now          func() time.Time
	limiter      *RateLimiter
	bcryptCost   int
	dummyHash    string

	lockoutMu          sync.Mutex
	unknownLockouts    map[[32]byte]unknownLockoutState
	inFlightMu         sync.Mutex
	inFlight           map[string]int
	totpMu             sync.Mutex
	masterKey          []byte
	totpKey            []byte
	pendingSetups      map[int64]pendingTOTPSetup
	challenges         map[string]*totpChallenge
	onKeyMismatch      []func(context.Context) error
	keyMismatchPending atomic.Bool
	sessionCacheMu     sync.RWMutex
	sessionCacheGen    uint64
	sessionCache       map[string]cachedSession
	authEpochInit      bool
	lastAuthEpoch      string
	lastEpochCheck     time.Time
	lastEpochErr       time.Time
	authLoadHook       func() // 仅测试用：在 GetSessionWithAdmin 后、回填缓存前触发屏障

	// 测试钩子：用于在密码校验后、签发挑战/会话前注入并发凭据变更（M02）。
	afterPasswordVerifyHook func()

	// 首次安装一次性注册 KEY（仅存内存 SHA-256 哈希，不写库也不写 master.log）。
	setupMu        sync.Mutex
	setupKeyActive bool
	setupKeyHash   [32]byte
}

const (
	SessionCookieName = "zp_session"
	DefaultAdminUser  = "admin"

	defaultRateMaxFailures = 5
	defaultRateWindow      = 5 * time.Minute
	maxUserLoginFailures   = 10
	userLockoutDuration    = 15 * time.Minute
	defaultPasswordLen     = 16
	passwordAlphabet       = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	sessionCacheTTL        = 30 * time.Second
	authEpochCheckInterval = 2 * time.Second
	authEpochErrCooldown   = 1 * time.Second
	maxSessionCacheEntries = 1024
)

var (
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
	ErrInvalidPassword    = errors.New("auth: invalid old password")
	ErrRateLimited        = errors.New("auth: too many failed login attempts")
	ErrAccountLocked      = errors.New("auth: account temporarily locked")
	ErrUnauthorized       = errors.New("auth: unauthorized")
	ErrTOTPRequired       = errors.New("auth: totp required")
	ErrTOTPAlreadyEnabled = errors.New("auth: totp already enabled")
	ErrTOTPNotEnabled     = errors.New("auth: totp not enabled")
	ErrTOTPSetupExpired   = errors.New("auth: totp setup not found or expired")
	ErrInvalidTOTP        = errors.New("auth: invalid totp or recovery code")
	ErrInvalidChallenge   = errors.New("auth: invalid or expired login challenge")
)

// RandomToken 生成 32 字节随机令牌（base64url 无填充）。
func RandomToken() (string, error) {
	return randomToken()
}

// RandomPassword 生成指定长度的随机密码。
func RandomPassword(length int) (string, error) {
	return randomPassword(length)
}

// HashToken 返回令牌的 SHA-256 十六进制哈希。
func HashToken(token string) string {
	return hashToken(token)
}

// HashPassword 使用 bcrypt 哈希密码。
func HashPassword(password string) (string, error) {
	return hashPassword(password)
}

// VerifyPassword 校验明文密码是否匹配 bcrypt 哈希。
func VerifyPassword(hash, password string) bool {
	return verifyPassword(hash, password)
}

// ResetAdminPassword 把管理员密码重置为随机值并清空其全部会话（CLI 应急命令）。
// 优先重置默认用户名 admin；若使用自定义用户名注册则重置首个管理员；若尚无管理员则创建 admin。
func ResetAdminPassword(ctx context.Context, st *Repository) (string, error) {
	return resetAdminPassword(ctx, st)
}

// WithNow 注入时钟函数（用于测试）。
func WithNow(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithBcryptCost 注入 bcrypt cost（仅测试加快速度使用）。
func WithBcryptCost(cost int) Option {
	return func(s *Service) {
		if cost >= bcrypt.MinCost && cost <= bcrypt.MaxCost {
			s.bcryptCost = cost
		}
	}
}

// WithSecretKey 注入主密钥材料（用于测试，避免读写 DataDir/secret.key）。
func WithSecretKey(masterKey []byte) Option {
	return func(s *Service) {
		if len(masterKey) > 0 {
			s.masterKey = append([]byte(nil), masterKey...)
			s.totpKey = DeriveSubKey(masterKey, totpKeyPurpose)
		}
	}
}

// WithOnKeyMismatch 注册 secret.key 指纹不匹配时的回调钩子（供 E4 证书等加密凭据标记失效）。
func WithOnKeyMismatch(fn func(context.Context) error) Option {
	return func(s *Service) {
		if fn != nil {
			s.onKeyMismatch = append(s.onKeyMismatch, fn)
		}
	}
}

func NewService(st *Repository, cfg *config.Config, log *slog.Logger, opts ...Option) *Service {
	return newService(st, cfg, log, opts...)
}

func WithSession(ctx context.Context, admin Admin, tokenHash string) context.Context {
	ctx = context.WithValue(ctx, ctxAdmin, admin)
	ctx = context.WithValue(ctx, ctxTokenHash, tokenHash)
	return ctx
}

func SessionFromContext(ctx context.Context) (Admin, string, bool) {
	admin, ok := ctx.Value(ctxAdmin).(Admin)
	if !ok {
		return Admin{}, "", false
	}
	hash, _ := ctx.Value(ctxTokenHash).(string)
	return admin, hash, true
}

const (
	secretKeyFileName           = "secret.key"
	totpKeyPurpose              = "zproxy-totp-secret-v1"
	keyFingerprintPurpose       = "zproxy-key-fingerprint-v1"
	SettingSecretKeyFingerprint = "security.secret_key_fingerprint"
)

// DeriveSubKey 使用 HMAC-SHA256 从主密钥派生 32 字节子密钥。
func DeriveSubKey(masterKey []byte, purpose string) []byte {
	return deriveSubKey(masterKey, purpose)
}

// SecretKeyFingerprint 计算主密钥的指纹（HMAC-SHA256(masterKey, "zproxy-key-fingerprint-v1") 前 16 字节 hex）。
func SecretKeyFingerprint(masterKey []byte) string {
	return secretKeyFingerprint(masterKey)
}

// LoadOrCreateSecretKey 从 dataDir/secret.key 加载 32 字节主密钥；不存在时以 0600 权限生成。
func LoadOrCreateSecretKey(dataDir string) ([]byte, error) {
	key, _, err := loadOrCreateSecretKey(dataDir)
	return key, err
}

// EncryptSecret 使用 AES-256-GCM 加密明文，返回 base64(nonce || ciphertext)。
func EncryptSecret(key, plaintext []byte) (string, error) {
	return encryptSecret(key, plaintext)
}

// DecryptSecret 解密 EncryptSecret 产出的密文。
func DecryptSecret(key []byte, encoded string) ([]byte, error) {
	return decryptSecret(key, encoded)
}

const SettingAdminPathKey = "admin_path"

// ValidateAdminPath 校验后台路径（V9H）：允许 "/" 或 "/[A-Za-z0-9_-]{4,64}"，拒绝保留路径。
func ValidateAdminPath(raw string) (string, error) {
	return validateAdminPath(raw)
}

// JoinBaseAndAdminPath 合并外部反代前缀 base_path 与后台路径 admin_path，返回规范路径（以 / 开头，非根不带尾斜杠）。
func JoinBaseAndAdminPath(basePath, adminPath string) string {
	return joinBaseAndAdminPath(basePath, adminPath)
}

func WithAuthDBGen(ctx context.Context, gen uint64) context.Context {
	return context.WithValue(ctx, authDBGenCtxKey{}, gen)
}

func AuthDBGenFromContext(ctx context.Context) (uint64, bool) {
	v, ok := ctx.Value(authDBGenCtxKey{}).(uint64)
	return v, ok
}

func AuthDBInstanceIDFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(authDBInstanceIDCtxKey{}).(string)
	return v, ok && v != ""
}

func IsJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func IsMultipartContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "multipart/form-data")
}

// LoginAuditThrottler 对登录 429（rate_limited / account_locked）审计按「动作+IP+原因」限频去重：
// 同一键在 window（默认 5 分钟）内最多写 1 条审计，期间被合并的次数在下次写入时通过 suppressed 带出。
// 内部使用哈希表 + 侵入式双向链表（按 lastSeen 降序，head 最新、tail 最旧），
// 命中已有键走 O(1) 快路径，新增键时按固定预算从链表尾部摊还清理，不在锁内全表扫描（L02）。
type LoginAuditThrottler struct {
	mu       sync.Mutex
	window   time.Duration
	staleTTL time.Duration
	maxKeys  int
	entries  map[string]*loginAuditThrottleEntry
	head     *loginAuditThrottleEntry
	tail     *loginAuditThrottleEntry
}

const (
	loginAuditThrottleWindow  = 5 * time.Minute
	loginAuditThrottleStale   = 30 * time.Minute
	loginAuditThrottleMaxKeys = 4096
	loginAuditPruneBudget     = 8
	loginAuditMaxActorRunes   = 64
	LoginAuditMaxUARunes      = 256
)

// RateLimiter 限制单个 IP 在给定时间窗口内的登录失败次数。
type RateLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	now         func() time.Time
	failures    map[string][]time.Time
	lastGC      time.Time
}

func NewRateLimiter(maxFailures int, window time.Duration, now func() time.Time) *RateLimiter {
	return newRateLimiter(maxFailures, window, now)
}

type Admin struct {
	ID                int64
	Username          string
	PasswordHash      string
	TOTPEnabled       bool
	TOTPSecretEnc     string
	TOTPLastStep      int64
	CredentialVersion int64
	CreatedAt         int64
	UpdatedAt         int64
}

type Session struct {
	TokenHash string
	AdminID   int64
	IP        string
	UserAgent string
	CreatedAt int64
	ExpiresAt int64
}

var (
	ErrSetupNotAvailable = errors.New("auth: initial admin setup is not available")
	ErrInvalidSetupKey   = errors.New("auth: invalid setup key")
	ErrInvalidUsername   = errors.New("auth: invalid admin username")
	ErrWeakPassword      = errors.New("auth: password must be at least 8 characters")
	ErrPasswordTooLong   = errors.New("auth: password must not exceed 72 bytes")
)

// MaxAdminUsernameBytes 与管理员用户名的 ASCII 校验规则共用上限。
const MaxAdminUsernameBytes = 32

// GenerateSetupKey 生成 160 位（20 字节）随机一次性注册 KEY，编码为 32 位 Base32 并分为 4 段（每段 8 字符）。
func GenerateSetupKey() (string, error) {
	return generateSetupKey()
}

// NormalizeSetupKey 规范化用户输入的注册 KEY（去首尾空白、去连字符和空格、转大写）。
func NormalizeSetupKey(raw string) string {
	return normalizeSetupKey(raw)
}

// ValidateAdminUsername 校验管理员用户名（2–32 位，字母/数字开头，允许字母、数字、_、.、-）。
func ValidateAdminUsername(raw string) (string, error) {
	return validateAdminUsername(raw)
}

// ValidateAdminPassword 校验管理员密码强度（沿用修改密码规则：至少 8 个字符，不超过 72 字节）。
func ValidateAdminPassword(password string) error {
	return validateAdminPassword(password)
}

const (
	TOTPIssuer          = "ZProxy"
	TOTPSecretBytes     = 20
	TOTPPeriod          = 30
	TOTPDigits          = 6
	TOTPSkew            = 1
	RecoveryCodeCount   = 10
	recoveryCodeHalfLen = 4
	// 去除易混淆字符 0/O/1/I/L，便于用户抄写和输入。
	recoveryAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
)

// GenerateTOTPSecret 生成 20 字节随机 TOTP 密钥。
func GenerateTOTPSecret() ([]byte, error) {
	return generateTOTPSecret()
}

// EncodeTOTPSecret 将原始密钥编码为无填充大写 Base32。
func EncodeTOTPSecret(secret []byte) string {
	return encodeTOTPSecret(secret)
}

// DecodeTOTPSecret 解码 Base32 密钥（容忍空白、小写与等号填充）。
func DecodeTOTPSecret(s string) ([]byte, error) {
	return decodeTOTPSecret(s)
}

// BuildOTPAuthURI 生成标准 otpauth://totp/ URI（SHA1, 6 digits, 30s）。
func BuildOTPAuthURI(issuer, account, secretBase32 string) string {
	return buildOTPAuthURI(issuer, account, secretBase32)
}

// GenerateHOTPWithHash 按 RFC 4226 使用指定哈希函数计算 HOTP 验证码。
func GenerateHOTPWithHash(hashFn func() hash.Hash, secret []byte, counter uint64, digits int) string {
	return generateHOTPWithHash(hashFn, secret, counter, digits)
}

// GenerateTOTP 按 RFC 6238（SHA1、6 位、30 秒步长）生成指定时刻的验证码。
func GenerateTOTP(secret []byte, t time.Time) string {
	return generateTOTP(secret, t)
}

// VerifyTOTP 校验 6 位 TOTP 验证码，允许前后各 skew 个步长。
// 命中时返回对应的步长和 true。
func VerifyTOTP(secret []byte, code string, now time.Time, skew int) (int64, bool) {
	return verifyTOTP(secret, code, now, skew)
}

// GenerateRecoveryCodesWithKey 生成 count 个格式为 xxxx-xxxx 的一次性恢复码及其 HMAC-SHA256 哈希。
func GenerateRecoveryCodesWithKey(hmacKey []byte, count int) (plain []string, hashes []string, err error) {
	return generateRecoveryCodesWithKey(hmacKey, count)
}

// NormalizeRecoveryCode 规范化恢复码输入（去空白、去连字符、转小写）。
func NormalizeRecoveryCode(code string) (string, bool) {
	return normalizeRecoveryCode(code)
}

// HashRecoveryCodeHMAC 返回规范化恢复码的带密钥 HMAC-SHA256 哈希（v2 格式，防止数据库单独泄露后离线穷举）。
func HashRecoveryCodeHMAC(key []byte, code string) string {
	return hashRecoveryCodeHMAC(key, code)
}

// LoginResult 表示第一步密码登录的结果：未启用 TOTP 时直接返回会话令牌，启用 TOTP 时返回 challenge。
type LoginResult struct {
	Admin        Admin
	Token        string
	TOTPRequired bool
	Challenge    string
}

// LoginTOTPResult 表示第二步 TOTP / 恢复码登录的结果。
type LoginTOTPResult struct {
	Admin             Admin
	Token             string
	UsedRecoveryCode  bool
	RecoveryCodesLeft int
}

// TOTPSetupResult 是 POST /api/auth/totp/setup 的返回内容。
type TOTPSetupResult struct {
	Secret     string
	OTPAuthURI string
}

// ResetAdminTOTP 直接操作数据库关闭指定管理员的两步验证（用于 CLI 紧急恢复）。
func ResetAdminTOTP(ctx context.Context, st *Repository, username string) error {
	return resetAdminTOTP(ctx, st, username)
}

// UnlockAdmin 解除指定管理员因连续登录失败触发的账号锁定（用于 CLI 紧急解锁）。
func UnlockAdmin(ctx context.Context, st *Repository, username string) error {
	return unlockAdmin(ctx, st, username)
}
