// Package auth 实现管理员账号初始化、密码校验、登录限流与会话 Cookie 管理。
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
	"zproxy/internal/safego"
)

const (
	SessionCookieName    = "zp_session"
	InitPasswordEnv      = "ZPROXY_INIT_ADMIN_PASSWORD"
	InitPasswordFilename = "initial-admin-password"
	DefaultAdminUser     = "admin"

	// SettingInitAdminState 记录首装管理员一次性密码的领取状态（R2-24）。
	SettingInitAdminState      = "auth.init_admin_state"
	InitAdminStatePendingClaim = "pending_claim"
	InitAdminStateClaimed      = "claimed"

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

type cachedSession struct {
	admin            store.Admin
	sessionExpiresAt int64
	cachedUntil      time.Time
	restoreGen       uint64
}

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
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: rand token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// RandomPassword 生成指定长度的随机密码。
func RandomPassword(length int) (string, error) {
	if length <= 0 {
		length = defaultPasswordLen
	}
	max := big.NewInt(int64(len(passwordAlphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("auth: rand password: %w", err)
		}
		out[i] = passwordAlphabet[n.Int64()]
	}
	return string(out), nil
}

// HashToken 返回令牌的 SHA-256 十六进制哈希。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// HashPassword 使用 bcrypt 哈希密码。
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("auth: bcrypt hash: %w", err)
	}
	return string(b), nil
}

// VerifyPassword 校验明文密码是否匹配 bcrypt 哈希。
func VerifyPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// InitPasswordFilePath 返回数据目录下一次性初始管理员密码文件的路径（M32）。
func InitPasswordFilePath(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, InitPasswordFilename)
}

// RemoveInitPasswordFile 删除一次性初始管理员密码文件（文件不存在时忽略）。
func RemoveInitPasswordFile(dataDir string) {
	p := InitPasswordFilePath(dataDir)
	if p == "" {
		return
	}
	_ = os.Remove(p)
}

func writeInitPasswordFile(dataDir, password string) (string, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return "", fmt.Errorf("auth: mkdir for init password file: %w", err)
	}
	dst := InitPasswordFilePath(dataDir)
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("auth: create temp init password file: %w", err)
	}
	if _, err := f.WriteString(password + "\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("auth: write init password file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("auth: chmod init password file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("auth: sync init password file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("auth: close init password file: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("auth: rename init password file: %w", err)
	}
	if d, derr := os.Open(dataDir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return dst, nil
}

func isInitPasswordFileClaimable(ctx context.Context, st *store.Store, passFile string) bool {
	if passFile == "" {
		return false
	}
	info, err := os.Lstat(passFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return false
	}
	raw, err := os.ReadFile(passFile)
	if err != nil {
		return false
	}
	pass := strings.TrimSpace(string(raw))
	if pass == "" {
		return false
	}
	admin, err := st.GetAdminByUsername(ctx, DefaultAdminUser)
	if err != nil {
		return false
	}
	return VerifyPassword(admin.PasswordHash, pass)
}

// EnsureInitAdmin 在首次启动且管理员表为空时创建默认 admin 账号，并支持幂等领取与状态检测（M32/R2-24）。
//   - 未通过 ZPROXY_INIT_ADMIN_PASSWORD 指定时，先将随机密码原子写入数据目录下 0600 一次性文件，再创建管理员并标记 pending_claim；
//     写文件失败时绝不提交管理员，下次启动可直接幂等重试。
//   - 若库中已有管理员且仍处于 pending_claim：
//   - 一次性密码文件有效时幂等提示文件路径；
//   - 文件缺失/无效时明确检测「有初始化账户、无可领取凭据」并输出 reset-admin 恢复提示。
func EnsureInitAdmin(ctx context.Context, st *store.Store, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	dataDir := ""
	if dbPath := st.DBPath(); dbPath != "" && dbPath != ":memory:" {
		dataDir = filepath.Dir(dbPath)
	}

	count, err := st.CountAdmins(ctx)
	if err != nil {
		return fmt.Errorf("auth: ensure init admin: %w", err)
	}
	if count > 0 {
		state, serr := st.GetSetting(ctx, SettingInitAdminState)
		if serr != nil {
			return fmt.Errorf("auth: read init admin state: %w", serr)
		}
		if state == InitAdminStatePendingClaim {
			passFile := InitPasswordFilePath(dataDir)
			if isInitPasswordFileClaimable(ctx, st, passFile) {
				log.Warn("initial admin account has not been claimed yet; read one-time initial password from file (deleted after first login or password change)",
					"username", DefaultAdminUser,
					"file", passFile,
					"state", InitAdminStatePendingClaim,
				)
			} else {
				log.Error("initial admin account exists but one-time password file is missing or invalid; run 'zproxy-master reset-admin' to recover",
					"username", DefaultAdminUser,
					"file", passFile,
					"state", "unclaimable",
					"recovery_cmd", "zproxy-master reset-admin",
				)
			}
		}
		return nil
	}

	envPass := os.Getenv(InitPasswordEnv)
	var pass string
	fromEnv := false
	if envPass != "" {
		pass = envPass
		fromEnv = true
	} else {
		pass, err = RandomPassword(defaultPasswordLen)
		if err != nil {
			return err
		}
	}

	hash, err := HashPassword(pass)
	if err != nil {
		return err
	}

	// R2-24：随机密码路径先落盘一次性密码文件，再提交管理员，避免文件写失败留下无法领取的孤立账号。
	var passFile string
	if !fromEnv && dataDir != "" {
		passFile, err = writeInitPasswordFile(dataDir, pass)
		if err != nil {
			return fmt.Errorf("auth: persist initial admin password file: %w", err)
		}
	}

	if _, err := st.CreateAdmin(ctx, DefaultAdminUser, hash); err != nil {
		if passFile != "" {
			_ = os.Remove(passFile)
		}
		return fmt.Errorf("auth: create default admin: %w", err)
	}

	if fromEnv {
		if err := st.SetSetting(ctx, SettingInitAdminState, InitAdminStateClaimed); err != nil {
			log.Warn("auth: failed to persist claimed init admin state", "err", err)
		}
		RemoveInitPasswordFile(dataDir)
		log.Info("initialized default admin account from environment", "username", DefaultAdminUser)
	} else {
		if err := st.SetSetting(ctx, SettingInitAdminState, InitAdminStatePendingClaim); err != nil {
			log.Warn("auth: failed to persist pending_claim init admin state", "err", err)
		}
		if passFile != "" {
			log.Warn("initialized default admin account; read one-time initial password from file (deleted after first login or password change)",
				"username", DefaultAdminUser,
				"file", passFile,
			)
		} else {
			log.Warn("initialized default admin account; use 'zproxy-master reset-admin' to set a password",
				"username", DefaultAdminUser,
				"recovery_cmd", "zproxy-master reset-admin",
			)
		}
	}
	return nil
}

// ResetAdminPassword 把 admin 密码重置为随机值并清空其全部会话。
func ResetAdminPassword(ctx context.Context, st *store.Store) (string, error) {
	pass, err := RandomPassword(defaultPasswordLen)
	if err != nil {
		return "", err
	}
	hash, err := HashPassword(pass)
	if err != nil {
		return "", err
	}
	admin, err := st.GetAdminByUsername(ctx, DefaultAdminUser)
	if errors.Is(err, store.ErrNotFound) {
		if _, err := st.CreateAdmin(ctx, DefaultAdminUser, hash); err != nil {
			return "", fmt.Errorf("auth: create admin on reset: %w", err)
		}
		_ = st.SetSetting(ctx, SettingInitAdminState, InitAdminStateClaimed)
		if dbPath := st.DBPath(); dbPath != "" && dbPath != ":memory:" {
			RemoveInitPasswordFile(filepath.Dir(dbPath))
		}
		return pass, nil
	}
	if err != nil {
		return "", fmt.Errorf("auth: load admin on reset: %w", err)
	}
	if err := st.UpdateAdminPassword(ctx, admin.ID, hash); err != nil {
		return "", fmt.Errorf("auth: update admin password: %w", err)
	}
	if err := st.DeleteSessionsByAdmin(ctx, admin.ID); err != nil {
		return "", fmt.Errorf("auth: clear admin sessions: %w", err)
	}
	if err := st.BumpAuthEpoch(ctx); err != nil {
		return "", fmt.Errorf("auth: bump auth_epoch on reset: %w", err)
	}
	_ = st.SetSetting(ctx, SettingInitAdminState, InitAdminStateClaimed)
	if dbPath := st.DBPath(); dbPath != "" && dbPath != ":memory:" {
		RemoveInitPasswordFile(filepath.Dir(dbPath))
	}
	return pass, nil
}

type Option func(*Service)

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

// BcryptCost 返回当前服务使用的 bcrypt 成本（生产默认 DefaultCost，仅测试通过 WithBcryptCost 覆盖）。
func (s *Service) BcryptCost() int {
	if s == nil || s.bcryptCost < bcrypt.MinCost || s.bcryptCost > bcrypt.MaxCost {
		return bcrypt.DefaultCost
	}
	return s.bcryptCost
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

type Service struct {
	store        *store.Store
	cfg          *config.Config
	cookiePathMu sync.RWMutex
	cookiePath   string
	log          *slog.Logger
	now          func() time.Time
	limiter      *RateLimiter
	bcryptCost   int
	dummyHash    string

	lockoutMu          sync.Mutex
	unknownLockouts    map[string]unknownLockoutState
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
}

func (s *Service) dataDirForInitPass() string {
	if s.cfg != nil && s.cfg.DataDir != "" {
		return s.cfg.DataDir
	}
	if s.store != nil {
		if p := s.store.DBPath(); p != "" && p != ":memory:" {
			return filepath.Dir(p)
		}
	}
	return ""
}

func (s *Service) removeInitPasswordFile() {
	if s.store != nil {
		if state, err := s.store.GetSetting(context.Background(), SettingInitAdminState); err == nil && state == InitAdminStatePendingClaim {
			_ = s.store.SetSetting(context.Background(), SettingInitAdminState, InitAdminStateClaimed)
		}
	}
	RemoveInitPasswordFile(s.dataDirForInitPass())
}

// KeyMismatchPending 返回当前是否存在尚未解决的 secret.key 指纹不匹配（M03）。
func (s *Service) KeyMismatchPending() bool {
	if s == nil {
		return false
	}
	return s.keyMismatchPending.Load()
}

type unknownLockoutState struct {
	count       int
	lockedUntil time.Time
	lastFailAt  time.Time
}

func NewService(st *store.Store, cfg *config.Config, log *slog.Logger, opts ...Option) *Service {
	s := &Service{
		store:           st,
		cfg:             cfg,
		log:             log,
		now:             time.Now,
		bcryptCost:      bcrypt.DefaultCost,
		unknownLockouts: make(map[string]unknownLockoutState),
		inFlight:        make(map[string]int),
		pendingSetups:   make(map[int64]pendingTOTPSetup),
		challenges:      make(map[string]*totpChallenge),
		sessionCache:    make(map[string]cachedSession),
	}
	for _, opt := range opts {
		opt(s)
	}
	if dh, err := bcrypt.GenerateFromPassword([]byte("zproxy-dummy-timing-password"), s.bcryptCost); err == nil {
		s.dummyHash = string(dh)
	}
	s.limiter = NewRateLimiter(defaultRateMaxFailures, defaultRateWindow, s.now)
	return s
}

func (s *Service) Login(ctx context.Context, username, password, ip, userAgent string) (store.Admin, string, error) {
	res, err := s.LoginStep1(ctx, username, password, ip, userAgent)
	if err != nil {
		return store.Admin{}, "", err
	}
	if res.TOTPRequired {
		return res.Admin, "", ErrTOTPRequired
	}
	return res.Admin, res.Token, nil
}

func (s *Service) Authenticate(ctx context.Context, token string) (store.Admin, string, error) {
	if token == "" {
		return store.Admin{}, "", ErrUnauthorized
	}
	hash := HashToken(token)
	now := s.now()
	nowUnix := now.Unix()
	restoreGen := s.store.RestoreGeneration()

	s.sessionCacheMu.RLock()
	ce, hit := s.sessionCache[hash]
	cacheValid := hit && ce.restoreGen == restoreGen && now.Before(ce.cachedUntil) && ce.sessionExpiresAt > nowUnix
	needEpochCheck := cacheValid && (!s.authEpochInit || now.Sub(s.lastEpochCheck) >= authEpochCheckInterval)
	inEpochErrCooldown := !s.lastEpochErr.IsZero() && now.Sub(s.lastEpochErr) < authEpochErrCooldown
	gen := s.sessionCacheGen
	hook := s.authLoadHook
	s.sessionCacheMu.RUnlock()

	if cacheValid {
		if needEpochCheck {
			if inEpochErrCooldown {
				// ReadAuthEpoch 刚出错处于冷却期内：不重复打 ReadAuthEpoch，也绝不信任缓存，直接回退直查库。
				cacheValid = false
			} else {
				epoch, eerr := s.store.ReadAuthEpoch(ctx)
				if eerr != nil {
					// X04: ReadAuthEpoch 出错时不得静默放行缓存会话，记录错误冷却时间并回退直查库。
					s.sessionCacheMu.Lock()
					s.lastEpochErr = now
					s.sessionCacheMu.Unlock()
					cacheValid = false
				} else {
					s.sessionCacheMu.Lock()
					if s.store.RestoreGeneration() != restoreGen {
						// FA-B-M01：ReadAuthEpoch 期间发生了数据库恢复，不得将旧库 epoch 写回，直接回退直查库。
						gen = s.sessionCacheGen
						cacheValid = false
						s.sessionCacheMu.Unlock()
					} else {
						s.lastEpochErr = time.Time{}
						changed := s.authEpochInit && epoch != s.lastAuthEpoch
						s.lastAuthEpoch = epoch
						s.authEpochInit = true
						s.lastEpochCheck = now
						if changed {
							s.sessionCacheGen++
							clear(s.sessionCache)
							gen = s.sessionCacheGen
							cacheValid = false
						} else if s.sessionCacheGen != gen {
							// FA-B-M01：ReadAuthEpoch 期间发生了并发会话撤销，不得信任旧缓存条目。
							gen = s.sessionCacheGen
							cacheValid = false
						}
						s.sessionCacheMu.Unlock()
						if changed {
							s.store.InvalidateSettingsCache()
						}
					}
				}
			}
		}
		if cacheValid {
			return ce.admin, hash, nil
		}
	}

	// X05: 查会话前先读 auth_epoch，防止冷启动或缓存未命中时 CLI 并发撤销会话并递增 auth_epoch 却被旧结果回填。
	var epochBefore string
	var epochBeforeErr error
	if !inEpochErrCooldown {
		epochBefore, epochBeforeErr = s.store.ReadAuthEpoch(ctx)
		if epochBeforeErr != nil {
			s.sessionCacheMu.Lock()
			s.lastEpochErr = now
			s.sessionCacheMu.Unlock()
		}
	} else {
		epochBeforeErr = errors.New("auth_epoch in error cooldown")
	}

	sess, admin, err := s.store.GetSessionWithAdmin(ctx, hash, nowUnix)
	if errors.Is(err, store.ErrNotFound) {
		s.InvalidateSession(hash)
		return store.Admin{}, "", ErrUnauthorized
	}
	if err != nil {
		return store.Admin{}, "", fmt.Errorf("auth: authenticate: %w", err)
	}

	if hook != nil {
		hook()
	}

	// 回填前复核 auth_epoch、credential_version、sessionCacheGen 与 restoreGen 均未变化；任一变化或读取失败则跳过回填。
	if epochBeforeErr == nil {
		epochAfter, epochAfterErr := s.store.ReadAuthEpoch(ctx)
		if epochAfterErr == nil {
			credMatch := false
			if epochAfter == epochBefore {
				if latestAdmin, aerr := s.store.GetAdminByID(ctx, admin.ID); aerr == nil && latestAdmin.CredentialVersion == admin.CredentialVersion {
					credMatch = true
				}
			}
			epochChangedInFlight := false
			s.sessionCacheMu.Lock()
			s.lastEpochErr = time.Time{}
			if epochAfter != epochBefore {
				// 查询期间 CLI 递增了 auth_epoch：更新基线并清空缓存，绝不回填本次旧会话
				s.lastAuthEpoch = epochAfter
				s.authEpochInit = true
				s.lastEpochCheck = now
				s.sessionCacheGen++
				clear(s.sessionCache)
				epochChangedInFlight = true
			} else if s.authEpochInit && s.lastAuthEpoch != epochAfter {
				s.lastAuthEpoch = epochAfter
				s.lastEpochCheck = now
				s.sessionCacheGen++
				clear(s.sessionCache)
				epochChangedInFlight = true
			} else if credMatch && s.sessionCacheGen == gen && s.store.RestoreGeneration() == restoreGen {
				s.lastAuthEpoch = epochAfter
				s.authEpochInit = true
				s.lastEpochCheck = now
				if len(s.sessionCache) >= maxSessionCacheEntries {
					// 先清理已过期项；若仍达上限则清空以保证有界
					for k, v := range s.sessionCache {
						if !now.Before(v.cachedUntil) || v.sessionExpiresAt <= nowUnix {
							delete(s.sessionCache, k)
						}
					}
					if len(s.sessionCache) >= maxSessionCacheEntries {
						clear(s.sessionCache)
					}
				}
				s.sessionCache[hash] = cachedSession{
					admin:            admin,
					sessionExpiresAt: sess.ExpiresAt,
					cachedUntil:      now.Add(sessionCacheTTL),
					restoreGen:       restoreGen,
				}
			}
			s.sessionCacheMu.Unlock()
			if epochChangedInFlight {
				s.store.InvalidateSettingsCache()
			}
		} else {
			s.sessionCacheMu.Lock()
			s.lastEpochErr = now
			s.sessionCacheMu.Unlock()
		}
	}
	return admin, hash, nil
}

// InvalidateSession 立即使单条会话缓存失效（登出/撤销）。
func (s *Service) InvalidateSession(tokenHash string) {
	if s == nil || tokenHash == "" {
		return
	}
	s.sessionCacheMu.Lock()
	s.sessionCacheGen++
	delete(s.sessionCache, tokenHash)
	s.sessionCacheMu.Unlock()
}

// InvalidateSessionPrefix 立即使匹配前缀的指定管理员会话缓存失效（按前缀撤销会话）。
func (s *Service) InvalidateSessionPrefix(adminID int64, prefix string) {
	if s == nil || prefix == "" {
		return
	}
	s.sessionCacheMu.Lock()
	s.sessionCacheGen++
	for k, v := range s.sessionCache {
		if v.admin.ID == adminID && strings.HasPrefix(k, prefix) {
			delete(s.sessionCache, k)
		}
	}
	s.sessionCacheMu.Unlock()
}

// InvalidateOtherAdminSessions 立即使该管理员除 currentTokenHash 外的全部会话缓存失效。
func (s *Service) InvalidateOtherAdminSessions(adminID int64, currentTokenHash string) {
	if s == nil {
		return
	}
	s.sessionCacheMu.Lock()
	s.sessionCacheGen++
	for k, v := range s.sessionCache {
		if v.admin.ID == adminID && k != currentTokenHash {
			delete(s.sessionCache, k)
		}
	}
	s.sessionCacheMu.Unlock()
}

// InvalidateAdminSessions 立即使该管理员的全部会话缓存失效（改密、启用/关闭 TOTP 等）。
func (s *Service) InvalidateAdminSessions(adminID int64) {
	if s == nil {
		return
	}
	s.sessionCacheMu.Lock()
	s.sessionCacheGen++
	for k, v := range s.sessionCache {
		if v.admin.ID == adminID {
			delete(s.sessionCache, k)
		}
	}
	s.sessionCacheMu.Unlock()
}

// InvalidateAllSessions 清空全部会话缓存并重置 auth_epoch 基线（数据库恢复等）。
func (s *Service) InvalidateAllSessions() {
	if s == nil {
		return
	}
	s.sessionCacheMu.Lock()
	s.sessionCacheGen++
	clear(s.sessionCache)
	s.authEpochInit = false
	s.lastAuthEpoch = ""
	s.lastEpochCheck = time.Time{}
	s.lastEpochErr = time.Time{}
	s.sessionCacheMu.Unlock()
}

func (s *Service) Logout(ctx context.Context, tokenHash string) error {
	if err := s.store.DeleteSession(ctx, tokenHash); err != nil {
		s.InvalidateSession(tokenHash)
		return fmt.Errorf("auth: logout: %w", err)
	}
	s.InvalidateSession(tokenHash)
	return nil
}

func (s *Service) ChangePassword(ctx context.Context, adminID int64, currentTokenHash, oldPassword, newPassword string) error {
	return s.ChangePasswordWithTOTP(ctx, adminID, currentTokenHash, oldPassword, newPassword, "")
}

// StartSessionCleanup 每小时清理一次过期会话，直到 ctx 取消。
func (s *Service) StartSessionCleanup(ctx context.Context) {
	go func() {
		defer safego.Recover(s.log, "auth.session_cleanup")
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				nowUnix := s.now().Unix()
				n, err := s.store.DeleteExpiredSessions(ctx, nowUnix)
				if err != nil {
					s.log.Warn("failed to clean expired sessions", "err", err)
				} else if n > 0 {
					s.log.Debug("cleaned expired sessions", "count", n)
				}
				if err := s.store.DeleteExpiredUserSessions(ctx, nowUnix); err != nil {
					s.log.Warn("failed to clean expired user sessions", "err", err)
				}
			}
		}
	}()
}

// IsSecureRequest 判断请求是否通过 HTTPS（直接 TLS 或可信反代的 X-Forwarded-Proto: https）。
func (s *Service) IsSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	ip := parseRemoteIP(r.RemoteAddr)
	if !ip.IsValid() || !s.cfg.IsTrustedProxy(ip) {
		return false
	}
	xfp := r.Header.Get("X-Forwarded-Proto")
	if xfp == "" {
		return false
	}
	first := strings.TrimSpace(strings.Split(xfp, ",")[0])
	return strings.EqualFold(first, "https")
}

func parseRemoteIP(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	if a, err := netip.ParseAddr(remoteAddr); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}

// SetCookiePath 动态更新管理员会话 Cookie 的 Path（V9H：与 base_path + admin_path 保持一致）。
func (s *Service) SetCookiePath(p string) {
	if p == "" {
		p = "/"
	}
	s.cookiePathMu.Lock()
	s.cookiePath = p
	s.cookiePathMu.Unlock()
}

// CookiePath 返回当前管理员会话 Cookie Path。
func (s *Service) CookiePath() string {
	s.cookiePathMu.RLock()
	p := s.cookiePath
	s.cookiePathMu.RUnlock()
	if p != "" {
		return p
	}
	if s.cfg != nil && s.cfg.BasePath != "" {
		return s.cfg.BasePath
	}
	return "/"
}

func (s *Service) SetSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     s.CookiePath(),
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.IsSecureRequest(r),
	})
}

func (s *Service) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     s.CookiePath(),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.IsSecureRequest(r),
	})
}

// ---------- Context ----------

type ctxKey int

const (
	ctxAdmin ctxKey = iota
	ctxTokenHash
)

func WithSession(ctx context.Context, admin store.Admin, tokenHash string) context.Context {
	ctx = context.WithValue(ctx, ctxAdmin, admin)
	ctx = context.WithValue(ctx, ctxTokenHash, tokenHash)
	return ctx
}

func SessionFromContext(ctx context.Context) (store.Admin, string, bool) {
	admin, ok := ctx.Value(ctxAdmin).(store.Admin)
	if !ok {
		return store.Admin{}, "", false
	}
	hash, _ := ctx.Value(ctxTokenHash).(string)
	return admin, hash, true
}
