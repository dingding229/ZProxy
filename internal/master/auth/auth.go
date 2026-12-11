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
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/config"
	"zproxy/internal/master/store"
)

const (
	SessionCookieName = "zp_session"
	InitPasswordEnv   = "ZPROXY_INIT_ADMIN_PASSWORD"
	DefaultAdminUser  = "admin"

	defaultRateMaxFailures = 5
	defaultRateWindow      = 5 * time.Minute
	maxUserLoginFailures   = 10
	userLockoutDuration    = 15 * time.Minute
	defaultPasswordLen     = 16
	passwordAlphabet       = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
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

// EnsureInitAdmin 在首次启动且管理员表为空时创建默认 admin 账号。
func EnsureInitAdmin(ctx context.Context, st *store.Store, log *slog.Logger) error {
	count, err := st.CountAdmins(ctx)
	if err != nil {
		return fmt.Errorf("auth: ensure init admin: %w", err)
	}
	if count > 0 {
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
	if _, err := st.CreateAdmin(ctx, DefaultAdminUser, hash); err != nil {
		return fmt.Errorf("auth: create default admin: %w", err)
	}

	if fromEnv {
		log.Info("initialized default admin account from environment", "username", DefaultAdminUser)
	} else {
		// 首次启动随机密码用 WARN 级别打印一次，这是唯一允许在日志里出现密码的地方。
		log.Warn("initialized default admin account (printed once)", "username", DefaultAdminUser, "password", pass)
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

	lockoutMu       sync.Mutex
	unknownLockouts map[string]unknownLockoutState
	inFlightMu      sync.Mutex
	inFlight        map[string]int
	totpMu          sync.Mutex
	masterKey       []byte
	totpKey         []byte
	pendingSetups   map[int64]pendingTOTPSetup
	challenges      map[string]*totpChallenge
	onKeyMismatch   []func(context.Context) error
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
	_, admin, err := s.store.GetSessionWithAdmin(ctx, hash, s.now().Unix())
	if errors.Is(err, store.ErrNotFound) {
		return store.Admin{}, "", ErrUnauthorized
	}
	if err != nil {
		return store.Admin{}, "", fmt.Errorf("auth: authenticate: %w", err)
	}
	return admin, hash, nil
}

func (s *Service) Logout(ctx context.Context, tokenHash string) error {
	if err := s.store.DeleteSession(ctx, tokenHash); err != nil {
		return fmt.Errorf("auth: logout: %w", err)
	}
	return nil
}

func (s *Service) ChangePassword(ctx context.Context, adminID int64, currentTokenHash, oldPassword, newPassword string) error {
	return s.ChangePasswordWithTOTP(ctx, adminID, currentTokenHash, oldPassword, newPassword, "")
}

// StartSessionCleanup 每小时清理一次过期会话，直到 ctx 取消。
func (s *Service) StartSessionCleanup(ctx context.Context) {
	go func() {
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
