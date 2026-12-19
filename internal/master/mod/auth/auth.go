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
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"zproxy/internal/master/config"
	"zproxy/internal/platform/db"
	"zproxy/internal/safego"
)

type cachedSession struct {
	admin            Admin
	sessionExpiresAt int64
	cachedUntil      time.Time
	restoreGen       uint64
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: rand token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomPassword(length int) (string, error) {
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

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func hashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("auth: bcrypt hash: %w", err)
	}
	return string(b), nil
}

func verifyPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func resetAdminPassword(ctx context.Context, st *Repository) (string, error) {
	pass, err := RandomPassword(defaultPasswordLen)
	if err != nil {
		return "", err
	}
	hash, err := HashPassword(pass)
	if err != nil {
		return "", err
	}
	admin, err := st.GetAdminByUsername(ctx, DefaultAdminUser)
	if errors.Is(err, db.ErrNotFound) {
		admin, err = st.GetFirstAdmin(ctx)
		if errors.Is(err, db.ErrNotFound) {
			if _, err := st.CreateAdmin(ctx, DefaultAdminUser, hash); err != nil {
				return "", fmt.Errorf("auth: create admin on reset: %w", err)
			}
			return pass, nil
		}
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
	return pass, nil
}

// BcryptCost 返回当前服务使用的 bcrypt 成本（生产默认 DefaultCost，仅测试通过 WithBcryptCost 覆盖）。
func (s *Service) BcryptCost() int {
	if s == nil || s.bcryptCost < bcrypt.MinCost || s.bcryptCost > bcrypt.MaxCost {
		return bcrypt.DefaultCost
	}
	return s.bcryptCost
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

func newService(st *Repository, cfg *config.Config, log *slog.Logger, opts ...Option) *Service {
	s := &Service{
		store:           st,
		cfg:             cfg,
		log:             log,
		now:             time.Now,
		bcryptCost:      bcrypt.DefaultCost,
		unknownLockouts: make(map[[32]byte]unknownLockoutState),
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

func (s *Service) Login(ctx context.Context, username, password, ip, userAgent string) (Admin, string, error) {
	res, err := s.LoginStep1(ctx, username, password, ip, userAgent)
	if err != nil {
		return Admin{}, "", err
	}
	if res.TOTPRequired {
		return res.Admin, "", ErrTOTPRequired
	}
	return res.Admin, res.Token, nil
}

func (s *Service) Authenticate(ctx context.Context, token string) (Admin, string, error) {
	if token == "" {
		return Admin{}, "", ErrUnauthorized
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
	if errors.Is(err, db.ErrNotFound) {
		s.InvalidateSession(hash)
		return Admin{}, "", ErrUnauthorized
	}
	if err != nil {
		return Admin{}, "", fmt.Errorf("auth: authenticate: %w", err)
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
