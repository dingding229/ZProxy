package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/store"
)

const (
	totpSetupTTL          = 10 * time.Minute
	challengeTTL          = 5 * time.Minute
	challengeMaxAttempts  = 5
	maxTotalChallenges    = 1024
	maxChallengesPerAdmin = 5
)

type userLockoutState struct {
	Failures    int   `json:"failures"`
	LockedUntil int64 `json:"locked_until"`
}

func lockoutSettingKey(username string) string {
	return "auth.lockout." + strings.ToLower(strings.TrimSpace(username))
}

type pendingTOTPSetup struct {
	secret    []byte
	expiresAt time.Time
}

type totpChallenge struct {
	adminID           int64
	username          string
	credentialVersion int64
	dbInstanceID      string
	restoreGen        uint64
	attempts          int
	createdAt         time.Time
	expiresAt         time.Time
}

// LoginResult 表示第一步密码登录的结果：未启用 TOTP 时直接返回会话令牌，启用 TOTP 时返回 challenge。
type LoginResult struct {
	Admin        store.Admin
	Token        string
	TOTPRequired bool
	Challenge    string
}

// LoginTOTPResult 表示第二步 TOTP / 恢复码登录的结果。
type LoginTOTPResult struct {
	Admin             store.Admin
	Token             string
	UsedRecoveryCode  bool
	RecoveryCodesLeft int
}

// TOTPSetupResult 是 POST /api/auth/totp/setup 的返回内容。
type TOTPSetupResult struct {
	Secret     string
	OTPAuthURI string
}

func (s *Service) getTOTPKey() ([]byte, error) {
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	if len(s.totpKey) > 0 {
		return s.totpKey, nil
	}
	if s.cfg == nil {
		return nil, errors.New("auth: config is nil")
	}
	masterKey, err := LoadOrCreateSecretKey(s.cfg.DataDir)
	if err != nil {
		return nil, err
	}
	s.totpKey = DeriveSubKey(masterKey, totpKeyPurpose)
	return s.totpKey, nil
}

// RegisterKeyMismatchHook 注册 secret.key 指纹不匹配时的回调钩子（供 E4 等加密凭据使用）。
func (s *Service) RegisterKeyMismatchHook(fn func(context.Context) error) {
	if fn == nil {
		return
	}
	s.totpMu.Lock()
	s.onKeyMismatch = append(s.onKeyMismatch, fn)
	s.totpMu.Unlock()
}

// CheckSecretKey 校验 data_dir/secret.key 与数据库 settings 中记录的指纹是否一致（M03）。
//   - 首次生成且库中无指纹时，写入当前指纹；
//   - 指纹不匹配（或库中已有 TOTP 但 secret.key 丢失被新生成）时：
//     默认保留所有管理员的 TOTP 两步验证要求（绝不自动降级关闭 TOTP），
//     写入 auth.key_mismatch 审计与包含明确恢复/重置路径的 Error 日志，
//     并执行所有已注册的凭据钩子；
//     只有当所有钩子全部成功且不存在待处理的已启用 TOTP 管理员时，才提交新指纹。
func (s *Service) CheckSecretKey(ctx context.Context) (bool, error) {
	var (
		masterKey []byte
		created   bool
		err       error
	)
	s.totpMu.Lock()
	injected := len(s.masterKey) > 0
	if injected {
		masterKey = append([]byte(nil), s.masterKey...)
	}
	s.totpMu.Unlock()

	if !injected {
		if s.cfg == nil {
			return false, errors.New("auth: config is nil")
		}
		masterKey, created, err = loadOrCreateSecretKey(s.cfg.DataDir)
		if err != nil {
			return false, fmt.Errorf("auth: check secret key: %w", err)
		}
		s.totpMu.Lock()
		s.totpKey = DeriveSubKey(masterKey, totpKeyPurpose)
		s.totpMu.Unlock()
	}

	currentFP := SecretKeyFingerprint(masterKey)
	savedFP, err := s.store.GetSetting(ctx, SettingSecretKeyFingerprint)
	if err != nil {
		return false, fmt.Errorf("auth: load secret key fingerprint: %w", err)
	}

	if savedFP != "" && savedFP == currentFP {
		s.keyMismatchPending.Store(false)
		return false, nil
	}

	totpAdmins, err := s.store.ListAdminsWithTOTP(ctx)
	if err != nil {
		return false, fmt.Errorf("auth: list admins with totp: %w", err)
	}

	// 首次运行（无已存指纹）且不存在“旧库有 TOTP 但密钥刚丢失新建”的情况，直接写入指纹。
	if savedFP == "" && !(created && len(totpAdmins) > 0) {
		if err := s.store.SetSetting(ctx, SettingSecretKeyFingerprint, currentFP); err != nil {
			return false, fmt.Errorf("auth: save secret key fingerprint: %w", err)
		}
		s.keyMismatchPending.Store(false)
		return false, nil
	}

	affectedUsernames := make([]string, 0, len(totpAdmins))
	for _, admin := range totpAdmins {
		affectedUsernames = append(affectedUsernames, admin.Username)
	}

	if s.log != nil {
		dataDir := ""
		if s.cfg != nil {
			dataDir = s.cfg.DataDir
		}
		s.log.Error("secret.key fingerprint mismatch; preserving admin TOTP requirement (restore original secret.key or run 'zproxy-master admin reset-totp --username <user>')",
			"saved_fingerprint", savedFP,
			"current_fingerprint", currentFP,
			"key_newly_created", created,
			"affected_admins", affectedUsernames,
			"data_dir", dataDir,
		)
	}

	if err := s.store.CreateAuditLog(ctx, "system", "auth.key_mismatch", "secret.key", map[string]any{
		"saved_fingerprint":   savedFP,
		"current_fingerprint": currentFP,
		"affected_admins":     affectedUsernames,
		"totp_preserved":      len(totpAdmins) > 0,
	}, ""); err != nil && s.log != nil {
		s.log.Error("write audit log for key_mismatch failed", "err", err)
	}

	s.totpMu.Lock()
	clear(s.pendingSetups)
	clear(s.challenges)
	hooks := append([]func(context.Context) error(nil), s.onKeyMismatch...)
	s.totpMu.Unlock()

	var hookErrs []error
	for _, hook := range hooks {
		if err := hook(ctx); err != nil {
			hookErrs = append(hookErrs, err)
			if s.log != nil {
				s.log.Error("secret key mismatch hook failed", "err", err)
			}
		}
	}
	if len(hookErrs) > 0 {
		s.keyMismatchPending.Store(true)
		return true, fmt.Errorf("auth: secret key mismatch hooks failed (fingerprint not updated): %w", errors.Join(hookErrs...))
	}

	// M03：若存在已启用 TOTP 的管理员，默认保留两步验证要求且不提交新指纹，
	// 直到管理员恢复原 secret.key 或通过 CLI reset-totp 显式重置后再提交新指纹。
	if len(totpAdmins) > 0 {
		s.keyMismatchPending.Store(true)
		return true, nil
	}

	if err := s.store.SetSetting(ctx, SettingSecretKeyFingerprint, currentFP); err != nil {
		return true, fmt.Errorf("auth: update secret key fingerprint: %w", err)
	}
	s.keyMismatchPending.Store(false)
	return true, nil
}

// ClearMemoryStateOnRestore 在数据库恢复开放连接池前的屏障内清空内存会话缓存与挑战（不访问数据库，H03）。
func (s *Service) ClearMemoryStateOnRestore() {
	if s == nil {
		return
	}
	s.InvalidateAllSessions()
	s.totpMu.Lock()
	clear(s.pendingSetups)
	clear(s.challenges)
	s.totpMu.Unlock()
}

// OnDatabaseRestored 在 F3 数据库恢复完成后调用：清理内存态并重新校验 secret.key 指纹。
func (s *Service) OnDatabaseRestored(ctx context.Context) {
	s.ClearMemoryStateOnRestore()

	if _, err := s.CheckSecretKey(ctx); err != nil && s.log != nil {
		s.log.Error("check secret key after database restore failed", "err", err)
	}
}

func (s *Service) createSessionIfMatched(ctx context.Context, admin store.Admin, expectedCredVersion int64, expectedTOTPEnabled bool, expectedDBInstanceID string, ip, userAgent string) (string, bool, error) {
	token, err := RandomToken()
	if err != nil {
		return "", false, err
	}
	nowUnix := s.now().Unix()
	sess := store.Session{
		TokenHash: HashToken(token),
		AdminID:   admin.ID,
		IP:        ip,
		UserAgent: userAgent,
		CreatedAt: nowUnix,
		ExpiresAt: nowUnix + int64(s.cfg.SessionTTL.Seconds()),
	}
	ok, err := s.store.CreateSessionIfCredentialMatches(ctx, sess, expectedCredVersion, expectedTOTPEnabled, expectedDBInstanceID)
	if err != nil {
		return "", false, fmt.Errorf("auth: create session: %w", err)
	}
	if !ok {
		return "", false, nil
	}
	return token, true, nil
}

func (s *Service) checkUserLockout(ctx context.Context, username string) (bool, error) {
	s.lockoutMu.Lock()
	defer s.lockoutMu.Unlock()

	raw, err := s.store.GetSetting(ctx, lockoutSettingKey(username))
	if err != nil || raw == "" {
		return false, err
	}
	var st userLockoutState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return false, nil
	}
	return st.LockedUntil > 0 && s.now().Unix() < st.LockedUntil, nil
}

func (s *Service) recordUserLoginFailure(ctx context.Context, username string) {
	s.lockoutMu.Lock()
	defer s.lockoutMu.Unlock()

	key := lockoutSettingKey(username)
	var st userLockoutState
	if raw, err := s.store.GetSetting(ctx, key); err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &st)
	}
	if st.LockedUntil > 0 && s.now().Unix() >= st.LockedUntil {
		st = userLockoutState{}
	}
	st.Failures++
	if st.Failures >= maxUserLoginFailures {
		st.LockedUntil = s.now().Add(userLockoutDuration).Unix()
	}
	if b, err := json.Marshal(st); err == nil {
		_ = s.store.SetSetting(ctx, key, string(b))
	}
}

func (s *Service) resetUserLoginFailures(ctx context.Context, username string) {
	s.lockoutMu.Lock()
	defer s.lockoutMu.Unlock()

	key := lockoutSettingKey(username)
	if raw, err := s.store.GetSetting(ctx, key); err == nil && raw != "" {
		_ = s.store.SetSetting(ctx, key, "")
	}
}

const maxUnknownLockouts = 4096

func (s *Service) acquireLoginInFlight(ip string) bool {
	if ip == "" {
		ip = "unknown"
	}
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	if s.inFlight[ip] >= 2 {
		return false
	}
	s.inFlight[ip]++
	return true
}

func (s *Service) releaseLoginInFlight(ip string) {
	if ip == "" {
		ip = "unknown"
	}
	s.inFlightMu.Lock()
	if n := s.inFlight[ip]; n <= 1 {
		delete(s.inFlight, ip)
	} else {
		s.inFlight[ip] = n - 1
	}
	s.inFlightMu.Unlock()
}

func (s *Service) isUnknownUserLocked(username, ip string, now time.Time) bool {
	key := username + "\x00" + ip
	s.lockoutMu.Lock()
	defer s.lockoutMu.Unlock()
	st, ok := s.unknownLockouts[key]
	if !ok {
		return false
	}
	return !st.lockedUntil.IsZero() && now.Before(st.lockedUntil)
}

func (s *Service) recordUnknownUserFailure(username, ip string, now time.Time) {
	key := username + "\x00" + ip
	s.lockoutMu.Lock()
	defer s.lockoutMu.Unlock()
	st := s.unknownLockouts[key]
	if (!st.lockedUntil.IsZero() && !now.Before(st.lockedUntil)) ||
		(!st.lastFailAt.IsZero() && now.Sub(st.lastFailAt) > userLockoutDuration) {
		st = unknownLockoutState{}
	}
	st.count++
	st.lastFailAt = now
	if st.count >= maxUserLoginFailures {
		st.lockedUntil = now.Add(userLockoutDuration)
	}
	s.unknownLockouts[key] = st
	if len(s.unknownLockouts) > maxUnknownLockouts {
		for k, v := range s.unknownLockouts {
			if (!v.lockedUntil.IsZero() && !now.Before(v.lockedUntil)) || now.Sub(v.lastFailAt) > userLockoutDuration {
				delete(s.unknownLockouts, k)
			}
		}
		if len(s.unknownLockouts) > maxUnknownLockouts {
			target := maxUnknownLockouts / 2
			for k := range s.unknownLockouts {
				if len(s.unknownLockouts) <= target {
					break
				}
				delete(s.unknownLockouts, k)
			}
		}
	}
}

// LoginStep1 执行密码校验。若管理员已启用 TOTP，则返回 challenge 而不签发会话。
func (s *Service) LoginStep1(ctx context.Context, username, password, ip, userAgent string) (LoginResult, error) {
	if !s.limiter.Allow(ip) {
		return LoginResult{}, ErrRateLimited
	}
	if !s.acquireLoginInFlight(ip) {
		return LoginResult{}, ErrRateLimited
	}
	defer s.releaseLoginInFlight(ip)

	now := s.now()
	loginRestoreGen := s.store.RestoreGeneration()
	loginDBInstanceID := s.store.CurrentDBInstanceID()
	admin, err := s.store.GetAdminByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if s.isUnknownUserLocked(username, ip, now) {
				return LoginResult{}, ErrAccountLocked
			}
			// 恒定耗时：对不存在的用户名执行一次虚拟 bcrypt 校验，避免用户名枚举时间侧信道。
			if s.dummyHash != "" {
				_ = VerifyPassword(s.dummyHash, password)
			}
			s.limiter.RecordFailure(ip)
			s.recordUnknownUserFailure(username, ip, now)
			return LoginResult{}, ErrInvalidCredentials
		}
		return LoginResult{}, fmt.Errorf("auth: login lookup: %w", err)
	}

	if locked, lerr := s.checkUserLockout(ctx, admin.Username); lerr != nil {
		return LoginResult{}, fmt.Errorf("auth: check lockout: %w", lerr)
	} else if locked {
		return LoginResult{}, ErrAccountLocked
	}

	if !VerifyPassword(admin.PasswordHash, password) {
		s.limiter.RecordFailure(ip)
		s.recordUserLoginFailure(ctx, admin.Username)
		return LoginResult{}, ErrInvalidCredentials
	}
	if s.afterPasswordVerifyHook != nil {
		s.afterPasswordVerifyHook()
	}

	if admin.TOTPEnabled {
		// M02/R2-06：签发 TOTP 挑战前复核数据库代次、实例 ID、凭据版本与 TOTP 状态未在校验期间变更。
		if s.store.RestoreGeneration() != loginRestoreGen || s.store.CurrentDBInstanceID() != loginDBInstanceID {
			return LoginResult{}, ErrInvalidCredentials
		}
		latest, err := s.store.GetAdminByID(ctx, admin.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return LoginResult{}, ErrInvalidCredentials
			}
			return LoginResult{}, fmt.Errorf("auth: recheck admin before challenge: %w", err)
		}
		if !latest.TOTPEnabled || latest.CredentialVersion != admin.CredentialVersion {
			return LoginResult{}, ErrInvalidCredentials
		}

		challenge, err := RandomToken()
		if err != nil {
			return LoginResult{}, err
		}
		now := s.now()
		s.totpMu.Lock()
		s.gcChallengesLocked(now)
		s.enforceChallengeLimitsLocked(admin.ID)
		s.challenges[challenge] = &totpChallenge{
			adminID:           admin.ID,
			username:          admin.Username,
			credentialVersion: admin.CredentialVersion,
			dbInstanceID:      loginDBInstanceID,
			restoreGen:        loginRestoreGen,
			attempts:          0,
			createdAt:         now,
			expiresAt:         now.Add(challengeTTL),
		}
		s.totpMu.Unlock()
		return LoginResult{
			Admin:        admin,
			TOTPRequired: true,
			Challenge:    challenge,
		}, nil
	}

	if s.store.RestoreGeneration() != loginRestoreGen || s.store.CurrentDBInstanceID() != loginDBInstanceID {
		return LoginResult{}, ErrInvalidCredentials
	}
	token, matched, err := s.createSessionIfMatched(ctx, admin, admin.CredentialVersion, false, loginDBInstanceID, ip, userAgent)
	if err != nil {
		return LoginResult{}, err
	}
	if !matched {
		return LoginResult{}, ErrInvalidCredentials
	}
	s.resetUserLoginFailures(ctx, admin.Username)
	s.removeInitPasswordFile()
	return LoginResult{
		Admin: admin,
		Token: token,
	}, nil
}

// VerifyLoginTOTP 校验第二步登录的 challenge 与 TOTP/恢复码，成功后签发会话。
// 失败时若已知用户名，会在 result.Admin.Username 中返回供审计使用。
func (s *Service) VerifyLoginTOTP(ctx context.Context, challengeToken, code, ip, userAgent string) (LoginTOTPResult, error) {
	if !s.limiter.Allow(ip) {
		var res LoginTOTPResult
		if username := s.peekChallengeUsername(challengeToken); username != "" {
			res.Admin.Username = username
		}
		return res, ErrRateLimited
	}

	now := s.now()
	s.totpMu.Lock()
	ch, ok := s.challenges[challengeToken]
	if !ok {
		s.totpMu.Unlock()
		s.limiter.RecordFailure(ip)
		return LoginTOTPResult{}, ErrInvalidChallenge
	}
	if !now.Before(ch.expiresAt) || ch.attempts >= challengeMaxAttempts {
		username := ch.username
		delete(s.challenges, challengeToken)
		s.totpMu.Unlock()
		s.limiter.RecordFailure(ip)
		return LoginTOTPResult{Admin: store.Admin{Username: username}}, ErrInvalidChallenge
	}
	ch.attempts++
	adminID := ch.adminID
	username := ch.username
	expectedCredVer := ch.credentialVersion
	expectedDBInstanceID := ch.dbInstanceID
	expectedRestoreGen := ch.restoreGen
	exhausted := ch.attempts >= challengeMaxAttempts
	s.totpMu.Unlock()

	if s.store.RestoreGeneration() != expectedRestoreGen || (expectedDBInstanceID != "" && s.store.CurrentDBInstanceID() != expectedDBInstanceID) {
		s.deleteChallenge(challengeToken)
		return LoginTOTPResult{Admin: store.Admin{Username: username}}, ErrInvalidChallenge
	}

	admin, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil {
		s.deleteChallenge(challengeToken)
		if errors.Is(err, store.ErrNotFound) {
			s.limiter.RecordFailure(ip)
			return LoginTOTPResult{Admin: store.Admin{Username: username}}, ErrInvalidChallenge
		}
		return LoginTOTPResult{Admin: store.Admin{Username: username}}, fmt.Errorf("auth: verify login totp lookup: %w", err)
	}
	if !admin.TOTPEnabled || admin.CredentialVersion != expectedCredVer {
		s.deleteChallenge(challengeToken)
		return LoginTOTPResult{Admin: admin}, ErrInvalidChallenge
	}

	if locked, lerr := s.checkUserLockout(ctx, admin.Username); lerr != nil {
		return LoginTOTPResult{Admin: admin}, fmt.Errorf("auth: check lockout: %w", lerr)
	} else if locked {
		return LoginTOTPResult{Admin: admin}, ErrAccountLocked
	}

	usedRecovery, remaining, err := s.verifyAdminTOTPOrRecovery(ctx, admin, code)
	if err != nil {
		if errors.Is(err, ErrInvalidTOTP) {
			s.limiter.RecordFailure(ip)
			s.recordUserLoginFailure(ctx, admin.Username)
			if exhausted {
				s.deleteChallenge(challengeToken)
			}
		}
		return LoginTOTPResult{Admin: admin}, err
	}
	if s.afterPasswordVerifyHook != nil {
		s.afterPasswordVerifyHook()
	}

	s.deleteChallenge(challengeToken)

	if s.store.RestoreGeneration() != expectedRestoreGen || (expectedDBInstanceID != "" && s.store.CurrentDBInstanceID() != expectedDBInstanceID) {
		return LoginTOTPResult{Admin: admin}, ErrInvalidChallenge
	}

	token, matched, err := s.createSessionIfMatched(ctx, admin, expectedCredVer, true, expectedDBInstanceID, ip, userAgent)
	if err != nil {
		return LoginTOTPResult{Admin: admin}, err
	}
	if !matched {
		return LoginTOTPResult{Admin: admin}, ErrInvalidChallenge
	}
	s.resetUserLoginFailures(ctx, admin.Username)
	s.removeInitPasswordFile()
	return LoginTOTPResult{
		Admin:             admin,
		Token:             token,
		UsedRecoveryCode:  usedRecovery,
		RecoveryCodesLeft: remaining,
	}, nil
}

func (s *Service) peekChallengeUsername(challengeToken string) string {
	s.totpMu.Lock()
	defer s.totpMu.Unlock()
	if ch, ok := s.challenges[challengeToken]; ok {
		return ch.username
	}
	return ""
}

func (s *Service) deleteChallenge(challengeToken string) {
	s.totpMu.Lock()
	delete(s.challenges, challengeToken)
	s.totpMu.Unlock()
}

func (s *Service) gcChallengesLocked(now time.Time) {
	for k, ch := range s.challenges {
		if !now.Before(ch.expiresAt) || ch.attempts >= challengeMaxAttempts {
			delete(s.challenges, k)
		}
	}
}

// enforceChallengeLimitsLocked 确保单个管理员最多保留 maxChallengesPerAdmin-1 条、全局最多保留 maxTotalChallenges-1 条，
// 为即将插入的新 challenge 腾出空间（淘汰最早创建的条目）。
func (s *Service) enforceChallengeLimitsLocked(adminID int64) {
	for {
		count := 0
		oldestKey := ""
		var oldestTime time.Time
		for k, ch := range s.challenges {
			if ch.adminID != adminID {
				continue
			}
			count++
			if oldestKey == "" || ch.createdAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = ch.createdAt
			}
		}
		if count < maxChallengesPerAdmin {
			break
		}
		delete(s.challenges, oldestKey)
	}

	for len(s.challenges) >= maxTotalChallenges {
		oldestKey := ""
		var oldestTime time.Time
		for k, ch := range s.challenges {
			if oldestKey == "" || ch.createdAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = ch.createdAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.challenges, oldestKey)
	}
}

// VerifyAdminTOTP 校验已启用 TOTP 的管理员的 TOTP 码或一次性恢复码（供备份恢复等敏感操作复用）。
func (s *Service) VerifyAdminTOTP(ctx context.Context, adminID int64, code string) error {
	admin, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil {
		return fmt.Errorf("auth: verify totp load admin: %w", err)
	}
	if !admin.TOTPEnabled {
		return nil
	}
	_, _, err = s.verifyAdminTOTPOrRecovery(ctx, admin, code)
	return err
}

// verifyAdminTOTPOrRecovery 校验管理员的 TOTP 码或一次性恢复码。
// TOTP 命中后会原子推进 totp_last_step 防重放；恢复码命中后会原子标记已使用并返回剩余数量。
func (s *Service) verifyAdminTOTPOrRecovery(ctx context.Context, admin store.Admin, code string) (usedRecovery bool, remaining int, err error) {
	if !admin.TOTPEnabled || admin.TOTPSecretEnc == "" {
		return false, 0, ErrTOTPNotEnabled
	}

	// 1. 若输入是 6 位数字，优先按 TOTP 校验。
	if isSixDigits(strings.TrimSpace(code)) {
		key, err := s.getTOTPKey()
		if err != nil {
			return false, 0, fmt.Errorf("auth: load totp key: %w", err)
		}
		secret, err := DecryptSecret(key, admin.TOTPSecretEnc)
		if err != nil {
			return false, 0, fmt.Errorf("auth: decrypt totp secret: %w", err)
		}
		step, ok := VerifyTOTP(secret, code, s.now(), TOTPSkew)
		if !ok {
			return false, 0, ErrInvalidTOTP
		}
		consumed, err := s.store.ConsumeAdminTOTPStep(ctx, admin.ID, step)
		if err != nil {
			return false, 0, fmt.Errorf("auth: consume totp step: %w", err)
		}
		if !consumed {
			return false, 0, ErrInvalidTOTP
		}
		return false, 0, nil
	}

	// 2. 否则按恢复码校验（优先校验 v2 HMAC-SHA256，兼容旧版无盐 SHA-256 哈希）。
	if key, kerr := s.getTOTPKey(); kerr == nil && len(key) > 0 {
		if h2 := HashRecoveryCodeHMAC(key, code); h2 != "" {
			consumed, left, err := s.store.ConsumeAdminRecoveryCode(ctx, admin.ID, h2)
			if err != nil {
				return false, 0, fmt.Errorf("auth: consume recovery code: %w", err)
			}
			if consumed {
				return true, left, nil
			}
		}
	}
	hash := HashRecoveryCode(code)
	if hash == "" {
		return false, 0, ErrInvalidTOTP
	}
	consumed, left, err := s.store.ConsumeAdminRecoveryCode(ctx, admin.ID, hash)
	if err != nil {
		return false, 0, fmt.Errorf("auth: consume recovery code: %w", err)
	}
	if !consumed {
		return false, 0, ErrInvalidTOTP
	}
	return true, left, nil
}

// SetupTOTP 为管理员生成待确认的 TOTP 密钥（10 分钟有效），未确认前不生效。
func (s *Service) SetupTOTP(ctx context.Context, adminID int64) (TOTPSetupResult, error) {
	admin, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil {
		return TOTPSetupResult{}, fmt.Errorf("auth: setup totp load admin: %w", err)
	}
	if admin.TOTPEnabled {
		return TOTPSetupResult{}, ErrTOTPAlreadyEnabled
	}

	secret, err := GenerateTOTPSecret()
	if err != nil {
		return TOTPSetupResult{}, err
	}
	now := s.now()
	s.totpMu.Lock()
	for id, p := range s.pendingSetups {
		if !now.Before(p.expiresAt) {
			delete(s.pendingSetups, id)
		}
	}
	s.pendingSetups[adminID] = pendingTOTPSetup{
		secret:    secret,
		expiresAt: now.Add(totpSetupTTL),
	}
	s.totpMu.Unlock()

	secretB32 := EncodeTOTPSecret(secret)
	uri := BuildOTPAuthURI(TOTPIssuer, admin.Username, secretB32)
	return TOTPSetupResult{
		Secret:     secretB32,
		OTPAuthURI: uri,
	}, nil
}

// EnableTOTP 校验待确认密钥的验证码，确认后加密落库并返回 10 个一次性恢复码（仅此一次返回明文）。
func (s *Service) EnableTOTP(ctx context.Context, adminID int64, code string) ([]string, error) {
	admin, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil {
		return nil, fmt.Errorf("auth: enable totp load admin: %w", err)
	}
	if admin.TOTPEnabled {
		return nil, ErrTOTPAlreadyEnabled
	}

	now := s.now()
	s.totpMu.Lock()
	pending, ok := s.pendingSetups[adminID]
	if ok && !now.Before(pending.expiresAt) {
		delete(s.pendingSetups, adminID)
		ok = false
	}
	s.totpMu.Unlock()
	if !ok {
		return nil, ErrTOTPSetupExpired
	}

	step, valid := VerifyTOTP(pending.secret, code, now, TOTPSkew)
	if !valid {
		return nil, ErrInvalidTOTP
	}

	key, err := s.getTOTPKey()
	if err != nil {
		return nil, fmt.Errorf("auth: enable totp load key: %w", err)
	}
	enc, err := EncryptSecret(key, pending.secret)
	if err != nil {
		return nil, fmt.Errorf("auth: enable totp encrypt secret: %w", err)
	}

	plainCodes, hashes, err := GenerateRecoveryCodesWithKey(key, RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	if err := s.store.EnableAdminTOTP(ctx, adminID, enc, step, hashes); err != nil {
		return nil, fmt.Errorf("auth: enable totp save: %w", err)
	}

	// 若尚未记录密钥指纹（例如测试中未显式调用启动检查），在此补写一次。
	if savedFP, err := s.store.GetSetting(ctx, SettingSecretKeyFingerprint); err == nil && savedFP == "" {
		if s.cfg != nil && s.cfg.DataDir != "" {
			if mk, err := LoadOrCreateSecretKey(s.cfg.DataDir); err == nil {
				_ = s.store.SetSetting(ctx, SettingSecretKeyFingerprint, SecretKeyFingerprint(mk))
			}
		}
	}

	s.totpMu.Lock()
	delete(s.pendingSetups, adminID)
	s.totpMu.Unlock()
	s.clearAdminChallenges(adminID)
	s.InvalidateAdminSessions(adminID)

	return plainCodes, nil
}

// DisableTOTP 校验密码与 TOTP/恢复码后关闭管理员两步验证。
func (s *Service) DisableTOTP(ctx context.Context, adminID int64, password, code string) error {
	admin, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil {
		return fmt.Errorf("auth: disable totp load admin: %w", err)
	}
	if !admin.TOTPEnabled {
		return ErrTOTPNotEnabled
	}
	if !VerifyPassword(admin.PasswordHash, password) {
		return ErrInvalidPassword
	}
	if _, _, err := s.verifyAdminTOTPOrRecovery(ctx, admin, code); err != nil {
		return err
	}
	if err := s.store.DisableAdminTOTP(ctx, adminID); err != nil {
		return fmt.Errorf("auth: disable totp save: %w", err)
	}
	s.clearAdminChallenges(adminID)
	s.InvalidateAdminSessions(adminID)
	s.removeInitPasswordFile()
	return nil
}

// RegenerateRecoveryCodes 校验密码与 TOTP/恢复码后重新生成 10 个恢复码，旧恢复码全部作废。
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, adminID int64, password, code string) ([]string, error) {
	admin, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil {
		return nil, fmt.Errorf("auth: regenerate recovery codes load admin: %w", err)
	}
	if !admin.TOTPEnabled {
		return nil, ErrTOTPNotEnabled
	}
	if !VerifyPassword(admin.PasswordHash, password) {
		return nil, ErrInvalidPassword
	}
	if _, _, err := s.verifyAdminTOTPOrRecovery(ctx, admin, code); err != nil {
		return nil, err
	}
	key, err := s.getTOTPKey()
	if err != nil {
		return nil, fmt.Errorf("auth: regenerate recovery codes load key: %w", err)
	}
	plainCodes, hashes, err := GenerateRecoveryCodesWithKey(key, RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	if err := s.store.ReplaceAdminRecoveryCodes(ctx, adminID, hashes); err != nil {
		return nil, fmt.Errorf("auth: replace recovery codes: %w", err)
	}
	return plainCodes, nil
}

// ChangePasswordWithTOTP 修改管理员密码；若已启用 TOTP，同时校验 totpCode（TOTP 或恢复码）。
func (s *Service) ChangePasswordWithTOTP(ctx context.Context, adminID int64, currentTokenHash, oldPassword, newPassword, totpCode string) error {
	admin, err := s.store.GetAdminByID(ctx, adminID)
	if err != nil {
		return fmt.Errorf("auth: load admin: %w", err)
	}
	if !VerifyPassword(admin.PasswordHash, oldPassword) {
		return ErrInvalidPassword
	}
	if admin.TOTPEnabled {
		if _, _, err := s.verifyAdminTOTPOrRecovery(ctx, admin, totpCode); err != nil {
			return err
		}
	}
	b, err := bcrypt.GenerateFromPassword([]byte(newPassword), s.bcryptCost)
	if err != nil {
		return fmt.Errorf("auth: hash new password: %w", err)
	}
	if err := s.store.UpdateAdminPassword(ctx, adminID, string(b)); err != nil {
		return fmt.Errorf("auth: update password: %w", err)
	}
	if err := s.store.DeleteOtherSessions(ctx, adminID, currentTokenHash); err != nil {
		return fmt.Errorf("auth: delete other sessions: %w", err)
	}
	s.clearAdminChallenges(adminID)
	s.InvalidateAdminSessions(adminID)
	s.removeInitPasswordFile()
	return nil
}

func (s *Service) clearAdminChallenges(adminID int64) {
	s.totpMu.Lock()
	for k, ch := range s.challenges {
		if ch.adminID == adminID {
			delete(s.challenges, k)
		}
	}
	s.totpMu.Unlock()
}

// ResetAdminTOTP 直接操作数据库关闭指定管理员的两步验证（用于 CLI 紧急恢复）。
func ResetAdminTOTP(ctx context.Context, st *store.Store, username string) error {
	admin, err := st.GetAdminByUsername(ctx, username)
	if err != nil {
		return fmt.Errorf("auth: reset totp lookup %q: %w", username, err)
	}
	if err := st.DisableAdminTOTP(ctx, admin.ID); err != nil {
		return fmt.Errorf("auth: reset totp disable %q: %w", username, err)
	}
	if err := st.BumpAuthEpoch(ctx); err != nil {
		return fmt.Errorf("auth: reset totp bump auth_epoch %q: %w", username, err)
	}
	if err := st.CreateAuditLog(ctx, "cli", "auth.totp_reset", admin.Username, map[string]any{"via": "cli"}, ""); err != nil {
		return fmt.Errorf("auth: reset totp audit %q: %w", username, err)
	}
	return nil
}

// UnlockAdmin 解除指定管理员因连续登录失败触发的账号锁定（用于 CLI 紧急解锁）。
func UnlockAdmin(ctx context.Context, st *store.Store, username string) error {
	admin, err := st.GetAdminByUsername(ctx, username)
	if err != nil {
		return fmt.Errorf("auth: unlock lookup %q: %w", username, err)
	}
	if err := st.SetSetting(ctx, lockoutSettingKey(admin.Username), ""); err != nil {
		return fmt.Errorf("auth: unlock clear lockout %q: %w", username, err)
	}
	if err := st.BumpAuthEpoch(ctx); err != nil {
		return fmt.Errorf("auth: unlock bump auth_epoch %q: %w", username, err)
	}
	if err := st.CreateAuditLog(ctx, "cli", "auth.unlock", admin.Username, map[string]any{"via": "cli"}, ""); err != nil {
		return fmt.Errorf("auth: unlock audit %q: %w", username, err)
	}
	return nil
}
