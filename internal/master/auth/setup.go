package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/logx"
	"zproxy/internal/master/store"
)

var (
	ErrSetupNotAvailable = errors.New("auth: initial admin setup is not available")
	ErrInvalidSetupKey   = errors.New("auth: invalid setup key")
	ErrInvalidUsername   = errors.New("auth: invalid admin username")
	ErrWeakPassword      = errors.New("auth: password must be at least 8 characters")
	ErrPasswordTooLong   = errors.New("auth: password must not exceed 72 bytes")
)

// MaxAdminUsernameBytes 与管理员用户名的 ASCII 校验规则共用上限。
const MaxAdminUsernameBytes = 32

var adminUsernameRe = regexp.MustCompile(fmt.Sprintf(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,%d}$`, MaxAdminUsernameBytes-1))

var setupKeyEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSetupKey 生成 160 位（20 字节）随机一次性注册 KEY，编码为 32 位 Base32 并分为 4 段（每段 8 字符）。
func GenerateSetupKey() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("auth: rand setup key: %w", err)
	}
	enc := setupKeyEncoding.EncodeToString(raw) // 32 chars
	return fmt.Sprintf("%s-%s-%s-%s", enc[0:8], enc[8:16], enc[16:24], enc[24:32]), nil
}

// NormalizeSetupKey 规范化用户输入的注册 KEY（去首尾空白、去连字符和空格、转大写）。
func NormalizeSetupKey(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// ValidateAdminUsername 校验管理员用户名（2–32 位，字母/数字开头，允许字母、数字、_、.、-）。
func ValidateAdminUsername(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if !adminUsernameRe.MatchString(u) {
		return "", ErrInvalidUsername
	}
	return u, nil
}

// ValidateAdminPassword 校验管理员密码强度（沿用修改密码规则：至少 8 个字符，不超过 72 字节）。
func ValidateAdminPassword(password string) error {
	if len([]rune(password)) < 8 {
		return ErrWeakPassword
	}
	if len(password) > 72 {
		return ErrPasswordTooLong
	}
	return nil
}

// InitSetupKey 在主控启动时检查管理员表：
//   - 若库中已有管理员，清空内存注册态且不打印任何 KEY；
//   - 若库中无管理员，生成一次性注册 KEY，仅将其 SHA-256 哈希保存在内存，并以醒目 WARN 日志仅输出到 stdout（docker logs 可见，绝不写入 master.log 或数据库）。
func (s *Service) InitSetupKey(ctx context.Context, stdout io.Writer, logFormat, adminPath string) (string, bool, error) {
	count, err := s.store.CountAdmins(ctx)
	if err != nil {
		return "", false, fmt.Errorf("auth: check admin count for setup: %w", err)
	}
	if count > 0 {
		s.ClearSetupKey()
		return "", false, nil
	}

	key, err := GenerateSetupKey()
	if err != nil {
		return "", false, err
	}
	sum := sha256.Sum256([]byte(NormalizeSetupKey(key)))

	s.setupMu.Lock()
	s.setupKeyHash = sum
	s.setupKeyActive = true
	s.setupMu.Unlock()

	if adminPath == "" {
		adminPath = "/"
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	// 独立 stdout-only logger：不挂 master.log 文件，也不经 ReplaceAttr 脱敏，确保 KEY 仅出现在标准输出（docker logs）。
	opts := &slog.HandlerOptions{Level: slog.LevelWarn}
	var h slog.Handler
	if strings.EqualFold(strings.TrimSpace(logFormat), logx.FormatText) {
		h = slog.NewTextHandler(stdout, opts)
	} else {
		h = slog.NewJSONHandler(stdout, opts)
	}
	slog.New(h).Warn(
		"尚未注册管理员，请打开面板用此 KEY 注册",
		"setup_key", key,
		"admin_path", adminPath,
	)

	// 持久化日志通道仅记录“处于待注册状态”，绝不输出 KEY 本身。
	if s.log != nil {
		s.log.Info("no admin account registered; setup mode enabled (check stdout / docker logs for one-time setup key)",
			"admin_path", adminPath,
		)
	}
	return key, true, nil
}

// ClearSetupKey 立即清除内存中的一次性注册 KEY。
func (s *Service) ClearSetupKey() {
	s.setupMu.Lock()
	s.setupKeyActive = false
	s.setupKeyHash = [32]byte{}
	s.setupMu.Unlock()
}

// NeedsSetup 返回当前是否处于允许初始化注册管理员的状态。
func (s *Service) NeedsSetup(ctx context.Context) (bool, error) {
	s.setupMu.Lock()
	active := s.setupKeyActive
	s.setupMu.Unlock()
	if !active {
		return false, nil
	}
	count, err := s.store.CountAdmins(ctx)
	if err != nil {
		return false, fmt.Errorf("auth: check needs setup: %w", err)
	}
	if count > 0 {
		s.ClearSetupKey()
		return false, nil
	}
	return true, nil
}

// SetupAdmin 使用一次性注册 KEY 创建首位管理员并直接签发登录会话。
//   - 已有管理员或未处于待注册状态一律返回 ErrSetupNotAvailable；
//   - 按 IP 复用登录防爆破限流器；
//   - 注册 KEY 使用 SHA-256 + 恒定时间比较；
//   - 数据库写入在单事务内以 NOT EXISTS 守卫，保证并发请求严格只有一个成功；
//   - 注册成功后立即作废内存 KEY。
func (s *Service) SetupAdmin(ctx context.Context, setupKey, username, password, ip, userAgent string) (store.Admin, string, error) {
	s.setupMu.Lock()
	active := s.setupKeyActive
	expectedHash := s.setupKeyHash
	s.setupMu.Unlock()
	if !active {
		return store.Admin{}, "", ErrSetupNotAvailable
	}

	count, err := s.store.CountAdmins(ctx)
	if err != nil {
		return store.Admin{}, "", fmt.Errorf("auth: count admins before setup: %w", err)
	}
	if count > 0 {
		s.ClearSetupKey()
		return store.Admin{}, "", ErrSetupNotAvailable
	}

	if len(username) > MaxAdminUsernameBytes {
		return store.Admin{}, "", ErrInvalidSetupKey
	}
	if !s.limiter.Allow(ip) {
		return store.Admin{}, "", ErrRateLimited
	}

	normKey := NormalizeSetupKey(setupKey)
	gotHash := sha256.Sum256([]byte(normKey))
	if normKey == "" || subtle.ConstantTimeCompare(gotHash[:], expectedHash[:]) != 1 {
		s.limiter.RecordFailure(ip)
		return store.Admin{}, "", ErrInvalidSetupKey
	}

	validUser, err := ValidateAdminUsername(username)
	if err != nil {
		return store.Admin{}, "", err
	}
	if err := ValidateAdminPassword(password); err != nil {
		return store.Admin{}, "", err
	}

	hashBytes, err := bcrypt.GenerateFromPassword([]byte(password), s.BcryptCost())
	if err != nil {
		return store.Admin{}, "", fmt.Errorf("auth: bcrypt hash on setup: %w", err)
	}

	dbInstanceID := s.store.CurrentDBInstanceID()
	admin, err := s.store.CreateInitialAdmin(ctx, validUser, string(hashBytes))
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			s.ClearSetupKey()
			return store.Admin{}, "", ErrSetupNotAvailable
		}
		return store.Admin{}, "", err
	}

	// 立即作废注册 KEY
	s.ClearSetupKey()

	token, ok, err := s.createSessionIfMatched(ctx, admin, admin.CredentialVersion, admin.TOTPEnabled, dbInstanceID, ip, userAgent)
	if err != nil {
		return store.Admin{}, "", err
	}
	if !ok {
		return store.Admin{}, "", ErrInvalidCredentials
	}
	return admin, token, nil
}
