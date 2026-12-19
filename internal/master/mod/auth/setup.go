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
	"zproxy/internal/platform/db"
)

var adminUsernameRe = regexp.MustCompile(fmt.Sprintf(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,%d}$`, MaxAdminUsernameBytes-1))

var setupKeyEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func generateSetupKey() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("auth: rand setup key: %w", err)
	}
	enc := setupKeyEncoding.EncodeToString(raw) // 32 chars
	return fmt.Sprintf("%s-%s-%s-%s", enc[0:8], enc[8:16], enc[16:24], enc[24:32]), nil
}

func normalizeSetupKey(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func validateAdminUsername(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if !adminUsernameRe.MatchString(u) {
		return "", ErrInvalidUsername
	}
	return u, nil
}

func validateAdminPassword(password string) error {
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
func (s *Service) SetupAdmin(ctx context.Context, setupKey, username, password, ip, userAgent string) (Admin, string, error) {
	s.setupMu.Lock()
	active := s.setupKeyActive
	expectedHash := s.setupKeyHash
	s.setupMu.Unlock()
	if !active {
		return Admin{}, "", ErrSetupNotAvailable
	}

	count, err := s.store.CountAdmins(ctx)
	if err != nil {
		return Admin{}, "", fmt.Errorf("auth: count admins before setup: %w", err)
	}
	if count > 0 {
		s.ClearSetupKey()
		return Admin{}, "", ErrSetupNotAvailable
	}

	if len(username) > MaxAdminUsernameBytes {
		return Admin{}, "", ErrInvalidSetupKey
	}
	if !s.limiter.Allow(ip) {
		return Admin{}, "", ErrRateLimited
	}

	normKey := NormalizeSetupKey(setupKey)
	gotHash := sha256.Sum256([]byte(normKey))
	if normKey == "" || subtle.ConstantTimeCompare(gotHash[:], expectedHash[:]) != 1 {
		s.limiter.RecordFailure(ip)
		return Admin{}, "", ErrInvalidSetupKey
	}

	validUser, err := ValidateAdminUsername(username)
	if err != nil {
		return Admin{}, "", err
	}
	if err := ValidateAdminPassword(password); err != nil {
		return Admin{}, "", err
	}

	hashBytes, err := bcrypt.GenerateFromPassword([]byte(password), s.BcryptCost())
	if err != nil {
		return Admin{}, "", fmt.Errorf("auth: bcrypt hash on setup: %w", err)
	}

	dbInstanceID := s.store.CurrentDBInstanceID()
	admin, err := s.store.CreateInitialAdmin(ctx, validUser, string(hashBytes))
	if err != nil {
		if errors.Is(err, db.ErrConflict) {
			s.ClearSetupKey()
			return Admin{}, "", ErrSetupNotAvailable
		}
		return Admin{}, "", err
	}

	// 立即作废注册 KEY
	s.ClearSetupKey()

	token, ok, err := s.createSessionIfMatched(ctx, admin, admin.CredentialVersion, admin.TOTPEnabled, dbInstanceID, ip, userAgent)
	if err != nil {
		return Admin{}, "", err
	}
	if !ok {
		return Admin{}, "", ErrInvalidCredentials
	}
	return admin, token, nil
}
