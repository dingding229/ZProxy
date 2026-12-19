package auth

import (
	"context"
	"hash"
	"log/slog"
	"time"

	"zproxy/internal/master/config"
	impl "zproxy/internal/master/mod/auth"
	"zproxy/internal/master/store"
)

// Deprecated: 使用 mod/impl。
type Option = impl.Option

// Deprecated: 使用 mod/impl。
type Service = impl.Service

// Deprecated: 使用 mod/impl。
const (
	SessionCookieName = impl.SessionCookieName
	DefaultAdminUser  = impl.DefaultAdminUser
)

// Deprecated: 使用 mod/impl。
var (
	ErrInvalidCredentials = impl.ErrInvalidCredentials
	ErrInvalidPassword    = impl.ErrInvalidPassword
	ErrRateLimited        = impl.ErrRateLimited
	ErrAccountLocked      = impl.ErrAccountLocked
	ErrUnauthorized       = impl.ErrUnauthorized
	ErrTOTPRequired       = impl.ErrTOTPRequired
	ErrTOTPAlreadyEnabled = impl.ErrTOTPAlreadyEnabled
	ErrTOTPNotEnabled     = impl.ErrTOTPNotEnabled
	ErrTOTPSetupExpired   = impl.ErrTOTPSetupExpired
	ErrInvalidTOTP        = impl.ErrInvalidTOTP
	ErrInvalidChallenge   = impl.ErrInvalidChallenge
)

// Deprecated: 使用 mod/auth。
func RandomToken() (string, error) { return impl.RandomToken() }

// Deprecated: 使用 mod/auth。
func RandomPassword(length int) (string, error) { return impl.RandomPassword(length) }

// Deprecated: 使用 mod/auth。
func HashToken(token string) string { return impl.HashToken(token) }

// Deprecated: 使用 mod/auth。
func HashPassword(password string) (string, error) { return impl.HashPassword(password) }

// Deprecated: 使用 mod/auth。
func VerifyPassword(hash, password string) bool { return impl.VerifyPassword(hash, password) }

// Deprecated: 使用 mod/auth。
func ResetAdminPassword(ctx context.Context, st *store.Store) (string, error) {
	return impl.ResetAdminPassword(ctx, st.AuthRepository())
}

// Deprecated: 使用 mod/auth。
func WithNow(fn func() time.Time) Option { return impl.WithNow(fn) }

// Deprecated: 使用 mod/auth。
func WithBcryptCost(cost int) Option { return impl.WithBcryptCost(cost) }

// Deprecated: 使用 mod/auth。
func WithSecretKey(masterKey []byte) Option { return impl.WithSecretKey(masterKey) }

// Deprecated: 使用 mod/auth。
func WithOnKeyMismatch(fn func(context.Context) error) Option { return impl.WithOnKeyMismatch(fn) }

// Deprecated: 使用 mod/auth。
func NewService(st *store.Store, cfg *config.Config, log *slog.Logger, opts ...Option) *Service {
	return impl.NewService(st.AuthRepository(), cfg, log, opts...)
}

// Deprecated: 使用 mod/auth。
func WithSession(ctx context.Context, admin store.Admin, tokenHash string) context.Context {
	return impl.WithSession(ctx, admin, tokenHash)
}

// Deprecated: 使用 mod/auth。
func SessionFromContext(ctx context.Context) (store.Admin, string, bool) {
	return impl.SessionFromContext(ctx)
}

// Deprecated: 使用 mod/impl。
const (
	SettingSecretKeyFingerprint = impl.SettingSecretKeyFingerprint
)

// Deprecated: 使用 mod/auth。
func DeriveSubKey(masterKey []byte, purpose string) []byte {
	return impl.DeriveSubKey(masterKey, purpose)
}

// Deprecated: 使用 mod/auth。
func SecretKeyFingerprint(masterKey []byte) string { return impl.SecretKeyFingerprint(masterKey) }

// Deprecated: 使用 mod/auth。
func LoadOrCreateSecretKey(dataDir string) ([]byte, error) {
	return impl.LoadOrCreateSecretKey(dataDir)
}

// Deprecated: 使用 mod/auth。
func EncryptSecret(key, plaintext []byte) (string, error) { return impl.EncryptSecret(key, plaintext) }

// Deprecated: 使用 mod/auth。
func DecryptSecret(key []byte, encoded string) ([]byte, error) {
	return impl.DecryptSecret(key, encoded)
}

// Deprecated: 使用 mod/impl。
type RateLimiter = impl.RateLimiter

// Deprecated: 使用 mod/auth。
func NewRateLimiter(maxFailures int, window time.Duration, now func() time.Time) *RateLimiter {
	return impl.NewRateLimiter(maxFailures, window, now)
}

// Deprecated: 使用 mod/impl。
const (
	MaxAdminUsernameBytes = impl.MaxAdminUsernameBytes
)

// Deprecated: 使用 mod/impl。
var (
	ErrSetupNotAvailable = impl.ErrSetupNotAvailable
	ErrInvalidSetupKey   = impl.ErrInvalidSetupKey
	ErrInvalidUsername   = impl.ErrInvalidUsername
	ErrWeakPassword      = impl.ErrWeakPassword
	ErrPasswordTooLong   = impl.ErrPasswordTooLong
)

// Deprecated: 使用 mod/auth。
func GenerateSetupKey() (string, error) { return impl.GenerateSetupKey() }

// Deprecated: 使用 mod/auth。
func NormalizeSetupKey(raw string) string { return impl.NormalizeSetupKey(raw) }

// Deprecated: 使用 mod/auth。
func ValidateAdminUsername(raw string) (string, error) { return impl.ValidateAdminUsername(raw) }

// Deprecated: 使用 mod/auth。
func ValidateAdminPassword(password string) error { return impl.ValidateAdminPassword(password) }

// Deprecated: 使用 mod/impl。
const (
	TOTPIssuer        = impl.TOTPIssuer
	TOTPSecretBytes   = impl.TOTPSecretBytes
	TOTPPeriod        = impl.TOTPPeriod
	TOTPDigits        = impl.TOTPDigits
	TOTPSkew          = impl.TOTPSkew
	RecoveryCodeCount = impl.RecoveryCodeCount
)

// Deprecated: 使用 mod/auth。
func GenerateTOTPSecret() ([]byte, error) { return impl.GenerateTOTPSecret() }

// Deprecated: 使用 mod/auth。
func EncodeTOTPSecret(secret []byte) string { return impl.EncodeTOTPSecret(secret) }

// Deprecated: 使用 mod/auth。
func DecodeTOTPSecret(s string) ([]byte, error) { return impl.DecodeTOTPSecret(s) }

// Deprecated: 使用 mod/auth。
func BuildOTPAuthURI(issuer, account, secretBase32 string) string {
	return impl.BuildOTPAuthURI(issuer, account, secretBase32)
}

// Deprecated: 使用 mod/auth。
func GenerateHOTPWithHash(hashFn func() hash.Hash, secret []byte, counter uint64, digits int) string {
	return impl.GenerateHOTPWithHash(hashFn, secret, counter, digits)
}

// Deprecated: 使用 mod/auth。
func GenerateTOTP(secret []byte, t time.Time) string { return impl.GenerateTOTP(secret, t) }

// Deprecated: 使用 mod/auth。
func VerifyTOTP(secret []byte, code string, now time.Time, skew int) (int64, bool) {
	return impl.VerifyTOTP(secret, code, now, skew)
}

// Deprecated: 使用 mod/auth。
func GenerateRecoveryCodesWithKey(hmacKey []byte, count int) (plain []string, hashes []string, err error) {
	return impl.GenerateRecoveryCodesWithKey(hmacKey, count)
}

// Deprecated: 使用 mod/auth。
func NormalizeRecoveryCode(code string) (string, bool) { return impl.NormalizeRecoveryCode(code) }

// Deprecated: 使用 mod/auth。
func HashRecoveryCodeHMAC(key []byte, code string) string {
	return impl.HashRecoveryCodeHMAC(key, code)
}

// Deprecated: 使用 mod/impl。
type LoginResult = impl.LoginResult

// Deprecated: 使用 mod/impl。
type LoginTOTPResult = impl.LoginTOTPResult

// Deprecated: 使用 mod/impl。
type TOTPSetupResult = impl.TOTPSetupResult

// Deprecated: 使用 mod/auth。
func ResetAdminTOTP(ctx context.Context, st *store.Store, username string) error {
	return impl.ResetAdminTOTP(ctx, st.AuthRepository(), username)
}

// Deprecated: 使用 mod/auth。
func UnlockAdmin(ctx context.Context, st *store.Store, username string) error {
	return impl.UnlockAdmin(ctx, st.AuthRepository(), username)
}
