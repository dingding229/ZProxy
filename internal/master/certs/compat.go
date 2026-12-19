package certs

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"zproxy/internal/master/auth"
	impl "zproxy/internal/master/mod/certs"
	"zproxy/internal/master/mod/ops"
	"zproxy/internal/master/store"
)

// Deprecated: 使用 mod/certs。
type DNSProvider = impl.DNSProvider

// Deprecated: 使用 mod/certs。
type CloudflareZone = impl.CloudflareZone

// Deprecated: 使用 mod/certs。
type CloudflareProvider = impl.CloudflareProvider

// Deprecated: 使用 mod/certs。
type ChallTestSrvProvider = impl.ChallTestSrvProvider

// Deprecated: 使用 mod/certs。
func NewCloudflareProvider(token, zoneHint, baseURL string, client *http.Client) *CloudflareProvider {
	return impl.NewCloudflareProvider(token, zoneHint, baseURL, client)
}

// Deprecated: 使用 mod/certs。
func NewChallTestSrvProvider(baseURL string, client *http.Client) *ChallTestSrvProvider {
	return impl.NewChallTestSrvProvider(baseURL, client)
}

// Deprecated: 使用 mod/certs。
type TaskStatus = impl.TaskStatus

// Deprecated: 使用 mod/certs。
type Task = impl.Task

// Deprecated: 使用 mod/certs。
type ACMEConfig = impl.ACMEConfig

// Deprecated: 使用 mod/certs。
type Option = impl.Option

// Deprecated: 使用 mod/certs。
type Service = impl.Service

// Deprecated: 使用 mod/certs。
const (
	TaskPending   = impl.TaskPending
	TaskRunning   = impl.TaskRunning
	TaskSucceeded = impl.TaskSucceeded
	TaskFailed    = impl.TaskFailed
)

// Deprecated: 使用 mod/certs。
var (
	ErrCertBusy            = impl.ErrCertBusy
	ErrCertNeedsReentry    = impl.ErrCertNeedsReentry
	ErrCertInvalid         = impl.ErrCertInvalid
	ErrDNSCredNeedsReentry = impl.ErrDNSCredNeedsReentry
	ErrProviderDisabled    = impl.ErrProviderDisabled
)

// Deprecated: 使用 mod/certs。
func WithNow(fn func() time.Time) Option { return impl.WithNow(fn) }

// Deprecated: 使用 mod/certs。
func WithMasterKey(key []byte) Option { return impl.WithMasterKey(key) }

// Deprecated: 使用 mod/certs。
func WithOnNodesChanged(fn func(nodeIDs []int64)) Option { return impl.WithOnNodesChanged(fn) }

// Deprecated: 使用 mod/certs。
func WithAllowChallTestSrv(allow bool) Option { return impl.WithAllowChallTestSrv(allow) }

// Deprecated: 使用 mod/certs。
func WithACMEHTTPClient(c *http.Client) Option { return impl.WithACMEHTTPClient(c) }

// Deprecated: 使用 mod/certs。
func WithRenewFunc(fn func(ctx context.Context, c store.Certificate) (ACMEIssueResult, error)) Option {
	return impl.WithRenewFunc(fn)
}

// Deprecated: 使用 mod/certs。
func NewService(st *store.Store, dataDir string, log *slog.Logger, opts ...Option) *Service {
	return impl.NewService(st.CertsRepository(), ops.SecretCodec{LoadOrCreateSecretKey: auth.LoadOrCreateSecretKey, DeriveSubKey: auth.DeriveSubKey, EncryptSecret: auth.EncryptSecret, DecryptSecret: auth.DecryptSecret}, dataDir, log, opts...)
}

// Deprecated: 使用 mod/certs。
func BuildACMEHTTPClientFromCAFile(caPath string) (*http.Client, error) {
	return impl.BuildACMEHTTPClientFromCAFile(caPath)
}

// Deprecated: 使用 mod/certs。
type ACMEIssueResult = impl.ACMEIssueResult

// Deprecated: 使用 mod/certs。
const (
	LetsEncryptProduction = impl.LetsEncryptProduction
	LetsEncryptStaging    = impl.LetsEncryptStaging
	SettingACMEDirectory  = impl.SettingACMEDirectory
	SettingACMEEmail      = impl.SettingACMEEmail
)

// Deprecated: 使用 mod/certs。
type CertMeta = impl.CertMeta

// Deprecated: 使用 mod/certs。
const (
	CertKeyPurpose = impl.CertKeyPurpose
)

// Deprecated: 使用 mod/certs。
func ParseAndValidateBundle(certPEM, keyPEM string, now time.Time) (CertMeta, error) {
	return impl.ParseAndValidateBundle(certPEM, keyPEM, now)
}

// Deprecated: 使用 mod/certs。
func GenerateSelfSigned(domains []string, days int) (certPEM, keyPEM string, meta CertMeta, err error) {
	return impl.GenerateSelfSigned(domains, days)
}
