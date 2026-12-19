// Package certs 管理证书、ACME 续期与 DNS 凭据。
package certs

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/master/mod/ops"
	"zproxy/internal/platform/db"
)

// Repository 复用现有连接池、缓存和时钟，不另开数据库。
type Repository struct {
	*db.Database
	Now          func() int64
	BumpRevision func(context.Context, *sql.Tx, int64, int64) error
	Audit        func(context.Context, string, string, string, any, string) error
}

var ErrCertInUse = errors.New("store: certificate in use")

type HTTP struct {
	ops.HTTPHooks
	Store        *Repository
	ParseIDParam func(*http.Request, string) (int64, error)
	Certs        *Service
	Hub          interface{ NotifyConfigChanged(int64) }
}

// ACMEIssueResult 是单次 ACME 签发/续期的结果。
type ACMEIssueResult struct {
	CertPEM       string
	KeyPEM        string
	Meta          CertMeta
	ACMEAccountID int64
}

const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"

	SettingACMEDirectory = "acme.directory_url"
	SettingACMEEmail     = "acme.default_email"
)

// CertMeta 保存从 X.509 证书链中提取的元数据。
type CertMeta struct {
	Domains           []string
	NotBefore         int64
	NotAfter          int64
	Issuer            string
	FingerprintSHA256 string
}

const (
	CertKeyPurpose = "zproxy-cert-key-v1"
)

// ParseAndValidateBundle 校验证书与私钥是否匹配、证书未过期、证书链完整，并返回元数据。
func ParseAndValidateBundle(certPEM, keyPEM string, now time.Time) (CertMeta, error) {
	return parseAndValidateBundle(certPEM, keyPEM, now)
}

// GenerateSelfSigned 生成 ECDSA P-256 自签证书（支持域名与 IP，days 默认 3650）。
func GenerateSelfSigned(domains []string, days int) (certPEM, keyPEM string, meta CertMeta, err error) {
	return generateSelfSigned(domains, days)
}

// DNSProvider 抽象 DNS-01 挑战的 TXT 记录写入与清理。
type DNSProvider interface {
	Present(ctx context.Context, fqdn, value string) error
	CleanUp(ctx context.Context, fqdn, value string) error
}

// CloudflareZone 表示 Cloudflare Token 可访问的一个 DNS Zone。
type CloudflareZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// CloudflareProvider 使用 Cloudflare API Token 操作 DNS TXT 记录。
type CloudflareProvider struct {
	token    string
	zoneHint string
	baseURL  string
	client   *http.Client

	mu      sync.Mutex
	records map[string]cfRecordRef // "fqdn|value" -> {zoneID, recordID}
}

type ChallTestSrvProvider struct {
	baseURL string
	client  *http.Client
}

func NewCloudflareProvider(token, zoneHint, baseURL string, client *http.Client) *CloudflareProvider {
	return newCloudflareProvider(token, zoneHint, baseURL, client)
}

func NewChallTestSrvProvider(baseURL string, client *http.Client) *ChallTestSrvProvider {
	return newChallTestSrvProvider(baseURL, client)
}

type DNSCredential struct {
	ID           int64
	Name         string
	Provider     string
	TokenEnc     string
	ZoneHint     string
	NeedsReentry bool
	CreatedAt    int64
}

type ACMEAccount struct {
	ID           int64
	DirectoryURL string
	Email        string
	KeyPEMEnc    string
	KID          string
	NeedsReentry bool
	CreatedAt    int64
}

type Certificate struct {
	ID                int64
	Name              string
	Domains           []string
	Source            string // upload | acme | selfsigned
	CertPEM           string
	KeyPEMEnc         string
	NotBefore         int64
	NotAfter          int64
	Issuer            string
	FingerprintSHA256 string
	ACMEAccountID     int64
	DNSCredentialID   int64
	AutoRenew         bool
	LastRenewAt       int64
	LastRenewError    string
	NextRenewAt       int64
	RenewFailures     int
	NeedsReentry      bool
	CreatedAt         int64
	UpdatedAt         int64
	InUseCount        int
}

type CertInboundRef struct {
	InboundID int64  `json:"inbound_id"`
	NodeID    int64  `json:"node_id"`
	NodeName  string `json:"node_name"`
	Tag       string `json:"tag"`
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
}

// ExtractCertIDFromSettings 从入站 settings_json 中提取 cert_id（无引用返回 0）。
func ExtractCertIDFromSettings(protocol, settingsJSON string) int64 {
	return extractCertIDFromSettings(protocol, settingsJSON)
}

// ErrInvalidTLSDomain 表示入站 TLS 节点域名格式非法。
var ErrInvalidTLSDomain = errors.New("服务器域名格式无效，请填写合法域名（如 hk.example.com）")

// NormalizeTLSDomain 规范化域名：去首尾空白、转小写、去掉末尾单个根点。
func NormalizeTLSDomain(raw string) string {
	return normalizeTLSDomain(raw)
}

// IsValidTLSDomain 判断是否为合法的 FQDN 域名（非 IP、不含通配符、至少两级标签、遵循 LDH 规则）。
func IsValidTLSDomain(raw string) bool {
	return isValidTLSDomain(raw)
}

// NormalizeAndValidateTLSDomain 规范化并校验入站 TLS 节点域名；空串返回 "" 且无错。
func NormalizeAndValidateTLSDomain(raw string) (string, error) {
	return normalizeAndValidateTLSDomain(raw)
}

// CertCoversDomain 按 RFC 6125 规则判断证书域名列表是否覆盖目标域名：
// - 大小写不敏感，忽略末尾根点；
// - 精确匹配；
// - 通配符仅支持最左单级标签（*.example.com），不匹配主域名 example.com，不匹配多级子域 a.b.example.com，不接受顶级通配符 *.com。
func CertCoversDomain(certDomains []string, target string) bool {
	return certCoversDomain(certDomains, target)
}

// ExtractCertDomainsFromPEM 从 PEM 证书链首个叶子证书中提取用于匹配的域名列表（优先 DNS SAN，缺失时回退非 IP 的 Subject CN）。
func ExtractCertDomainsFromPEM(certPEM string) []string {
	return extractCertDomainsFromPEM(certPEM)
}

// ExtractTLSServerNameFromSettings 从入站 settings_json 中提取自定义 TLS 节点域名（未设置返回 ""）。
func ExtractTLSServerNameFromSettings(protocol, settingsJSON string) string {
	return extractTLSServerNameFromSettings(protocol, settingsJSON)
}

type TaskStatus string

// Task 记录异步签发/续期任务的状态与步骤日志（不含任何敏感凭据）。
type Task struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"` // issue | renew
	Status    TaskStatus `json:"status"`
	CertID    int64      `json:"cert_id,omitempty"`
	Error     string     `json:"error,omitempty"`
	Logs      []string   `json:"logs"`
	CreatedAt int64      `json:"created_at"`
	UpdatedAt int64      `json:"updated_at"`
}

// ACMEConfig 保存面板级 ACME 设置。
type ACMEConfig struct {
	DirectoryURL string `json:"directory_url"`
	DefaultEmail string `json:"default_email"`
}

type Option func(*Service)

type Service struct {
	codec             ops.SecretCodec
	store             *Repository
	dataDir           string
	log               *slog.Logger
	now               func() time.Time
	onNodesChanged    func([]int64)
	allowChallTestSrv bool
	allowHTTPACME     bool
	acmeHTTPClient    *http.Client
	cfBaseURL         string
	renewOverride     func(ctx context.Context, c Certificate) (ACMEIssueResult, error)

	keyMu           sync.Mutex
	masterKey       []byte
	masterKeyPinned bool
	certKey         []byte

	mu        sync.Mutex
	busyCerts map[int64]bool
	busyNames map[string]bool
	tasks     map[string]*Task
	taskSeq   atomic.Uint64
}

var (
	ErrCertBusy            = errors.New("certs: certificate operation already in progress")
	ErrCertNeedsReentry    = errors.New("certs: certificate key requires re-entry")
	ErrCertInvalid         = errors.New("certs: invalid certificate material or settings")
	ErrDNSCredNeedsReentry = errors.New("certs: dns credential token requires re-entry")
	ErrProviderDisabled    = errors.New("certs: dns provider is disabled in this environment")
)

const (
	TaskPending   TaskStatus = "pending"
	TaskRunning   TaskStatus = "running"
	TaskSucceeded TaskStatus = "succeeded"
	TaskFailed    TaskStatus = "failed"
)

func WithNow(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

func WithMasterKey(key []byte) Option {
	return func(s *Service) {
		if len(key) > 0 {
			s.masterKey = append([]byte(nil), key...)
			s.masterKeyPinned = true
		}
	}
}

func WithOnNodesChanged(fn func(nodeIDs []int64)) Option {
	return func(s *Service) {
		s.onNodesChanged = fn
	}
}

func WithAllowChallTestSrv(allow bool) Option {
	return func(s *Service) {
		s.allowChallTestSrv = allow
	}
}

func WithACMEHTTPClient(c *http.Client) Option {
	return func(s *Service) {
		if c != nil {
			s.acmeHTTPClient = c
			s.allowHTTPACME = true
		}
	}
}

func WithRenewFunc(fn func(ctx context.Context, c Certificate) (ACMEIssueResult, error)) Option {
	return func(s *Service) {
		s.renewOverride = fn
	}
}

func NewService(st *Repository, codec ops.SecretCodec, dataDir string, log *slog.Logger, opts ...Option) *Service {
	return newService(st, codec, dataDir, log, opts...)
}

// BuildACMEHTTPClientFromCAFile 构造信任指定 CA PEM 文件的 HTTPClient（仅用于 Pebble 测试环境）。
func BuildACMEHTTPClientFromCAFile(caPath string) (*http.Client, error) {
	return buildACMEHTTPClientFromCAFile(caPath)
}
