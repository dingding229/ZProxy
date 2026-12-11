package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/safehttp"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

const (
	renewBeforeDays  = 30
	expiringSoonDays = 14
	renewCheckPeriod = 12 * time.Hour
	minBackoff       = 1 * time.Hour
	maxBackoff       = 24 * time.Hour
)

var (
	ErrCertBusy            = errors.New("certs: certificate operation already in progress")
	ErrCertNeedsReentry    = errors.New("certs: certificate key requires re-entry")
	ErrCertInvalid         = errors.New("certs: invalid certificate material or settings")
	ErrDNSCredNeedsReentry = errors.New("certs: dns credential token requires re-entry")
	ErrProviderDisabled    = errors.New("certs: dns provider is disabled in this environment")
)

type TaskStatus string

const (
	TaskPending   TaskStatus = "pending"
	TaskRunning   TaskStatus = "running"
	TaskSucceeded TaskStatus = "succeeded"
	TaskFailed    TaskStatus = "failed"
)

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

func WithCloudflareBaseURL(u string) Option {
	return func(s *Service) {
		s.cfBaseURL = u
	}
}

func WithRenewFunc(fn func(ctx context.Context, c store.Certificate) (ACMEIssueResult, error)) Option {
	return func(s *Service) {
		s.renewOverride = fn
	}
}

type Service struct {
	store             *store.Store
	dataDir           string
	log               *slog.Logger
	now               func() time.Time
	onNodesChanged    func([]int64)
	allowChallTestSrv bool
	allowHTTPACME     bool
	acmeHTTPClient    *http.Client
	cfBaseURL         string
	renewOverride     func(ctx context.Context, c store.Certificate) (ACMEIssueResult, error)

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

func NewService(st *store.Store, dataDir string, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		store:   st,
		dataDir: dataDir,
		log:     log,
		now:     time.Now,
		acmeHTTPClient: safehttp.NewClient(safehttp.Options{
			Timeout:      30 * time.Second,
			RequireHTTPS: true,
			MaxRedirects: 3,
		}),
		busyCerts: make(map[int64]bool),
		busyNames: make(map[string]bool),
		tasks:     make(map[string]*Task),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *Service) AllowChallTestSrv() bool {
	return s.allowChallTestSrv
}

func (s *Service) SetOnNodesChanged(fn func([]int64)) {
	s.mu.Lock()
	s.onNodesChanged = fn
	s.mu.Unlock()
}

func (s *Service) notifyNodesChanged(nodeIDs []int64) {
	if len(nodeIDs) == 0 {
		return
	}
	s.mu.Lock()
	fn := s.onNodesChanged
	s.mu.Unlock()
	if fn != nil {
		fn(nodeIDs)
	}
}

// BuildACMEHTTPClientFromCAFile 构造信任指定 CA PEM 文件的 HTTPClient（仅用于 Pebble 测试环境）。
func BuildACMEHTTPClientFromCAFile(caPath string) (*http.Client, error) {
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read acme ca file %s: %w", caPath, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid certificates found in %s", caPath)
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}, nil
}

func (s *Service) getCertKey() ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if len(s.certKey) > 0 {
		return s.certKey, nil
	}
	mk := s.masterKey
	if len(mk) == 0 {
		var err error
		mk, err = auth.LoadOrCreateSecretKey(s.dataDir)
		if err != nil {
			return nil, err
		}
		s.masterKey = mk
	}
	s.certKey = auth.DeriveSubKey(mk, CertKeyPurpose)
	return s.certKey, nil
}

// ReloadKeyCache 在 secret.key 变更或恢复数据库后清空派生密钥缓存。
func (s *Service) ReloadKeyCache() {
	s.keyMu.Lock()
	s.certKey = nil
	if !s.masterKeyPinned {
		s.masterKey = nil
	}
	s.keyMu.Unlock()
}

func (s *Service) EncryptKey(plain []byte) (string, error) {
	k, err := s.getCertKey()
	if err != nil {
		return "", err
	}
	return auth.EncryptSecret(k, plain)
}

func (s *Service) DecryptKey(encoded string) ([]byte, error) {
	k, err := s.getCertKey()
	if err != nil {
		return nil, err
	}
	return auth.DecryptSecret(k, encoded)
}

// HandleKeyMismatch 接入 E3 的密钥指纹不匹配钩子：将所有无法解密的证书私钥、DNS 凭据、ACME 账户标记为 needs_reentry。
func (s *Service) HandleKeyMismatch(ctx context.Context) error {
	s.ReloadKeyCache()

	certs, err := s.store.ListCertificates(ctx)
	if err != nil {
		return err
	}
	for _, c := range certs {
		if _, derr := s.DecryptKey(c.KeyPEMEnc); derr != nil {
			if merr := s.store.MarkCertificateNeedsReentry(ctx, c.ID); merr != nil {
				s.log.Warn("mark certificate needs_reentry failed", "cert_id", c.ID, "err", merr)
			}
		}
	}

	creds, err := s.store.ListDNSCredentials(ctx)
	if err != nil {
		return err
	}
	for _, cr := range creds {
		if _, derr := s.DecryptKey(cr.TokenEnc); derr != nil {
			if merr := s.store.MarkDNSCredentialNeedsReentry(ctx, cr.ID); merr != nil {
				s.log.Warn("mark dns credential needs_reentry failed", "cred_id", cr.ID, "err", merr)
			}
		}
	}

	accts, err := s.store.ListACMEAccounts(ctx)
	if err != nil {
		return err
	}
	for _, a := range accts {
		if _, derr := s.DecryptKey(a.KeyPEMEnc); derr != nil {
			if merr := s.store.MarkACMEAccountNeedsReentry(ctx, a.ID); merr != nil {
				s.log.Warn("mark acme account needs_reentry failed", "account_id", a.ID, "err", merr)
			}
		}
	}
	return nil
}

// IsExpiringSoon 判断证书是否距离到期不足 14 天。
func (s *Service) IsExpiringSoon(c store.Certificate) bool {
	if c.NotAfter <= 0 {
		return false
	}
	return c.NotAfter-s.now().Unix() <= expiringSoonDays*86400
}

// ResolveCertMaterial 根据 cert_id 返回解密后的内联 cert_pem 和 key_pem（供 configbuild 展开）。
func (s *Service) ResolveCertMaterial(ctx context.Context, certID int64) (certPEM, keyPEM string, err error) {
	c, err := s.store.GetCertificate(ctx, certID)
	if err != nil {
		return "", "", err
	}
	if c.NeedsReentry {
		return "", "", ErrCertNeedsReentry
	}
	plainKey, err := s.DecryptKey(c.KeyPEMEnc)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrCertNeedsReentry, err)
	}
	if strings.TrimSpace(c.CertPEM) == "" || len(plainKey) == 0 {
		return "", "", fmt.Errorf("%w: empty cert or key pem", ErrCertInvalid)
	}
	if _, err := tls.X509KeyPair([]byte(c.CertPEM), plainKey); err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrCertInvalid, err)
	}
	return c.CertPEM, string(plainKey), nil
}

// ResolveInboundSettings 将入站 settings_json 中的 cert_id 展开为内联 cert_pem/key_pem，使 Agent 无感知。
func (s *Service) ResolveInboundSettings(ctx context.Context, protocol string, raw json.RawMessage) (json.RawMessage, error) {
	certID := store.ExtractCertIDFromSettings(protocol, string(raw))
	if certID <= 0 {
		return raw, nil
	}
	certPEM, keyPEM, err := s.ResolveCertMaterial(ctx, certID)
	if err != nil {
		return nil, err
	}

	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("%w: invalid inbound settings json: %v", ErrCertInvalid, err)
	}
	switch protocol {
	case wire.ProtoVLESS, wire.ProtoTrojan, wire.ProtoVMess:
		sec, _ := top["security"].(map[string]any)
		if sec == nil {
			return raw, nil
		}
		delete(sec, "cert_id")
		if secType, _ := sec["type"].(string); secType == "reality" {
			r, _ := sec["reality"].(map[string]any)
			if r != nil {
				r["self_cert_pem"] = certPEM
				r["self_key_pem"] = keyPEM
				sec["reality"] = r
			}
		} else {
			sec["cert_pem"] = certPEM
			sec["key_pem"] = keyPEM
		}
		top["security"] = sec
	case wire.ProtoAnyTLS, wire.ProtoHysteria2:
		delete(top, "cert_id")
		if secType, _ := top["security"].(string); protocol == wire.ProtoAnyTLS && secType == "reality" {
			r, _ := top["reality"].(map[string]any)
			if r != nil {
				r["self_cert_pem"] = certPEM
				r["self_key_pem"] = keyPEM
				top["reality"] = r
			}
		} else {
			top["cert_pem"] = certPEM
			top["key_pem"] = keyPEM
		}
	default:
		return raw, nil
	}
	out, err := json.Marshal(top)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ---------- ACME 设置 ----------

func (s *Service) GetACMEConfig(ctx context.Context) (ACMEConfig, error) {
	dirURL, err := s.store.GetSetting(ctx, SettingACMEDirectory)
	if err != nil {
		return ACMEConfig{}, err
	}
	if dirURL == "" {
		dirURL = LetsEncryptProduction
	}
	email, err := s.store.GetSetting(ctx, SettingACMEEmail)
	if err != nil {
		return ACMEConfig{}, err
	}
	return ACMEConfig{
		DirectoryURL: dirURL,
		DefaultEmail: email,
	}, nil
}

func (s *Service) SetACMEConfig(ctx context.Context, cfg ACMEConfig) (ACMEConfig, error) {
	dirURL := strings.TrimSpace(cfg.DirectoryURL)
	if dirURL == "" {
		dirURL = LetsEncryptProduction
	}
	if s.allowHTTPACME || s.allowChallTestSrv {
		if !strings.HasPrefix(dirURL, "https://") && !strings.HasPrefix(dirURL, "http://") {
			return ACMEConfig{}, errors.New("directory_url must be an http or https URL")
		}
	} else {
		if !strings.HasPrefix(dirURL, "https://") {
			return ACMEConfig{}, errors.New("directory_url must use https://")
		}
	}
	email := strings.TrimSpace(cfg.DefaultEmail)
	if err := s.store.SetSetting(ctx, SettingACMEDirectory, dirURL); err != nil {
		return ACMEConfig{}, err
	}
	if err := s.store.SetSetting(ctx, SettingACMEEmail, email); err != nil {
		return ACMEConfig{}, err
	}
	return ACMEConfig{DirectoryURL: dirURL, DefaultEmail: email}, nil
}

// ---------- DNS Provider 构造 ----------

func (s *Service) buildDNSProvider(cred store.DNSCredential) (DNSProvider, bool, error) {
	if cred.NeedsReentry {
		return nil, false, ErrDNSCredNeedsReentry
	}
	plainToken, err := s.DecryptKey(cred.TokenEnc)
	if err != nil {
		return nil, false, ErrDNSCredNeedsReentry
	}
	switch cred.Provider {
	case "cloudflare":
		return NewCloudflareProvider(string(plainToken), cred.ZoneHint, s.cfBaseURL, nil), false, nil
	case "challtestsrv":
		if !s.allowChallTestSrv {
			return nil, false, ErrProviderDisabled
		}
		// challtestsrv 仅在开发/测试使用，token 字段存管理接口地址（例如 http://zproxy-e4-challtestsrv:8055）
		return NewChallTestSrvProvider(string(plainToken), nil), true, nil
	default:
		return nil, false, fmt.Errorf("unsupported dns provider %q", cred.Provider)
	}
}

func (s *Service) VerifyDNSCredential(ctx context.Context, id int64) ([]CloudflareZone, error) {
	cred, err := s.store.GetDNSCredential(ctx, id)
	if err != nil {
		return nil, err
	}
	if cred.NeedsReentry {
		return nil, ErrDNSCredNeedsReentry
	}
	if cred.Provider != "cloudflare" {
		return []CloudflareZone{}, nil
	}
	plainToken, err := s.DecryptKey(cred.TokenEnc)
	if err != nil {
		return nil, ErrDNSCredNeedsReentry
	}
	p := NewCloudflareProvider(string(plainToken), cred.ZoneHint, s.cfBaseURL, nil)
	return p.Verify(ctx)
}

// ---------- 任务管理与并发互斥 ----------
