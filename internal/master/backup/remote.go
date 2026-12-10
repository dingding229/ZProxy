package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"zproxy/internal/master/auth"
)

const (
	SettingRemoteEnabled       = "backup.remote.enabled"
	SettingRemoteType          = "backup.remote.type"
	SettingRemoteEndpoint      = "backup.remote.endpoint"
	SettingRemoteRegion        = "backup.remote.region"
	SettingRemoteBucket        = "backup.remote.bucket"
	SettingRemotePath          = "backup.remote.path"
	SettingRemotePathStyle     = "backup.remote.path_style"
	SettingRemoteAccessKey     = "backup.remote.access_key"
	SettingRemoteSecretKeyEnc  = "backup.remote.secret_key_enc"
	SettingRemotePassphraseEnc = "backup.remote.passphrase_enc"
	SettingRemoteKeep          = "backup.remote.keep"
	SettingRemoteLastUpload    = "backup.remote.last_upload"

	RemoteTypeS3     = "s3"
	RemoteTypeWebDAV = "webdav"

	DefaultRemoteKeep = 14
	MinRemoteKeep     = 1
	MaxRemoteKeep     = 365

	MaskedSecretValue = "***"
	remoteKeyPurpose  = "zproxy-backup-remote-v1"

	remoteUploadMaxRetries = 3
)

var (
	// ErrRemoteNotConfigured 表示远程存储尚未启用或配置不完整。
	ErrRemoteNotConfigured = errors.New("backup: remote storage is not configured")
)

// RemoteSettings 描述异地备份存储配置。
type RemoteSettings struct {
	Enabled    bool   `json:"enabled"`
	Type       string `json:"type"` // "s3" | "webdav"
	Endpoint   string `json:"endpoint"`
	Region     string `json:"region"`
	Bucket     string `json:"bucket"`
	Path       string `json:"path"`
	PathStyle  bool   `json:"path_style"`
	AccessKey  string `json:"access_key"`
	SecretKey  string `json:"secret_key"`
	Passphrase string `json:"passphrase"`
	Keep       int    `json:"keep"`
}

// RemoteUploadResult 记录最近一次远程上传结果。
type RemoteUploadResult struct {
	Time          int64  `json:"time"`
	Success       bool   `json:"success"`
	File          string `json:"file,omitempty"`
	RemoteName    string `json:"remote_name,omitempty"`
	Size          int64  `json:"size,omitempty"`
	Error         string `json:"error,omitempty"`
	LastSuccessAt int64  `json:"last_success_at,omitempty"`
}

// DefaultRemoteSettings 返回默认远程存储设置。
func DefaultRemoteSettings() RemoteSettings {
	return RemoteSettings{
		Enabled:   false,
		Type:      RemoteTypeS3,
		Region:    "us-east-1",
		PathStyle: true,
		Keep:      DefaultRemoteKeep,
	}
}

// Masked 返回脱敏后的配置副本（凭据与口令以 *** 显示，空值保持空）。
func (c RemoteSettings) Masked() RemoteSettings {
	out := c
	if out.SecretKey != "" {
		out.SecretKey = MaskedSecretValue
	}
	if out.Passphrase != "" {
		out.Passphrase = MaskedSecretValue
	}
	return out
}

// Validate 校验远程备份配置。
func (c RemoteSettings) Validate(requireComplete bool) error {
	if c.Type != RemoteTypeS3 && c.Type != RemoteTypeWebDAV {
		return fmt.Errorf("%w: remote type must be s3 or webdav", ErrInvalidSettings)
	}
	if c.Keep < MinRemoteKeep || c.Keep > MaxRemoteKeep {
		return fmt.Errorf("%w: remote keep must be between %d and %d", ErrInvalidSettings, MinRemoteKeep, MaxRemoteKeep)
	}
	if !c.Enabled && !requireComplete {
		return nil
	}
	ep := strings.TrimSpace(c.Endpoint)
	u, err := url.Parse(ep)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%w: endpoint must be a valid http(s) URL", ErrInvalidSettings)
	}
	if c.Type == RemoteTypeS3 {
		if strings.TrimSpace(c.Bucket) == "" {
			return fmt.Errorf("%w: s3 bucket is required", ErrInvalidSettings)
		}
		if strings.TrimSpace(c.AccessKey) == "" || c.SecretKey == "" {
			return fmt.Errorf("%w: s3 access_key and secret_key are required", ErrInvalidSettings)
		}
	}
	if c.Enabled && len(c.Passphrase) < encMinPassphrase {
		return fmt.Errorf("%w: encryption passphrase must be at least %d characters", ErrInvalidSettings, encMinPassphrase)
	}
	return nil
}

// WithRetryBaseDelay 注入远程上传重试基础退避时长（默认 2 秒，测试可缩短）。
func WithRetryBaseDelay(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.retryBaseDelay = d
		}
	}
}

// ReloadKeyCache 清空远程备份凭据派生密钥缓存（secret.key 变更或数据库恢复后调用）。
func (s *Service) ReloadKeyCache() {
	s.keyMu.Lock()
	s.remoteKey = nil
	s.keyMu.Unlock()
}

func (s *Service) getRemoteCryptoKey() ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if len(s.remoteKey) > 0 {
		return s.remoteKey, nil
	}
	mk, err := auth.LoadOrCreateSecretKey(s.dataDir)
	if err != nil {
		return nil, fmt.Errorf("backup: load master secret key: %w", err)
	}
	s.remoteKey = auth.DeriveSubKey(mk, remoteKeyPurpose)
	return s.remoteKey, nil
}

func (s *Service) encryptSettingSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	key, err := s.getRemoteCryptoKey()
	if err != nil {
		return "", err
	}
	return auth.EncryptSecret(key, []byte(plain))
}

func (s *Service) decryptSettingSecret(enc string) (string, error) {
	if enc == "" {
		return "", nil
	}
	key, err := s.getRemoteCryptoKey()
	if err != nil {
		return "", err
	}
	plain, err := auth.DecryptSecret(key, enc)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// LoadRemoteSettings 读取并解密远程存储配置（内部使用；对外返回须调用 Masked()）。
func (s *Service) LoadRemoteSettings(ctx context.Context) (RemoteSettings, error) {
	cfg := DefaultRemoteSettings()
	if v, err := s.store.GetSetting(ctx, SettingRemoteEnabled); err != nil {
		return cfg, err
	} else if v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.Enabled = b
		}
	}
	if v, err := s.store.GetSetting(ctx, SettingRemoteType); err != nil {
		return cfg, err
	} else if v == RemoteTypeS3 || v == RemoteTypeWebDAV {
		cfg.Type = v
	}
	if v, err := s.store.GetSetting(ctx, SettingRemoteEndpoint); err != nil {
		return cfg, err
	} else if v != "" {
		cfg.Endpoint = v
	}
	if v, err := s.store.GetSetting(ctx, SettingRemoteRegion); err != nil {
		return cfg, err
	} else if v != "" {
		cfg.Region = v
	}
	if v, err := s.store.GetSetting(ctx, SettingRemoteBucket); err != nil {
		return cfg, err
	} else if v != "" {
		cfg.Bucket = v
	}
	if v, err := s.store.GetSetting(ctx, SettingRemotePath); err != nil {
		return cfg, err
	} else if v != "" {
		cfg.Path = v
	}
	if v, err := s.store.GetSetting(ctx, SettingRemotePathStyle); err != nil {
		return cfg, err
	} else if v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.PathStyle = b
		}
	}
	if v, err := s.store.GetSetting(ctx, SettingRemoteAccessKey); err != nil {
		return cfg, err
	} else if v != "" {
		cfg.AccessKey = v
	}
	if v, err := s.store.GetSetting(ctx, SettingRemoteSecretKeyEnc); err != nil {
		return cfg, err
	} else if v != "" {
		dec, derr := s.decryptSettingSecret(v)
		if derr == nil {
			cfg.SecretKey = dec
		} else {
			s.log.Warn("backup: decrypt remote secret_key failed (secret.key mismatch?)", "err", derr)
		}
	}
	if v, err := s.store.GetSetting(ctx, SettingRemotePassphraseEnc); err != nil {
		return cfg, err
	} else if v != "" {
		dec, derr := s.decryptSettingSecret(v)
		if derr == nil {
			cfg.Passphrase = dec
		} else {
			s.log.Warn("backup: decrypt remote passphrase failed (secret.key mismatch?)", "err", derr)
		}
	}
	if v, err := s.store.GetSetting(ctx, SettingRemoteKeep); err != nil {
		return cfg, err
	} else if v != "" {
		if k, err := strconv.Atoi(v); err == nil && k >= MinRemoteKeep && k <= MaxRemoteKeep {
			cfg.Keep = k
		}
	}
	return cfg, nil
}

// SaveRemoteSettings 校验并加密保存远程存储配置；提交 "***" 的敏感字段保留原值不修改。
func (s *Service) SaveRemoteSettings(ctx context.Context, next RemoteSettings) error {
	existing, err := s.LoadRemoteSettings(ctx)
	if err != nil {
		return err
	}
	merged := mergeRemoteSecrets(next, existing)
	if merged.Keep == 0 {
		merged.Keep = DefaultRemoteKeep
	}
	if merged.Type == "" {
		merged.Type = RemoteTypeS3
	}
	if merged.Type == RemoteTypeS3 && strings.TrimSpace(merged.Region) == "" {
		merged.Region = "us-east-1"
	}
	if err := merged.Validate(false); err != nil {
		return err
	}

	secEnc, err := s.encryptSettingSecret(merged.SecretKey)
	if err != nil {
		return fmt.Errorf("backup: encrypt secret key: %w", err)
	}
	passEnc, err := s.encryptSettingSecret(merged.Passphrase)
	if err != nil {
		return fmt.Errorf("backup: encrypt passphrase: %w", err)
	}

	pairs := map[string]string{
		SettingRemoteEnabled:       strconv.FormatBool(merged.Enabled),
		SettingRemoteType:          merged.Type,
		SettingRemoteEndpoint:      strings.TrimSpace(merged.Endpoint),
		SettingRemoteRegion:        strings.TrimSpace(merged.Region),
		SettingRemoteBucket:        strings.TrimSpace(merged.Bucket),
		SettingRemotePath:          strings.TrimSpace(merged.Path),
		SettingRemotePathStyle:     strconv.FormatBool(merged.PathStyle),
		SettingRemoteAccessKey:     strings.TrimSpace(merged.AccessKey),
		SettingRemoteSecretKeyEnc:  secEnc,
		SettingRemotePassphraseEnc: passEnc,
		SettingRemoteKeep:          strconv.Itoa(merged.Keep),
	}
	for k, v := range pairs {
		if err := s.store.SetSetting(ctx, k, v); err != nil {
			return fmt.Errorf("backup: save %s: %w", k, err)
		}
	}
	return nil
}

func mergeRemoteSecrets(in, existing RemoteSettings) RemoteSettings {
	out := in
	if out.SecretKey == MaskedSecretValue {
		out.SecretKey = existing.SecretKey
	}
	if out.Passphrase == MaskedSecretValue {
		out.Passphrase = existing.Passphrase
	}
	return out
}

// LoadLastRemoteUpload 读取最近一次远程上传结果。
func (s *Service) LoadLastRemoteUpload(ctx context.Context) (*RemoteUploadResult, error) {
	raw, err := s.store.GetSetting(ctx, SettingRemoteLastUpload)
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, nil
	}
	var res RemoteUploadResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil || res.Time == 0 {
		return nil, nil
	}
	return &res, nil
}

func (s *Service) saveLastRemoteUpload(ctx context.Context, res RemoteUploadResult) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return s.store.SetSetting(ctx, SettingRemoteLastUpload, string(b))
}
