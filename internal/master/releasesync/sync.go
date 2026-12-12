// Package releasesync 负责主控运行时从 GitHub Releases 或自定义发布源拉取 Agent 新版本，
// 校验 Ed25519 签名与二进制 SHA-256 后落盘至 <data_dir>/dl/agent/<version>/。
package releasesync

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"zproxy/internal/logx"
	"zproxy/internal/master/safehttp"
	"zproxy/internal/master/store"
	"zproxy/internal/release"
	"zproxy/internal/safego"
)

const (
	SettingReleaseSource = "agent_release_source"
	SettingReleaseProxy  = "agent_release_proxy"

	DefaultReleaseSource = "https://github.com/dingding229/ZProxy/releases"

	EventVerifyFailed = "agent_release.verify_failed"
	EventDownloaded   = "agent_release.downloaded"

	defaultSyncInterval = 6 * time.Hour
	defaultManualWindow = 30 * time.Second
	maxIndexBytes       = 4 << 20   // 4 MiB
	maxManifestBytes    = 1 << 20   // 1 MiB
	maxSigBytes         = 4 << 10   // 4 KiB
	maxBinaryBytes      = 128 << 20 // 128 MiB
)

var (
	// ErrBusy 表示已有 Agent 发布源同步任务正在执行。
	ErrBusy = errors.New("releasesync: check already in progress")
	// ErrRateLimited 表示手动检查过于频繁（处于冷却窗口内）。
	ErrRateLimited = errors.New("releasesync: rate limited")
)

type Option func(*Service)

// WithManualCooldown 设置手动检查冷却时间（默认 30 秒，测试可传 0 禁用）。
func WithManualCooldown(d time.Duration) Option {
	return func(s *Service) {
		if d >= 0 {
			s.manualCooldown = d
		}
	}
}

// WithTrustedKeys 注入受信任公钥（主要用于测试，为空时读取 release.TrustedKeys()）。
func WithTrustedKeys(keys []ed25519.PublicKey) Option {
	return func(s *Service) { s.trustedKeysOverride = keys }
}

// WithHTTPClient 注入自定义 HTTP 客户端（用于测试）。
func WithHTTPClient(c *http.Client) Option {
	return func(s *Service) { s.httpClientOverride = c }
}

// WithInterval 设置定时同步间隔（默认 6 小时）。
func WithInterval(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.interval = d
		}
	}
}

type CheckResult struct {
	Source     string         `json:"source"`
	Checked    int            `json:"checked"`
	Downloaded []string       `json:"downloaded"`
	Skipped    []string       `json:"skipped"`
	Rejected   []RejectedItem `json:"rejected"`
}

type RejectedItem struct {
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

type Service struct {
	store               *store.Store
	dataDir             string
	log                 *slog.Logger
	interval            time.Duration
	manualCooldown      time.Duration
	trustedKeysOverride []ed25519.PublicKey
	httpClientOverride  *http.Client

	mu           sync.Mutex
	manualMu     sync.Mutex
	lastManualAt time.Time
}

func New(st *store.Store, dataDir string, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		store:          st,
		dataDir:        dataDir,
		log:            log,
		interval:       defaultSyncInterval,
		manualCooldown: defaultManualWindow,
	}
	for _, o := range opts {
		if o != nil {
			o(s)
		}
	}
	return s
}

// Start 启动后台定时同步协程（默认每 6 小时检查一次）。
func (s *Service) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				safego.Run(s.log, "releasesync.check", func() {
					checkCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
					res, err := s.CheckNow(checkCtx)
					cancel()
					if err != nil && ctx.Err() == nil {
						s.log.Warn("periodic agent release check failed", "err", err)
					} else if len(res.Downloaded) > 0 || len(res.Rejected) > 0 {
						s.log.Info("periodic agent release check finished",
							"downloaded", res.Downloaded, "rejected", len(res.Rejected))
					}
				})
			}
		}
	}()
}

// EnvReleaseSource 为仅限测试使用的隐藏环境变量，用于覆盖默认 GitHub Releases 发布源。
const EnvReleaseSource = "ZPROXY_AGENT_RELEASE_SOURCE"

// LoadSource 返回当前生效的 Agent 发布源 URL。
// 生产环境固定使用官方 GitHub Releases（忽略数据库中可能残留的旧 agent_release_source 配置）；
// 仅当设置了测试环境变量 ZPROXY_AGENT_RELEASE_SOURCE 时允许覆盖。
func (s *Service) LoadSource(_ context.Context) string {
	if env := strings.TrimSpace(os.Getenv(EnvReleaseSource)); env != "" {
		return strings.TrimRight(env, "/")
	}
	return DefaultReleaseSource
}

// LoadProxy 读取可选的发布源代理 URL。
func (s *Service) LoadProxy(ctx context.Context) string {
	if s.store == nil {
		return ""
	}
	raw, err := s.store.GetSetting(ctx, SettingReleaseProxy)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) && s.log != nil {
			s.log.Warn("releasesync: load agent_release_proxy setting failed", "err", err)
		}
		return ""
	}
	return strings.TrimSpace(raw)
}

func (s *Service) trustedKeys() ([]ed25519.PublicKey, error) {
	if s.trustedKeysOverride != nil {
		return s.trustedKeysOverride, nil
	}
	return release.TrustedKeys()
}

// BuildProxyHTTPClient 构造带可选代理的 HTTP 客户端，并返回用于释放空闲连接池的清理函数。
// SEC-10：通过 safehttp.SafeDialContext 拒绝链路本地与云元数据地址（允许自建本地/内网代理）。
func BuildProxyHTTPClient(proxyRaw string, timeout time.Duration) (*http.Client, func(), error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = safehttp.SafeDialContext(true, true)
	if proxyRaw != "" {
		pu, err := url.Parse(proxyRaw)
		if err != nil {
			tr.CloseIdleConnections()
			return nil, nil, errors.New("invalid agent_release_proxy URL")
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}, tr.CloseIdleConnections, nil
}

func (s *Service) buildHTTPClient(proxyRaw string) (*http.Client, func(), error) {
	if s.httpClientOverride != nil {
		return s.httpClientOverride, func() {}, nil
	}
	return BuildProxyHTTPClient(proxyRaw, 2*time.Minute)
}

// CheckNowManual 供手动触发接口调用：带冷却限流与非阻塞互斥。
func (s *Service) CheckNowManual(ctx context.Context) (CheckResult, error) {
	now := time.Now()
	s.manualMu.Lock()
	if s.manualCooldown > 0 && !s.lastManualAt.IsZero() && now.Sub(s.lastManualAt) < s.manualCooldown {
		s.manualMu.Unlock()
		return CheckResult{}, ErrRateLimited
	}
	s.manualMu.Unlock()

	res, err := s.CheckNow(ctx)
	if !errors.Is(err, ErrBusy) {
		s.manualMu.Lock()
		s.lastManualAt = time.Now()
		s.manualMu.Unlock()
	}
	return res, err
}

// CheckNow 立即检查发布源，下载新版本并严格验签；并发调用返回 ErrBusy。
func (s *Service) CheckNow(ctx context.Context) (CheckResult, error) {
	if !s.mu.TryLock() {
		return CheckResult{}, ErrBusy
	}
	defer s.mu.Unlock()

	src := s.LoadSource(ctx)
	res := CheckResult{
		Source:     src,
		Downloaded: []string{},
		Skipped:    []string{},
		Rejected:   []RejectedItem{},
	}
	if src == "" {
		return res, nil
	}

	keys, err := s.trustedKeys()
	if err != nil {
		return res, fmt.Errorf("releasesync: trusted keys: %w", err)
	}
	hc, cleanupHTTP, err := s.buildHTTPClient(s.LoadProxy(ctx))
	if err != nil {
		return res, err
	}
	defer cleanupHTTP()

	feedURL := resolveFeedURL(src)
	items, err := fetchReleaseFeed(ctx, hc, feedURL)
	if err != nil {
		return res, fmt.Errorf("releasesync: fetch feed %s: %w", feedURL, err)
	}

	dlRoot := filepath.Join(s.dataDir, "dl", "agent")
	if err := os.MkdirAll(dlRoot, 0o750); err != nil {
		return res, fmt.Errorf("releasesync: mkdir %s: %w", dlRoot, err)
	}

	for _, item := range items {
		res.Checked++
		ver := item.Version
		if !validReleaseVersion(ver) {
			res.Rejected = append(res.Rejected, RejectedItem{Version: ver, Reason: "invalid version format"})
			continue
		}
		finalDir := filepath.Join(dlRoot, ver)
		if isReleaseDirComplete(finalDir) {
			res.Skipped = append(res.Skipped, ver)
			continue
		}

		if err := s.downloadAndVerifyRelease(ctx, hc, keys, dlRoot, finalDir, item); err != nil {
			s.log.Warn("agent release rejected", "version", ver, "err", err)
			res.Rejected = append(res.Rejected, RejectedItem{Version: ver, Reason: err.Error()})
			s.recordEvent(ctx, EventVerifyFailed, map[string]any{
				"version": ver,
				"source":  src,
				"reason":  err.Error(),
			})
			continue
		}
		res.Downloaded = append(res.Downloaded, ver)
	}
	return res, nil
}

func (s *Service) downloadAndVerifyRelease(
	ctx context.Context,
	hc *http.Client,
	keys []ed25519.PublicKey,
	dlRoot, finalDir string,
	item feedRelease,
) error {
	if len(keys) == 0 {
		return errors.New("no trusted release public keys configured (fail-closed)")
	}
	manifestURL := item.Assets["manifest.json"]
	sigURL := item.Assets["manifest.json.sig"]
	if manifestURL == "" {
		return errors.New("release missing manifest.json asset")
	}
	if sigURL == "" {
		return errors.New("release missing manifest.json.sig asset")
	}

	manifestRaw, err := fetchBytes(ctx, hc, manifestURL, maxManifestBytes)
	if err != nil {
		return fmt.Errorf("fetch manifest.json: %w", err)
	}
	sigRaw, err := fetchBytes(ctx, hc, sigURL, maxSigBytes)
	if err != nil {
		return fmt.Errorf("fetch manifest.json.sig: %w", err)
	}

	// 1. Ed25519 验签（必须先于落盘与下载二进制）
	if err := release.VerifyManifest(keys, manifestRaw, string(sigRaw)); err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	m, err := release.ParseManifest(manifestRaw)
	if err != nil {
		return fmt.Errorf("parse manifest.json: %w", err)
	}
	if m.Version != item.Version {
		return fmt.Errorf("manifest version %q does not match release version %q", m.Version, item.Version)
	}

	stageDir, err := os.MkdirTemp(dlRoot, ".tmp-"+item.Version+"-*")
	if err != nil {
		return fmt.Errorf("create staging dir: %w", err)
	}
	defer func() {
		if stageDir != "" {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if err := os.WriteFile(filepath.Join(stageDir, "manifest.json"), manifestRaw, 0o644); err != nil {
		return fmt.Errorf("write manifest.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "manifest.json.sig"), sigRaw, 0o644); err != nil {
		return fmt.Errorf("write manifest.json.sig: %w", err)
	}

	// 2. 下载并校验清单中的每个架构二进制
	for arch, f := range m.Files {
		fname := filepath.Base(f.URL)
		if fname == "" || fname == "." || fname == ".." || strings.ContainsAny(fname, "/\\") {
			return fmt.Errorf("invalid file name for %s", arch)
		}
		assetURL := item.Assets[fname]
		if assetURL == "" {
			// 允许相对 manifestURL 拼出同目录下载链接
			if resolved, rerr := resolveRelativeURL(manifestURL, fname); rerr == nil {
				assetURL = resolved
			}
		}
		if assetURL == "" {
			return fmt.Errorf("release missing asset %s", fname)
		}
		if err := fetchBinaryToFile(ctx, hc, assetURL, filepath.Join(stageDir, fname), f, maxBinaryBytes); err != nil {
			return fmt.Errorf("fetch/verify %s: %w", fname, err)
		}
	}

	// FA-J-10：若目标目录因上次残缺遗留为非空目录，先移除残缺目录再原子提交，避免永久 ENOTEMPTY。
	if _, statErr := os.Stat(finalDir); statErr == nil {
		if rerr := os.RemoveAll(finalDir); rerr != nil {
			return fmt.Errorf("remove incomplete release dir %s: %w", finalDir, rerr)
		}
	}
	if err := os.Rename(stageDir, finalDir); err != nil {
		return fmt.Errorf("commit release dir: %w", err)
	}
	stageDir = "" // 避免 defer 删掉已提交目录

	s.recordEvent(ctx, EventDownloaded, map[string]any{
		"version":            m.Version,
		"protocol_version":   m.ProtocolVersion,
		"min_master_version": m.MinMasterVersion,
	})
	return nil
}

// isReleaseDirComplete 检查已缓存版本目录是否同时具备可解析的 manifest.json、manifest.json.sig 与全部架构二进制（FA-J-10）。
func isReleaseDirComplete(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return false
	}
	m, err := release.ParseManifest(raw)
	if err != nil {
		return false
	}
	if st, err := os.Stat(filepath.Join(dir, "manifest.json.sig")); err != nil || st.IsDir() {
		return false
	}
	for _, f := range m.Files {
		fname := filepath.Base(f.URL)
		if st, err := os.Stat(filepath.Join(dir, fname)); err != nil || st.IsDir() {
			return false
		}
	}
	return true
}

func (s *Service) recordEvent(ctx context.Context, evType string, payload map[string]any) {
	if s.store == nil {
		return
	}
	if err := s.store.CreateEvent(ctx, evType, 0, 0, 0, payload); err != nil && ctx.Err() == nil {
		s.log.Warn("record release sync event failed", "event_type", evType, "err", err)
	}
}

type feedRelease struct {
	Version string
	Assets  map[string]string
}

// resolveFeedURL 将 GitHub Releases 页面 URL 转换为 GitHub API 列表 URL；自定义 URL 直接返回。
func resolveFeedURL(raw string) string {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil {
		return raw
	}
	if strings.EqualFold(u.Host, "github.com") {
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(parts) >= 2 {
			owner, repo := parts[0], parts[1]
			return fmt.Sprintf("https://api.github.com/repos/%s/%s/releases?per_page=50", owner, repo)
		}
	}
	return strings.TrimRight(raw, "/")
}

func fetchReleaseFeed(ctx context.Context, hc *http.Client, feedURL string) ([]feedRelease, error) {
	raw, err := fetchBytes(ctx, hc, feedURL, maxIndexBytes)
	if err != nil {
		return nil, err
	}

	// 格式 1：GitHub Releases JSON 数组
	var ghList []struct {
		TagName    string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Assets     []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &ghList); err == nil {
		out := make([]feedRelease, 0, len(ghList))
		for _, r := range ghList {
			if r.Draft || r.Prerelease || !strings.HasPrefix(r.TagName, "agent-v") {
				continue
			}
			ver := strings.TrimPrefix(r.TagName, "agent-v")
			assets := make(map[string]string, len(r.Assets))
			for _, a := range r.Assets {
				if a.Name != "" && a.BrowserDownloadURL != "" {
					assets[a.Name] = a.BrowserDownloadURL
				}
			}
			out = append(out, feedRelease{Version: ver, Assets: assets})
		}
		return out, nil
	}

	// 格式 2：自定义镜像源 {"releases": [{"version": "0.0.2", "assets": {"manifest.json": "..."}}]}
	var custom struct {
		Releases []struct {
			Version string            `json:"version"`
			TagName string            `json:"tag_name"`
			Assets  map[string]string `json:"assets"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(raw, &custom); err != nil {
		return nil, fmt.Errorf("unrecognized release feed JSON: %w", err)
	}
	out := make([]feedRelease, 0, len(custom.Releases))
	for _, r := range custom.Releases {
		ver := strings.TrimSpace(r.Version)
		if ver == "" && strings.HasPrefix(r.TagName, "agent-v") {
			ver = strings.TrimPrefix(r.TagName, "agent-v")
		}
		if ver == "" {
			continue
		}
		assets := make(map[string]string, len(r.Assets))
		for name, au := range r.Assets {
			if resolved, rerr := resolveRelativeURL(feedURL, au); rerr == nil {
				assets[name] = resolved
			} else {
				assets[name] = au
			}
		}
		out = append(out, feedRelease{Version: ver, Assets: assets})
	}
	return out, nil
}

func fetchBinaryToFile(ctx context.Context, hc *http.Client, targetURL, dstPath string, expected release.ManifestFile, limit int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "zproxy-master-releasesync")
	req.Header.Set("Accept", "application/octet-stream, */*")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, safehttp.RedactURL(targetURL))
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, limit+1))
	var syncErr error
	if err == nil {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	if syncErr != nil {
		_ = os.Remove(dstPath)
		return syncErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return closeErr
	}
	if n > limit {
		_ = os.Remove(dstPath)
		return fmt.Errorf("response from %s exceeds %d bytes", safehttp.RedactURL(targetURL), limit)
	}
	if n != expected.Size {
		_ = os.Remove(dstPath)
		return fmt.Errorf("release: binary size mismatch: got %d, want %d", n, expected.Size)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, expected.SHA256) {
		_ = os.Remove(dstPath)
		return fmt.Errorf("release: binary sha256 mismatch: got %s, want %s", got, expected.SHA256)
	}
	return nil
}

func fetchBytes(ctx context.Context, hc *http.Client, targetURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "zproxy-master-releasesync")
	req.Header.Set("Accept", "application/vnd.github+json, application/json, */*")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errors.New(logx.RedactString(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, safehttp.RedactURL(targetURL))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response from %s exceeds %d bytes", safehttp.RedactURL(targetURL), limit)
	}
	return data, nil
}

func resolveRelativeURL(baseRaw, refRaw string) (string, error) {
	base, err := url.Parse(baseRaw)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(refRaw)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}

func validReleaseVersion(v string) bool {
	if v == "" || len(v) > 64 || v == "." || v == ".." {
		return false
	}
	if strings.ContainsAny(v, "/\\ \t\r\n") {
		return false
	}
	return true
}
