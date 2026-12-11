// Package updatecheck 负责定时与按需检查 ZProxy 主控（master-v*）新版本发布（UPD1）。
package updatecheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"zproxy/internal/buildinfo"
	"zproxy/internal/master/alerts"
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/store"
	"zproxy/internal/safego"
	"zproxy/internal/release"
	"zproxy/internal/watchdog"
)

const (
	SettingEnabled         = "master_update_check_enabled"
	SettingIgnoredVersion  = "master_update_ignored_version"
	SettingNotifiedVersion = "master_update_notified_version"

	// EnvReleasesAPI 仅限测试使用的环境变量，覆盖默认 GitHub Releases API 地址。
	EnvReleasesAPI = "ZPROXY_MASTER_UPDATE_API"

	DefaultReleasesAPI = "https://api.github.com/repos/dingding229/ZProxy/releases?per_page=30"

	defaultInterval     = 6 * time.Hour
	defaultInitialDelay = 1 * time.Minute
	defaultManualWindow = 30 * time.Second
	maxResponseBytes    = 4 << 20 // 4 MiB
	maxSummaryBytes     = 8 << 10 // 8 KiB
)

var ErrRateLimited = errors.New("updatecheck: rate limited")

// Status 是返回给管理接口与前端的主控版本检查状态。
type Status struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version"`
	HasUpdate      bool   `json:"has_update"`
	Ignored        bool   `json:"ignored"`
	IgnoredVersion string `json:"ignored_version,omitempty"`
	Enabled        bool   `json:"enabled"`
	Summary        string `json:"summary"`
	ReleaseURL     string `json:"release_url"`
	PublishedAt    int64  `json:"published_at"`
	LastCheckedAt  int64  `json:"last_checked_at"`
}

type Option func(*Service)

func WithCurrentVersion(v string) Option {
	return func(s *Service) { s.currentVersion = strings.TrimSpace(v) }
}

func WithReleasesAPI(u string) Option {
	return func(s *Service) { s.releasesAPIOverride = strings.TrimSpace(u) }
}

func WithHTTPClient(c *http.Client) Option {
	return func(s *Service) { s.httpClientOverride = c }
}

func WithInterval(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.interval = d
		}
	}
}

func WithInitialDelay(d time.Duration) Option {
	return func(s *Service) {
		if d >= 0 {
			s.initialDelay = d
		}
	}
}

func WithManualCooldown(d time.Duration) Option {
	return func(s *Service) {
		if d >= 0 {
			s.manualCooldown = d
		}
	}
}

type Service struct {
	store               *store.Store
	log                 *slog.Logger
	currentVersion      string
	releasesAPIOverride string
	httpClientOverride  *http.Client
	interval            time.Duration
	initialDelay        time.Duration
	manualCooldown      time.Duration

	mu            sync.RWMutex
	latestVersion string
	summary       string
	releaseURL    string
	publishedAt   int64
	lastCheckedAt int64
	lastManualAt  time.Time
}

func New(st *store.Store, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		store:          st,
		log:            log,
		currentVersion: buildinfo.Version,
		interval:       defaultInterval,
		initialDelay:   defaultInitialDelay,
		manualCooldown: defaultManualWindow,
	}
	for _, o := range opts {
		if o != nil {
			o(s)
		}
	}
	return s
}

// Start 启动后台主控版本检查协程：启动后延迟 1 分钟首次检查，之后每 6 小时检查一次。
func (s *Service) Start(ctx context.Context) {
	go func() {
		if s.initialDelay > 0 {
			timer := time.NewTimer(s.initialDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		safego.Run(s.log, "updatecheck.check", func() {
			s.runBackgroundCheck(ctx)
		})

		ticker := time.NewTicker(s.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				safego.Run(s.log, "updatecheck.check", func() {
					s.runBackgroundCheck(ctx)
				})
			}
		}
	}()
}

func (s *Service) runBackgroundCheck(ctx context.Context) {
	done := watchdog.Begin("update_check")
	var retErr error
	defer func() { done(retErr) }()
	if !s.IsEnabled(ctx) {
		return
	}
	checkCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := s.fetchAndUpdate(checkCtx); err != nil && ctx.Err() == nil {
		retErr = err
		s.log.Warn("periodic master update check failed", "err", err)
	}
}

// IsEnabled 返回设置项「检查主控新版本」是否启用（默认 true）。
func (s *Service) IsEnabled(ctx context.Context) bool {
	if s.store == nil {
		return true
	}
	raw, err := s.store.GetSetting(ctx, SettingEnabled)
	if err != nil || strings.TrimSpace(raw) == "" {
		return true
	}
	return !strings.EqualFold(strings.TrimSpace(raw), "false") && strings.TrimSpace(raw) != "0"
}

// IgnoredVersion 返回当前被忽略的主控版本号。
func (s *Service) IgnoredVersion(ctx context.Context) string {
	if s.store == nil {
		return ""
	}
	raw, err := s.store.GetSetting(ctx, SettingIgnoredVersion)
	if err != nil {
		return ""
	}
	return normalizeVersion(raw)
}

// SetIgnoredVersion 保存要忽略的主控版本号（传空串可取消忽略）。
func (s *Service) SetIgnoredVersion(ctx context.Context, ver string) error {
	if s.store == nil {
		return nil
	}
	return s.store.SetSetting(ctx, SettingIgnoredVersion, normalizeVersion(ver))
}

// Status 返回当前缓存的主控更新状态（不发起网络请求）。
func (s *Service) Status(ctx context.Context) Status {
	s.mu.RLock()
	latest := s.latestVersion
	summary := s.summary
	relURL := s.releaseURL
	pubAt := s.publishedAt
	checkedAt := s.lastCheckedAt
	s.mu.RUnlock()

	cur := normalizeVersion(s.currentVersion)
	ignoredVer := s.IgnoredVersion(ctx)
	hasUpdate := latest != "" && isMasterNewer(latest, cur)
	ignored := hasUpdate && ignoredVer != "" && ignoredVer == latest

	return Status{
		CurrentVersion: cur,
		LatestVersion:  latest,
		HasUpdate:      hasUpdate,
		Ignored:        ignored,
		IgnoredVersion: ignoredVer,
		Enabled:        s.IsEnabled(ctx),
		Summary:        summary,
		ReleaseURL:     relURL,
		PublishedAt:    pubAt,
		LastCheckedAt:  checkedAt,
	}
}

// CheckNow 手动触发一次立即检查（带频率限制）；网络失败仅记日志并返回当前状态，不向用户报错。
func (s *Service) CheckNow(ctx context.Context) (Status, error) {
	now := time.Now()
	s.mu.Lock()
	if s.manualCooldown > 0 && !s.lastManualAt.IsZero() && now.Sub(s.lastManualAt) < s.manualCooldown {
		s.mu.Unlock()
		return s.Status(ctx), ErrRateLimited
	}
	s.lastManualAt = now
	s.mu.Unlock()

	if _, err := s.fetchAndUpdate(ctx); err != nil {
		s.log.Warn("manual master update check failed", "err", err)
	}
	return s.Status(ctx), nil
}

type ghRelease struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	Body        string `json:"body"`
	HTMLURL     string `json:"html_url"`
	Draft       bool   `json:"draft"`
	Prerelease  bool   `json:"prerelease"`
	PublishedAt string `json:"published_at"`
}

func (s *Service) resolveAPIURL() string {
	if s.releasesAPIOverride != "" {
		return s.releasesAPIOverride
	}
	if env := strings.TrimSpace(os.Getenv(EnvReleasesAPI)); env != "" {
		return env
	}
	return DefaultReleasesAPI
}

func (s *Service) loadProxy(ctx context.Context) string {
	if s.store == nil {
		return ""
	}
	raw, err := s.store.GetSetting(ctx, releasesync.SettingReleaseProxy)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(raw)
}

func (s *Service) buildHTTPClient(proxyRaw string) (*http.Client, func(), error) {
	if s.httpClientOverride != nil {
		return s.httpClientOverride, func() {}, nil
	}
	return releasesync.BuildProxyHTTPClient(proxyRaw, 20*time.Second)
}

func (s *Service) fetchAndUpdate(ctx context.Context) (Status, error) {
	hc, cleanupHTTP, err := s.buildHTTPClient(s.loadProxy(ctx))
	if err != nil {
		return s.Status(ctx), err
	}
	defer cleanupHTTP()
	apiURL := s.resolveAPIURL()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return s.Status(ctx), err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "zproxy-master/"+normalizeVersion(s.currentVersion))

	resp, err := hc.Do(req)
	if err != nil {
		return s.Status(ctx), err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return s.Status(ctx), fmt.Errorf("github releases api returned status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return s.Status(ctx), err
	}
	if len(raw) > maxResponseBytes {
		return s.Status(ctx), fmt.Errorf("github releases api response too large")
	}
	var list []ghRelease
	if err := json.Unmarshal(raw, &list); err != nil {
		return s.Status(ctx), fmt.Errorf("decode github releases: %w", err)
	}

	var best *ghRelease
	bestVer := ""
	for i := range list {
		item := &list[i]
		if item.Draft || item.Prerelease {
			continue
		}
		if !strings.HasPrefix(item.TagName, "master-v") {
			continue
		}
		ver := normalizeVersion(strings.TrimPrefix(item.TagName, "master-v"))
		if ver == "" {
			continue
		}
		if best == nil || release.IsNewer(ver, bestVer) {
			best = item
			bestVer = ver
		}
	}

	nowUnix := store.Now()
	s.mu.Lock()
	s.lastCheckedAt = nowUnix
	if best != nil {
		s.latestVersion = bestVer
		s.summary = truncateSummary(strings.TrimSpace(best.Body))
		s.releaseURL = sanitizeReleaseURL(best.HTMLURL, apiURL)
		if t, err := time.Parse(time.RFC3339, best.PublishedAt); err == nil {
			s.publishedAt = t.Unix()
		}
	}
	s.mu.Unlock()

	st := s.Status(ctx)
	if st.HasUpdate && st.LatestVersion != "" {
		s.maybeEmitAlert(ctx, st)
	}
	return st, nil
}

func (s *Service) maybeEmitAlert(ctx context.Context, st Status) {
	if s.store != nil {
		notified, _ := s.store.GetSetting(ctx, SettingNotifiedVersion)
		if normalizeVersion(notified) == st.LatestVersion {
			return
		}
		if err := s.store.SetSetting(ctx, SettingNotifiedVersion, st.LatestVersion); err != nil {
			s.log.Warn("persist master_update_notified_version failed", "err", err)
		}
	}
	alerts.Emit(ctx, alerts.Event{
		Type:     alerts.EventMasterUpdateAvailable,
		Severity: alerts.SeverityInfo,
		Subject: alerts.Subject{
			Kind: "system",
			ID:   "master",
			Name: "ZProxy Master",
		},
		Message: fmt.Sprintf("主控发现新版本 v%s（当前 v%s）", st.LatestVersion, st.CurrentVersion),
		Fields: map[string]string{
			"current_version": st.CurrentVersion,
			"latest_version":  st.LatestVersion,
			"release_url":     st.ReleaseURL,
		},
		DedupKey: "master_update:" + st.LatestVersion,
	})
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if idx := strings.IndexByte(v, ' '); idx > 0 {
		v = v[:idx]
	}
	v = strings.TrimPrefix(v, "master-v")
	v = strings.TrimPrefix(v, "v")
	return strings.TrimSpace(v)
}

func isMasterNewer(latest, current string) bool {
	if latest == "" {
		return false
	}
	return release.IsNewer(latest, current)
}

func truncateSummary(s string) string {
	if len(s) <= maxSummaryBytes {
		return s
	}
	cut := maxSummaryBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n..."
}

// sanitizeReleaseURL 校验外部 API 返回的发布链接：
// 默认仅允许 https://github.com/...；自定义 API（测试场景）允许与该 API 同 host 的 http(s) 链接，其余一律置空。
func sanitizeReleaseURL(rawURL, apiURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if scheme == "https" && host == "github.com" {
		return rawURL
	}
	if apiURL != "" && apiURL != DefaultReleasesAPI {
		if au, err := url.Parse(apiURL); err == nil && au.Host != "" {
			if (scheme == "https" || scheme == "http") && strings.EqualFold(u.Hostname(), au.Hostname()) {
				return rawURL
			}
		}
	}
	return ""
}
