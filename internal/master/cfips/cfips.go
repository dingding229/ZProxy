// Package cfips 负责定期和按需拉取、严格校验并原子热更新 Cloudflare 官方回源 IP 网段。
package cfips

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/config"
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/safehttp"
	"zproxy/internal/master/store"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
)

const (
	SettingInterval = "cloudflare_ips.interval"
	SettingState    = "cloudflare_ips.state"

	IntervalDaily  = "daily"
	IntervalWeekly = "weekly"
	IntervalOff    = "off"

	SourceBuiltin = "builtin"
	SourceOnline  = "online"

	DefaultIPv4URL = "https://www.cloudflare.com/ips-v4"
	DefaultIPv6URL = "https://www.cloudflare.com/ips-v6"
	DefaultAPIURL  = "https://api.cloudflare.com/client/v4/ips"

	WatchdogJobName = "cloudflare_ips_update"

	MinIPv4PrefixBits = 8
	MinIPv6PrefixBits = 12
	MaxCIDRCount      = 200

	defaultHTTPTimeout  = 15 * time.Second
	defaultMaxRedirects = 3
	defaultRetryCount   = 2
	defaultRetryBackoff = 1 * time.Second
	defaultTickInterval = 1 * time.Hour
	defaultInitialDelay = 2 * time.Minute
	maxBodyBytes        = 256 << 10 // 256 KiB
)

// allowedHosts 限定 Cloudflare 回源 IP 拉取及重定向仅允许访问官方域名（T04）。
var defaultAllowedHosts = map[string]struct{}{
	"www.cloudflare.com": {},
	"api.cloudflare.com": {},
}

func isAllowedHost(host string, allow map[string]struct{}) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	_, ok := allow[h]
	return ok
}

func validateDownloadURL(rawURL string, allow map[string]struct{}) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid url %s: %w", safehttp.RedactURL(rawURL), err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("%w: cloudflare ips download requires https (%s)", safehttp.ErrInvalidScheme, safehttp.RedactURL(rawURL))
	}
	if !isAllowedHost(u.Hostname(), allow) {
		return fmt.Errorf("cloudflare ips host %q is not allowed", u.Hostname())
	}
	return nil
}

type policyRoundTripper struct {
	base         http.RoundTripper
	allowedHosts map[string]struct{}
}

func (p *policyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("cfips: nil request URL")
	}
	if err := validateDownloadURL(req.URL.String(), p.allowedHosts); err != nil {
		return nil, err
	}
	return p.base.RoundTrip(req)
}

func applyDownloadPolicy(cli *http.Client, timeout time.Duration, maxRedirects int, allow map[string]struct{}) {
	if cli == nil {
		return
	}
	if timeout > 0 {
		cli.Timeout = timeout
	}
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedirects
	}
	base := cli.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	cli.Transport = &policyRoundTripper{
		base:         base,
		allowedHosts: allow,
	}
	cli.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("cfips: %w (max %d)", safehttp.ErrTooManyRedirects, maxRedirects)
		}
		if err := validateDownloadURL(req.URL.String(), allow); err != nil {
			return fmt.Errorf("cfips redirect rejected: %w", err)
		}
		return nil
	}
}

// MinCIDRCount 要求有效网段总数不得少于内置列表的一半，防止远端返回截断列表导致信任范围异常缩水。
var MinCIDRCount = len(config.CloudflareCIDRs) / 2

// reservedPrefixes 涵盖所有私有、回环、链路本地、CGNAT、文档/测试网、多播、未指定与保留地址段。
// 校验时采用 prefix.Overlaps(r)，同时拦截“落入保留段内部”与“过宽覆盖保留段”的 CIDR。
var reservedPrefixes = []netip.Prefix{
	// IPv4 reserved / private / special-use (RFC 6890)
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network"
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918 private
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
	netip.MustParsePrefix("127.0.0.0/8"),     // Loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // Link-local / cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918 private
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918 private
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),     // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Broadcast
	// IPv6 reserved / private / special-use
	netip.MustParsePrefix("::/128"),          // Unspecified
	netip.MustParsePrefix("::1/128"),         // Loopback
	netip.MustParsePrefix("::ffff:0:0/96"),   // IPv4-mapped
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local
	netip.MustParsePrefix("100::/64"),        // Discard-only
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
	netip.MustParsePrefix("fc00::/7"),        // Unique local (ULA)
	netip.MustParsePrefix("fe80::/10"),       // Link-local
	netip.MustParsePrefix("ff00::/8"),        // Multicast
}

// PersistedState 存储在 settings["cloudflare_ips.state"] 中的持久化快照。
type PersistedState struct {
	Source        string   `json:"source"`
	SourceURL     string   `json:"source_url"`
	CIDRs         []string `json:"cidrs"`
	IPv4Count     int      `json:"ipv4_count"`
	IPv6Count     int      `json:"ipv6_count"`
	Hash          string   `json:"hash"`
	LastCheckedAt int64    `json:"last_checked_at"`
	LastChangedAt int64    `json:"last_changed_at"`
	LastError     string   `json:"last_error"`
}

// Status 是返回给管理接口与前端的 Cloudflare 回源 IP 状态视图。
type Status struct {
	Interval      string   `json:"interval"`
	Source        string   `json:"source"`
	SourceURL     string   `json:"source_url"`
	CIDRs         []string `json:"cidrs"`
	Count         int      `json:"count"`
	IPv4Count     int      `json:"ipv4_count"`
	IPv6Count     int      `json:"ipv6_count"`
	Hash          string   `json:"hash"`
	LastCheckedAt int64    `json:"last_checked_at"`
	LastChangedAt int64    `json:"last_changed_at"`
	LastError     string   `json:"last_error"`
	Changed       bool     `json:"changed,omitempty"`
	Added         []string `json:"added,omitempty"`
	Removed       []string `json:"removed,omitempty"`
}

// ValidationError 表示远端返回的 Cloudflare 网段未通过安全校验。
type ValidationError struct {
	Reason string
}

func (e *ValidationError) Error() string {
	return "cloudflare ips validation failed: " + e.Reason
}

// NormalizeInterval 校验并归一化更新周期（daily / weekly / off）。
func NormalizeInterval(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", IntervalDaily:
		return IntervalDaily, true
	case IntervalWeekly:
		return IntervalWeekly, true
	case IntervalOff:
		return IntervalOff, true
	default:
		return "", false
	}
}

func intervalDuration(interval string) (time.Duration, bool) {
	switch interval {
	case IntervalDaily:
		return 24 * time.Hour, true
	case IntervalWeekly:
		return 7 * 24 * time.Hour, true
	case IntervalOff:
		return 0, false
	default:
		return 24 * time.Hour, true
	}
}

// ParsePlainTextCIDRs 解析按行分隔的纯文本 CIDR 响应体（忽略空行）。
func ParsePlainTextCIDRs(body string) []string {
	lines := strings.Split(body, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		out = append(out, s)
	}
	return out
}

type cfAPIResponse struct {
	Success bool `json:"success"`
	Result  struct {
		IPv4CIDRs []string `json:"ipv4_cidrs"`
		IPv6CIDRs []string `json:"ipv6_cidrs"`
		ETag      string   `json:"etag"`
	} `json:"result"`
}

// ParseAPIJSON 解析 Cloudflare 官方 JSON API（https://api.cloudflare.com/client/v4/ips）响应。
func ParseAPIJSON(body []byte) (ipv4, ipv6 []string, err error) {
	var resp cfAPIResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, nil, fmt.Errorf("decode cloudflare ips json: %w", err)
	}
	if !resp.Success {
		return nil, nil, errors.New("cloudflare ips api returned success=false")
	}
	return resp.Result.IPv4CIDRs, resp.Result.IPv6CIDRs, nil
}

// ValidateCIDRs 对拉取到的 IPv4 与 IPv6 网段执行严格安全校验，并返回去重排序后的前缀与规范字符串。
func ValidateCIDRs(ipv4Raw, ipv6Raw []string) (prefixes []netip.Prefix, cidrs []string, v4Count, v6Count int, err error) {
	if len(ipv4Raw) == 0 {
		return nil, nil, 0, 0, &ValidationError{Reason: "ipv4 cidr list is empty"}
	}
	if len(ipv6Raw) == 0 {
		return nil, nil, 0, 0, &ValidationError{Reason: "ipv6 cidr list is empty"}
	}

	seen := make(map[netip.Prefix]struct{}, len(ipv4Raw)+len(ipv6Raw))
	var v4List, v6List []netip.Prefix

	parseOne := func(raw string, expectV4 bool) (netip.Prefix, error) {
		s := strings.TrimSpace(raw)
		if s == "" || !strings.Contains(s, "/") {
			return netip.Prefix{}, &ValidationError{Reason: fmt.Sprintf("invalid CIDR %q", raw)}
		}
		p, perr := netip.ParsePrefix(s)
		if perr != nil {
			return netip.Prefix{}, &ValidationError{Reason: fmt.Sprintf("invalid CIDR %q: %v", raw, perr)}
		}
		addr := p.Addr()
		if addr.Is4In6() {
			return netip.Prefix{}, &ValidationError{Reason: fmt.Sprintf("ipv4-mapped ipv6 CIDR not allowed: %q", raw)}
		}
		if expectV4 && !addr.Is4() {
			return netip.Prefix{}, &ValidationError{Reason: fmt.Sprintf("expected IPv4 CIDR, got %q", raw)}
		}
		if !expectV4 && !addr.Is6() {
			return netip.Prefix{}, &ValidationError{Reason: fmt.Sprintf("expected IPv6 CIDR, got %q", raw)}
		}
		p = p.Masked()
		if expectV4 && p.Bits() < MinIPv4PrefixBits {
			return netip.Prefix{}, &ValidationError{Reason: fmt.Sprintf("IPv4 prefix %q is too broad (< /%d)", p.String(), MinIPv4PrefixBits)}
		}
		if !expectV4 && p.Bits() < MinIPv6PrefixBits {
			return netip.Prefix{}, &ValidationError{Reason: fmt.Sprintf("IPv6 prefix %q is too broad (< /%d)", p.String(), MinIPv6PrefixBits)}
		}
		for _, res := range reservedPrefixes {
			if p.Addr().Is4() == res.Addr().Is4() && p.Overlaps(res) {
				return netip.Prefix{}, &ValidationError{Reason: fmt.Sprintf("CIDR %q overlaps private or reserved range %s", p.String(), res.String())}
			}
		}
		return p, nil
	}

	for _, raw := range ipv4Raw {
		p, perr := parseOne(raw, true)
		if perr != nil {
			return nil, nil, 0, 0, perr
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		v4List = append(v4List, p)
	}
	for _, raw := range ipv6Raw {
		p, perr := parseOne(raw, false)
		if perr != nil {
			return nil, nil, 0, 0, perr
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		v6List = append(v6List, p)
	}

	if len(v4List) == 0 {
		return nil, nil, 0, 0, &ValidationError{Reason: "ipv4 cidr list is empty after dedup"}
	}
	if len(v6List) == 0 {
		return nil, nil, 0, 0, &ValidationError{Reason: "ipv6 cidr list is empty after dedup"}
	}

	total := len(v4List) + len(v6List)
	if total < MinCIDRCount || total > MaxCIDRCount {
		return nil, nil, 0, 0, &ValidationError{
			Reason: fmt.Sprintf("abnormal CIDR count %d (allowed range: %d..%d)", total, MinCIDRCount, MaxCIDRCount),
		}
	}

	sortPrefixes := func(list []netip.Prefix) {
		sort.Slice(list, func(i, j int) bool {
			if c := list[i].Addr().Compare(list[j].Addr()); c != 0 {
				return c < 0
			}
			return list[i].Bits() < list[j].Bits()
		})
	}
	sortPrefixes(v4List)
	sortPrefixes(v6List)

	prefixes = make([]netip.Prefix, 0, total)
	prefixes = append(prefixes, v4List...)
	prefixes = append(prefixes, v6List...)

	cidrs = make([]string, 0, total)
	for _, p := range prefixes {
		cidrs = append(cidrs, p.String())
	}
	return prefixes, cidrs, len(v4List), len(v6List), nil
}

// ValidateCombinedCIDRs 校验混合的 IPv4/IPv6 CIDR 列表（用于加载本地持久化状态）。
func ValidateCombinedCIDRs(all []string) ([]netip.Prefix, []string, int, int, error) {
	var v4, v6 []string
	for _, raw := range all {
		s := strings.TrimSpace(raw)
		if s == "" || !strings.Contains(s, "/") {
			return nil, nil, 0, 0, &ValidationError{Reason: fmt.Sprintf("invalid CIDR %q", raw)}
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, nil, 0, 0, &ValidationError{Reason: fmt.Sprintf("invalid CIDR %q: %v", raw, err)}
		}
		if p.Addr().Is4() {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	return ValidateCIDRs(v4, v6)
}

func computeHash(sortedCIDRs []string) string {
	h := sha256.New()
	for _, c := range sortedCIDRs {
		_, _ = io.WriteString(h, c)
		_, _ = io.WriteString(h, "\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

func diffCIDRs(oldList, newList []string) (added, removed []string) {
	oldSet := make(map[string]struct{}, len(oldList))
	for _, c := range oldList {
		oldSet[c] = struct{}{}
	}
	newSet := make(map[string]struct{}, len(newList))
	for _, c := range newList {
		newSet[c] = struct{}{}
		if _, ok := oldSet[c]; !ok {
			added = append(added, c)
		}
	}
	for _, c := range oldList {
		if _, ok := newSet[c]; !ok {
			removed = append(removed, c)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func builtinState() PersistedState {
	_, cidrs, v4c, v6c, err := ValidateCombinedCIDRs(config.CloudflareCIDRs)
	if err != nil {
		// 内置列表由源码保证合法；兜底仍按原样返回
		cidrs = append([]string(nil), config.CloudflareCIDRs...)
	}
	return PersistedState{
		Source:    SourceBuiltin,
		CIDRs:     cidrs,
		IPv4Count: v4c,
		IPv6Count: v6c,
		Hash:      computeHash(cidrs),
	}
}

// Option 配置 Service（主要用于测试注入）。
type Option func(*Service)

func WithURLs(ipv4URL, ipv6URL, apiURL string) Option {
	return func(s *Service) {
		s.ipv4URL = strings.TrimSpace(ipv4URL)
		s.ipv6URL = strings.TrimSpace(ipv6URL)
		s.apiURL = strings.TrimSpace(apiURL)
	}
}

func WithHTTPClient(cli *http.Client) Option {
	return func(s *Service) {
		s.httpClientOverride = cli
	}
}

func WithSchedule(initialDelay, tickInterval time.Duration) Option {
	return func(s *Service) {
		if initialDelay >= 0 {
			s.initialDelay = initialDelay
		}
		if tickInterval > 0 {
			s.tickInterval = tickInterval
		}
	}
}

func WithRetry(attempts int, backoff time.Duration) Option {
	return func(s *Service) {
		if attempts >= 1 {
			s.retryAttempts = attempts
		}
		if backoff >= 0 {
			s.retryBackoff = backoff
		}
	}
}

func WithNow(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// Service 管理 Cloudflare 回源 IP 段的拉取、安全校验、持久化、热更新与周期调度。
type Service struct {
	cfg   *config.Config
	store *store.Store
	log   *slog.Logger

	ipv4URL            string
	ipv6URL            string
	apiURL             string
	httpClientOverride *http.Client
	httpTimeout        time.Duration
	retryAttempts      int
	retryBackoff       time.Duration
	initialDelay       time.Duration
	tickInterval       time.Duration
	now                func() time.Time

	updateMu sync.Mutex // 串行化更新流程，避免并发重复拉取与状态写竞争
	stateMu  sync.RWMutex
	state    PersistedState
}

// New 创建 Cloudflare 回源 IP 更新服务。
func New(cfg *config.Config, st *store.Store, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		cfg:           cfg,
		store:         st,
		log:           log,
		ipv4URL:       DefaultIPv4URL,
		ipv6URL:       DefaultIPv6URL,
		apiURL:        DefaultAPIURL,
		httpTimeout:   defaultHTTPTimeout,
		retryAttempts: defaultRetryCount,
		retryBackoff:  defaultRetryBackoff,
		initialDelay:  defaultInitialDelay,
		tickInterval:  defaultTickInterval,
		now:           time.Now,
		state:         builtinState(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.cfg != nil {
		// 预先初始化 Config 的原子可信代理快照，确保后续并发读取与热更新无初始化竞态
		s.cfg.UpdateCloudflarePrefixes(config.BuiltinCloudflarePrefixes())
	}
	return s
}

// LoadAndApply 在启动或备份恢复后从数据库加载已保存的 Cloudflare IP 列表并应用到内存配置；
// 若数据库无记录或记录非法，则安全回退到内置列表。
func (s *Service) LoadAndApply(ctx context.Context) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	fallback := builtinState()
	if s.store == nil {
		s.stateMu.Lock()
		s.state = fallback
		s.stateMu.Unlock()
		if s.cfg != nil {
			s.cfg.UpdateCloudflarePrefixes(config.BuiltinCloudflarePrefixes())
		}
		return nil
	}

	raw, err := s.store.GetSetting(ctx, SettingState)
	if err != nil {
		return fmt.Errorf("cfips: load persisted state: %w", err)
	}
	if strings.TrimSpace(raw) == "" {
		s.stateMu.Lock()
		s.state = fallback
		s.stateMu.Unlock()
		if s.cfg != nil {
			s.cfg.UpdateCloudflarePrefixes(config.BuiltinCloudflarePrefixes())
		}
		return nil
	}

	var saved PersistedState
	if err := json.Unmarshal([]byte(raw), &saved); err != nil {
		s.log.Warn("cfips: parse persisted state failed; falling back to builtin list", "err", err)
		s.stateMu.Lock()
		s.state = fallback
		s.stateMu.Unlock()
		if s.cfg != nil {
			s.cfg.UpdateCloudflarePrefixes(config.BuiltinCloudflarePrefixes())
		}
		return nil
	}

	prefixes, cidrs, v4c, v6c, verr := ValidateCombinedCIDRs(saved.CIDRs)
	if verr != nil {
		s.log.Warn("cfips: persisted CIDR list failed validation; falling back to builtin list", "err", verr)
		fallback.LastCheckedAt = saved.LastCheckedAt
		fallback.LastError = saved.LastError
		s.stateMu.Lock()
		s.state = fallback
		s.stateMu.Unlock()
		if s.cfg != nil {
			s.cfg.UpdateCloudflarePrefixes(config.BuiltinCloudflarePrefixes())
		}
		return nil
	}

	if saved.Source != SourceOnline && saved.Source != SourceBuiltin {
		saved.Source = SourceOnline
	}
	saved.CIDRs = cidrs
	saved.IPv4Count = v4c
	saved.IPv6Count = v6c
	saved.Hash = computeHash(cidrs)

	s.stateMu.Lock()
	s.state = saved
	s.stateMu.Unlock()
	if s.cfg != nil {
		s.cfg.UpdateCloudflarePrefixes(prefixes)
	}
	return nil
}

// LoadInterval 读取当前配置的更新周期（默认 daily）。
func (s *Service) LoadInterval(ctx context.Context) string {
	if s.store == nil {
		return IntervalDaily
	}
	raw, err := s.store.GetSetting(ctx, SettingInterval)
	if err != nil {
		return IntervalDaily
	}
	norm, ok := NormalizeInterval(raw)
	if !ok {
		return IntervalDaily
	}
	return norm
}

// Status 返回当前 Cloudflare 回源 IP 状态快照。
func (s *Service) Status(ctx context.Context) Status {
	interval := s.LoadInterval(ctx)
	s.stateMu.RLock()
	st := s.state
	s.stateMu.RUnlock()

	cidrs := append([]string(nil), st.CIDRs...)
	return Status{
		Interval:      interval,
		Source:        st.Source,
		SourceURL:     st.SourceURL,
		CIDRs:         cidrs,
		Count:         len(cidrs),
		IPv4Count:     st.IPv4Count,
		IPv6Count:     st.IPv6Count,
		Hash:          st.Hash,
		LastCheckedAt: st.LastCheckedAt,
		LastChangedAt: st.LastChangedAt,
		LastError:     st.LastError,
	}
}

// Start 启动后台定期更新协程，接入 watchdog 可观测框架。
func (s *Service) Start(ctx context.Context) {
	go func() {
		if s.initialDelay > 0 {
			timer := time.NewTimer(s.initialDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				s.runScheduledIfDue(ctx)
			}
		} else {
			s.runScheduledIfDue(ctx)
		}

		ticker := time.NewTicker(s.tickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runScheduledIfDue(ctx)
			}
		}
	}()
}

func (s *Service) runScheduledIfDue(ctx context.Context) {
	safego.Run(s.log, "master.cloudflare_ips_update", func() {
		interval := s.LoadInterval(ctx)
		dur, enabled := intervalDuration(interval)
		if !enabled {
			return
		}
		s.stateMu.RLock()
		lastChecked := s.state.LastCheckedAt
		s.stateMu.RUnlock()
		nowUnix := s.now().Unix()
		if lastChecked > 0 && nowUnix-lastChecked < int64(dur.Seconds()) {
			return
		}
		done := watchdog.Begin(WatchdogJobName)
		var retErr error
		defer func() { done(retErr) }()

		updCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		_, err := s.UpdateNow(updCtx, "system")
		retErr = err
	})
}

func (s *Service) buildHTTPClient(ctx context.Context) (*http.Client, func(), error) {
	if s.httpClientOverride != nil {
		return s.httpClientOverride, func() {}, nil
	}
	var proxyRaw string
	if s.store != nil {
		if raw, err := s.store.GetSetting(ctx, releasesync.SettingReleaseProxy); err == nil {
			proxyRaw = strings.TrimSpace(raw)
		}
	}
	if proxyRaw != "" {
		cli, cleanup, err := releasesync.BuildProxyHTTPClient(proxyRaw, s.httpTimeout)
		if err != nil {
			return nil, nil, err
		}
		// T04：代理路径与直连路径强制执行完全一致的下载安全策略（仅 HTTPS、重定向上限、官方主机白名单、超时）。
		applyDownloadPolicy(cli, s.httpTimeout, defaultMaxRedirects, defaultAllowedHosts)
		return cli, cleanup, nil
	}
	cli := safehttp.NewClient(safehttp.Options{
		Timeout:      s.httpTimeout,
		MaxRedirects: defaultMaxRedirects,
		RequireHTTPS: true,
	})
	baseTr, _ := cli.Transport.(*http.Transport)
	applyDownloadPolicy(cli, s.httpTimeout, defaultMaxRedirects, defaultAllowedHosts)
	cleanup := func() {
		if baseTr != nil {
			baseTr.CloseIdleConnections()
		}
	}
	return cli, cleanup, nil
}

func (s *Service) fetchURL(ctx context.Context, cli *http.Client, targetURL string) ([]byte, error) {
	var lastErr error
	for attempt := 1; attempt <= s.retryAttempts; attempt++ {
		if attempt > 1 && s.retryBackoff > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(s.retryBackoff):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, fmt.Errorf("build request %s: %w", safehttp.RedactURL(targetURL), err)
		}
		req.Header.Set("User-Agent", "ZProxy-Master/cfips")
		resp, err := cli.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("fetch %s: %w", safehttp.RedactURL(targetURL), err)
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = fmt.Errorf("read %s: %w", safehttp.RedactURL(targetURL), rerr)
			continue
		}
		if len(body) > maxBodyBytes {
			return nil, fmt.Errorf("response from %s exceeds %d bytes", safehttp.RedactURL(targetURL), maxBodyBytes)
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, safehttp.RedactURL(targetURL))
			continue
		}
		return body, nil
	}
	return nil, lastErr
}

func (s *Service) fetchAndValidate(ctx context.Context, cli *http.Client) (prefixes []netip.Prefix, cidrs []string, v4c, v6c int, sourceURL string, err error) {
	var primaryErr error
	if s.ipv4URL != "" && s.ipv6URL != "" {
		b4, err4 := s.fetchURL(ctx, cli, s.ipv4URL)
		if err4 == nil {
			b6, err6 := s.fetchURL(ctx, cli, s.ipv6URL)
			if err6 == nil {
				p, c, n4, n6, verr := ValidateCIDRs(ParsePlainTextCIDRs(string(b4)), ParsePlainTextCIDRs(string(b6)))
				if verr == nil {
					return p, c, n4, n6, s.ipv4URL + ", " + s.ipv6URL, nil
				}
				primaryErr = verr
			} else {
				primaryErr = err6
			}
		} else {
			primaryErr = err4
		}
		if s.apiURL != "" {
			s.log.Warn("cfips: primary text endpoints failed, trying fallback API", "err", primaryErr)
		}
	}

	if s.apiURL != "" {
		body, aerr := s.fetchURL(ctx, cli, s.apiURL)
		if aerr != nil {
			if primaryErr != nil {
				return nil, nil, 0, 0, "", fmt.Errorf("primary failed (%v); fallback API failed (%w)", primaryErr, aerr)
			}
			return nil, nil, 0, 0, "", aerr
		}
		raw4, raw6, perr := ParseAPIJSON(body)
		if perr != nil {
			if primaryErr != nil {
				return nil, nil, 0, 0, "", fmt.Errorf("primary failed (%v); fallback API parse failed (%w)", primaryErr, perr)
			}
			return nil, nil, 0, 0, "", perr
		}
		p, c, n4, n6, verr := ValidateCIDRs(raw4, raw6)
		if verr != nil {
			if primaryErr != nil {
				return nil, nil, 0, 0, "", fmt.Errorf("primary failed (%v); fallback API validation failed (%w)", primaryErr, verr)
			}
			return nil, nil, 0, 0, "", verr
		}
		return p, c, n4, n6, s.apiURL, nil
	}

	if primaryErr != nil {
		return nil, nil, 0, 0, "", primaryErr
	}
	return nil, nil, 0, 0, "", errors.New("no cloudflare IP endpoints configured")
}

func (s *Service) persistState(ctx context.Context, st PersistedState) error {
	if s.store == nil {
		return nil
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("cfips: marshal state: %w", err)
	}
	if err := s.store.SetSetting(ctx, SettingState, string(raw)); err != nil {
		return fmt.Errorf("cfips: save state: %w", err)
	}
	return nil
}

// UpdateNow 立即从官方源拉取 Cloudflare IP 段，经严格安全校验后热更新并持久化。
// 校验或拉取失败时保留上一次有效列表，记录 last_checked_at 与 last_error，并将异常写入错误日志（运行问题）。
func (s *Service) UpdateNow(ctx context.Context, actor string) (Status, error) {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()

	nowUnix := s.now().Unix()
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}

	recordFailure := func(err error) (Status, error) {
		s.stateMu.Lock()
		next := s.state
		next.LastCheckedAt = nowUnix
		next.LastError = err.Error()
		s.state = next
		s.stateMu.Unlock()

		if perr := s.persistState(ctx, next); perr != nil {
			s.log.Warn("cfips: persist failure state failed", "err", perr)
		}
		// 校验失败/异常告警记入 ERROR 级别，由 errlog 采集至「运行问题」
		var vErr *ValidationError
		if errors.As(err, &vErr) {
			s.log.Error("cloudflare回源IP列表校验失败，已保留上一次有效列表", "actor", actor, "err", err)
		} else {
			s.log.Error("cloudflare回源IP列表更新失败，已保留上一次有效列表", "actor", actor, "err", err)
		}
		return s.Status(ctx), err
	}

	cli, cleanup, err := s.buildHTTPClient(ctx)
	if err != nil {
		return recordFailure(err)
	}
	defer cleanup()

	prefixes, cidrs, v4c, v6c, sourceURL, err := s.fetchAndValidate(ctx, cli)
	if err != nil {
		return recordFailure(err)
	}

	newHash := computeHash(cidrs)

	s.stateMu.RLock()
	prev := s.state
	s.stateMu.RUnlock()

	added, removed := diffCIDRs(prev.CIDRs, cidrs)
	changed := newHash != prev.Hash && (len(added) > 0 || len(removed) > 0)

	next := prev
	next.Source = SourceOnline
	next.SourceURL = sourceURL
	next.CIDRs = cidrs
	next.IPv4Count = v4c
	next.IPv6Count = v6c
	next.Hash = newHash
	next.LastCheckedAt = nowUnix
	next.LastError = ""
	if changed {
		next.LastChangedAt = nowUnix
	}

	if err := s.persistState(ctx, next); err != nil {
		return recordFailure(err)
	}

	s.stateMu.Lock()
	s.state = next
	s.stateMu.Unlock()

	if changed && s.cfg != nil {
		s.cfg.UpdateCloudflarePrefixes(prefixes)
	}

	if changed {
		s.log.Info("cloudflare回源IP列表已更新",
			"actor", actor,
			"source_url", sourceURL,
			"count", len(cidrs),
			"ipv4_count", v4c,
			"ipv6_count", v6c,
			"added", added,
			"removed", removed,
		)
		if s.store != nil {
			payload := map[string]any{
				"source_url": sourceURL,
				"count":      len(cidrs),
				"ipv4_count": v4c,
				"ipv6_count": v6c,
				"added":      added,
				"removed":    removed,
			}
			_ = s.store.CreateAuditLog(ctx, actor, "cloudflare_ips.update", "cloudflare_ips", payload, "")
			payload["actor"] = actor
			_ = s.store.CreateEvent(ctx, "cloudflare_ips_updated", 0, 0, 0, payload)
		}
	} else {
		s.log.Info("cloudflare回源IP列表检查完成，内容无变化",
			"actor", actor,
			"source_url", sourceURL,
			"count", len(cidrs),
		)
	}

	st := s.Status(ctx)
	st.Changed = changed
	st.Added = added
	st.Removed = removed
	return st, nil
}
