package extsub

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
)

const (
	maxWorkers          = 4
	manualRefreshWindow = 5 * time.Minute
	previewWindow       = 1 * time.Minute
	previewMaxPerWindow = 6
	schedulerTick       = 1 * time.Minute
)

// Service 管理用户外部代理来源的加密、拉取、解析缓存、并发限流与后台定时刷新。
type Service struct {
	store   *store.Store
	dataDir string
	fetcher *Fetcher
	log     *slog.Logger

	keyMu  sync.Mutex
	encKey []byte
	keyErr error

	// 并发控制：全局最多 4 个 worker；同一用户串行
	sem       chan struct{}
	userMuMap sync.Map // userID(int64) -> *sync.Mutex

	// 限流：手动刷新每来源每 5 分钟最多 1 次；预览每用户每分钟最多 6 次
	rateMu         sync.Mutex
	lastManualRef  map[int64]time.Time
	previewHits    map[int64][]time.Time

	nowFn  func() time.Time
	stopCh chan struct{}
	wg     sync.WaitGroup
	once   sync.Once
}

// NewService 创建外部订阅服务。
func NewService(st *store.Store, dataDir string, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		store:         st,
		dataDir:       dataDir,
		fetcher:       NewFetcher(),
		log:           log,
		sem:           make(chan struct{}, maxWorkers),
		lastManualRef: make(map[int64]time.Time),
		previewHits:   make(map[int64][]time.Time),
		nowFn:         time.Now,
		stopCh:        make(chan struct{}),
	}
	s.reloadKeyLocked()
	return s
}

func (s *Service) reloadKeyLocked() {
	if s.dataDir != "" {
		mk, err := auth.LoadOrCreateSecretKey(s.dataDir)
		if err != nil {
			s.encKey = nil
			s.keyErr = err
			return
		}
		s.encKey = auth.DeriveSubKey(mk, "ext-sources")
		s.keyErr = nil
		return
	}
	if len(s.encKey) == 0 {
		k := make([]byte, 32)
		_, _ = rand.Read(k)
		s.encKey = k
	}
}

// ResetOnRestore 在数据库恢复后重载密钥并清空内存态限流缓存。
func (s *Service) ResetOnRestore() {
	s.keyMu.Lock()
	if s.dataDir != "" {
		s.reloadKeyLocked()
	}
	s.keyMu.Unlock()

	s.rateMu.Lock()
	clear(s.lastManualRef)
	clear(s.previewHits)
	s.rateMu.Unlock()
}

func (s *Service) getEncKey() ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if len(s.encKey) == 0 && s.dataDir != "" {
		s.reloadKeyLocked()
	}
	if s.keyErr != nil {
		return nil, s.keyErr
	}
	if len(s.encKey) == 0 {
		return nil, errors.New("extsub: encryption key unavailable")
	}
	return s.encKey, nil
}

// EncryptString 加密敏感字符串（URL / 手动节点文本 / 缓存 JSON）。
func (s *Service) EncryptString(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	k, err := s.getEncKey()
	if err != nil {
		return "", err
	}
	return auth.EncryptSecret(k, []byte(plain))
}

// DecryptString 解密敏感字符串。
func (s *Service) DecryptString(enc string) (string, error) {
	if enc == "" {
		return "", nil
	}
	k, err := s.getEncKey()
	if err != nil {
		return "", err
	}
	b, err := auth.DecryptSecret(k, enc)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (s *Service) userLock(userID int64) *sync.Mutex {
	v, _ := s.userMuMap.LoadOrStore(userID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// LoadSettings 读取全局开关与限额配置（带默认值兜底）。
func (s *Service) LoadSettings(ctx context.Context) (bool, Limits) {
	lim := DefaultLimits()
	if s.store == nil {
		return false, lim
	}
	enabled := false
	if raw, err := s.store.GetSetting(ctx, SettingEnabled); err == nil {
		enabled = strings.EqualFold(strings.TrimSpace(raw), "true")
	}
	readInt := func(key string, dst *int, minVal, maxVal int) {
		if raw, err := s.store.GetSetting(ctx, key); err == nil && strings.TrimSpace(raw) != "" {
			if v, perr := strconv.Atoi(strings.TrimSpace(raw)); perr == nil && v >= minVal && v <= maxVal {
				*dst = v
			}
		}
	}
	readInt(SettingMaxSources, &lim.MaxSources, 1, 100)
	readInt(SettingMaxNodes, &lim.MaxNodes, 10, 5000)
	readInt(SettingMaxBytes, &lim.MaxBytes, 64*1024, 10*1024*1024)
	readInt(SettingFetchTimeoutSec, &lim.FetchTimeoutSec, 3, 60)
	readInt(SettingMinRefreshMin, &lim.MinRefreshMin, 5, 1440)
	readInt(SettingDefaultRefreshMin, &lim.DefaultRefreshMin, lim.MinRefreshMin, 10080)
	return enabled, lim
}

// IsAllowedForUser 综合全局开关与用户覆盖策略，返回 (globalEnabled, effectiveAllowed)。
func (s *Service) IsAllowedForUser(ctx context.Context, user store.User) (bool, bool) {
	globalEnabled, _ := s.LoadSettings(ctx)
	switch user.ExtSourcesAllowed {
	case store.ExtSourcesAllowedAllow:
		return globalEnabled, true
	case store.ExtSourcesAllowedDeny:
		return globalEnabled, false
	default:
		return globalEnabled, globalEnabled
	}
}

// CheckManualRefreshRate 检查并记录单个来源的手动刷新限频（每 5 分钟最多 1 次）。
func (s *Service) CheckManualRefreshRate(sourceID int64) bool {
	now := s.nowFn()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if last, ok := s.lastManualRef[sourceID]; ok && now.Sub(last) < manualRefreshWindow {
		return false
	}
	s.lastManualRef[sourceID] = now
	// 惰性清理过期记录
	if len(s.lastManualRef) > 4096 {
		for k, v := range s.lastManualRef {
			if now.Sub(v) >= manualRefreshWindow {
				delete(s.lastManualRef, k)
			}
		}
	}
	return true
}

// CheckPreviewRate 检查并记录用户的预览接口限频（每用户每分钟最多 6 次）。
func (s *Service) CheckPreviewRate(userID int64) bool {
	now := s.nowFn()
	cutoff := now.Add(-previewWindow)
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	hits := s.previewHits[userID]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= previewMaxPerWindow {
		s.previewHits[userID] = kept
		return false
	}
	kept = append(kept, now)
	s.previewHits[userID] = kept
	return true
}

func (s *Service) selfHosts(ctx context.Context) []string {
	if s.store == nil {
		return nil
	}
	var out []string
	if v, err := s.store.GetSetting(ctx, "panel_url"); err == nil && strings.TrimSpace(v) != "" {
		out = append(out, strings.TrimSpace(v))
	}
	if v, err := s.store.GetSetting(ctx, "sub_url"); err == nil && strings.TrimSpace(v) != "" {
		out = append(out, strings.TrimSpace(v))
	}
	return out
}

// Start 启动后台定时刷新循环（接入 watchdog）。
func (s *Service) Start(ctx context.Context) {
	if s.store == nil {
		return
	}
	s.wg.Add(1)
	go safego.Run(s.log, "extsub.scheduler", func() {
		defer s.wg.Done()
		ticker := time.NewTicker(schedulerTick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stopCh:
				return
			case <-ticker.C:
				s.runScheduledTick(ctx)
			}
		}
	})
}

// Stop 优雅停止后台定时刷新循环与进行中的异步拉取。
func (s *Service) Stop() {
	s.once.Do(func() {
		close(s.stopCh)
	})
	s.wg.Wait()
}

func (s *Service) runScheduledTick(ctx context.Context) {
	done := watchdog.Begin(WatchdogJobName)
	defer func() { done(nil) }()

	globalEnabled, lim := s.LoadSettings(ctx)
	due, err := s.store.ListDueURLSources(ctx, store.Now(), lim.MinRefreshMin, globalEnabled)
	if err != nil {
		s.log.Warn("extsub: list due url sources failed", "err", err)
		return
	}
	if len(due) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, src := range due {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		default:
		}
		wg.Add(1)
		srcCopy := src
		go safego.Run(s.log, "extsub.scheduled_refresh", func() {
			defer wg.Done()
			if err := s.RefreshSource(ctx, srcCopy); err != nil {
				s.log.Debug("extsub: scheduled refresh failed", "source_id", srcCopy.ID, "user_id", srcCopy.UserID, "err", err)
			}
		})
	}
	wg.Wait()
}

// EnqueueRefresh 异步触发单个来源的刷新（用于 POST 创建 URL 来源后立即后台拉取）。
func (s *Service) EnqueueRefresh(src store.UserExtSource) {
	s.wg.Add(1)
	go safego.Run(s.log, "extsub.async_refresh", func() {
		defer s.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = s.RefreshSource(ctx, src)
	})
}

// RefreshSource 执行单次外部来源拉取（URL）或重解析（manual），受全局 4-worker 并发池与单用户串行锁约束。
func (s *Service) RefreshSource(ctx context.Context, src store.UserExtSource) error {
	// 1. 先获取全局并发槽位
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stopCh:
		return context.Canceled
	}

	// 2. 同一用户串行
	ulock := s.userLock(src.UserID)
	ulock.Lock()
	defer ulock.Unlock()

	_, lim := s.LoadSettings(ctx)
	opts := ParseOptionsJSON(src.OptionsJSON)
	now := store.Now()

	if src.Kind == store.ExtSourceKindManual {
		plain, err := s.DecryptString(src.ContentEnc)
		if err != nil {
			_ = s.store.SaveExtSourceFetchError(ctx, src.ID, now, "解密节点内容失败")
			return err
		}
		return s.parseAndSaveCache(ctx, src.ID, now, []byte(plain), "", opts)
	}

	rawURL, err := s.DecryptString(src.URLEnc)
	if err != nil {
		_ = s.store.SaveExtSourceFetchError(ctx, src.ID, now, "解密订阅链接失败")
		return err
	}

	var etag string
	if cache, cerr := s.store.GetUserExtCache(ctx, src.ID); cerr == nil {
		etag = cache.ETag
	}

	res, err := s.fetcher.Fetch(ctx, rawURL, FetchOptions{
		MaxBytes:  int64(lim.MaxBytes),
		Timeout:   time.Duration(lim.FetchTimeoutSec) * time.Second,
		UAMode:    src.UAMode,
		ETag:      etag,
		SelfHosts: s.selfHosts(ctx),
	})
	if err != nil {
		_ = s.store.SaveExtSourceFetchError(ctx, src.ID, now, err.Error())
		return err
	}
	if res.NotModified {
		return s.store.SaveExtSourceNotModified(ctx, src.ID, now)
	}
	return s.parseAndSaveCache(ctx, src.ID, now, res.Body, res.ETag, opts)
}

func (s *Service) parseAndSaveCache(ctx context.Context, sourceID, fetchedAt int64, body []byte, etag string, opts Options) error {
	raw := ParseContent(body)
	processed, err := ApplyPipeline(raw.Nodes, opts)
	if err != nil {
		_ = s.store.SaveExtSourceFetchError(ctx, sourceID, fetchedAt, err.Error())
		return err
	}
	bundle := ParsedBundle{
		Nodes:   processed,
		Skipped: raw.Skipped,
	}
	if bundle.Nodes == nil {
		bundle.Nodes = []subscription.Node{}
	}
	if bundle.Skipped == nil {
		bundle.Skipped = []SkippedNode{}
	}
	bJSON, err := json.Marshal(bundle)
	if err != nil {
		_ = s.store.SaveExtSourceFetchError(ctx, sourceID, fetchedAt, "序列化节点缓存失败")
		return err
	}
	enc, err := s.EncryptString(string(bJSON))
	if err != nil {
		_ = s.store.SaveExtSourceFetchError(ctx, sourceID, fetchedAt, "加密节点缓存失败")
		return err
	}
	return s.store.SaveExtSourceFetchSuccess(ctx, sourceID, fetchedAt, enc, etag, len(bundle.Nodes), len(bundle.Skipped))
}

// ParseManualSourceSync 同步解析并写入手动来源缓存（创建或更新 manual 来源时直接生效）。
func (s *Service) ParseManualSourceSync(ctx context.Context, sourceID int64, plainContent string, opts Options) error {
	return s.parseAndSaveCache(ctx, sourceID, store.Now(), []byte(plainContent), "", opts)
}

// ReapplyOptionsToCache 当来源仅修改了 options（未改 URL）时，对已有缓存重新应用处理流水线。
func (s *Service) ReapplyOptionsToCache(ctx context.Context, src store.UserExtSource, opts Options) error {
	if src.Kind == store.ExtSourceKindManual {
		plain, err := s.DecryptString(src.ContentEnc)
		if err != nil {
			return err
		}
		return s.parseAndSaveCache(ctx, src.ID, store.Now(), []byte(plain), "", opts)
	}
	// URL 类型重新异步拉取以保证基于原始节点重新应用正则/重命名
	s.EnqueueRefresh(src)
	return nil
}

// LoadSourceBundle 读取并解密单个来源的缓存节点包。
func (s *Service) LoadSourceBundle(ctx context.Context, sourceID int64) (ParsedBundle, error) {
	cache, err := s.store.GetUserExtCache(ctx, sourceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}, nil
		}
		return ParsedBundle{}, err
	}
	plain, err := s.DecryptString(cache.ParsedJSONEnc)
	if err != nil {
		return ParsedBundle{}, fmt.Errorf("extsub: decrypt cache %d: %w", sourceID, err)
	}
	var b ParsedBundle
	if err := json.Unmarshal([]byte(plain), &b); err != nil {
		return ParsedBundle{}, fmt.Errorf("extsub: decode cache %d: %w", sourceID, err)
	}
	if b.Nodes == nil {
		b.Nodes = []subscription.Node{}
	}
	if b.Skipped == nil {
		b.Skipped = []SkippedNode{}
	}
	return b, nil
}

// PreviewDraft 不落库直接预览拉取（URL）或解析（manual）并执行流水线后的节点列表。
func (s *Service) PreviewDraft(ctx context.Context, kind, rawURL, content, uaMode string, opts Options) ([]PreviewNodeDTO, error) {
	if err := ValidateOptions(opts); err != nil {
		return nil, err
	}
	_, lim := s.LoadSettings(ctx)
	var body []byte
	switch kind {
	case store.ExtSourceKindManual:
		if len(content) > lim.MaxBytes {
			return nil, fmt.Errorf("%w: 节点内容超过上限 %d 字节", ErrBodyTooLarge, lim.MaxBytes)
		}
		body = []byte(content)
	case store.ExtSourceKindURL:
		res, err := s.fetcher.Fetch(ctx, rawURL, FetchOptions{
			MaxBytes:  int64(lim.MaxBytes),
			Timeout:   time.Duration(lim.FetchTimeoutSec) * time.Second,
			UAMode:    uaMode,
			SelfHosts: s.selfHosts(ctx),
		})
		if err != nil {
			return nil, err
		}
		body = res.Body
	default:
		return nil, fmt.Errorf("%w: kind 须为 url 或 manual", ErrInvalidInput)
	}

	raw := ParseContent(body)
	processed, err := ApplyPipeline(raw.Nodes, opts)
	if err != nil {
		return nil, err
	}
	if len(processed) > lim.MaxNodes {
		processed = processed[:lim.MaxNodes]
	}
	return BuildPreviewDTOs(ParsedBundle{Nodes: processed, Skipped: raw.Skipped}), nil
}

// LoadMergedExternalNodesForUser 仅从本地缓存读取用户已启用的外部来源节点，绝不触发任何网络拉取。
// 仅当用户开启 ext_merge_enabled 且具备有效权限时返回节点，否则返回 nil。
func (s *Service) LoadMergedExternalNodesForUser(ctx context.Context, user store.User) ([]subscription.Node, string, int) {
	if s == nil || s.store == nil || !user.ExtMergeEnabled {
		return nil, "", 0
	}
	_, allowed := s.IsAllowedForUser(ctx, user)
	if !allowed {
		return nil, "", 0
	}
	_, lim := s.LoadSettings(ctx)
	sources, err := s.store.ListUserExtSources(ctx, user.ID)
	if err != nil || len(sources) == 0 {
		return nil, user.ExtMergePosition, lim.MaxNodes
	}
	enabledIDs := make([]int64, 0, len(sources))
	for _, src := range sources {
		if src.Enabled {
			enabledIDs = append(enabledIDs, src.ID)
		}
	}
	if len(enabledIDs) == 0 {
		return nil, user.ExtMergePosition, lim.MaxNodes
	}
	caches, err := s.store.ListUserExtCachesBySourceIDs(ctx, enabledIDs)
	if err != nil {
		s.log.Warn("extsub: load caches for subscription failed", "user_id", user.ID, "err", err)
		return nil, user.ExtMergePosition, lim.MaxNodes
	}
	allExt := make([]subscription.Node, 0)
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		cache, ok := caches[src.ID]
		if !ok || cache.ParsedJSONEnc == "" {
			continue
		}
		plain, derr := s.DecryptString(cache.ParsedJSONEnc)
		if derr != nil {
			s.log.Warn("extsub: decrypt cache for subscription failed", "user_id", user.ID, "source_id", src.ID, "err", derr)
			continue
		}
		var b ParsedBundle
		if jerr := json.Unmarshal([]byte(plain), &b); jerr != nil {
			continue
		}
		allExt = append(allExt, b.Nodes...)
		if lim.MaxNodes > 0 && len(allExt) >= lim.MaxNodes {
			allExt = allExt[:lim.MaxNodes]
			break
		}
	}
	return allExt, user.ExtMergePosition, lim.MaxNodes
}
