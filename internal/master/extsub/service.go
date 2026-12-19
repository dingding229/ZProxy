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

	"zproxy/internal/logx"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
	"zproxy/internal/safego"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

const (
	maxWorkers          = 4
	manualRefreshWindow = 5 * time.Minute
	previewWindow       = 1 * time.Minute
	previewMaxPerWindow = 6
	schedulerTick       = 1 * time.Minute
	maxFailureBackoff   = 24 * time.Hour
)

// ErrStaleConfigGen 表示条件提交因来源配置代次变化或数据库已切换而被拒绝（C08/D08/D09）。
var ErrStaleConfigGen = errors.New("来源配置已变更，旧拉取结果已丢弃")

// BgJobStarter 将后台刷新任务接入主控数据库恢复屏障（CS02）。
type BgJobStarter func(name string) (ctx context.Context, done func(), ok bool)

// Service 管理用户外部代理来源的加密、拉取、解析缓存、并发限流与后台定时刷新。
type Service struct {
	store   *store.Store
	dataDir string
	fetcher *Fetcher
	log     *slog.Logger

	keyMu  sync.Mutex
	encKey []byte
	keyErr error

	barrierMu    sync.RWMutex
	bgJobStarter BgJobStarter

	testAllowCIDR string

	// 并发控制（C15/CS03）：先获取可取消的按用户串行锁，再获取全局 4-worker 槽位
	sem        chan struct{}
	userSemMap sync.Map // userID(int64) -> chan struct{} (cap 1)

	// 限流与失败退避（D06）：手动刷新每来源每 5 分钟最多 1 次；预览每用户每分钟最多 6 次；连续失败指数退避
	rateMu        sync.Mutex
	lastManualRef map[int64]time.Time
	previewHits   map[int64][]time.Time
	failStreak    map[int64]int

	syncingMu sync.Mutex
	syncing   map[int64]int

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
		failStreak:    make(map[int64]int),
		syncing:       make(map[int64]int),
		nowFn:         time.Now,
		stopCh:        make(chan struct{}),
	}
	s.reloadKeyLocked()
	return s
}

// SetBgJobStarter 注入数据库恢复屏障的任务启动器（通常为 server.bgJobs.TryStart，CS02）。
func (s *Service) SetBgJobStarter(fn BgJobStarter) {
	s.barrierMu.Lock()
	s.bgJobStarter = fn
	s.barrierMu.Unlock()
}

// SetTestAllowCIDR 仅供 Go 单元测试（testing.Testing()==true）允许访问本地 httptest 上游；生产构建中会被忽略（CS04）。
func (s *Service) SetTestAllowCIDR(cidr string) {
	s.barrierMu.Lock()
	s.testAllowCIDR = cidr
	s.barrierMu.Unlock()
}

func (s *Service) getTestAllowCIDR() string {
	s.barrierMu.RLock()
	defer s.barrierMu.RUnlock()
	return s.testAllowCIDR
}

func (s *Service) acquireBgJob(parent context.Context, name string) (context.Context, func(), bool) {
	s.barrierMu.RLock()
	fn := s.bgJobStarter
	s.barrierMu.RUnlock()
	if fn == nil {
		if parent == nil {
			parent = context.Background()
		}
		return parent, func() {}, true
	}
	jobCtx, done, ok := fn(name)
	if !ok {
		return nil, func() {}, false
	}
	if parent == nil {
		return jobCtx, done, true
	}
	ctx, cancel := context.WithCancel(jobCtx)
	go func() {
		select {
		case <-parent.Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, func() {
		cancel()
		done()
	}, true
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
	clear(s.failStreak)
	s.rateMu.Unlock()

	s.syncingMu.Lock()
	clear(s.syncing)
	s.syncingMu.Unlock()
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

func (s *Service) acquireUserLock(ctx context.Context, userID int64) (func(), error) {
	v, _ := s.userSemMap.LoadOrStore(userID, make(chan struct{}, 1))
	ch := v.(chan struct{})
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.stopCh:
		return nil, context.Canceled
	}
}

func (s *Service) acquireWorkerSlot(ctx context.Context) (func(), error) {
	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.stopCh:
		return nil, context.Canceled
	}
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

// IsAllowedForUser 综合全局默认权限与用户覆盖策略，返回 (globalDefaultEnabled, effectiveAllowed)（CS05）。
func (s *Service) IsAllowedForUser(ctx context.Context, user store.User) (bool, bool) {
	globalEnabled, _ := s.LoadSettings(ctx)
	return globalEnabled, EffectiveAllowed(globalEnabled, user.ExtSourcesAllowed)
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

// ResetSourceFailStreak 在来源配置变更或成功刷新后重置其连续失败计数（D06）。
func (s *Service) ResetSourceFailStreak(sourceID int64) {
	if s == nil {
		return
	}
	s.rateMu.Lock()
	delete(s.failStreak, sourceID)
	s.rateMu.Unlock()
}

func (s *Service) recordSourceFailure(sourceID int64) {
	s.rateMu.Lock()
	s.failStreak[sourceID]++
	s.rateMu.Unlock()
}

// ShouldSkipDueToBackoff 判断失败来源当前是否仍处于指数退避期内（D06）。
// 下限为管理员配置的 minRefreshMin，连续失败按 1x/2x/4x... 指数增长，上限 24 小时。
func (s *Service) ShouldSkipDueToBackoff(src store.UserExtSource, now int64, minRefreshMin int) bool {
	if src.LastStatus != store.ExtSourceStatusError || src.LastFetchAt <= 0 {
		return false
	}
	// 配置在最近一次尝试之后有变更时允许立即尝试 1 次
	if src.LastFetchAt < src.UpdatedAt {
		return false
	}
	if minRefreshMin < 1 {
		minRefreshMin = 30
	}
	s.rateMu.Lock()
	streak := s.failStreak[src.ID]
	s.rateMu.Unlock()
	if streak < 1 {
		streak = 1
	}
	shift := streak - 1
	if shift > 6 {
		shift = 6
	}
	backoffSec := (int64(minRefreshMin) * 60) << shift
	maxSec := int64(maxFailureBackoff / time.Second)
	if backoffSec > maxSec {
		backoffSec = maxSec
	}
	return (now - src.LastFetchAt) < backoffSec
}

func (s *Service) runScheduledTick(parentCtx context.Context) {
	done := watchdog.Begin(WatchdogJobName)
	defer func() { done(nil) }()

	jobCtx, jobDone, ok := s.acquireBgJob(parentCtx, WatchdogJobName)
	if !ok {
		return
	}
	defer jobDone()

	now := store.Now()
	globalEnabled, lim := s.LoadSettings(jobCtx)
	rawDue, err := s.store.ListDueURLSources(jobCtx, now, lim.MinRefreshMin, globalEnabled)
	if err != nil {
		s.log.Warn("extsub: list due url sources failed", "err", err)
		return
	}
	due := make([]store.UserExtSource, 0, len(rawDue))
	for _, src := range rawDue {
		if !s.ShouldSkipDueToBackoff(src, now, lim.MinRefreshMin) {
			due = append(due, src)
		}
	}
	if len(due) == 0 {
		return
	}

	// CS03：固定长度 4-worker 有界队列，不再按来源数量无限派生 goroutine
	jobs := make(chan store.UserExtSource, len(due))
	for _, src := range due {
		jobs <- src
	}
	close(jobs)

	workerCount := maxWorkers
	if len(due) < workerCount {
		workerCount = len(due)
	}
	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go safego.Run(s.log, "extsub.scheduled_worker", func() {
			defer wg.Done()
			for src := range jobs {
				if jobCtx.Err() != nil {
					return
				}
				if err := s.refreshSourceLocked(jobCtx, src.UserID, src.ID, true); err != nil {
					s.log.Debug("extsub: scheduled refresh failed", "source_id", src.ID, "user_id", src.UserID, "err", err)
				}
			}
		})
	}
	wg.Wait()
}

func (s *Service) markSyncing(sourceID int64) func() {
	s.syncingMu.Lock()
	s.syncing[sourceID]++
	s.syncingMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.syncingMu.Lock()
			if s.syncing[sourceID] <= 1 {
				delete(s.syncing, sourceID)
			} else {
				s.syncing[sourceID]--
			}
			s.syncingMu.Unlock()
		})
	}
}

// IsSourceSyncing 报告该来源当前是否有刷新正在排队或执行中（供门户前端短轮询，C19）。
func (s *Service) IsSourceSyncing(sourceID int64) bool {
	if s == nil {
		return false
	}
	s.syncingMu.Lock()
	defer s.syncingMu.Unlock()
	return s.syncing[sourceID] > 0
}

// EnqueueRefresh 异步触发单个来源的刷新（接入数据库恢复屏障，超时按实际配置动态计算，CS02/C15）。
func (s *Service) EnqueueRefresh(src store.UserExtSource) {
	jobCtx, jobDone, ok := s.acquireBgJob(context.Background(), "extsub_async_refresh")
	if !ok {
		return
	}
	doneSyncing := s.markSyncing(src.ID)
	s.wg.Add(1)
	go safego.Run(s.log, "extsub.async_refresh", func() {
		defer s.wg.Done()
		defer doneSyncing()
		defer jobDone()
		_, lim := s.LoadSettings(jobCtx)
		timeout := time.Duration(lim.FetchTimeoutSec)*time.Second + 15*time.Second
		ctx, cancel := context.WithTimeout(jobCtx, timeout)
		defer cancel()
		if err := s.refreshSourceLocked(ctx, src.UserID, src.ID, true); err != nil && errors.Is(err, context.DeadlineExceeded) {
			// D08：排队超时未能进入拉取时落盘明确错误，避免来源永久停留在 never
			dbInstID := s.store.CurrentDBInstanceID()
			_, _ = s.store.SaveExtSourceFetchErrorIfMatch(context.Background(), dbInstID, src.UserID, src.ID, src.ConfigGen, store.Now(), "后台刷新排队超时，请稍后重试")
		}
	})
}

// RefreshSource 执行单次外部来源刷新（供手动刷新与测试调用）。
func (s *Service) RefreshSource(ctx context.Context, src store.UserExtSource) error {
	jobCtx, jobDone, ok := s.acquireBgJob(ctx, "extsub_manual_refresh")
	if !ok {
		return errors.New("数据库恢复中，暂不可刷新外部订阅")
	}
	defer jobDone()
	doneSyncing := s.markSyncing(src.ID)
	defer doneSyncing()
	return s.refreshSourceLocked(jobCtx, src.UserID, src.ID, false)
}

func (s *Service) refreshSourceLocked(ctx context.Context, userID, sourceID int64, requireEnabled bool) error {
	// C15：先获取可取消的单用户串行锁，再获取全局 4-worker 槽位
	releaseUser, err := s.acquireUserLock(ctx, userID)
	if err != nil {
		return err
	}
	defer releaseUser()

	releaseWorker, err := s.acquireWorkerSlot(ctx)
	if err != nil {
		return err
	}
	defer releaseWorker()

	dbInstID := s.store.CurrentDBInstanceID()

	// CS02/C08/CT05：开始执行前重新读取最新来源与用户权限状态
	src, err := s.store.GetUserExtSource(ctx, userID, sourceID)
	if err != nil {
		return err
	}
	if requireEnabled && !src.Enabled {
		return nil
	}
	user, err := s.store.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	globalEnabled, lim := s.LoadSettings(ctx)
	if !user.Enabled || !EffectiveAllowed(globalEnabled, user.ExtSourcesAllowed) {
		return ErrFeatureDisabled
	}

	expectedGen := src.ConfigGen
	opts := sourceOptions(src)
	now := store.Now()

	if src.Kind == store.ExtSourceKindManual {
		plain, derr := s.DecryptString(src.ContentEnc)
		if derr != nil {
			_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, now, "解密节点内容失败")
			return derr
		}
		return s.parseAndSaveCacheIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, now, []byte(plain), "", opts)
	}

	rawURL, err := s.DecryptString(src.URLEnc)
	if err != nil {
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, now, "解密订阅链接失败")
		return err
	}

	var cache store.UserExtCache
	hasCache := false
	if c, cerr := s.store.GetUserExtCache(ctx, sourceID); cerr == nil {
		cache = c
		hasCache = true
	}

	res, err := s.fetcher.Fetch(ctx, rawURL, FetchOptions{
		MaxBytes:      int64(lim.MaxBytes),
		Timeout:       time.Duration(lim.FetchTimeoutSec) * time.Second,
		UAMode:        src.UAMode,
		ETag:          cache.ETag,
		SelfHosts:     s.selfHosts(ctx),
		TestAllowCIDR: s.getTestAllowCIDR(),
	})
	if err != nil {
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, now, logx.SanitizeError("", err.Error(), 256))
		return err
	}

	// C06：HTTP 304 时，使用当前配置对原始缓存重新执行处理流水线；若缺少原始缓存则去掉 ETag 重新拉取一次
	if res.NotModified {
		if hasCache && cache.RawJSONEnc != "" {
			return s.reprocessRawEncIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, now, cache.RawJSONEnc, opts, true)
		}
		res, err = s.fetcher.Fetch(ctx, rawURL, FetchOptions{
			MaxBytes:      int64(lim.MaxBytes),
			Timeout:       time.Duration(lim.FetchTimeoutSec) * time.Second,
			UAMode:        src.UAMode,
			ETag:          "",
			SelfHosts:     s.selfHosts(ctx),
			TestAllowCIDR: s.getTestAllowCIDR(),
		})
		if err != nil {
			s.recordSourceFailure(sourceID)
			_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, now, logx.SanitizeError("", err.Error(), 256))
			return err
		}
	}

	return s.parseAndSaveCacheIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, now, res.Body, res.ETag, opts)
}

func (s *Service) reprocessRawEncIfMatch(
	ctx context.Context,
	dbInstID string,
	userID, sourceID, expectedGen, fetchedAt int64,
	rawJSONEnc string,
	opts Options,
	updateFetchTime bool,
) error {
	plain, err := s.DecryptString(rawJSONEnc)
	if err != nil {
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, "解密原始节点缓存失败")
		return err
	}
	var rawBundle ParsedBundle
	if err := json.Unmarshal([]byte(plain), &rawBundle); err != nil {
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, "解析原始节点缓存失败")
		return err
	}
	normalizeCachedSnellNodes(rawBundle.Nodes)
	processed, err := ApplyPipeline(rawBundle.Nodes, opts)
	if err != nil {
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, err.Error())
		return err
	}
	bundle := ParsedBundle{Nodes: processed, Skipped: rawBundle.Skipped}
	if bundle.Nodes == nil {
		bundle.Nodes = []subscription.Node{}
	}
	if bundle.Skipped == nil {
		bundle.Skipped = []SkippedNode{}
	}
	bJSON, err := json.Marshal(bundle)
	if err != nil || len(bJSON) > MaxCacheJSONBytes {
		errMsg := "处理后节点缓存体积超过上限"
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, errMsg)
		return errors.New(errMsg)
	}
	enc, err := s.EncryptString(string(bJSON))
	if err != nil {
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, "加密节点缓存失败")
		return err
	}
	applied, err := s.store.SaveExtSourceReprocessedIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, enc, len(bundle.Nodes), len(bundle.Skipped), updateFetchTime)
	if err != nil {
		return err
	}
	if !applied {
		return ErrStaleConfigGen
	}
	s.ResetSourceFailStreak(sourceID)
	return nil
}

func (s *Service) parseAndSaveCacheIfMatch(
	ctx context.Context,
	dbInstID string,
	userID, sourceID, expectedGen, fetchedAt int64,
	body []byte,
	etag string,
	opts Options,
) error {
	parsed, err := parseContentContext(ctx, body)
	if err != nil {
		return err
	}
	// C07/D04：格式无法识别或全部节点解析失败时保留旧缓存，写入脱敏后的 last_error，绝不覆盖有效缓存
	if parsed.Status == ParseUnrecognized || parsed.Status == ParseMalformed {
		errMsg := parsed.Error
		if errMsg == "" {
			errMsg = "订阅内容格式无法识别或解析失败"
		}
		errMsg = logx.SanitizeError("", errMsg, 256)
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, errMsg)
		return errors.New(errMsg)
	}

	rawBundle := parsed.Bundle
	if rawBundle.Nodes == nil {
		rawBundle.Nodes = []subscription.Node{}
	}
	if rawBundle.Skipped == nil {
		rawBundle.Skipped = []SkippedNode{}
	}

	rawJSON, err := json.Marshal(rawBundle)
	if err != nil || len(rawJSON) > MaxCacheJSONBytes {
		errMsg := "解析后的原始节点缓存体积超过上限"
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, errMsg)
		return errors.New(errMsg)
	}
	rawEnc, err := s.EncryptString(string(rawJSON))
	if err != nil {
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, "加密原始节点缓存失败")
		return err
	}

	processed, err := ApplyPipeline(rawBundle.Nodes, opts)
	if err != nil {
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, err.Error())
		return err
	}
	procBundle := ParsedBundle{
		Nodes:   processed,
		Skipped: rawBundle.Skipped,
	}
	if procBundle.Nodes == nil {
		procBundle.Nodes = []subscription.Node{}
	}
	procJSON, err := json.Marshal(procBundle)
	if err != nil || len(procJSON) > MaxCacheJSONBytes {
		errMsg := "处理后的节点缓存体积超过上限"
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, errMsg)
		return errors.New(errMsg)
	}
	procEnc, err := s.EncryptString(string(procJSON))
	if err != nil {
		s.recordSourceFailure(sourceID)
		_, _ = s.store.SaveExtSourceFetchErrorIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, "加密节点缓存失败")
		return err
	}

	applied, err := s.store.SaveExtSourceFetchSuccessIfMatch(ctx, dbInstID, userID, sourceID, expectedGen, fetchedAt, rawEnc, procEnc, etag, len(procBundle.Nodes), len(procBundle.Skipped))
	if err != nil {
		return err
	}
	if !applied {
		return ErrStaleConfigGen
	}
	s.ResetSourceFailStreak(sourceID)
	return nil
}

// ParseManualSourceSync 同步解析并写入手动来源缓存（与 URL 刷新共用同一按用户串行锁、全局执行槽与 config_gen 条件提交，CS02/CS03/C08）。
func (s *Service) ParseManualSourceSync(ctx context.Context, src store.UserExtSource, plainContent string, opts Options) error {
	releaseUser, err := s.acquireUserLock(ctx, src.UserID)
	if err != nil {
		return err
	}
	defer releaseUser()

	releaseWorker, err := s.acquireWorkerSlot(ctx)
	if err != nil {
		return err
	}
	defer releaseWorker()

	dbInstID := s.store.CurrentDBInstanceID()
	return s.parseAndSaveCacheIfMatch(ctx, dbInstID, src.UserID, src.ID, src.ConfigGen, store.Now(), []byte(plainContent), "", opts)
}

// ReprocessSourceFromRawCache 在仅修改处理选项（或停用重启用时配置代次落后）且已有原始缓存时，
// 直接基于 raw_json_enc 重新执行流水线并条件提交，无需重新发起网络拉取（C06/C09）。
// 返回 reprocessed=true 表示已同步完成重处理；false 表示无可用原始缓存，调用方应触发异步拉取。
func (s *Service) ReprocessSourceFromRawCache(ctx context.Context, src store.UserExtSource) (bool, error) {
	releaseUser, err := s.acquireUserLock(ctx, src.UserID)
	if err != nil {
		return false, err
	}
	defer releaseUser()

	releaseWorker, err := s.acquireWorkerSlot(ctx)
	if err != nil {
		return false, err
	}
	defer releaseWorker()

	dbInstID := s.store.CurrentDBInstanceID()
	cur, err := s.store.GetUserExtSource(ctx, src.UserID, src.ID)
	if err != nil {
		return false, err
	}
	cache, err := s.store.GetUserExtCache(ctx, src.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if cache.RawJSONEnc == "" {
		return false, nil
	}
	opts := sourceOptions(cur)
	// D06：纯本地选项重处理不覆盖上游 last_fetch_at
	if err := s.reprocessRawEncIfMatch(ctx, dbInstID, cur.UserID, cur.ID, cur.ConfigGen, store.Now(), cache.RawJSONEnc, opts, false); err != nil {
		return false, err
	}
	return true, nil
}

// normalizeCachedSnellNodes 升级兼容：旧版缓存中未写 udp 的 Snell 节点落库为 UDP=false 且无 SnellUDPOff 标记，
// 从缓存读取或 304 重处理时统一恢复为 UDP=true；仅当新解析器或 udp_override 明确置 SnellUDPOff=true 时保持关闭。
func normalizeCachedSnellNodes(nodes []subscription.Node) {
	for i := range nodes {
		if nodes[i].Protocol == wire.ProtoSnell && !nodes[i].UDP && !nodes[i].SnellUDPOff {
			nodes[i].UDP = true
		}
	}
}

// LoadSourceBundle 读取并解密单个来源的处理后缓存节点包（D05/D07：不加载 raw_json_enc，跳过无效代次）。
func (s *Service) LoadSourceBundle(ctx context.Context, sourceID int64) (ParsedBundle, error) {
	cache, err := s.store.GetUserExtProcessedCache(ctx, sourceID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}, nil
		}
		return ParsedBundle{}, err
	}
	if cache.ConfigGen == 0 || cache.ParsedJSONEnc == "" {
		return ParsedBundle{Nodes: []subscription.Node{}, Skipped: []SkippedNode{}}, nil
	}
	plain, err := s.DecryptString(cache.ParsedJSONEnc)
	if err != nil {
		return ParsedBundle{}, fmt.Errorf("extsub: decrypt cache %d: %w", sourceID, err)
	}
	var b ParsedBundle
	if err := json.Unmarshal([]byte(plain), &b); err != nil {
		return ParsedBundle{}, fmt.Errorf("extsub: decode cache %d: %w", sourceID, err)
	}
	normalizeCachedSnellNodes(b.Nodes)
	if b.Nodes == nil {
		b.Nodes = []subscription.Node{}
	}
	if b.Skipped == nil {
		b.Skipped = []SkippedNode{}
	}
	return b, nil
}

// PreviewDraft 不落库直接预览拉取（URL）或解析（manual）并执行流水线后的节点列表（纳入全局 4-worker 并发预算，CS03/C07）。
func (s *Service) PreviewDraft(ctx context.Context, kind, rawURL, content, uaMode string, opts Options) ([]PreviewNodeDTO, error) {
	if err := ValidateOptions(opts); err != nil {
		return nil, err
	}
	releaseWorker, err := s.acquireWorkerSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer releaseWorker()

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
			MaxBytes:      int64(lim.MaxBytes),
			Timeout:       time.Duration(lim.FetchTimeoutSec) * time.Second,
			UAMode:        uaMode,
			SelfHosts:     s.selfHosts(ctx),
			TestAllowCIDR: s.getTestAllowCIDR(),
		})
		if err != nil {
			return nil, err
		}
		body = res.Body
	default:
		return nil, fmt.Errorf("%w: kind 须为 url 或 manual", ErrInvalidInput)
	}

	parsed, err := parseContentContext(ctx, body)
	if err != nil {
		return nil, err
	}
	if parsed.Status == ParseUnrecognized || parsed.Status == ParseMalformed {
		return nil, fmt.Errorf("%w: %s", ErrInvalidInput, parsed.Error)
	}
	processed, err := ApplyPipeline(parsed.Bundle.Nodes, opts)
	if err != nil {
		return nil, err
	}
	if len(processed) > lim.MaxNodes {
		processed = processed[:lim.MaxNodes]
	}
	return BuildPreviewDTOs(ParsedBundle{Nodes: processed, Skipped: parsed.Bundle.Skipped}), nil
}

// LoadMergedExternalNodesForUser 仅从本地缓存读取用户已启用的外部来源节点，绝不触发任何网络拉取。
// D05/D07：仅查询处理后缓存（不加载 raw_json_enc），按排序逐来源加载并在达到 maxNodes 后立即停止，跳过已失效代次。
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
	allExt := make([]subscription.Node, 0)
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		cache, cerr := s.store.GetUserExtProcessedCache(ctx, src.ID)
		if cerr != nil {
			if !errors.Is(cerr, store.ErrNotFound) {
				s.log.Warn("extsub: load processed cache for subscription failed", "user_id", user.ID, "source_id", src.ID, "err", cerr)
			}
			continue
		}
		if cache.ConfigGen == 0 || cache.ParsedJSONEnc == "" {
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
		normalizeCachedSnellNodes(b.Nodes)
		dupCount := make(map[string]int, len(b.Nodes))
		for i := range b.Nodes {
			b.Nodes[i].Source = subscription.SourceExternal
			b.Nodes[i].ExtSourceID = src.ID
			b.Nodes[i].ExtSourceName = src.Name
			baseKey := fmt.Sprintf("ext:%d:%s", src.ID, NodeFingerprint(b.Nodes[i]))
			cnt := dupCount[baseKey]
			dupCount[baseKey] = cnt + 1
			if cnt == 0 {
				b.Nodes[i].OrderKey = baseKey
			} else {
				b.Nodes[i].OrderKey = fmt.Sprintf("%s:%d", baseKey, cnt+1)
			}
			// 兼容旧版 Snell 默认 UDP=false 时写入的用户排序指纹，确保升级后不丢失排序
			if b.Nodes[i].Protocol == wire.ProtoSnell && b.Nodes[i].UDP {
				legacyNode := b.Nodes[i]
				legacyNode.UDP = false
				legacyKey := fmt.Sprintf("ext:%d:%s", src.ID, NodeFingerprint(legacyNode))
				if cnt == 0 {
					b.Nodes[i].LegacyOrderKeys = append(b.Nodes[i].LegacyOrderKeys, legacyKey)
				} else {
					b.Nodes[i].LegacyOrderKeys = append(b.Nodes[i].LegacyOrderKeys, fmt.Sprintf("%s:%d", legacyKey, cnt+1))
				}
			}
		}
		allExt = append(allExt, b.Nodes...)
		if lim.MaxNodes > 0 && len(allExt) >= lim.MaxNodes {
			allExt = allExt[:lim.MaxNodes]
			break
		}
	}
	return allExt, user.ExtMergePosition, lim.MaxNodes
}
