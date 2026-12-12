package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/store"
)

const (
	settingSubSecurityKey = "sub.security"
	subFailTrackerMaxCap  = 16384
	subBansMaxCap         = 16384
	eventTypeSubIPBanned  = "sub.ip_banned"
)

// SubSecuritySettings 保存 SEC1 订阅安全全部阈值与开关（存于 settings 表，修改即时生效）。
type SubSecuritySettings struct {
	DisableLongLink       bool `json:"disable_long_link"`
	BruteForceEnabled     bool `json:"brute_force_enabled"`
	BruteForceMaxAttempts int  `json:"brute_force_max_attempts"`
	BruteForceWindowSec   int  `json:"brute_force_window_sec"`
	BruteForceBanMin      int  `json:"brute_force_ban_min"`
	RateLimitEnabled      bool `json:"rate_limit_enabled"`
	RateLimitMax          int  `json:"rate_limit_max"`
	RateLimitWindowSec    int  `json:"rate_limit_window_sec"`
	SkipPrivateIP         bool `json:"skip_private_ip"`
	OnlyProxyClients      bool `json:"only_proxy_clients"`
}

func DefaultSubSecuritySettings() SubSecuritySettings {
	return SubSecuritySettings{
		DisableLongLink:       false,
		BruteForceEnabled:     true,
		BruteForceMaxAttempts: 10,
		BruteForceWindowSec:   600,
		BruteForceBanMin:      60,
		RateLimitEnabled:      true,
		RateLimitMax:          60,
		RateLimitWindowSec:    600,
		SkipPrivateIP:         true,
		OnlyProxyClients:      false,
	}
}

func validateSubSecuritySettings(cfg SubSecuritySettings) error {
	if cfg.BruteForceMaxAttempts < 1 || cfg.BruteForceMaxAttempts > 1000 {
		return errors.New("brute_force_max_attempts must be between 1 and 1000")
	}
	if cfg.BruteForceWindowSec < 10 || cfg.BruteForceWindowSec > 86400 {
		return errors.New("brute_force_window_sec must be between 10 and 86400")
	}
	if cfg.BruteForceBanMin < 1 || cfg.BruteForceBanMin > 525600 {
		return errors.New("brute_force_ban_min must be between 1 and 525600")
	}
	if cfg.RateLimitMax < 1 || cfg.RateLimitMax > 10000 {
		return errors.New("rate_limit_max must be between 1 and 10000")
	}
	if cfg.RateLimitWindowSec < 10 || cfg.RateLimitWindowSec > 86400 {
		return errors.New("rate_limit_window_sec must be between 10 and 86400")
	}
	return nil
}

// subSecurityManager 统一管理订阅安全配置、IP 频率限制、内存暴力尝试计数与持久化封禁缓存。
type subSecurityManager struct {
	store *store.Store
	log   *slog.Logger
	now   func() time.Time

	mu       sync.RWMutex
	cfg      SubSecuritySettings
	ipLimit  *subRateLimiter
	bans     map[string]store.SubIPBan
	banGen   uint64 // 每次并发写操作递增，防止 ListActiveBans 用旧 DB 快照覆写内存（M1）
	failures map[string][]time.Time
}

func newSubSecurityManager(st *store.Store, log *slog.Logger, nowFn func() time.Time, maxCap int) *subSecurityManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	if maxCap <= 0 {
		maxCap = subRateLimitMaxEntries
	}
	cfg := DefaultSubSecuritySettings()
	m := &subSecurityManager{
		store:    st,
		log:      log,
		now:      nowFn,
		cfg:      cfg,
		ipLimit:  newSubRateLimiterWithCap(cfg.RateLimitMax, time.Duration(cfg.RateLimitWindowSec)*time.Second, maxCap, nowFn),
		bans:     make(map[string]store.SubIPBan),
		failures: make(map[string][]time.Time),
	}
	if st != nil {
		m.loadInitial(context.Background())
	}
	return m
}

func (m *subSecurityManager) currentTime() time.Time {
	m.mu.RLock()
	fn := m.now
	m.mu.RUnlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

var errSubSecInvalidInput = errors.New("invalid subscription security input")

// Reload 从数据库重新加载订阅安全设置与活跃封禁（用于回滚或数据库恢复后同步内存态）。
func (m *subSecurityManager) Reload(ctx context.Context) {
	if m.store == nil {
		return
	}
	m.mu.Lock()
	m.cfg = DefaultSubSecuritySettings()
	clear(m.bans)
	m.banGen++ // FA-B-M09：递增 banGen，防止恢复前并发 ListActiveBans 旧快照回填覆盖新库。
	clear(m.failures)
	if m.ipLimit != nil {
		m.ipLimit.UpdateLimits(m.cfg.RateLimitMax, time.Duration(m.cfg.RateLimitWindowSec)*time.Second)
	}
	m.mu.Unlock()
	m.loadInitial(ctx)
}

func (m *subSecurityManager) loadInitial(ctx context.Context) {
	if raw, err := m.store.GetSetting(ctx, settingSubSecurityKey); err == nil && strings.TrimSpace(raw) != "" {
		loaded := DefaultSubSecuritySettings()
		if err := json.Unmarshal([]byte(raw), &loaded); err == nil && validateSubSecuritySettings(loaded) == nil {
			m.mu.Lock()
			m.cfg = loaded
			m.ipLimit.UpdateLimits(loaded.RateLimitMax, time.Duration(loaded.RateLimitWindowSec)*time.Second)
			m.mu.Unlock()
		}
	}
	nowUnix := m.currentTime().Unix()
	if bans, err := m.store.ListActiveSubIPBans(ctx, nowUnix); err == nil {
		m.mu.Lock()
		for _, b := range bans {
			m.bans[b.IP] = b
		}
		m.mu.Unlock()
	} else if m.log != nil {
		m.log.Warn("load active sub ip bans failed", "err", err)
	}
}

func (m *subSecurityManager) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = fn
	if m.ipLimit != nil {
		m.ipLimit.SetClock(fn)
	}
}

func (m *subSecurityManager) SetCap(maxCap int) {
	if maxCap <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ipLimit = newSubRateLimiterWithCap(m.cfg.RateLimitMax, time.Duration(m.cfg.RateLimitWindowSec)*time.Second, maxCap, m.now)
}

func (m *subSecurityManager) Settings() SubSecuritySettings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *subSecurityManager) UpdateSettings(ctx context.Context, cfg SubSecuritySettings) error {
	if err := validateSubSecuritySettings(cfg); err != nil {
		return fmt.Errorf("%w: %v", errSubSecInvalidInput, err)
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if m.store != nil {
		if err := m.store.SetSetting(ctx, settingSubSecurityKey, string(b)); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.cfg = cfg
	if m.ipLimit != nil {
		m.ipLimit.UpdateLimits(cfg.RateLimitMax, time.Duration(cfg.RateLimitWindowSec)*time.Second)
	}
	m.mu.Unlock()
	return nil
}

func isPrivateOrLoopbackIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast()
}

func (m *subSecurityManager) AllowIPRate(ip string) bool {
	m.mu.RLock()
	cfg := m.cfg
	lim := m.ipLimit
	m.mu.RUnlock()

	if !cfg.RateLimitEnabled || lim == nil {
		return true
	}
	if cfg.SkipPrivateIP && isPrivateOrLoopbackIP(ip) {
		return true
	}
	key := ip
	if key == "" {
		key = "unknown"
	}
	return lim.Allow(key)
}

func (m *subSecurityManager) IsBanned(ip string) bool {
	if ip == "" {
		return false
	}
	nowUnix := m.currentTime().Unix()

	m.mu.RLock()
	cfg := m.cfg
	b, ok := m.bans[ip]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	if b.ExpiresAt > 0 && nowUnix >= b.ExpiresAt {
		m.mu.Lock()
		if cur, exists := m.bans[ip]; exists && cur.ExpiresAt > 0 && nowUnix >= cur.ExpiresAt {
			delete(m.bans, ip)
		}
		m.mu.Unlock()
		return false
	}
	// 「不封禁内网 IP」跳过自动封禁；管理员显式手动封禁的内网 IP 仍生效。
	if b.Source != "manual" && cfg.SkipPrivateIP && isPrivateOrLoopbackIP(ip) {
		return false
	}
	return true
}

// RecordInvalidAttempt 记录一次无效订阅令牌/短码访问；达到阈值时持久化封禁并写入 events。
func (m *subSecurityManager) RecordInvalidAttempt(ctx context.Context, ip, kind string) {
	m.RecordInvalidAttemptForInstance(ctx, "", ip, kind)
}

// RecordInvalidAttemptForInstance 记录一次无效订阅访问，并在持久化封禁与事件写事务中校验 db_instance_id（H08）。
func (m *subSecurityManager) RecordInvalidAttemptForInstance(ctx context.Context, expectedDBInstanceID, ip, kind string) {
	if ip == "" {
		return
	}
	nowTime := m.currentTime()
	nowUnix := nowTime.Unix()

	m.mu.Lock()
	cfg := m.cfg
	if !cfg.BruteForceEnabled || (cfg.SkipPrivateIP && isPrivateOrLoopbackIP(ip)) {
		m.mu.Unlock()
		return
	}
	if cur, exists := m.bans[ip]; exists && (cur.ExpiresAt == 0 || cur.ExpiresAt > nowUnix) {
		m.mu.Unlock()
		return
	}

	window := time.Duration(cfg.BruteForceWindowSec) * time.Second
	cutoff := nowTime.Add(-window)

	list, exists := m.failures[ip]
	if !exists && len(m.failures) >= subFailTrackerMaxCap {
		for k, v := range m.failures {
			idx := 0
			for idx < len(v) && !v[idx].After(cutoff) {
				idx++
			}
			if idx == len(v) {
				delete(m.failures, k)
			} else if idx > 0 {
				m.failures[k] = append([]time.Time(nil), v[idx:]...)
			}
		}
		if len(m.failures) >= subFailTrackerMaxCap {
			m.mu.Unlock()
			return
		}
	}

	i := 0
	for i < len(list) && !list[i].After(cutoff) {
		i++
	}
	if i > 0 {
		list = append([]time.Time(nil), list[i:]...)
	}
	list = append(list, nowTime)
	attempts := len(list)
	if attempts < cfg.BruteForceMaxAttempts {
		m.failures[ip] = list
		m.mu.Unlock()
		return
	}

	// 达到阈值：清除内存计数并写入内存 + 持久化封禁
	delete(m.failures, ip)
	expiresAt := nowUnix + int64(cfg.BruteForceBanMin)*60
	ban := store.SubIPBan{
		IP:        ip,
		Reason:    fmt.Sprintf("brute_force_%s", kind),
		Source:    "auto",
		Attempts:  attempts,
		BannedAt:  nowUnix,
		ExpiresAt: expiresAt,
	}
	if len(m.bans) >= subBansMaxCap {
		for k, v := range m.bans {
			if v.ExpiresAt > 0 && nowUnix >= v.ExpiresAt {
				delete(m.bans, k)
			}
		}
		if len(m.bans) >= subBansMaxCap {
			target := subBansMaxCap / 2
			for k, v := range m.bans {
				if len(m.bans) <= target {
					break
				}
				if v.Source != "manual" {
					delete(m.bans, k)
				}
			}
		}
	}
	m.bans[ip] = ban
	m.banGen++
	m.mu.Unlock()

	if m.store != nil {
		if saved, err := m.store.UpsertSubIPBanForInstance(ctx, expectedDBInstanceID, ban); err == nil {
			m.mu.Lock()
			if cur, ok := m.bans[ip]; ok && cur.BannedAt == ban.BannedAt {
				m.bans[ip] = saved
			}
			m.mu.Unlock()
		} else if errors.Is(err, store.ErrDBInstanceMismatch) {
			return
		} else if m.log != nil {
			m.log.Error("persist sub ip ban failed", "ip", ip, "err", err)
		}

		if err := m.store.CreateEventForInstance(ctx, expectedDBInstanceID, eventTypeSubIPBanned, 0, 0, 0, map[string]any{
			"ip":          ip,
			"kind":        kind,
			"attempts":    attempts,
			"ban_minutes": cfg.BruteForceBanMin,
			"expires_at":  expiresAt,
		}); err != nil && !errors.Is(err, store.ErrDBInstanceMismatch) && m.log != nil {
			m.log.Warn("insert sub ip banned event failed", "ip", ip, "err", err)
		}
	}
	if m.log != nil {
		m.log.Warn("subscription brute-force ip banned",
			"ip", ip, "kind", kind, "attempts", attempts, "ban_minutes", cfg.BruteForceBanMin)
	}
}

func (m *subSecurityManager) ManualBan(ctx context.Context, ip string, durationMin int, reason, adminName string) (store.SubIPBan, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return store.SubIPBan{}, fmt.Errorf("%w: invalid ip address", errSubSecInvalidInput)
	}
	normIP := addr.Unmap().String()
	nowUnix := m.currentTime().Unix()
	var expiresAt int64
	if durationMin > 0 {
		expiresAt = nowUnix + int64(durationMin)*60
	}
	ban := store.SubIPBan{
		IP:        normIP,
		Reason:    strings.TrimSpace(reason),
		Source:    "manual",
		BannedAt:  nowUnix,
		ExpiresAt: expiresAt,
		CreatedBy: adminName,
	}
	if ban.Reason == "" {
		ban.Reason = "manual_ban"
	}
	saved, err := m.store.UpsertSubIPBan(ctx, ban)
	if err != nil {
		return store.SubIPBan{}, err
	}
	m.mu.Lock()
	m.bans[normIP] = saved
	m.banGen++
	delete(m.failures, normIP)
	m.mu.Unlock()
	return saved, nil
}

func (m *subSecurityManager) UnbanByID(ctx context.Context, id int64) (string, error) {
	b, err := m.store.GetSubIPBanByID(ctx, id)
	if err != nil {
		return "", err
	}
	if err := m.store.DeleteSubIPBan(ctx, id); err != nil {
		return "", err
	}
	m.mu.Lock()
	delete(m.bans, b.IP)
	m.banGen++
	delete(m.failures, b.IP)
	m.mu.Unlock()
	return b.IP, nil
}

func (m *subSecurityManager) UnbanByIP(ctx context.Context, ip string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return fmt.Errorf("%w: invalid ip address", errSubSecInvalidInput)
	}
	normIP := addr.Unmap().String()
	if err := m.store.DeleteSubIPBanByIP(ctx, normIP); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.bans, normIP)
	m.banGen++
	delete(m.failures, normIP)
	m.mu.Unlock()
	return nil
}

func (m *subSecurityManager) ListActiveBans(ctx context.Context) ([]store.SubIPBan, error) {
	m.mu.RLock()
	gen := m.banGen
	m.mu.RUnlock()

	nowUnix := m.currentTime().Unix()
	_, _ = m.store.PruneExpiredSubIPBans(ctx, nowUnix)
	bans, err := m.store.ListActiveSubIPBans(ctx, nowUnix)
	if err != nil {
		return nil, err
	}
	// 仅在查询期间没有并发封禁/解封写操作发生时才同步内存表，避免旧快照覆盖新写操作（M1）。
	m.mu.Lock()
	if m.banGen == gen {
		m.bans = make(map[string]store.SubIPBan, len(bans))
		for _, b := range bans {
			m.bans[b.IP] = b
		}
	}
	m.mu.Unlock()
	return bans, nil
}

// ---------- 管理端 HTTP 处理 ----------
