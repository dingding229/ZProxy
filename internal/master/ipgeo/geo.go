package ipgeo

import (
	"bytes"
	"compress/gzip"
	"container/list"
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed checksums.txt
var bundledChecksums string

const (
	DefaultBundledDir    = "/usr/share/zproxy/ipgeo"
	DefaultCacheSize     = 10000
	maxDatasetBytes      = 64 << 20 // 64 MiB 安全上限
	bundledIP2RegionVer  = "2026-11-24"
	bundledIP2RegionDate = "2026-11-24"
	bundledDBIPVer       = "2026-11"
	bundledDBIPDate      = "2026-11-01"
)

var (
	ErrUnavailable = errors.New("ipgeo: database unavailable")
	ErrNoPrevious  = errors.New("ipgeo: no previous version available for rollback")
)

// LookupResult 是单条 IP 的归属地与 ASN 查询结果。
type LookupResult struct {
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Region      string `json:"region,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	ASN         uint32 `json:"asn,omitempty"`
	ASOrg       string `json:"as_org,omitempty"`
	Private     bool   `json:"private"`
}

// SourceInfo 描述单个数据源的版本、日期、许可证与署名链接（CC BY 4.0 要求）。
type SourceInfo struct {
	Key       string `json:"key"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Date      string `json:"date"`
	License   string `json:"license"`
	URL       string `json:"url"`
	Origin    string `json:"origin"` // bundled | downloaded | unavailable
	SizeBytes int64  `json:"size_bytes"`
}

// InfoResponse 是 GET /api/ipgeo/info 的核心数据结构。
type InfoResponse struct {
	Available     bool         `json:"available"`
	Version       string       `json:"version"`
	Sources       []SourceInfo `json:"sources"`
	CacheSize     int          `json:"cache_size"`
	CacheCapacity int          `json:"cache_capacity"`
}

type dataset struct {
	v4            *xdbSearcher
	v6            *xdbSearcher
	country       *countryTable
	asn           *asnTable
	version       string
	sources       []SourceInfo
	cache         *lruCache
	refs          atomic.Int64
	countriesOnce sync.Once
	countries     []CountryItem
}

func (d *dataset) initRef() {
	if d != nil {
		d.refs.Store(1)
	}
}

func (d *dataset) acquire() bool {
	if d == nil {
		return false
	}
	for {
		cur := d.refs.Load()
		if cur <= 0 {
			return false
		}
		if d.refs.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (d *dataset) closeFiles() {
	if d == nil {
		return
	}
	if d.v4 != nil {
		d.v4.Close()
		d.v4 = nil
	}
	if d.v6 != nil {
		d.v6.Close()
		d.v6 = nil
	}
}

func (d *dataset) release() {
	if d == nil {
		return
	}
	if d.refs.Add(-1) == 0 {
		d.closeFiles()
	}
}

func (d *dataset) available() bool {
	return d != nil && (d.v4 != nil || d.v6 != nil || d.country.HasData() || (d.asn != nil && (len(d.asn.v4) > 0 || len(d.asn.v6) > 0)))
}

type lruItem struct {
	ip  netip.Addr
	res LookupResult
}

type lruCache struct {
	mu       sync.Mutex
	capacity int
	ll       *list.List
	items    map[netip.Addr]*list.Element
}

func newLRUCache(capacity int) *lruCache {
	if capacity <= 0 {
		capacity = DefaultCacheSize
	}
	return &lruCache{
		capacity: capacity,
		ll:       list.New(),
		items:    make(map[netip.Addr]*list.Element, min(capacity, 1024)),
	}
}

func (c *lruCache) Get(ip netip.Addr) (LookupResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[ip]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*lruItem).res, true
	}
	return LookupResult{}, false
}

func (c *lruCache) Put(ip netip.Addr, res LookupResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[ip]; ok {
		el.Value.(*lruItem).res = res
		c.ll.MoveToFront(el)
		return
	}
	el := c.ll.PushFront(&lruItem{ip: ip, res: res})
	c.items[ip] = el
	if c.ll.Len() > c.capacity {
		back := c.ll.Back()
		if back != nil {
			delete(c.items, back.Value.(*lruItem).ip)
			c.ll.Remove(back)
		}
	}
}

func (c *lruCache) Clear() {
	c.mu.Lock()
	c.ll.Init()
	clear(c.items)
	c.mu.Unlock()
}

func (c *lruCache) Len() int {
	c.mu.Lock()
	n := c.ll.Len()
	c.mu.Unlock()
	return n
}

var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
}

// IsPrivateIP 判断是否为私有地址、回环地址、CGNAT（100.64.0.0/10）或非公网保留地址。
func IsPrivateIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsPrivate() || !ip.IsGlobalUnicast() {
		return true
	}
	for _, p := range reservedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ParseRegionString 将 ip2region 原始字符串拆分为 country / region / city / isp。
// 兼容以下两种常见格式：
//   - 新版 5 段（带两位国家码）：country|province|city|isp|CC
//   - 经典 5 段：country|0|province|city|isp
//   - 4 段：country|province|city|isp
func ParseRegionString(raw string) (country, region, city, isp string) {
	fields := strings.Split(raw, "|")
	clean := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" || s == "0" {
			return ""
		}
		return s
	}
	switch {
	case len(fields) >= 5 && isCountryCode(fields[4]):
		country = clean(fields[0])
		region = clean(fields[1])
		city = clean(fields[2])
		isp = clean(fields[3])
	case len(fields) >= 5:
		country = clean(fields[0])
		region = clean(fields[2])
		city = clean(fields[3])
		isp = clean(fields[4])
	case len(fields) == 4:
		country = clean(fields[0])
		region = clean(fields[1])
		city = clean(fields[2])
		isp = clean(fields[3])
	case len(fields) >= 1:
		country = clean(fields[0])
	}
	// 去重（例如 country == region 或 region == city）
	if strings.EqualFold(region, country) {
		region = ""
	}
	if strings.EqualFold(city, region) || strings.EqualFold(city, country) {
		city = ""
	}
	return country, region, city, isp
}

func isCountryCode(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

// Service 管理 IP 归属地与 ASN 内存数据集、LRU 缓存以及原子在线更新/回滚。
type Service struct {
	bundledDir    string
	dataDir       string
	log           *slog.Logger
	cacheCapacity int
	httpClient    *http.Client
	now           func() time.Time

	// 允许测试注入自定义上游拉取函数或静态查询表
	fetchUpstream func(ctx context.Context) (*downloadedBundle, error)
	staticRecords map[string]LookupResult
	onUpdated     []func()

	updateMu      sync.Mutex // 仅串行化远端 Update / Rollback，不阻塞本地懒加载与 Close
	loadMu        sync.Mutex // 仅串行化本地磁盘懒加载
	loaded        atomic.Bool
	closed        atomic.Bool
	nextRetryNano atomic.Int64
	mu            sync.RWMutex
	data          *dataset
}

// NewStaticService 创建一个基于内存静态映射的 ipgeo.Service，供单元测试覆盖国家码与国旗逻辑。
func NewStaticService(records map[string]LookupResult) *Service {
	cp := make(map[string]LookupResult, len(records))
	for k, v := range records {
		cp[k] = v
	}
	return &Service{
		log:           slog.Default(),
		staticRecords: cp,
	}
}

// SetOnUpdated 注册数据库在线更新成功后的回调（兼容单回调调用，覆盖已有列表）。
func (s *Service) SetOnUpdated(fn func()) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if fn == nil {
		s.onUpdated = nil
	} else {
		s.onUpdated = []func(){fn}
	}
	s.mu.Unlock()
}

// AddOnUpdated 追加数据库在线更新/回滚成功后的回调。
func (s *Service) AddOnUpdated(fn func()) {
	if s == nil || fn == nil {
		return
	}
	s.mu.Lock()
	s.onUpdated = append(s.onUpdated, fn)
	s.mu.Unlock()
}

func (s *Service) notifyUpdated() {
	if s == nil {
		return
	}
	s.mu.RLock()
	cbs := make([]func(), len(s.onUpdated))
	copy(cbs, s.onUpdated)
	s.mu.RUnlock()
	for _, cb := range cbs {
		if cb != nil {
			cb()
		}
	}
}

type Option func(*Service)

func WithNow(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

func WithUpstreamFetcher(fn func(ctx context.Context) (*downloadedBundle, error)) Option {
	return func(s *Service) {
		if fn != nil {
			s.fetchUpstream = fn
		}
	}
}

// Open 创建并初始化 ipgeo 服务：优先加载 dataDir/ipgeo 中已激活的更新版本，否则加载 bundledDir。
// 若数据目录不存在或为空，不会报错崩溃，而是以不可用状态启动（查询返回 ErrUnavailable -> 503）。
func Open(bundledDir, dataDir string, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	if bundledDir == "" {
		bundledDir = DefaultBundledDir
	}
	s := &Service{
		bundledDir:    bundledDir,
		dataDir:       dataDir,
		log:           log,
		cacheCapacity: DefaultCacheSize,
		httpClient:    &http.Client{Timeout: 60 * time.Second},
		now:           time.Now,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

const lazyRetryBackoff = 60 * time.Second

func (s *Service) nowTime() time.Time {
	if s != nil && s.now != nil {
		return s.now()
	}
	return time.Now()
}

// IsLoaded 返回 IP 归属地数据集是否已就绪，不触发同步磁盘加载。
func (s *Service) IsLoaded() bool {
	if s == nil || s.closed.Load() {
		return false
	}
	if s.staticRecords != nil {
		return true
	}
	return s.loaded.Load()
}

// Warmup 预加载本地 IP 归属地数据集，供主控启动后在后台协程调用，避免首个请求同步解压卡顿。
func (s *Service) Warmup() {
	s.ensureLoaded()
}

// ensureLoaded 线程安全地按需懒加载数据集：
// - 首次并发调用仅串行化本地磁盘读取（loadMu），不与远端 Update 共用锁，更新下载期间查询与 Close 不会被阻塞
// - 加载成功置 loaded=true，后续热路径仅一次原子读
// - 加载失败后 60 秒内不再重试，避免反复读盘刷日志；60 秒后允许重试
func (s *Service) ensureLoaded() {
	if s == nil || s.staticRecords != nil || s.loaded.Load() || s.closed.Load() {
		return
	}
	nowNano := s.nowTime().UnixNano()
	if next := s.nextRetryNano.Load(); next > 0 && nowNano < next {
		return
	}
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	if s.loaded.Load() || s.closed.Load() {
		return
	}
	nowNano = s.nowTime().UnixNano()
	if next := s.nextRetryNano.Load(); next > 0 && nowNano < next {
		return
	}
	s.mu.RLock()
	already := s.data.available()
	s.mu.RUnlock()
	if already {
		s.loaded.Store(true)
		s.nextRetryNano.Store(0)
		return
	}
	if s.loadInitial() {
		s.loaded.Store(true)
		s.nextRetryNano.Store(0)
	} else {
		s.nextRetryNano.Store(s.nowTime().Add(lazyRetryBackoff).UnixNano())
	}
}

func (s *Service) loadInitial() bool {
	// 1. 优先尝试从 dataDir/ipgeo/active.json 加载已下载的版本（current 失败则自动回退 previous）
	if s.dataDir != "" {
		if ds, err := s.loadActiveFromDataDir(); err == nil && ds.available() {
			if s.swapDatasetIfUnloaded(ds) && s.log != nil {
				s.log.Info("loaded ipgeo dataset from data_dir", "version", ds.version)
			}
			return true
		}
	}

	// 2. 回退到镜像内置目录（bundledDir）
	if s.bundledDir == "" {
		return false
	}
	ds, err := loadDatasetFromDir(s.bundledDir, "bundled", bundledIP2RegionVer, bundledIP2RegionDate, bundledDBIPVer, bundledDBIPDate, bundledDBIPVer, bundledDBIPDate, parseChecksums(bundledChecksums), false, s.dataDir)
	if err != nil {
		if s.log != nil {
			s.log.Warn("ipgeo dataset unavailable", "dir", s.bundledDir, "err", err)
		}
		return false
	}
	if ds.available() {
		if s.swapDatasetIfUnloaded(ds) && s.log != nil {
			s.log.Info("loaded bundled ipgeo dataset", "dir", s.bundledDir)
		}
		return true
	}
	return false
}

// swapDatasetIfUnloaded 仅在尚未关闭且尚未被并发 Update 安装数据集时写入，防止慢磁盘懒加载覆盖新更新的版本。
func (s *Service) swapDatasetIfUnloaded(next *dataset) bool {
	if next == nil {
		return false
	}
	if next.cache == nil {
		next.cache = newLRUCache(s.cacheCapacity)
	}
	next.initRef()
	s.mu.Lock()
	if s.closed.Load() || s.data.available() {
		s.mu.Unlock()
		next.release()
		return false
	}
	old := s.data
	s.data = next
	s.mu.Unlock()
	if next.available() {
		s.loaded.Store(true)
		s.nextRetryNano.Store(0)
	}
	if old != nil {
		old.release()
	}
	return true
}

func (s *Service) swapDataset(next *dataset) {
	if next != nil {
		next.cache = newLRUCache(s.cacheCapacity)
		next.initRef()
	}
	s.mu.Lock()
	if next != nil && s.closed.Load() {
		s.mu.Unlock()
		next.release()
		return
	}
	old := s.data
	s.data = next
	s.mu.Unlock()
	if next != nil && next.available() {
		s.loaded.Store(true)
		s.nextRetryNano.Store(0)
	}
	if old != nil {
		old.release()
	}
}

// Close 释放当前数据集持有的底层临时文件句柄；不等待远端 Update 下载，确保优雅退出不被网络阻塞。
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.closed.Store(true)
	s.swapDataset(nil)
}

// Available 返回归属地数据库是否已加载可用。
func (s *Service) Available() bool {
	if s == nil {
		return false
	}
	if s.staticRecords != nil {
		return true
	}
	s.ensureLoaded()
	s.mu.RLock()
	ok := s.data.available()
	s.mu.RUnlock()
	return ok
}

// Info 返回当前数据源、版本、日期、许可证与缓存状态。
func (s *Service) Info() InfoResponse {
	if s == nil {
		return InfoResponse{Sources: defaultUnavailableSources(), CacheCapacity: DefaultCacheSize}
	}
	if s.staticRecords != nil {
		return InfoResponse{
			Available:     true,
			Version:       "static",
			CacheCapacity: len(s.staticRecords),
		}
	}
	s.ensureLoaded()
	return s.infoNoLoad()
}

// infoNoLoad 在调用方已持有 updateMu 时读取当前已加载数据集的信息，避免重入锁。
func (s *Service) infoNoLoad() InfoResponse {
	if s == nil {
		return InfoResponse{Sources: defaultUnavailableSources(), CacheCapacity: DefaultCacheSize}
	}
	s.mu.RLock()
	d := s.data
	if d != nil {
		d.acquire()
	}
	s.mu.RUnlock()
	if d != nil {
		defer d.release()
	}

	if d == nil || !d.available() {
		return InfoResponse{
			Available:     false,
			Version:       "",
			Sources:       defaultUnavailableSources(),
			CacheSize:     0,
			CacheCapacity: s.cacheCapacity,
		}
	}
	cacheLen := 0
	if d.cache != nil {
		cacheLen = d.cache.Len()
	}
	sources := append([]SourceInfo(nil), d.sources...)
	return InfoResponse{
		Available:     true,
		Version:       d.version,
		Sources:       sources,
		CacheSize:     cacheLen,
		CacheCapacity: s.cacheCapacity,
	}
}

// LookupBatch 批量查询 IP 归属地与 ASN。非法 IP 忽略，私网/回环/CGNAT 直接标记 private=true。
func (s *Service) LookupBatch(rawIPs []string) (map[string]LookupResult, error) {
	if s == nil {
		return nil, ErrUnavailable
	}
	if s.staticRecords != nil {
		results := make(map[string]LookupResult, len(rawIPs))
		for _, raw := range rawIPs {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			ip, err := netip.ParseAddr(trimmed)
			if err != nil || ip.Zone() != "" {
				continue
			}
			ip = ip.Unmap().WithZone("")
			if IsPrivateIP(ip) {
				results[trimmed] = LookupResult{Private: true}
				continue
			}
			if res, ok := s.staticRecords[ip.String()]; ok {
				results[trimmed] = res
			} else {
				results[trimmed] = LookupResult{}
			}
		}
		return results, nil
	}
	s.ensureLoaded()
	s.mu.RLock()
	d := s.data
	if !d.acquire() {
		s.mu.RUnlock()
		return nil, ErrUnavailable
	}
	s.mu.RUnlock()
	defer d.release()
	if !d.available() {
		return nil, ErrUnavailable
	}

	results := make(map[string]LookupResult, len(rawIPs))
	for _, raw := range rawIPs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, exists := results[trimmed]; exists {
			continue
		}
		ip, err := netip.ParseAddr(trimmed)
		if err != nil || ip.Zone() != "" {
			continue
		}
		ip = ip.Unmap().WithZone("")
		if IsPrivateIP(ip) {
			results[trimmed] = LookupResult{Private: true}
			continue
		}
		if d.cache != nil {
			if cached, ok := d.cache.Get(ip); ok {
				results[trimmed] = cached
				continue
			}
		}
		res := lookupInDataset(d, ip)
		if d.cache != nil {
			d.cache.Put(ip, res)
		}
		results[trimmed] = res
	}
	return results, nil
}

// DataSignature 返回当前已加载数据集的稳定指纹，供 IP 名单等模块检测数据变化并重编译。
func (s *Service) DataSignature() string {
	if s == nil {
		return ""
	}
	info := s.Info()
	if !info.Available {
		return ""
	}
	var b strings.Builder
	b.WriteString(info.Version)
	for _, src := range info.Sources {
		b.WriteByte('|')
		b.WriteString(src.Key)
		b.WriteByte(':')
		b.WriteString(src.Origin)
		b.WriteByte(':')
		b.WriteString(src.Version)
		b.WriteByte(':')
		b.WriteString(src.Date)
		b.WriteByte(':')
		fmt.Fprintf(&b, "%d", src.SizeBytes)
	}
	return b.String()
}

func cleanSubdivisionForCountry(code, region string) string {
	r := strings.TrimSpace(region)
	if r == "" {
		return ""
	}
	switch code {
	case "HK", "MO", "TW":
		if ResolveCountryCode(r, "") == code {
			return ""
		}
	}
	return r
}

func lookupInDataset(d *dataset, ip netip.Addr) LookupResult {
	var res LookupResult
	var rCountry, rRegion, rCity, rISP, rCode string
	var rOK bool
	if ip.Is4() && d.v4 != nil {
		if raw, ok := d.v4.Search(ip); ok {
			rCountry, rRegion, rCity, rISP, rCode = ParseRegionStringWithCode(raw)
			rOK = true
		}
	} else if ip.Is6() && d.v6 != nil {
		if raw, ok := d.v6.Search(ip); ok {
			rCountry, rRegion, rCity, rISP, rCode = ParseRegionStringWithCode(raw)
			rOK = true
		}
	}

	if dbipCode, ok := d.country.Search(ip); ok && dbipCode != "" {
		res.CountryCode = dbipCode
		if name := CountryNameByCode(dbipCode); name != "" {
			res.Country = name
		} else {
			res.Country = dbipCode
		}
		// 仅当 ip2region 国家码（经港澳台细分后）与 DB-IP 一致时保留省/市/运营商；不一致则丢弃，避免出现「德国 · 圣何塞」。
		if rOK && rCode == dbipCode {
			res.Region = cleanSubdivisionForCountry(dbipCode, rRegion)
			res.City = rCity
			res.ISP = rISP
		}
	} else if rOK {
		// DB-IP 未命中时回退到 ip2region 国家。
		res.CountryCode = rCode
		if name := CountryNameByCode(rCode); name != "" {
			res.Country = name
		} else {
			res.Country = rCountry
		}
		res.Region = cleanSubdivisionForCountry(rCode, rRegion)
		res.City = rCity
		res.ISP = rISP
	}

	if d.asn != nil {
		if asn, org, ok := d.asn.Search(ip); ok {
			res.ASN = asn
			res.ASOrg = org
		}
	}
	return res
}

// ListCountries 返回当前 IP 库中可用的国家/地区列表（含港澳台独立项）。
func (s *Service) ListCountries() []CountryItem {
	if s == nil {
		return defaultCountryItems()
	}
	s.ensureLoaded()
	s.mu.RLock()
	d := s.data
	if !d.acquire() {
		s.mu.RUnlock()
		return defaultCountryItems()
	}
	s.mu.RUnlock()
	defer d.release()

	d.countriesOnce.Do(func() {
		found := make(map[string]string, len(countryCodeToName)+64)
		for code, name := range countryCodeToName {
			found[code] = name
		}
		for _, code := range d.country.Codes() {
			if _, exists := found[code]; !exists {
				found[code] = code
			}
		}
		collect := func(region string) {
			country, _, _, _, code := ParseRegionStringWithCode(region)
			if code == "" {
				return
			}
			if _, exists := found[code]; !exists {
				name := country
				if name == "" {
					name = code
				}
				found[code] = name
			}
		}
		if d.v4 != nil {
			_ = d.v4.IterateV4(func(_, _ uint32, region string) bool {
				collect(region)
				return true
			})
		}
		if d.v6 != nil {
			_ = d.v6.IterateV6(func(_, _ [16]byte, region string) bool {
				collect(region)
				return true
			})
		}
		items := make([]CountryItem, 0, len(found))
		for code, name := range found {
			items = append(items, CountryItem{Code: code, Name: name})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].Code < items[j].Code })
		d.countries = items
	})

	out := make([]CountryItem, len(d.countries))
	copy(out, d.countries)
	return out
}

func defaultCountryItems() []CountryItem {
	items := make([]CountryItem, 0, len(countryCodeToName))
	for code, name := range countryCodeToName {
		items = append(items, CountryItem{Code: code, Name: name})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Code < items[j].Code })
	return items
}

// SearchASNs 按编号或运营商名称搜索 ASN（最多 limit 条，上限 50）。
func (s *Service) SearchASNs(q string, limit int) []ASNItem {
	if s == nil {
		return nil
	}
	s.ensureLoaded()
	s.mu.RLock()
	d := s.data
	if !d.acquire() {
		s.mu.RUnlock()
		return nil
	}
	s.mu.RUnlock()
	defer d.release()
	if d.asn == nil {
		return nil
	}
	return d.asn.SearchASNs(q, limit)
}

// LookupASNName 查询单个 ASN 的运营商名称。
func (s *Service) LookupASNName(asn uint32) string {
	if s == nil || asn == 0 {
		return ""
	}
	s.ensureLoaded()
	s.mu.RLock()
	d := s.data
	if !d.acquire() {
		s.mu.RUnlock()
		return ""
	}
	s.mu.RUnlock()
	defer d.release()
	if d.asn == nil {
		return ""
	}
	return d.asn.LookupASNName(asn)
}

// LookupASNsWithCounts 按编号批量精确查询 ASN 名称与段数，不存在的编号不返回。
func (s *Service) LookupASNsWithCounts(asns []uint32) []ASNItem {
	if s == nil || len(asns) == 0 {
		return []ASNItem{}
	}
	s.ensureLoaded()
	s.mu.RLock()
	d := s.data
	if !d.acquire() {
		s.mu.RUnlock()
		return []ASNItem{}
	}
	s.mu.RUnlock()
	defer d.release()
	if d.asn == nil {
		return []ASNItem{}
	}
	return d.asn.LookupASNsWithCounts(asns)
}

// ExtractCountryRanges 遍历内置 xdb v4/v6，提取属于指定国家/地区码的所有原始 IP 区间。
func (s *Service) ExtractCountryRanges(codes []string) (v4 [][2]uint32, v6 [][2][16]byte, err error) {
	if s == nil {
		return nil, nil, ErrUnavailable
	}
	want := make(map[string]struct{}, len(codes))
	for _, c := range codes {
		c = strings.ToUpper(strings.TrimSpace(c))
		if isCountryCode(c) {
			want[c] = struct{}{}
		}
	}
	if len(want) == 0 {
		return nil, nil, nil
	}

	s.ensureLoaded()
	s.mu.RLock()
	d := s.data
	if !d.acquire() {
		s.mu.RUnlock()
		return nil, nil, ErrUnavailable
	}
	s.mu.RUnlock()
	defer d.release()
	if !d.country.HasData() && d.v4 == nil && d.v6 == nil {
		return nil, nil, ErrUnavailable
	}

	if d.country.HasData() {
		v4, v6 = d.country.ExtractRanges(want)
	}

	// 缓存每个原始 region 字符串对应的国家码，避免重复解析
	codeCache := make(map[string]string, 4096)
	matchRegion := func(region string) bool {
		code, ok := codeCache[region]
		if !ok {
			_, _, _, _, code = ParseRegionStringWithCode(region)
			codeCache[region] = code
		}
		_, matched := want[code]
		return matched
	}

	if d.v4 != nil {
		if err := d.v4.IterateV4(func(first, last uint32, region string) bool {
			if matchRegion(region) {
				if d.country.HasData() {
					d.country.ClipUncoveredV4(first, last, func(a, b uint32) {
						v4 = append(v4, [2]uint32{a, b})
					})
				} else {
					v4 = append(v4, [2]uint32{first, last})
				}
			}
			return true
		}); err != nil {
			return nil, nil, err
		}
	}
	if d.v6 != nil {
		if err := d.v6.IterateV6(func(first, last [16]byte, region string) bool {
			if matchRegion(region) {
				if d.country.HasData() {
					d.country.ClipUncoveredV6(first, last, func(a, b [16]byte) {
						v6 = append(v6, [2][16]byte{a, b})
					})
				} else {
					v6 = append(v6, [2][16]byte{first, last})
				}
			}
			return true
		}); err != nil {
			return nil, nil, err
		}
	}
	return v4, v6, nil
}

// ExtractASNRanges 从内置 ASN 库提取指定 ASN 集合对应的所有原始 IP 区间。
func (s *Service) ExtractASNRanges(asns []uint32) (v4 [][2]uint32, v6 [][2][16]byte, err error) {
	if s == nil {
		return nil, nil, ErrUnavailable
	}
	want := make(map[uint32]struct{}, len(asns))
	for _, a := range asns {
		if a > 0 {
			want[a] = struct{}{}
		}
	}
	if len(want) == 0 {
		return nil, nil, nil
	}

	s.ensureLoaded()
	s.mu.RLock()
	d := s.data
	if !d.acquire() {
		s.mu.RUnlock()
		return nil, nil, ErrUnavailable
	}
	s.mu.RUnlock()
	defer d.release()
	if d.asn == nil {
		return nil, nil, ErrUnavailable
	}
	v4, v6 = d.asn.ExtractRanges(want)
	return v4, v6, nil
}

func defaultUnavailableSources() []SourceInfo {
	return []SourceInfo{
		{
			Key:     "dbip_country",
			Name:    "DB-IP Country Lite",
			License: "CC BY 4.0",
			URL:     "https://db-ip.com/",
			Origin:  "unavailable",
		},
		{
			Key:     "ip2region",
			Name:    "ip2region",
			License: "Apache-2.0",
			URL:     "https://github.com/lionsoul2014/ip2region",
			Origin:  "unavailable",
		},
		{
			Key:     "dbip_asn",
			Name:    "IP to ASN Lite by DB-IP",
			License: "CC BY 4.0",
			URL:     "https://db-ip.com/",
			Origin:  "unavailable",
		},
	}
}

func parseChecksums(text string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			m[fields[1]] = strings.ToLower(fields[0])
		}
	}
	return m
}

// openMaybeGzip 打开目录中的 name.gz 或 name，返回解压流、磁盘大小与关闭函数。
func openMaybeGzip(dir, name string) (io.Reader, int64, func(), error) {
	var path string
	var isGzip bool
	if st, err := os.Stat(filepath.Join(dir, name+".gz")); err == nil && !st.IsDir() {
		path = filepath.Join(dir, name+".gz")
		isGzip = true
	} else if st, err := os.Stat(filepath.Join(dir, name)); err == nil && !st.IsDir() {
		path = filepath.Join(dir, name)
		isGzip = false
	} else {
		return nil, 0, nil, os.ErrNotExist
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, 0, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, nil, err
	}
	diskSize := st.Size()

	if !isGzip {
		return f, diskSize, func() { _ = f.Close() }, nil
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		return nil, 0, nil, fmt.Errorf("gzip %s: %w", name, err)
	}
	return gz, diskSize, func() {
		_ = gz.Close()
		_ = f.Close()
	}, nil
}

func loadCountryFromDir(dir string, expectedHashes map[string]string, strictHash bool) (*countryTable, int64, []error) {
	tbl := newCountryTable()
	var totalSize int64
	var errs []error
	for _, fname := range []string{"dbip-country-ipv4.csv", "dbip-country-ipv6.csv", "dbip-country-lite.csv"} {
		r, sz, closer, err := openMaybeGzip(dir, fname)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		h := sha256.New()
		limited := &io.LimitedReader{R: r, N: maxDatasetBytes + 1}
		tr := io.TeeReader(limited, h)
		perr := tbl.appendCSV(tr)
		if perr == nil {
			_, _ = io.Copy(io.Discard, tr)
		}
		closer()
		if perr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", fname, perr))
			continue
		}
		if limited.N == 0 {
			errs = append(errs, fmt.Errorf("%s exceeds max size", fname))
			continue
		}
		if want := expectedHashes[fname]; want != "" {
			got := fmt.Sprintf("%x", h.Sum(nil))
			if got != want && strictHash {
				errs = append(errs, fmt.Errorf("%s sha256 mismatch", fname))
				continue
			}
		}
		totalSize += sz
	}
	if len(tbl.rawV4) > 0 || len(tbl.rawV6) > 0 {
		tbl.finalize()
		return tbl, totalSize, errs
	}
	return nil, 0, errs
}

func loadDatasetFromDir(
	dir, origin, ip2rVer, ip2rDate, countryVer, countryDate, asnVer, asnDate string,
	expectedHashes map[string]string,
	strictHash bool,
	fallbackTempDir ...string,
) (*dataset, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}

	ds := &dataset{version: ip2rVer}
	var regionSize, countrySize, asnSize int64
	var loadErrs []error

	if r, sz, closer, err := openMaybeGzip(dir, "ip2region_v4.xdb"); err == nil {
		s4, err := newXDBSearcherFromReader(r, false, expectedHashes["ip2region_v4.xdb"], strictHash, fallbackTempDir...)
		closer()
		if err == nil {
			ds.v4 = s4
			regionSize += sz
		} else {
			loadErrs = append(loadErrs, fmt.Errorf("ip2region_v4.xdb: %w", err))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		loadErrs = append(loadErrs, err)
	}

	if r, sz, closer, err := openMaybeGzip(dir, "ip2region_v6.xdb"); err == nil {
		s6, err := newXDBSearcherFromReader(r, true, expectedHashes["ip2region_v6.xdb"], strictHash, fallbackTempDir...)
		closer()
		if err == nil {
			ds.v6 = s6
			regionSize += sz
		} else {
			loadErrs = append(loadErrs, fmt.Errorf("ip2region_v6.xdb: %w", err))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		loadErrs = append(loadErrs, err)
	}

	countryTbl, cSize, cErrs := loadCountryFromDir(dir, expectedHashes, strictHash)
	if len(cErrs) > 0 {
		loadErrs = append(loadErrs, cErrs...)
	}
	if countryTbl != nil {
		ds.country = countryTbl
		countrySize = cSize
	}

	asnTbl := &asnTable{}
	intern := make(map[string]uint32, 16384)
	for _, fname := range []string{"dbip-asn-ipv4.csv", "dbip-asn-ipv6.csv", "dbip-asn-lite.csv"} {
		r, sz, closer, err := openMaybeGzip(dir, fname)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				loadErrs = append(loadErrs, err)
			}
			continue
		}
		limited := &io.LimitedReader{R: r, N: maxDatasetBytes + 1}
		raw, rerr := io.ReadAll(limited)
		closer()
		if rerr != nil {
			loadErrs = append(loadErrs, fmt.Errorf("%s: %w", fname, rerr))
			continue
		}
		if int64(len(raw)) > maxDatasetBytes {
			loadErrs = append(loadErrs, fmt.Errorf("%s exceeds max size", fname))
			continue
		}
		if want := expectedHashes[fname]; want != "" {
			got := fmt.Sprintf("%x", sha256.Sum256(raw))
			if got != want && strictHash {
				loadErrs = append(loadErrs, fmt.Errorf("%s sha256 mismatch", fname))
				continue
			}
		}
		if perr := asnTbl.appendCSV(bytes.NewReader(raw), intern); perr != nil {
			loadErrs = append(loadErrs, fmt.Errorf("%s: %w", fname, perr))
			continue
		}
		asnSize += sz
	}
	if len(asnTbl.v4) > 0 || len(asnTbl.v6) > 0 {
		asnTbl.finalize()
		ds.asn = asnTbl
	}

	if (strictHash && len(loadErrs) > 0) || !ds.available() {
		ds.closeFiles()
		if len(loadErrs) > 0 {
			return nil, errors.Join(loadErrs...)
		}
		return nil, os.ErrNotExist
	}

	countryOrigin := origin
	if !ds.country.HasData() {
		countryOrigin = "unavailable"
	}
	regionOrigin := origin
	if ds.v4 == nil && ds.v6 == nil {
		regionOrigin = "unavailable"
	}
	asnOrigin := origin
	if ds.asn == nil {
		asnOrigin = "unavailable"
	}

	ds.sources = []SourceInfo{
		{
			Key:       "dbip_country",
			Name:      "DB-IP Country Lite",
			Version:   countryVer,
			Date:      countryDate,
			License:   "CC BY 4.0",
			URL:       "https://db-ip.com/",
			Origin:    countryOrigin,
			SizeBytes: countrySize,
		},
		{
			Key:       "ip2region",
			Name:      "ip2region",
			Version:   ip2rVer,
			Date:      ip2rDate,
			License:   "Apache-2.0",
			URL:       "https://github.com/lionsoul2014/ip2region",
			Origin:    regionOrigin,
			SizeBytes: regionSize,
		},
		{
			Key:       "dbip_asn",
			Name:      "IP to ASN Lite by DB-IP",
			Version:   asnVer,
			Date:      asnDate,
			License:   "CC BY 4.0",
			URL:       "https://db-ip.com/",
			Origin:    asnOrigin,
			SizeBytes: asnSize,
		},
	}
	return ds, nil
}
