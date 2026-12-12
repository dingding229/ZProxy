package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

	"zproxy/internal/core/router"
	"zproxy/internal/logx"
	"zproxy/internal/master/safehttp"
	"zproxy/internal/master/store"
	"zproxy/internal/safego"
	"zproxy/internal/runtimeutil"
)

const (
	GeoKindGeoSite = "geosite"
	GeoKindGeoIP   = "geoip"

	SettingGeoSiteSource     = "geodata.geosite_source"
	SettingGeoIPSource       = "geodata.geoip_source"
	SettingGeoAutoUpdate     = "geodata.auto_update"
	SettingGeoAllowPrivateIP = "geodata.allow_private_ip"

	URLV2FlyGeoSite      = "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"
	URLV2FlyGeoIP        = "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"
	URLLoyalsoldierSite  = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
	URLLoyalsoldierGeoIP = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"

	maxGeoDataBytes = 128 << 20 // 128 MiB 安全上限
)

type GeoService struct {
	store         *store.Store
	dir           string
	httpClient    *http.Client
	customHTTPCli bool
	log           *slog.Logger
	onUpdated     func(ctx context.Context)

	mu       sync.Mutex
	updating map[string]bool
}

func NewGeoService(st *store.Store, dataDir string, log *slog.Logger, onUpdated func(ctx context.Context)) *GeoService {
	if log == nil {
		log = slog.Default()
	}
	return &GeoService{
		store:      st,
		dir:        filepath.Join(dataDir, "geodata"),
		httpClient: safehttp.NewClient(safehttp.Options{Timeout: 120 * time.Second, MaxRedirects: 5}),
		log:        log,
		onUpdated:  onUpdated,
		updating:   make(map[string]bool),
	}
}

func (g *GeoService) SetHTTPClient(hc *http.Client) {
	if hc != nil {
		g.httpClient = hc
		g.customHTTPCli = true
	}
}

func (g *GeoService) Dir() string { return g.dir }

// ResolveSourceURL 将预设名（"v2fly" | "loyalsoldier" | ""）或自定义 URL 展开为实际下载地址。
func ResolveSourceURL(kind, raw string) string {
	raw = strings.TrimSpace(raw)
	switch kind {
	case GeoKindGeoSite:
		switch strings.ToLower(raw) {
		case "", "v2fly":
			return URLV2FlyGeoSite
		case "loyalsoldier":
			return URLLoyalsoldierSite
		default:
			return raw
		}
	case GeoKindGeoIP:
		switch strings.ToLower(raw) {
		case "", "loyalsoldier":
			return URLLoyalsoldierGeoIP
		case "v2fly":
			return URLV2FlyGeoIP
		default:
			return raw
		}
	default:
		return raw
	}
}

func (g *GeoService) SourceURL(ctx context.Context, kind string) string {
	key := SettingGeoSiteSource
	if kind == GeoKindGeoIP {
		key = SettingGeoIPSource
	}
	raw, _ := g.store.GetSetting(ctx, key)
	return ResolveSourceURL(kind, raw)
}

func (g *GeoService) FilePath(kind, sha string) string {
	return filepath.Join(g.dir, fmt.Sprintf("%s-%s.dat", kind, strings.ToLower(sha)))
}

// ErrGeoUpdateBusy 表示指定类型的 GeoData 正在更新中。
var ErrGeoUpdateBusy = errors.New("geodata: update already in progress")

// Update 下载并登记指定 kind（"geosite" | "geoip"）的最新数据文件。
func (g *GeoService) Update(ctx context.Context, kind string) (store.GeoDataRecord, error) {
	if kind != GeoKindGeoSite && kind != GeoKindGeoIP {
		return store.GeoDataRecord{}, fmt.Errorf("geodata: unsupported kind %q", kind)
	}
	g.mu.Lock()
	if g.updating[kind] {
		g.mu.Unlock()
		return store.GeoDataRecord{}, ErrGeoUpdateBusy
	}
	g.updating[kind] = true
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(g.updating, kind)
		g.mu.Unlock()
	}()

	srcURL := g.SourceURL(ctx, kind)
	safeSrcURL := safehttp.RedactURL(srcURL)
	parsedURL, perr := url.Parse(srcURL)
	if perr != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return store.GeoDataRecord{}, fmt.Errorf("geodata: invalid source URL %q (must be http/https)", safeSrcURL)
	}
	if err := os.MkdirAll(g.dir, 0o750); err != nil {
		return store.GeoDataRecord{}, fmt.Errorf("geodata: mkdir %s: %w", g.dir, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srcURL, nil)
	if err != nil {
		return store.GeoDataRecord{}, fmt.Errorf("geodata: build request: %w", err)
	}
	req.Header.Set("User-Agent", "ZProxy/1.0")
	cli := g.httpClient
	if !g.customHTTPCli {
		allowPrivate := false
		if rawAllow, aerr := g.store.GetSetting(ctx, SettingGeoAllowPrivateIP); aerr == nil {
			allowPrivate = strings.EqualFold(strings.TrimSpace(rawAllow), "true")
		}
		cli = safehttp.NewClient(safehttp.Options{
			Timeout:        120 * time.Second,
			AllowPrivateIP: allowPrivate,
			AllowLoopback:  allowPrivate,
			MaxRedirects:   5,
		})
	}
	resp, err := cli.Do(req)
	if err != nil {
		return store.GeoDataRecord{}, fmt.Errorf("geodata: fetch %s: %s", safeSrcURL, logx.RedactString(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return store.GeoDataRecord{}, fmt.Errorf("geodata: HTTP %d from %s", resp.StatusCode, safeSrcURL)
	}

	f, err := os.CreateTemp(g.dir, fmt.Sprintf(".%s-dl-*.tmp", kind))
	if err != nil {
		return store.GeoDataRecord{}, err
	}
	tmp := f.Name()
	h := sha256.New()
	limited := &io.LimitedReader{R: resp.Body, N: maxGeoDataBytes + 1}
	size, err := io.Copy(io.MultiWriter(f, h), limited)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return store.GeoDataRecord{}, fmt.Errorf("geodata: write %s: %w", kind, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return store.GeoDataRecord{}, err
	}
	if size == 0 {
		_ = os.Remove(tmp)
		return store.GeoDataRecord{}, errors.New("geodata: downloaded empty file")
	}
	if size > maxGeoDataBytes {
		_ = os.Remove(tmp)
		return store.GeoDataRecord{}, fmt.Errorf("geodata: downloaded file exceeds %d bytes limit", maxGeoDataBytes)
	}

	// 先在临时文件上校验合法 protobuf dat 格式，再原子替换目标文件，避免破坏已有合法数据。
	if _, err := router.ListGeoDatCategories(tmp); err != nil {
		_ = os.Remove(tmp)
		return store.GeoDataRecord{}, fmt.Errorf("geodata: invalid %s dat format: %w", kind, err)
	}

	sum := hex.EncodeToString(h.Sum(nil))
	finalPath := g.FilePath(kind, sum)
	if err := os.Rename(tmp, finalPath); err != nil {
		_ = os.Remove(tmp)
		return store.GeoDataRecord{}, err
	}

	rec := store.GeoDataRecord{
		Kind:      kind,
		SHA256:    sum,
		Size:      size,
		SourceURL: srcURL,
		FetchedAt: store.Now(),
	}
	if err := g.store.UpsertGeoData(ctx, rec); err != nil {
		return store.GeoDataRecord{}, err
	}
	g.cleanupOldFiles(kind, filepath.Base(finalPath))
	if g.onUpdated != nil {
		g.onUpdated(ctx)
	}
	runtimeutil.ReleaseMemory()
	return rec, nil
}

// RegisterLocalBytes 直接把构造好的 .dat 字节登记到 geodata 表与磁盘（供单元测试和离线导入使用）。
func (g *GeoService) RegisterLocalBytes(ctx context.Context, kind, sourceURL string, data []byte) (store.GeoDataRecord, error) {
	if err := os.MkdirAll(g.dir, 0o750); err != nil {
		return store.GeoDataRecord{}, err
	}
	sumBytes := sha256.Sum256(data)
	sum := hex.EncodeToString(sumBytes[:])
	finalPath := g.FilePath(kind, sum)
	if err := os.WriteFile(finalPath, data, 0o640); err != nil {
		return store.GeoDataRecord{}, err
	}
	rec := store.GeoDataRecord{
		Kind:      kind,
		SHA256:    sum,
		Size:      int64(len(data)),
		SourceURL: sourceURL,
		FetchedAt: store.Now(),
	}
	if err := g.store.UpsertGeoData(ctx, rec); err != nil {
		return store.GeoDataRecord{}, err
	}
	g.cleanupOldFiles(kind, filepath.Base(finalPath))
	return rec, nil
}

func (g *GeoService) Categories(ctx context.Context, kind string) ([]string, error) {
	rec, err := g.store.GetGeoData(ctx, kind)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []string{}, nil
		}
		return nil, err
	}
	path := g.FilePath(kind, rec.SHA256)
	cats, err := router.ListGeoDatCategories(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []string{}, nil
		}
		return nil, err
	}
	return cats, nil
}

// StartAutoUpdate 启动每周一次的 geo 自动更新协程（仅当 geodata.auto_update == "true" 时执行）。
func (g *GeoService) StartAutoUpdate(ctx context.Context) {
	go func() {
		defer safego.Recover(g.log, "routing.geodata_auto_update")
		ticker := time.NewTicker(7 * 24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				v, err := g.store.GetSetting(ctx, SettingGeoAutoUpdate)
				if err != nil || v != "true" {
					continue
				}
				for _, kind := range []string{GeoKindGeoSite, GeoKindGeoIP} {
					if _, err := g.Update(ctx, kind); err != nil {
						g.log.Warn("auto update geodata failed", "kind", kind, "err", err)
					} else {
						g.log.Info("auto updated geodata", "kind", kind)
					}
				}
			}
		}
	}()
}

func (g *GeoService) cleanupOldFiles(kind, keepBase string) {
	entries, err := os.ReadDir(g.dir)
	if err != nil {
		return
	}
	prefix := kind + "-"
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".dat") && name != keepBase {
			_ = os.Remove(filepath.Join(g.dir, name))
		}
	}
}
