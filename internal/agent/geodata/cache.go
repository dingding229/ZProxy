// Package geodata 管理 Agent 本地 geoip/geosite 数据文件的按哈希下载、校验与缓存。
package geodata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

	"zproxy/internal/wire"
)

const (
	downloadTimeout = 60 * time.Second
	maxGeoDataBytes = 64 << 20 // 64 MiB
)

type verifiedFileMeta struct {
	size    int64
	modNano int64
	sha256  string
}

type Cache struct {
	dir        string
	masterURL  string
	httpClient *http.Client
	log        *slog.Logger

	mu          sync.Mutex
	downloading map[string]bool
	latestPaths map[string]string // kind -> local path of most recently verified file
	verified    map[string]verifiedFileMeta
}

func NewCache(dataDir, masterURL string, hc *http.Client, log *slog.Logger) *Cache {
	if hc == nil {
		hc = &http.Client{Timeout: downloadTimeout}
	}
	if log == nil {
		log = slog.Default()
	}
	return &Cache{
		dir:         filepath.Join(dataDir, "geodata"),
		masterURL:   strings.TrimRight(masterURL, "/"),
		httpClient:  hc,
		log:         log,
		downloading: make(map[string]bool),
		latestPaths: make(map[string]string),
		verified:    make(map[string]verifiedFileMeta),
	}
}

func (c *Cache) isVerifiedCached(target, wantSHA string) bool {
	fi, err := os.Stat(target)
	if err != nil || fi.IsDir() {
		return false
	}
	wantLow := strings.ToLower(strings.TrimSpace(wantSHA))
	c.mu.Lock()
	vm, ok := c.verified[target]
	c.mu.Unlock()
	if ok && vm.size == fi.Size() && vm.modNano == fi.ModTime().UnixNano() && vm.sha256 == wantLow {
		return true
	}
	if !verifyFileSHA256(target, wantLow) {
		return false
	}
	c.mu.Lock()
	c.verified[target] = verifiedFileMeta{
		size:    fi.Size(),
		modNano: fi.ModTime().UnixNano(),
		sha256:  wantLow,
	}
	c.mu.Unlock()
	return true
}

// ResolvePath 检查目标 SHA-256 的文件是否已在本地缓存且校验通过；
// 若已就绪返回 (path, true)；否则返回当前旧缓存路径（若有）和 false，并异步触发下载。
func (c *Cache) ResolvePath(ctx context.Context, kind string, gf *wire.GeoFile, onReady func()) (string, bool) {
	if gf == nil || gf.SHA256 == "" {
		return "", true
	}
	if !isSafeKind(kind) || !isValidSHA256Hex(gf.SHA256) {
		c.log.Warn("invalid geodata kind or sha256", "kind", kind, "sha256", gf.SHA256)
		c.mu.Lock()
		fallback := c.latestPaths[kind]
		c.mu.Unlock()
		return fallback, false
	}
	target := c.filePath(kind, gf.SHA256)
	if c.isVerifiedCached(target, gf.SHA256) {
		c.mu.Lock()
		c.latestPaths[kind] = target
		c.mu.Unlock()
		return target, true
	}

	c.mu.Lock()
	fallback := c.latestPaths[kind]
	key := kind + ":" + strings.ToLower(gf.SHA256)
	canStart := !c.downloading[key] && c.masterURL != "" && gf.URL != ""
	if canStart {
		c.downloading[key] = true
	}
	c.mu.Unlock()

	if canStart {
		go func() {
			defer func() {
				c.mu.Lock()
				delete(c.downloading, key)
				c.mu.Unlock()
			}()
			if err := c.download(ctx, kind, gf, target); err != nil {
				c.log.Warn("download geodata failed", "kind", kind, "sha256", gf.SHA256, "err", err)
				return
			}
			c.mu.Lock()
			c.latestPaths[kind] = target
			c.mu.Unlock()
			c.cleanupOld(kind, filepath.Base(target))
			c.log.Info("geodata ready", "kind", kind, "sha256", gf.SHA256)
			if onReady != nil {
				onReady()
			}
		}()
	}
	return fallback, false
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return false
		}
	}
	return true
}

func isSafeKind(kind string) bool {
	if kind == "" || len(kind) > 32 {
		return false
	}
	for i := 0; i < len(kind); i++ {
		ch := kind[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

func (c *Cache) filePath(kind, sha string) string {
	return filepath.Join(c.dir, fmt.Sprintf("%s-%s.dat", kind, strings.ToLower(sha)))
}

// Dir 返回 GeoData 缓存目录路径（只读）。
func (c *Cache) Dir() string {
	if c == nil {
		return ""
	}
	return c.dir
}

// Snapshot 返回当前已就绪的 GeoData 文件路径副本（kind -> path，只读）。
func (c *Cache) Snapshot() map[string]string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]string, len(c.latestPaths))
	for k, v := range c.latestPaths {
		out[k] = v
	}
	return out
}

func (c *Cache) download(ctx context.Context, kind string, gf *wire.GeoFile, target string) error {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return fmt.Errorf("mkdir geodata dir: %w", err)
	}
	masterParsed, err := url.Parse(c.masterURL)
	if err != nil || masterParsed.Scheme == "" || masterParsed.Host == "" {
		return fmt.Errorf("invalid master url %q", c.masterURL)
	}
	dlURL := gf.URL
	if strings.HasPrefix(dlURL, "/") {
		dlURL = c.masterURL + dlURL
	}
	parsedDL, err := url.Parse(dlURL)
	if err != nil || !strings.EqualFold(parsedDL.Scheme, masterParsed.Scheme) || !strings.EqualFold(parsedDL.Host, masterParsed.Host) {
		return fmt.Errorf("geodata url %q must match master origin %s://%s", dlURL, masterParsed.Scheme, masterParsed.Host)
	}
	dctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(dctx, http.MethodGet, parsedDL.String(), nil)
	if err != nil {
		return err
	}
	hc := *c.httpClient
	hc.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return fmt.Errorf("too many redirects")
		}
		if !strings.EqualFold(r.URL.Scheme, masterParsed.Scheme) || !strings.EqualFold(r.URL.Host, masterParsed.Host) {
			return fmt.Errorf("redirect to disallowed origin %s://%s", r.URL.Scheme, r.URL.Host)
		}
		return nil
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, parsedDL.String())
	}

	f, err := os.CreateTemp(c.dir, kind+"-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxGeoDataBytes+1))
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if n > maxGeoDataBytes {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("geodata exceeds max size (%d bytes)", maxGeoDataBytes)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, gf.SHA256) {
		_ = os.Remove(tmp)
		return fmt.Errorf("sha256 mismatch: got %s, want %s", got, gf.SHA256)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (c *Cache) cleanupOld(kind, keepBase string) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	prefix := kind + "-"
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".dat") && name != keepBase {
			_ = os.Remove(filepath.Join(c.dir, name))
		}
	}
}

func verifyFileSHA256(path, want string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), want)
}
