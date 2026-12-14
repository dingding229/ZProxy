// Package config 读取主控配置文件（YAML）。
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"zproxy/internal/logx"
)

type Config struct {
	// Listen 是 HTTP 监听地址。默认只监听本机，由用户自己反代。
	Listen string `yaml:"listen"`
	// BasePath 是外部反代的路径前缀，例如 "/zproxy"，默认 "/"。
	// 主控内部 HTTP 路由一律以 "/" 为根（由前置 nginx 去掉前缀后转发）；
	// BasePath 仅用于拼接外部链接（如订阅地址、Agent 安装命令）和会话 Cookie Path。
	BasePath string `yaml:"base_path"`
	// PublicURL 是外部访问主控的地址（含协议，不含 base_path），
	// 用于生成 Agent 安装命令和订阅链接，例如 "https://panel.example.com"。
	PublicURL string `yaml:"public_url"`
	// SubURL 可选：订阅使用的独立域名，例如 "https://sub.example.com"。空则用 PublicURL。
	SubURL string `yaml:"sub_url"`
	// DataDir 存放 SQLite 数据库与 Agent 安装包（DataDir/dl）。
	DataDir string `yaml:"data_dir"`
	// WebDir 存放前端静态构建产物（index.html / status.html / assets），默认 /usr/share/zproxy/web。
	WebDir string `yaml:"web_dir"`
	// TrustedProxies 中的外层代理来源才会信任 X-Forwarded-For / X-Real-IP。
	// 127.0.0.1/32 与 ::1/128（镜像内 nginx）始终受信任，不受本项影响。
	TrustedProxies []string `yaml:"trusted_proxies"`
	// TrustedProxiesAuto 开启时自动信任本机回环与 Docker/容器网桥子网，默认 true。
	TrustedProxiesAuto bool `yaml:"trusted_proxies_auto"`
	// TrustedProxiesCloudflare 开启时信任 Cloudflare 官方回源 IP 段，默认 false（需配合防火墙限制源站仅放行 Cloudflare）。
	TrustedProxiesCloudflare bool `yaml:"trusted_proxies_cloudflare"`
	// SessionTTL 是管理员登录会话有效期，默认 168h。
	SessionTTL time.Duration `yaml:"session_ttl"`
	Log        logx.Config   `yaml:"log"`

	trustedState *trustedProxyState
}

func Default() Config {
	return Config{
		Listen:                   "127.0.0.1:8080",
		BasePath:                 "/",
		DataDir:                  "/var/lib/zproxy",
		WebDir:                   "/usr/share/zproxy/web",
		TrustedProxies:           []string{"127.0.0.1/32", "::1/128"},
		TrustedProxiesAuto:       true,
		TrustedProxiesCloudflare: false,
		SessionTTL:               168 * time.Hour,
		Log:                      logx.Config{Level: "info"},
		trustedState:             &trustedProxyState{},
	}
}

// Load 读取配置；文件不存在时返回默认配置。
func Load(path string) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return c, fmt.Errorf("config: read %s: %w", path, err)
	default:
		if err := yaml.Unmarshal(b, &c); err != nil {
			return c, fmt.Errorf("config: parse %s: %w", path, err)
		}
	}
	c.applyEnvOverrides()
	return c, c.normalize()
}

func (c *Config) applyEnvOverrides() {
	if v := strings.TrimSpace(os.Getenv("ZPROXY_LISTEN")); v != "" {
		c.Listen = v
	}
	if v := strings.TrimSpace(os.Getenv("ZPROXY_BASE_PATH")); v != "" {
		c.BasePath = v
	}
	if v := strings.TrimSpace(os.Getenv("ZPROXY_PUBLIC_URL")); v != "" {
		c.PublicURL = v
	}
	if v := strings.TrimSpace(os.Getenv("ZPROXY_WEB_DIR")); v != "" {
		c.WebDir = v
	}
	if v := strings.TrimSpace(os.Getenv("ZPROXY_TRUSTED_PROXIES")); v != "" {
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		c.TrustedProxies = out
	}
	if v := strings.TrimSpace(os.Getenv("ZPROXY_TRUSTED_PROXIES_AUTO")); v != "" {
		switch strings.ToLower(v) {
		case "false", "0", "no", "off":
			c.TrustedProxiesAuto = false
		case "true", "1", "yes", "on":
			c.TrustedProxiesAuto = true
		}
	}
	if v := strings.TrimSpace(os.Getenv("ZPROXY_TRUSTED_PROXIES_CLOUDFLARE")); v != "" {
		switch strings.ToLower(v) {
		case "false", "0", "no", "off":
			c.TrustedProxiesCloudflare = false
		case "true", "1", "yes", "on":
			c.TrustedProxiesCloudflare = true
		}
	}
}

func (c *Config) normalize() error {
	if c.Listen == "" {
		return errors.New("config: listen is required")
	}
	bp := "/" + strings.Trim(c.BasePath, "/")
	c.BasePath = bp
	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	c.SubURL = strings.TrimRight(c.SubURL, "/")
	if c.DataDir == "" {
		return errors.New("config: data_dir is required")
	}
	if c.WebDir == "" {
		c.WebDir = "/usr/share/zproxy/web"
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = 168 * time.Hour
	}
	base, err := parseCIDRList(c.TrustedProxies)
	if err != nil {
		return err
	}
	c.trustedState = &trustedProxyState{}
	c.trustedState.snap.Store(buildTrustedSnapshot(base, nil, c.TrustedProxiesAuto, c.TrustedProxiesCloudflare, DetectLocalPrivateSubnets(), defaultCloudflarePrefixes))
	return nil
}

var (
	loopbackV4 = netip.MustParseAddr("127.0.0.1")
	loopbackV6 = netip.MustParseAddr("::1")
)

func (c *Config) ensureTrustedStateLocked() *trustedProxySnapshot {
	if snap := c.trustedState.snap.Load(); snap != nil {
		return snap
	}
	base, _ := parseCIDRList(c.TrustedProxies)
	snap := buildTrustedSnapshot(base, nil, c.TrustedProxiesAuto, c.TrustedProxiesCloudflare, DetectLocalPrivateSubnets(), defaultCloudflarePrefixes)
	c.trustedState.snap.Store(snap)
	return snap
}

func (c *Config) ensureTrustedState() *trustedProxySnapshot {
	if c.trustedState != nil {
		if snap := c.trustedState.snap.Load(); snap != nil {
			return snap
		}
		c.trustedState.mu.Lock()
		defer c.trustedState.mu.Unlock()
		return c.ensureTrustedStateLocked()
	}
	base, _ := parseCIDRList(c.TrustedProxies)
	return buildTrustedSnapshot(base, nil, c.TrustedProxiesAuto, c.TrustedProxiesCloudflare, DetectLocalPrivateSubnets(), defaultCloudflarePrefixes)
}

// IsTrustedProxy 判断请求来源是否为可信反代。127.0.0.1 与 ::1 始终受信任。
// 并发安全：无锁读取原子快照。
func (c *Config) IsTrustedProxy(a netip.Addr) bool {
	a = a.Unmap()
	if a == loopbackV4 || a == loopbackV6 {
		return true
	}
	snap := c.ensureTrustedState()
	for _, p := range snap.effective {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// UpdateTrustedProxies 原子热更新数据库保存的额外可信反代列表及自动识别开关（保留当前 Cloudflare 开关）。
func (c *Config) UpdateTrustedProxies(manual []string, autoEnabled bool) error {
	cur := c.ensureTrustedState()
	return c.UpdateTrustedProxiesConfig(manual, autoEnabled, cur.cloudflareEnabled)
}

// UpdateTrustedProxiesConfig 原子热更新额外可信反代列表、本机/容器网桥开关与 Cloudflare 回源开关。
func (c *Config) UpdateTrustedProxiesConfig(manual []string, autoEnabled, cloudflareEnabled bool) error {
	parsed, err := parseCIDRList(manual)
	if err != nil {
		return err
	}
	if c.trustedState == nil {
		c.trustedState = &trustedProxyState{}
	}
	c.trustedState.mu.Lock()
	defer c.trustedState.mu.Unlock()
	cur := c.ensureTrustedStateLocked()
	next := buildTrustedSnapshot(cur.base, parsed, autoEnabled, cloudflareEnabled, cur.autoDocker, cur.cloudflare)
	c.trustedState.snap.Store(next)
	return nil
}

// UpdateCloudflarePrefixes 原子热替换当前生效的 Cloudflare 回源网段列表。
// 传入空列表时自动回退到内置列表；即使当前未开启信任 Cloudflare 回源，也会预先更新列表，待开关打开后立即生效。
func (c *Config) UpdateCloudflarePrefixes(prefixes []netip.Prefix) {
	if c.trustedState == nil {
		c.trustedState = &trustedProxyState{}
	}
	c.trustedState.mu.Lock()
	defer c.trustedState.mu.Unlock()
	cur := c.ensureTrustedStateLocked()
	next := buildTrustedSnapshot(cur.base, cur.manual, cur.autoEnabled, cur.cloudflareEnabled, cur.autoDocker, prefixes)
	c.trustedState.snap.Store(next)
}

// CloudflarePrefixes 返回当前生效的 Cloudflare 回源网段列表副本（无锁读取原子快照）。
func (c *Config) CloudflarePrefixes() []netip.Prefix {
	cur := c.ensureTrustedState()
	return append([]netip.Prefix(nil), cur.cloudflare...)
}

// SetDetectedDockerSubnets 覆盖探测到的 Docker/本地私有网卡子网（主要用于单元测试）。
func (c *Config) SetDetectedDockerSubnets(prefixes []netip.Prefix) {
	if c.trustedState == nil {
		c.trustedState = &trustedProxyState{}
	}
	c.trustedState.mu.Lock()
	defer c.trustedState.mu.Unlock()
	cur := c.ensureTrustedStateLocked()
	next := buildTrustedSnapshot(cur.base, cur.manual, cur.autoEnabled, cur.cloudflareEnabled, prefixes, cur.cloudflare)
	c.trustedState.snap.Store(next)
}

// DetectedTrustedProxies 返回自动识别到的 Docker 网桥子网与当前 Cloudflare 网段列表（供前端只读展示）。
func (c *Config) DetectedTrustedProxies() []DetectedProxy {
	cur := c.ensureTrustedState()
	out := make([]DetectedProxy, 0, len(cur.autoDocker)+len(cur.cloudflare))
	for _, p := range cur.autoDocker {
		out = append(out, DetectedProxy{CIDR: p.String(), Source: "docker"})
	}
	for _, p := range cur.cloudflare {
		out = append(out, DetectedProxy{CIDR: p.String(), Source: "cloudflare"})
	}
	return out
}

// AddTrustedProxies 追加可信反代 CIDR 列表（与启动配置合并，兼容既有调用）。
func (c *Config) AddTrustedProxies(cidrs []string) error {
	parsed, err := parseCIDRList(cidrs)
	if err != nil {
		return err
	}
	if c.trustedState == nil {
		c.trustedState = &trustedProxyState{}
	}
	c.trustedState.mu.Lock()
	defer c.trustedState.mu.Unlock()
	cur := c.ensureTrustedStateLocked()
	merged := append(append([]netip.Prefix(nil), cur.manual...), parsed...)
	next := buildTrustedSnapshot(cur.base, merged, cur.autoEnabled, cur.cloudflareEnabled, cur.autoDocker, cur.cloudflare)
	c.trustedState.snap.Store(next)
	for _, p := range parsed {
		c.TrustedProxies = append(c.TrustedProxies, p.String())
	}
	return nil
}

func (c *Config) DBPath() string      { return filepath.Join(c.DataDir, "zproxy.db") }
func (c *Config) DownloadDir() string { return filepath.Join(c.DataDir, "dl") }
