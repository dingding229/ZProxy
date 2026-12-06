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
	// BasePath 是反代时的路径前缀，例如 "/zproxy"。默认 "/"。
	BasePath string `yaml:"base_path"`
	// PublicURL 是外部访问主控的地址（含协议，不含 base_path），
	// 用于生成 Agent 安装命令和订阅链接，例如 "https://panel.example.com"。
	PublicURL string `yaml:"public_url"`
	// SubURL 可选：订阅使用的独立域名，例如 "https://sub.example.com"。空则用 PublicURL。
	SubURL string `yaml:"sub_url"`
	// DataDir 存放 SQLite 数据库与 Agent 安装包（DataDir/dl）。
	DataDir string `yaml:"data_dir"`
	// TrustedProxies 中的来源才会信任 X-Forwarded-For / X-Real-IP。
	TrustedProxies []string `yaml:"trusted_proxies"`
	// SessionTTL 是管理员登录会话有效期，默认 168h。
	SessionTTL time.Duration `yaml:"session_ttl"`
	Log        logx.Config   `yaml:"log"`

	trusted []netip.Prefix
}

func Default() Config {
	return Config{
		Listen:         "127.0.0.1:8080",
		BasePath:       "/",
		DataDir:        "/var/lib/zproxy",
		TrustedProxies: []string{"127.0.0.1/32", "::1/128"},
		SessionTTL:     168 * time.Hour,
		Log:            logx.Config{Level: "info"},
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
	return c, c.normalize()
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
	if c.SessionTTL <= 0 {
		c.SessionTTL = 168 * time.Hour
	}
	c.trusted = c.trusted[:0]
	for _, s := range c.TrustedProxies {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return fmt.Errorf("config: trusted_proxies %q: %w", s, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		c.trusted = append(c.trusted, p.Masked())
	}
	return nil
}

// IsTrustedProxy 判断请求来源是否为可信反代。
func (c *Config) IsTrustedProxy(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range c.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// AddTrustedProxies 追加可信反代 CIDR 列表（与启动配置合并）。
func (c *Config) AddTrustedProxies(cidrs []string) error {
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return fmt.Errorf("config: trusted_proxies %q: %w", s, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		c.trusted = append(c.trusted, p.Masked())
		c.TrustedProxies = append(c.TrustedProxies, p.Masked().String())
	}
	return nil
}

func (c *Config) DBPath() string      { return filepath.Join(c.DataDir, "zproxy.db") }
func (c *Config) DownloadDir() string { return filepath.Join(c.DataDir, "dl") }
