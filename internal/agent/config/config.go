// Package config 读取 Agent 配置文件（YAML）。
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"zproxy/internal/logx"
)

type Config struct {
	// MasterURL 是主控外部地址（含 base_path），例如 "https://panel.example.com/zproxy"。
	MasterURL string `yaml:"master_url"`
	// Token 是节点令牌（明文，仅保存在被控端）。
	Token string `yaml:"token"`
	// DataDir 存放未确认流量、Snell 配置等状态。
	DataDir string `yaml:"data_dir"`
	// SnellBin 兼容旧配置字段；若未单独配置 snell_server_v5_path 时作为回退。
	SnellBin string `yaml:"snell_bin"`
	// SnellServerV5Path 是 snell-server v5 二进制路径（用于 Snell v4/v5 入站）。
	SnellServerV5Path string `yaml:"snell_server_v5_path"`
	// SnellServerV6Path 是 snell-server v6 二进制路径（用于 Snell v6 入站）。
	SnellServerV6Path string `yaml:"snell_server_v6_path"`
	// SnellExtractDir 是内置 snell-server 释放目录，默认 /usr/local/lib/zproxy-agent/snell。
	SnellExtractDir string `yaml:"snell_extract_dir"`
	// InsecureSkipVerify 仅用于测试环境的自签主控证书。
	InsecureSkipVerify bool        `yaml:"insecure_skip_verify"`
	Log                logx.Config `yaml:"log"`
	// AccessLogDir 存放连接级访问日志。
	AccessLogDir string `yaml:"access_log_dir"`
	// DrainTimeoutSec 是平滑升级时旧进程等待已有 TCP 连接排空的最长时间（秒），默认 600（10 分钟）。
	DrainTimeoutSec int `yaml:"drain_timeout_sec"`
	// MaxGlobalConns 是代理内核全局活跃连接上限（TCP/UDP 分别计数），默认 16384。
	MaxGlobalConns int `yaml:"max_global_conns"`
	// MaxPerUserConns 是单用户活跃连接上限（TCP/UDP 分别计数），默认 4096。
	MaxPerUserConns int `yaml:"max_per_user_conns"`
}

func Default() Config {
	return Config{
		DataDir:           "/var/lib/zproxy-agent",
		SnellBin:          "/usr/local/bin/snell-server-v5",
		SnellServerV5Path: "/usr/local/bin/snell-server-v5",
		SnellServerV6Path: "/usr/local/bin/snell-server-v6",
		SnellExtractDir:   "/usr/local/lib/zproxy-agent/snell",
		AccessLogDir:      "/var/log/zproxy-agent",
		DrainTimeoutSec:   600,
		MaxGlobalConns:    16384,
		MaxPerUserConns:   4096,
		Log: logx.Config{
			Level:  "info",
			Output: logx.OutputFile,
			Format: logx.FormatJSON,
			File:   "/var/log/zproxy-agent/agent.log",
		},
	}
}

func Load(path string) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		return c, fmt.Errorf("config: read %s: %w", path, err)
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("config: parse %s: %w", path, err)
	}
	return c, c.normalize()
}

func (c *Config) normalize() error {
	c.MasterURL = strings.TrimRight(c.MasterURL, "/")
	u, err := url.Parse(c.MasterURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("config: master_url %q must be http(s)://host[/base]", c.MasterURL)
	}
	if c.Token == "" {
		return errors.New("config: token is required")
	}
	if c.DataDir == "" {
		return errors.New("config: data_dir is required")
	}
	return nil
}

// WSURL 返回 Agent WebSocket 地址：http→ws，https→wss。
func (c *Config) WSURL(path string) string {
	u, _ := url.Parse(c.MasterURL)
	if u.Scheme == "https" {
		u.Scheme = "wss"
	} else {
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String()
}

func (c *Config) PendingTrafficPath() string { return filepath.Join(c.DataDir, "traffic-pending.json") }
