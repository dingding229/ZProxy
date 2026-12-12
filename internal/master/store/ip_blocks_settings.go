package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	SettingIPBlockSettings = "ip_block_settings"
	SettingIPBlockRevision = "ip_block_revision"
	EventIPBlockAutoBan    = "ip_block.auto_ban"

	IPBlockSourceManual = "manual"
	IPBlockSourceAuto   = "auto"

	IPBlockScopeNode = "node"
	IPBlockScopeAll  = "all"

	IPBlockAutoModeOff     = "off"
	IPBlockAutoModeObserve = "observe"
	IPBlockAutoModeEnforce = "enforce"

	IPBlockAutoRetentionDays      = 30
	KnownClientIPRetentionDays    = 90
	IPBlockCandidateRetentionDays = 7
	IPBlockCandidateMaxRows       = 1000
)

// IPBlockSettings 定义节点来源 IP 屏蔽的自动封禁与白名单设置。
type IPBlockSettings struct {
	AutoMode      string   `json:"auto_mode"`      // off | observe | enforce，默认 off
	FailThreshold int      `json:"fail_threshold"` // 5-1000，默认 20
	ScanPorts     int      `json:"scan_ports"`     // 3-32，默认 8
	WindowMin     int      `json:"window_min"`     // 1-60，默认 10
	BanMin        int      `json:"ban_min"`        // 5-43200，默认 60
	AutoScope     string   `json:"auto_scope"`     // node | all，默认 node
	KnownIPDays   int      `json:"known_ip_days"`  // 0-90，默认 30，0 = 不保护
	IPv6Prefix    int      `json:"ipv6_prefix"`    // 64 | 128，默认 64
	Whitelist     []string `json:"whitelist"`      // 归一化 CIDR 列表
}

// DefaultIPBlockSettings 返回默认自动屏蔽设置。
func DefaultIPBlockSettings() IPBlockSettings {
	return IPBlockSettings{
		AutoMode:      IPBlockAutoModeOff,
		FailThreshold: 20,
		ScanPorts:     8,
		WindowMin:     10,
		BanMin:        60,
		AutoScope:     IPBlockScopeNode,
		KnownIPDays:   30,
		IPv6Prefix:    64,
		Whitelist:     []string{},
	}
}

// NormalizeIPBlockPrefix 解析并归一化单个 IP 或 CIDR（Unmap + Masked），
// 拒绝前缀长度短于 IPv4 /8 或 IPv6 /16 的宽网段（含 0.0.0.0/0、::/0）。
func NormalizeIPBlockPrefix(raw string) (netip.Prefix, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, "", fmt.Errorf("empty ip or cidr")
	}
	var pfx netip.Prefix
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, "", fmt.Errorf("invalid cidr %q: %w", s, err)
		}
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, "", fmt.Errorf("zone is not allowed in %q", s)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, "", fmt.Errorf("prefix too broad: %q", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		pfx = p.Masked()
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, "", fmt.Errorf("invalid ip %q: %w", s, err)
		}
		if a.Zone() != "" {
			return netip.Prefix{}, "", fmt.Errorf("zone is not allowed in %q", s)
		}
		a = a.Unmap()
		pfx = netip.PrefixFrom(a, a.BitLen())
	}

	if pfx.Addr().Is4() {
		if pfx.Bits() < 8 {
			return netip.Prefix{}, "", fmt.Errorf("IPv4 prefix length must be >= /8 (got /%d)", pfx.Bits())
		}
	} else {
		if pfx.Bits() < 16 {
			return netip.Prefix{}, "", fmt.Errorf("IPv6 prefix length must be >= /16 (got /%d)", pfx.Bits())
		}
	}
	return pfx, pfx.String(), nil
}

// NormalizeWhitelistPrefix 解析并归一化白名单 IP/CIDR（允许任意合法非零前缀，如 10.0.0.0/8）。
func NormalizeWhitelistPrefix(raw string) (netip.Prefix, string, error) {
	return NormalizeIPBlockPrefix(raw)
}

// ValidateIPBlockSettings 校验并规范化自动屏蔽设置。
func ValidateIPBlockSettings(cfg IPBlockSettings) (IPBlockSettings, error) {
	cfg.AutoMode = strings.ToLower(strings.TrimSpace(cfg.AutoMode))
	if cfg.AutoMode == "" {
		cfg.AutoMode = IPBlockAutoModeOff
	}
	if cfg.AutoMode != IPBlockAutoModeOff && cfg.AutoMode != IPBlockAutoModeObserve && cfg.AutoMode != IPBlockAutoModeEnforce {
		return IPBlockSettings{}, fmt.Errorf("auto_mode must be \"off\", \"observe\", or \"enforce\"")
	}
	if cfg.FailThreshold < 5 || cfg.FailThreshold > 1000 {
		return IPBlockSettings{}, fmt.Errorf("fail_threshold must be between 5 and 1000")
	}
	if cfg.ScanPorts < 3 || cfg.ScanPorts > 32 {
		return IPBlockSettings{}, fmt.Errorf("scan_ports must be between 3 and 32")
	}
	if cfg.WindowMin < 1 || cfg.WindowMin > 60 {
		return IPBlockSettings{}, fmt.Errorf("window_min must be between 1 and 60")
	}
	if cfg.BanMin < 5 || cfg.BanMin > 43200 {
		return IPBlockSettings{}, fmt.Errorf("ban_min must be between 5 and 43200")
	}
	cfg.AutoScope = strings.ToLower(strings.TrimSpace(cfg.AutoScope))
	if cfg.AutoScope == "" {
		cfg.AutoScope = IPBlockScopeNode
	}
	if cfg.AutoScope != IPBlockScopeNode && cfg.AutoScope != IPBlockScopeAll {
		return IPBlockSettings{}, fmt.Errorf("auto_scope must be \"node\" or \"all\"")
	}
	if cfg.KnownIPDays < 0 || cfg.KnownIPDays > 90 {
		return IPBlockSettings{}, fmt.Errorf("known_ip_days must be between 0 and 90")
	}
	if cfg.IPv6Prefix == 0 {
		cfg.IPv6Prefix = 64
	}
	if cfg.IPv6Prefix != 64 && cfg.IPv6Prefix != 128 {
		return IPBlockSettings{}, fmt.Errorf("ipv6_prefix must be 64 or 128")
	}
	if len(cfg.Whitelist) > 500 {
		return IPBlockSettings{}, fmt.Errorf("whitelist cannot exceed 500 entries")
	}
	seen := make(map[string]struct{}, len(cfg.Whitelist))
	normWL := make([]string, 0, len(cfg.Whitelist))
	for _, entry := range cfg.Whitelist {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		_, norm, err := NormalizeWhitelistPrefix(e)
		if err != nil {
			return IPBlockSettings{}, fmt.Errorf("whitelist: %w", err)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		normWL = append(normWL, norm)
	}
	cfg.Whitelist = normWL
	return cfg, nil
}

// LoadIPBlockSettings 从 settings 表加载来源 IP 屏蔽设置，缺省回退默认值，兼容旧库中的 auto_enabled 字段。
func (s *Store) LoadIPBlockSettings(ctx context.Context) IPBlockSettings {
	def := DefaultIPBlockSettings()
	if s == nil {
		return def
	}
	raw, err := s.GetSetting(ctx, SettingIPBlockSettings)
	if err != nil || strings.TrimSpace(raw) == "" {
		return def
	}
	var wireCfg struct {
		AutoMode      string   `json:"auto_mode"`
		AutoEnabled   *bool    `json:"auto_enabled"` // 兼容旧库字段：true 视为 enforce
		FailThreshold int      `json:"fail_threshold"`
		ScanPorts     int      `json:"scan_ports"`
		WindowMin     int      `json:"window_min"`
		BanMin        int      `json:"ban_min"`
		AutoScope     string   `json:"auto_scope"`
		KnownIPDays   *int     `json:"known_ip_days"`
		IPv6Prefix    int      `json:"ipv6_prefix"`
		Whitelist     []string `json:"whitelist"`
	}
	if err := json.Unmarshal([]byte(raw), &wireCfg); err != nil {
		return def
	}
	cfg := IPBlockSettings{
		AutoMode:      strings.TrimSpace(wireCfg.AutoMode),
		FailThreshold: wireCfg.FailThreshold,
		ScanPorts:     wireCfg.ScanPorts,
		WindowMin:     wireCfg.WindowMin,
		BanMin:        wireCfg.BanMin,
		AutoScope:     wireCfg.AutoScope,
		KnownIPDays:   def.KnownIPDays,
		IPv6Prefix:    wireCfg.IPv6Prefix,
		Whitelist:     wireCfg.Whitelist,
	}
	if cfg.AutoMode == "" && wireCfg.AutoEnabled != nil && *wireCfg.AutoEnabled {
		cfg.AutoMode = IPBlockAutoModeEnforce
	}
	if wireCfg.KnownIPDays != nil {
		cfg.KnownIPDays = *wireCfg.KnownIPDays
	}
	if cfg.FailThreshold == 0 {
		cfg.FailThreshold = def.FailThreshold
	}
	if cfg.ScanPorts == 0 {
		cfg.ScanPorts = def.ScanPorts
	}
	if cfg.WindowMin == 0 {
		cfg.WindowMin = def.WindowMin
	}
	if cfg.BanMin == 0 {
		cfg.BanMin = def.BanMin
	}
	if cfg.AutoScope == "" {
		cfg.AutoScope = def.AutoScope
	}
	if cfg.IPv6Prefix == 0 {
		cfg.IPv6Prefix = def.IPv6Prefix
	}
	if cfg.Whitelist == nil {
		cfg.Whitelist = []string{}
	}
	valid, err := ValidateIPBlockSettings(cfg)
	if err != nil {
		return def
	}
	return valid
}

// SaveIPBlockSettings 校验并持久化来源 IP 屏蔽设置。
func (s *Store) SaveIPBlockSettings(ctx context.Context, cfg IPBlockSettings) (IPBlockSettings, error) {
	valid, err := ValidateIPBlockSettings(cfg)
	if err != nil {
		return IPBlockSettings{}, err
	}
	b, err := json.Marshal(valid)
	if err != nil {
		return IPBlockSettings{}, fmt.Errorf("store: marshal ip_block_settings: %w", err)
	}
	if err := s.SetSetting(ctx, SettingIPBlockSettings, string(b)); err != nil {
		return IPBlockSettings{}, err
	}
	return valid, nil
}

// LoadIPBlockRevision 读取持久化在 settings 中的最近一次 IP 屏蔽下发版本号。
func (s *Store) LoadIPBlockRevision(ctx context.Context) int64 {
	if s == nil {
		return 0
	}
	raw, err := s.GetSetting(ctx, SettingIPBlockRevision)
	if err != nil || strings.TrimSpace(raw) == "" {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// SaveIPBlockRevision 持久化单调递增的 IP 屏蔽下发版本号（按数值只增不减，防止并发写入反序导致水位倒退，B-L05）。
func (s *Store) SaveIPBlockRevision(ctx context.Context, rev int64) error {
	if s == nil || rev <= 0 {
		return nil
	}
	_, err := s.DB.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = CASE
		   WHEN CAST(excluded.value AS INTEGER) > CAST(settings.value AS INTEGER) THEN excluded.value
		   ELSE settings.value
		 END`,
		SettingIPBlockRevision, strconv.FormatInt(rev, 10),
	)
	if err != nil {
		return fmt.Errorf("store: save ip_block_revision: %w", err)
	}
	s.onSettingWritten(SettingIPBlockRevision)
	return nil
}
