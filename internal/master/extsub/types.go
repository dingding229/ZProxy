// Package extsub 实现用户门户「外部代理来源与订阅合并」功能（SSRF 防护拉取、多格式解析、处理流水线与定时刷新调度）。
// 本包完全基于公开协议与客户端格式规范自主实现，未复制或改写任何第三方 AGPL 代码。
package extsub

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"zproxy/internal/master/subscription"
)

const (
	SettingEnabled           = "portal.ext_sources_enabled"
	SettingMaxSources        = "portal.ext_sources_max_sources"
	SettingMaxNodes          = "portal.ext_sources_max_nodes"
	SettingMaxBytes          = "portal.ext_sources_max_bytes"
	SettingFetchTimeoutSec   = "portal.ext_sources_fetch_timeout_sec"
	SettingMinRefreshMin     = "portal.ext_sources_min_refresh_min"
	SettingDefaultRefreshMin = "portal.ext_sources_default_refresh_min"

	DefaultMaxSources        = 10
	DefaultMaxNodes          = 500
	DefaultMaxBytes          = 2 * 1024 * 1024 // 2 MiB
	DefaultFetchTimeoutSec   = 15
	DefaultMinRefreshMin     = 30
	DefaultDefaultRefreshMin = 360 // 6 小时

	MaxRegexLen       = 512
	MaxRenameRules    = 20
	MaxSourceName     = 64
	MaxManualBytes    = 2 * 1024 * 1024
	MaxRawParsedNodes = 5000
	MaxSkippedNodes   = 500
	MaxNodeNameLen    = 256
	MaxCacheJSONBytes = 4 * 1024 * 1024 // 4 MiB 解密后缓存 JSON 上限（CS03）
	WatchdogJobName   = "extsub_refresh"
)

// EffectiveAllowed 是全系统唯一的外部订阅权限判定函数（CS05）：
// 全局开关表示「默认权限」：allow 覆盖全局关闭，deny 覆盖全局开启，inherit 跟随全局。
func EffectiveAllowed(globalEnabled bool, userAllowed string) bool {
	switch userAllowed {
	case "allow":
		return true
	case "deny":
		return false
	default:
		return globalEnabled
	}
}

// ParseStatus 区分外部订阅解析结果状态（C07）。
type ParseStatus string

const (
	ParseOK           ParseStatus = "ok"
	ParseEmptySource  ParseStatus = "empty_source"
	ParseUnrecognized ParseStatus = "unrecognized"
	ParseMalformed    ParseStatus = "malformed"
)

// ParseResult 表示 ParseContent 的完整解析状态与节点包（C07）。
type ParseResult struct {
	Status ParseStatus
	Bundle ParsedBundle
	Error  string
}

var (
	ErrFeatureDisabled = errors.New("extsub: feature disabled")
	ErrRateLimited     = errors.New("extsub: rate limited")
	ErrLimitExceeded   = errors.New("extsub: limit exceeded")
	ErrInvalidInput    = errors.New("extsub: invalid input")
)

// Limits 表示管理员配置的外部订阅全局限额。
type Limits struct {
	MaxSources        int `json:"max_sources"`
	MaxNodes          int `json:"max_nodes"`
	MaxBytes          int `json:"max_bytes"`
	FetchTimeoutSec   int `json:"fetch_timeout_sec,omitempty"`
	MinRefreshMin     int `json:"min_refresh_min"`
	DefaultRefreshMin int `json:"default_refresh_min,omitempty"`
}

// DefaultLimits 返回默认限额配置。
func DefaultLimits() Limits {
	return Limits{
		MaxSources:        DefaultMaxSources,
		MaxNodes:          DefaultMaxNodes,
		MaxBytes:          DefaultMaxBytes,
		FetchTimeoutSec:   DefaultFetchTimeoutSec,
		MinRefreshMin:     DefaultMinRefreshMin,
		DefaultRefreshMin: DefaultDefaultRefreshMin,
	}
}

// RenameRule 表示单条节点名称正则替换规则。
type RenameRule struct {
	Pattern string `json:"pattern"`
	Replace string `json:"replace"`
}

// Options 表示单个外部来源的处理流水线选项。
type Options struct {
	removed      map[string]bool
	Prefix       string       `json:"prefix,omitempty"`
	Suffix       string       `json:"suffix,omitempty"`
	IncludeRegex string       `json:"include_regex,omitempty"`
	ExcludeRegex string       `json:"exclude_regex,omitempty"`
	RenameRules  []RenameRule `json:"rename_rules,omitempty"`
	Dedupe       bool         `json:"dedupe,omitempty"`
	UDPOverride  *bool        `json:"udp_override,omitempty"`
}

// ParseOptionsJSON 解析数据库存储的 options_json。
func ParseOptionsJSON(raw string) Options {
	var opts Options
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &opts)
	}
	if opts.RenameRules == nil {
		opts.RenameRules = []RenameRule{}
	}
	return opts
}

// ValidateOptions 校验处理选项（正则长度与合法性、重命名规则上限）。
func ValidateOptions(opts Options) error {
	if len(opts.Prefix) > 64 {
		return fmt.Errorf("%w: 前缀长度不能超过 64 字节", ErrInvalidInput)
	}
	if len(opts.Suffix) > 64 {
		return fmt.Errorf("%w: 后缀长度不能超过 64 字节", ErrInvalidInput)
	}
	if len(opts.IncludeRegex) > MaxRegexLen {
		return fmt.Errorf("%w: 包含正则长度不能超过 %d 字符", ErrInvalidInput, MaxRegexLen)
	}
	if opts.IncludeRegex != "" {
		if _, err := regexp.Compile(opts.IncludeRegex); err != nil {
			return fmt.Errorf("%w: 包含正则语法错误: %v", ErrInvalidInput, err)
		}
	}
	if len(opts.ExcludeRegex) > MaxRegexLen {
		return fmt.Errorf("%w: 排除正则长度不能超过 %d 字符", ErrInvalidInput, MaxRegexLen)
	}
	if opts.ExcludeRegex != "" {
		if _, err := regexp.Compile(opts.ExcludeRegex); err != nil {
			return fmt.Errorf("%w: 排除正则语法错误: %v", ErrInvalidInput, err)
		}
	}
	if len(opts.RenameRules) > MaxRenameRules {
		return fmt.Errorf("%w: 重命名规则最多 %d 条", ErrInvalidInput, MaxRenameRules)
	}
	for i, r := range opts.RenameRules {
		if len(r.Pattern) == 0 || len(r.Pattern) > MaxRegexLen {
			return fmt.Errorf("%w: 第 %d 条重命名规则正则长度须为 1–%d 字符", ErrInvalidInput, i+1, MaxRegexLen)
		}
		if len(r.Replace) > MaxRegexLen {
			return fmt.Errorf("%w: 第 %d 条重命名规则替换内容长度不能超过 %d 字符", ErrInvalidInput, i+1, MaxRegexLen)
		}
		if _, err := regexp.Compile(r.Pattern); err != nil {
			return fmt.Errorf("%w: 第 %d 条重命名规则正则语法错误: %v", ErrInvalidInput, i+1, err)
		}
	}
	return nil
}

// SkippedNode 记录解析阶段因协议不支持或字段无效而被跳过的节点。
type SkippedNode struct {
	Line   int    `json:"line,omitempty"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Server string `json:"server"`
	Port   int    `json:"port"`
	Reason string `json:"reason"`
}

// ParsedBundle 是一次解析并经过来源流水线处理后的完整结果（存入 user_ext_cache）。
type ParsedBundle struct {
	positions []int               // 原始行或数组下标，仅手动编辑使用，不进缓存
	Nodes     []subscription.Node `json:"nodes"`
	Skipped   []SkippedNode       `json:"skipped"`
}

// PreviewNodeDTO 对应第 7 节接口契约：
// [{name,type,server,port,supported_targets[],skipped_reason?,line?}]
type PreviewNodeDTO struct {
	Key              string   `json:"key,omitempty"`
	Removed          bool     `json:"removed,omitempty"`
	Line             int      `json:"line,omitempty"`
	Name             string   `json:"name"`
	Type             string   `json:"type"`
	Server           string   `json:"server"`
	Port             int      `json:"port"`
	SupportedTargets []string `json:"supported_targets"`
	SkippedReason    string   `json:"skipped_reason,omitempty"`
}

// BuildPreviewDTOs 将 ParsedBundle 转换为节点预览列表。
func BuildPreviewDTOs(b ParsedBundle) []PreviewNodeDTO {
	out := make([]PreviewNodeDTO, 0, len(b.Nodes)+len(b.Skipped))
	for _, n := range b.Nodes {
		targets := subscription.SupportedTargetsForNode(n)
		if targets == nil {
			targets = []string{}
		}
		out = append(out, PreviewNodeDTO{
			Name:             n.Name,
			Type:             n.Protocol,
			Server:           n.Server,
			Port:             n.Port,
			SupportedTargets: targets,
		})
	}
	for _, sk := range b.Skipped {
		out = append(out, PreviewNodeDTO{
			Line:             sk.Line,
			Name:             sk.Name,
			Type:             sk.Type,
			Server:           sk.Server,
			Port:             sk.Port,
			SupportedTargets: []string{},
			SkippedReason:    sk.Reason,
		})
	}
	return out
}
