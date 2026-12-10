package store

import (
	"context"
	"encoding/json"
	"strings"
)

const (
	SettingPortalPath         = "portal_path"
	SettingStatusPageEnabled  = "status_page_enabled"
	SettingStatusPageTitle    = "status_page_title"
	SettingStatusPageSubtitle = "status_page_subtitle"
	SettingStatusPageNodes    = "status_page_nodes"
	SettingStatusPageFields   = "status_page_fields"

	DefaultStatusPageTitle = "服务器状态"
)

// StatusPageNodeItem 配置状态页中展示的单个主机条目（按数组顺序展示）。
type StatusPageNodeItem struct {
	NodeID      int64  `json:"node_id"`
	Alias       string `json:"alias"`
	RegionLabel string `json:"region_label,omitempty"`
}

// StatusPageFields 控制状态页公开接口返回哪些监控字段。
type StatusPageFields struct {
	Online   bool `json:"online"`
	CPU      bool `json:"cpu"`
	Mem      bool `json:"mem"`
	Disk     bool `json:"disk"`
	Uptime   bool `json:"uptime"`
	Load     bool `json:"load"`
	NetSpeed bool `json:"net_speed"`
	Traffic  bool `json:"traffic"`
	Region   bool `json:"region"`
}

// DefaultStatusPageFields 返回默认字段开关（默认开：在线/CPU/内存/磁盘/运行时长/负载；默认关：网速/累计流量/地区标签）。
func DefaultStatusPageFields() StatusPageFields {
	return StatusPageFields{
		Online:   true,
		CPU:      true,
		Mem:      true,
		Disk:     true,
		Uptime:   true,
		Load:     true,
		NetSpeed: false,
		Traffic:  false,
		Region:   false,
	}
}

// StatusPageConfig 聚合状态页全部配置项。
type StatusPageConfig struct {
	Enabled  bool                 `json:"status_page_enabled"`
	Title    string               `json:"status_page_title"`
	Subtitle string               `json:"status_page_subtitle"`
	Nodes    []StatusPageNodeItem `json:"status_page_nodes"`
	Fields   StatusPageFields     `json:"status_page_fields"`
}

// DefaultStatusPageConfig 返回默认关闭状态下的完整配置。
func DefaultStatusPageConfig() StatusPageConfig {
	return StatusPageConfig{
		Enabled:  false,
		Title:    DefaultStatusPageTitle,
		Subtitle: "",
		Nodes:    []StatusPageNodeItem{},
		Fields:   DefaultStatusPageFields(),
	}
}

// LoadStatusPageConfig 从 settings 表读取状态页全部配置（未配置项自动回退默认值）。
func (s *Store) LoadStatusPageConfig(ctx context.Context) (StatusPageConfig, error) {
	cfg := DefaultStatusPageConfig()
	if s == nil {
		return cfg, nil
	}
	if raw, err := s.GetSetting(ctx, SettingStatusPageEnabled); err != nil {
		return cfg, err
	} else if strings.EqualFold(strings.TrimSpace(raw), "true") || strings.TrimSpace(raw) == "1" {
		cfg.Enabled = true
	}
	if raw, err := s.GetSetting(ctx, SettingStatusPageTitle); err != nil {
		return cfg, err
	} else if t := strings.TrimSpace(raw); t != "" && t != "Server Status" {
		cfg.Title = t
	}
	if raw, err := s.GetSetting(ctx, SettingStatusPageSubtitle); err != nil {
		return cfg, err
	} else {
		cfg.Subtitle = strings.TrimSpace(raw)
	}
	if raw, err := s.GetSetting(ctx, SettingStatusPageNodes); err != nil {
		return cfg, err
	} else if strings.TrimSpace(raw) != "" {
		var nodes []StatusPageNodeItem
		if err := json.Unmarshal([]byte(raw), &nodes); err == nil && nodes != nil {
			cfg.Nodes = nodes
		}
	}
	if raw, err := s.GetSetting(ctx, SettingStatusPageFields); err != nil {
		return cfg, err
	} else if strings.TrimSpace(raw) != "" {
		fields := DefaultStatusPageFields()
		if err := json.Unmarshal([]byte(raw), &fields); err == nil {
			cfg.Fields = fields
		}
	}
	return cfg, nil
}
