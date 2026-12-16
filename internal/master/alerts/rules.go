package alerts

import (
	"encoding/json"
	"fmt"
	"sort"
)

// EventSpec 描述单类事件的静态元数据与默认规则配置。
type EventSpec struct {
	Type            string          `json:"event_type"`
	Category        string          `json:"category"` // node | user | cert | probe | security | access
	Label           string          `json:"label"`
	Description     string          `json:"description"`
	DefaultEnabled  bool            `json:"default_enabled"`
	DefaultCooldown int             `json:"default_cooldown_minutes"`
	DefaultThresh   json.RawMessage `json:"default_threshold"`
	IsRecovery      bool            `json:"is_recovery"`
	ThresholdKind   string          `json:"threshold_kind"` // none | minutes | percents | days | consecutive | login_failed
}

// RuleView 是返回给前端的完整事件规则视图（合并默认元数据与持久化配置）。
type RuleView struct {
	EventType       string          `json:"event_type"`
	Category        string          `json:"category"`
	Label           string          `json:"label"`
	Description     string          `json:"description"`
	IsRecovery      bool            `json:"is_recovery"`
	ThresholdKind   string          `json:"threshold_kind"`
	Enabled         bool            `json:"enabled"`
	ChannelIDs      []int64         `json:"channel_ids"`
	Threshold       json.RawMessage `json:"threshold"`
	CooldownMinutes int             `json:"cooldown_minutes"`
	UpdatedAt       int64           `json:"updated_at"`
}

// ThresholdConfig 解析各类型阈值配置。
type ThresholdConfig struct {
	Minutes       int   `json:"minutes,omitempty"`
	Percents      []int `json:"percents,omitempty"`
	Days          int   `json:"days,omitempty"`
	Consecutive   int   `json:"consecutive,omitempty"`
	Count         int   `json:"count,omitempty"`
	WindowMinutes int   `json:"window_minutes,omitempty"`
}

var eventSpecs = []EventSpec{
	{
		Type:            EventNodeOffline,
		Category:        "node",
		Label:           "服务器离线",
		Description:     "服务器持续离线达到指定分钟数时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{"minutes":3}`),
		ThresholdKind:   "minutes",
	},
	{
		Type:            EventNodeRecovered,
		Category:        "node",
		Label:           "服务器恢复在线",
		Description:     "曾触发离线告警的服务器恢复在线时通知（总是发送，不受冷却抑制）",
		DefaultEnabled:  true,
		DefaultCooldown: 0,
		DefaultThresh:   json.RawMessage(`{}`),
		IsRecovery:      true,
		ThresholdKind:   "none",
	},
	{
		Type:            EventConfigApplyFailed,
		Category:        "node",
		Label:           "Agent 配置下发失败",
		Description:     "Agent 上报 config.result 包含错误时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventKernelCrash,
		Category:        "node",
		Label:           "Agent / 内核异常退出",
		Description:     "检测到 Agent 意外重启或子进程/内核异常退出时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventNodeQuota,
		Category:        "node",
		Label:           "服务器月流量额度告警",
		Description:     "服务器月流量达到设定百分比阈值时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{"percents":[80,100]}`),
		ThresholdKind:   "percents",
	},
	{
		Type:            EventUserTraffic,
		Category:        "user",
		Label:           "用户流量阈值告警",
		Description:     "用户套餐流量使用达到设定百分比时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{"percents":[80,100]}`),
		ThresholdKind:   "percents",
	},
	{
		Type:            EventUserExpiring,
		Category:        "user",
		Label:           "用户套餐即将到期",
		Description:     "用户套餐距离到期不足设定天数时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{"days":3}`),
		ThresholdKind:   "days",
	},
	{
		Type:            EventUserExpired,
		Category:        "user",
		Label:           "用户套餐已到期",
		Description:     "用户套餐过期停用时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventCertExpiring,
		Category:        "cert",
		Label:           "证书即将到期",
		Description:     "托管证书距离过期不足设定天数时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{"days":14}`),
		ThresholdKind:   "days",
	},
	{
		Type:            EventCertRenewFailed,
		Category:        "cert",
		Label:           "证书自动续期失败",
		Description:     "ACME 证书续期任务失败时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventProbeFailed,
		Category:        "probe",
		Label:           "线路质量探测连续失败",
		Description:     "同一服务器到同一探测目标连续失败达到 N 次时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{"consecutive":3}`),
		ThresholdKind:   "consecutive",
	},
	{
		Type:            EventOnlineIPExceeded,
		Category:        "access",
		Label:           "用户在线 IP 超限",
		Description:     "用户同时在线来源 IP 数量超过上限时告警（默认关闭）",
		DefaultEnabled:  false,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventAccessRuleHit,
		Category:        "access",
		Label:           "访问控制规则命中",
		Description:     "用户连接命中访问控制拦截/记录规则时告警（默认关闭）",
		DefaultEnabled:  false,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventAdminLoginNewIP,
		Category:        "security",
		Label:           "管理员新 IP 登录",
		Description:     "管理员从历史未出现过的来源 IP 登录成功时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventAdminLoginFailed,
		Category:        "security",
		Label:           "管理员登录失败多次",
		Description:     "指定时间窗口内管理员登录连续失败达到阈值时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{"count":5,"window_minutes":10}`),
		ThresholdKind:   "login_failed",
	},
	{
		Type:            EventAdminPathChanged,
		Category:        "security",
		Label:           "管理后台路径变更",
		Description:     "管理员修改或回滚后台访问路径（admin_path）时发送通知",
		DefaultEnabled:  true,
		DefaultCooldown: 0,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventMasterUpdateAvailable,
		Category:        "security",
		Label:           "主控发现新版本",
		Description:     "后台检查到主控有可用的新版本发布时发送通知（每个版本仅通知一次）",
		DefaultEnabled:  true,
		DefaultCooldown: 0,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventSubscriptionLeak,
		Category:        "security",
		Label:           "订阅疑似泄露",
		Description:     "用户在统计窗口内从多个不同来源 IP 或国家拉取订阅时告警（24 小时内每用户最多一次）",
		DefaultEnabled:  true,
		DefaultCooldown: 1440,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventBackupUploadFailed,
		Category:        "system",
		Label:           "远程备份上传失败",
		Description:     "本地备份完成后自动上传至远程存储（S3 / WebDAV）连续重试失败时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 30,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventIPBlockAutoBan,
		Category:        "security",
		Label:           "来源 IP 自动屏蔽",
		Description:     "来源 IP 在统计窗口内认证失败次数或探测端口数达到阈值被自动屏蔽时告警（默认关闭）",
		DefaultEnabled:  false,
		DefaultCooldown: 10,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
	{
		Type:            EventPortGuardAlert,
		Category:        "security",
		Label:           "服务器端口防护异常",
		Description:     "服务器端口防护自动恢复（reverted）、发生错误（error）或被本机急救命令关闭（off_local）时告警",
		DefaultEnabled:  true,
		DefaultCooldown: 5,
		DefaultThresh:   json.RawMessage(`{}`),
		ThresholdKind:   "none",
	},
}

var eventSpecByType = func() map[string]EventSpec {
	m := make(map[string]EventSpec, len(eventSpecs))
	for _, s := range eventSpecs {
		m[s.Type] = s
	}
	return m
}()

// AllEventSpecs 返回按界面展示顺序排列的全部事件元数据。
func AllEventSpecs() []EventSpec {
	out := make([]EventSpec, len(eventSpecs))
	copy(out, eventSpecs)
	return out
}

// LookupEventSpec 查询指定事件类型的静态定义。
func LookupEventSpec(eventType string) (EventSpec, bool) {
	s, ok := eventSpecByType[eventType]
	return s, ok
}

// ValidateThreshold 校验并规范化指定事件类型的阈值 JSON。
func ValidateThreshold(spec EventSpec, raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return spec.DefaultThresh, nil
	}
	var cfg ThresholdConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("invalid threshold json: %w", err)
	}
	switch spec.ThresholdKind {
	case "none":
		return json.RawMessage(`{}`), nil
	case "minutes":
		if cfg.Minutes < 1 || cfg.Minutes > 1440 {
			return nil, fmt.Errorf("minutes must be between 1 and 1440")
		}
		b, _ := json.Marshal(map[string]int{"minutes": cfg.Minutes})
		return b, nil
	case "days":
		if cfg.Days < 1 || cfg.Days > 365 {
			return nil, fmt.Errorf("days must be between 1 and 365")
		}
		b, _ := json.Marshal(map[string]int{"days": cfg.Days})
		return b, nil
	case "consecutive":
		if cfg.Consecutive < 1 || cfg.Consecutive > 100 {
			return nil, fmt.Errorf("consecutive must be between 1 and 100")
		}
		b, _ := json.Marshal(map[string]int{"consecutive": cfg.Consecutive})
		return b, nil
	case "percents":
		if len(cfg.Percents) == 0 || len(cfg.Percents) > 10 {
			return nil, fmt.Errorf("percents must contain 1 to 10 values")
		}
		seen := make(map[int]bool, len(cfg.Percents))
		clean := make([]int, 0, len(cfg.Percents))
		for _, p := range cfg.Percents {
			if p < 1 || p > 100 {
				return nil, fmt.Errorf("each percent must be between 1 and 100")
			}
			if !seen[p] {
				seen[p] = true
				clean = append(clean, p)
			}
		}
		sort.Ints(clean)
		b, _ := json.Marshal(map[string][]int{"percents": clean})
		return b, nil
	case "login_failed":
		if cfg.Count < 1 || cfg.Count > 100 {
			return nil, fmt.Errorf("count must be between 1 and 100")
		}
		if cfg.WindowMinutes < 1 || cfg.WindowMinutes > 1440 {
			return nil, fmt.Errorf("window_minutes must be between 1 and 1440")
		}
		b, _ := json.Marshal(map[string]int{"count": cfg.Count, "window_minutes": cfg.WindowMinutes})
		return b, nil
	default:
		return json.RawMessage(`{}`), nil
	}
}

func parseThreshold(raw json.RawMessage, fallback json.RawMessage) ThresholdConfig {
	var cfg ThresholdConfig
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	var def ThresholdConfig
	if len(fallback) > 0 {
		_ = json.Unmarshal(fallback, &def)
	}
	if cfg.Minutes <= 0 {
		cfg.Minutes = def.Minutes
	}
	if len(cfg.Percents) == 0 {
		cfg.Percents = def.Percents
	}
	if cfg.Days <= 0 {
		cfg.Days = def.Days
	}
	if cfg.Consecutive <= 0 {
		cfg.Consecutive = def.Consecutive
	}
	if cfg.Count <= 0 {
		cfg.Count = def.Count
	}
	if cfg.WindowMinutes <= 0 {
		cfg.WindowMinutes = def.WindowMinutes
	}
	return cfg
}
