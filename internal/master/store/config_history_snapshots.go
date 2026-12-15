package store

import (
	"encoding/json"
	"strings"
)

// ---------- 各配置对象的标准化快照构造 ----------

// InboundSnapshot 用于 config_history 的入站快照（不含易变时间戳，settings 展开为对象）。
type InboundSnapshot struct {
	ID        int64           `json:"id"`
	NodeID    int64           `json:"node_id"`
	Tag       string          `json:"tag"`
	Name      string          `json:"name"`
	Protocol  string          `json:"protocol"`
	Listen     string          `json:"listen"`
	Port       int             `json:"port"`
	PublicPort int             `json:"public_port,omitempty"`
	Settings   json.RawMessage `json:"settings"`
	AccessLog bool            `json:"access_log"`
	Enabled   bool            `json:"enabled"`
	Sort      int             `json:"sort"`
}

func makeInboundSnapshot(inb Inbound) InboundSnapshot {
	return InboundSnapshot{
		ID:        inb.ID,
		NodeID:    inb.NodeID,
		Tag:       inb.Tag,
		Name:      inb.Name,
		Protocol:  inb.Protocol,
		Listen:     inb.Listen,
		Port:       inb.Port,
		PublicPort: inb.PublicPort,
		Settings:   ParseRawOrEmptyObject(inb.SettingsJSON),
		AccessLog: inb.AccessLog,
		Enabled:   inb.Enabled,
		Sort:      inb.Sort,
	}
}

// ForwardSnapshot 用于 config_history 的转发快照。
type ForwardSnapshot struct {
	ID             int64           `json:"id"`
	NodeID         int64           `json:"node_id"`
	Name           string          `json:"name"`
	Listen         string          `json:"listen"`
	SendThrough    string          `json:"send_through,omitempty"`
	Port           int             `json:"port"`
	PublicPort     int             `json:"public_port,omitempty"`
	PortSpan       int             `json:"port_span"`
	Network        string          `json:"network"`
	Targets        json.RawMessage `json:"targets"`
	HealthCheck    bool            `json:"health_check"`
	ConnLog        bool            `json:"conn_log"`
	UDPIdleSec     int             `json:"udp_idle_sec"`
	Enabled        bool            `json:"enabled"`
	Remark         string          `json:"remark"`
	RelayInboundID  *int64          `json:"relay_inbound_id,omitempty"`
	RelayForwardID  *int64          `json:"relay_forward_id,omitempty"`
	RelayTargetHost string          `json:"relay_target_host,omitempty"`
}

func makeForwardSnapshot(f Forward) ForwardSnapshot {
	targets := json.RawMessage("[]")
	if len(f.Targets) > 0 {
		if b, err := json.Marshal(f.Targets); err == nil {
			targets = b
		}
	} else if trimmed := strings.TrimSpace(f.TargetsJSON); trimmed != "" && json.Valid([]byte(trimmed)) {
		targets = json.RawMessage(trimmed)
	}
	span := f.PortSpan
	if span < 1 {
		span = 1
	}
	return ForwardSnapshot{
		ID:             f.ID,
		NodeID:         f.NodeID,
		Name:           f.Name,
		Listen:         f.Listen,
		SendThrough:    f.SendThrough,
		Port:           f.Port,
		PublicPort:     f.PublicPort,
		PortSpan:       span,
		Network:        f.Network,
		Targets:        targets,
		HealthCheck:    f.HealthCheck,
		ConnLog:        f.ConnLog,
		UDPIdleSec:     f.UDPIdleSec,
		Enabled:        f.Enabled,
		Remark:         f.Remark,
		RelayInboundID:  f.RelayInboundID,
		RelayForwardID:  f.RelayForwardID,
		RelayTargetHost: f.RelayTargetHost,
	}
}

// OutboundSnapshot 用于 config_history 的出站快照。
type OutboundSnapshot struct {
	ID              int64           `json:"id"`
	Name            string          `json:"name"`
	Type            string          `json:"type"`
	NodeID          *int64          `json:"node_id,omitempty"`
	TargetInboundID *int64          `json:"target_inbound_id,omitempty"`
	ViaUserID       *int64          `json:"via_user_id,omitempty"`
	Settings        json.RawMessage `json:"settings"`
}

func makeOutboundSnapshot(o Outbound) OutboundSnapshot {
	return OutboundSnapshot{
		ID:              o.ID,
		Name:            o.Name,
		Type:            o.Type,
		NodeID:          o.NodeID,
		TargetInboundID: o.TargetInboundID,
		ViaUserID:       o.ViaUserID,
		Settings:        ParseRawOrEmptyObject(o.SettingsJSON),
	}
}

// RouteRuleSnapshot 用于 config_history 的单条分流规则快照（不含易变命中计数）。
type RouteRuleSnapshot struct {
	Position   int             `json:"position"`
	Enabled    bool            `json:"enabled"`
	Outbound   string          `json:"outbound"`
	Conditions json.RawMessage `json:"conditions"`
	Remark     string          `json:"remark"`
}

// RouteSetSnapshot 用于 config_history 的分流规则集快照（含全部规则）。
type RouteSetSnapshot struct {
	ID              int64               `json:"id"`
	Name            string              `json:"name"`
	DefaultOutbound string              `json:"default_outbound"`
	DomainStrategy  string              `json:"domain_strategy"`
	Sniffing        json.RawMessage     `json:"sniffing"`
	Rules           []RouteRuleSnapshot `json:"rules"`
}

func makeRouteSetSnapshot(rs RouteSet, rules []RouteRule) RouteSetSnapshot {
	rsRules := make([]RouteRuleSnapshot, 0, len(rules))
	for _, r := range rules {
		rsRules = append(rsRules, RouteRuleSnapshot{
			Position:   r.Position,
			Enabled:    r.Enabled,
			Outbound:   r.Outbound,
			Conditions: ParseRawOrEmptyObject(r.ConditionsJSON),
			Remark:     r.Remark,
		})
	}
	return RouteSetSnapshot{
		ID:              rs.ID,
		Name:            rs.Name,
		DefaultOutbound: rs.DefaultOutbound,
		DomainStrategy:  rs.DomainStrategy,
		Sniffing:        ParseRawOrEmptyObject(rs.SniffingJSON),
		Rules:           rsRules,
	}
}

// PlanSnapshot 用于 config_history 的套餐快照。
type PlanSnapshot struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	QuotaBytes     int64   `json:"quota_bytes"`
	PeriodKind     string  `json:"period_kind"`
	PeriodDays     int     `json:"period_days"`
	ResetDay       int     `json:"reset_day"`
	CountMode      string  `json:"count_mode"`
	Multiplier     float64 `json:"multiplier"`
	RateMbps       float64 `json:"rate_mbps"`
	MaxConns       int     `json:"max_conns"`
	MaxOnlineIPs   int     `json:"max_online_ips"`
	OnlineIPAction string  `json:"online_ip_action"`
	DurationDays   int     `json:"duration_days"`
	Sort           int     `json:"sort"`
	Note           string  `json:"note"`
	SubNodeIDs     []int64 `json:"sub_node_ids"`
}

func makePlanSnapshot(p Plan) PlanSnapshot {
	sns := p.SubNodeIDs
	if sns == nil {
		sns = []int64{}
	}
	action := p.OnlineIPAction
	if action == "" {
		action = "alert"
	}
	return PlanSnapshot{
		ID:             p.ID,
		Name:           p.Name,
		QuotaBytes:     p.QuotaBytes,
		PeriodKind:     p.PeriodKind,
		PeriodDays:     p.PeriodDays,
		ResetDay:       p.ResetDay,
		CountMode:      p.CountMode,
		Multiplier:     p.Multiplier,
		RateMbps:       p.RateMbps,
		MaxConns:       p.MaxConns,
		MaxOnlineIPs:   p.MaxOnlineIPs,
		OnlineIPAction: action,
		DurationDays:   p.DurationDays,
		Sort:           p.Sort,
		Note:           p.Note,
		SubNodeIDs:     sns,
	}
}

// AccessRuleSnapshot 用于 config_history 的访问控制规则快照（V9C）。
type AccessRuleSnapshot struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	MatchType string `json:"match_type"`
	Pattern   string `json:"pattern"`
	Action    string `json:"action"`
	ScopeType string `json:"scope_type"`
	ScopeID   int64  `json:"scope_id"`
	Priority  int    `json:"priority"`
	Enabled   bool   `json:"enabled"`
	Remark    string `json:"remark"`
}

func makeAccessRuleSnapshot(r AccessRule) AccessRuleSnapshot {
	return AccessRuleSnapshot{
		ID:        r.ID,
		Name:      r.Name,
		MatchType: r.MatchType,
		Pattern:   r.Pattern,
		Action:    r.Action,
		ScopeType: r.ScopeType,
		ScopeID:   r.ScopeID,
		Priority:  r.Priority,
		Enabled:   r.Enabled,
		Remark:    r.Remark,
	}
}

// NodeSnapshot 用于 config_history 的节点配置快照（不含实时心跳/流量状态，token 以哈希占位）。
type NodeSnapshot struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	Address         string `json:"address"`
	RelayAddress    string `json:"relay_address"`
	EgressIPs       string `json:"egress_ips,omitempty"`
	CountryCode     string `json:"country_code"`
	Enabled         bool   `json:"enabled"`
	Sort            int    `json:"sort"`
	RouteSetID      *int64 `json:"route_set_id,omitempty"`
	QuotaBytes      int64  `json:"quota_bytes"`
	QuotaResetDay   int    `json:"quota_reset_day"`
	QuotaMode       string `json:"quota_mode"`
	QuotaCalibBytes int64  `json:"quota_calib_bytes"`
	QuotaAction     string `json:"quota_action"`
	RenewPrice      string `json:"renew_price"`
	RenewAt         int64  `json:"renew_at"`
	TokenHash       string `json:"token_hash,omitempty"`
}

func makeNodeSnapshot(n Node) NodeSnapshot {
	return NodeSnapshot{
		ID:              n.ID,
		Name:            n.Name,
		Address:         n.Address,
		RelayAddress:    n.RelayAddress,
		EgressIPs:       n.EgressIPs,
		CountryCode:     n.CountryCode,
		Enabled:         n.Enabled,
		Sort:            n.Sort,
		RouteSetID:      n.RouteSetID,
		QuotaBytes:      n.QuotaBytes,
		QuotaResetDay:   n.QuotaResetDay,
		QuotaMode:       n.QuotaMode,
		QuotaCalibBytes: n.QuotaCalibBytes,
		QuotaAction:     n.QuotaAction,
		RenewPrice:      n.RenewPrice,
		RenewAt:         n.RenewAt,
		TokenHash:       n.TokenHash,
	}
}

func int64PtrEqual(a, b *int64) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func nodeSnapshotsEqual(a, b NodeSnapshot) bool {
	return a.ID == b.ID &&
		a.Name == b.Name &&
		a.Address == b.Address &&
		a.RelayAddress == b.RelayAddress &&
		a.EgressIPs == b.EgressIPs &&
		a.CountryCode == b.CountryCode &&
		a.Enabled == b.Enabled &&
		a.Sort == b.Sort &&
		int64PtrEqual(a.RouteSetID, b.RouteSetID) &&
		a.QuotaBytes == b.QuotaBytes &&
		a.QuotaResetDay == b.QuotaResetDay &&
		a.QuotaMode == b.QuotaMode &&
		a.QuotaCalibBytes == b.QuotaCalibBytes &&
		a.QuotaAction == b.QuotaAction &&
		a.RenewPrice == b.RenewPrice &&
		a.RenewAt == b.RenewAt &&
		a.TokenHash == b.TokenHash
}
