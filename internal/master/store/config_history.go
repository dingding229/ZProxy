package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	HistoryActionCreate   = "create"
	HistoryActionUpdate   = "update"
	HistoryActionDelete   = "delete"
	HistoryActionRollback = "rollback"

	SettingHistoryMaxPerObject = "config_history_max_per_object"
	SettingHistoryMaxDays      = "config_history_max_days"

	DefaultHistoryMaxPerObject = 100
	DefaultHistoryMaxDays      = 180

	RedactedPrefix = "[redacted:sha256:"
	RedactedSuffix = "]"
)

// HistoryRetention 描述配置变更历史的保留策略。
type HistoryRetention struct {
	MaxPerObject int `json:"max_per_object"`
	MaxDays      int `json:"max_days"`
}

// ConfigHistory 表示 config_history 表中的一条记录。
type ConfigHistory struct {
	ID         int64  `json:"id"`
	ObjectType string `json:"object_type"`
	ObjectID   string `json:"object_id"`
	ObjectName string `json:"object_name"`
	Action     string `json:"action"`
	BeforeJSON string `json:"before_json"`
	AfterJSON  string `json:"after_json"`
	Actor      string `json:"actor"`
	IP         string `json:"ip"`
	RollbackOf *int64 `json:"rollback_of,omitempty"`
	CreatedAt  int64  `json:"created_at"`
}

// ConfigHistoryFilter 控制变更历史列表查询条件。
type ConfigHistoryFilter struct {
	ObjectType string
	ObjectID   string
	Action     string
	Actor      string
	From       int64
	To         int64
	BeforeID   int64
	Limit      int
}

// ConfigHistoryInput 是写入一条变更历史时的入参。
type ConfigHistoryInput struct {
	ObjectType string
	ObjectID   string
	ObjectName string
	Action     string
	Before     any
	After      any
}

// HistoryMeta 通过 context 传递操作者、来源 IP 及回滚元信息。
type HistoryMeta struct {
	Actor          string
	IP             string
	ActionOverride string
	RollbackOf     int64
	Skip           bool
}

type historyMetaCtxKey struct{}

// WithHistoryMeta 将变更历史元信息附加到 ctx。
func WithHistoryMeta(ctx context.Context, meta HistoryMeta) context.Context {
	return context.WithValue(ctx, historyMetaCtxKey{}, meta)
}

// WithoutHistory 返回一个跳过写入 config_history 的 ctx（用于复合内部更新避免重复记录）。
func WithoutHistory(ctx context.Context) context.Context {
	meta := HistoryMetaFromContext(ctx)
	meta.Skip = true
	return WithHistoryMeta(ctx, meta)
}

// HistoryMetaFromContext 读取 ctx 中的变更历史元信息。
func HistoryMetaFromContext(ctx context.Context) HistoryMeta {
	if ctx == nil {
		return HistoryMeta{}
	}
	meta, _ := ctx.Value(historyMetaCtxKey{}).(HistoryMeta)
	return meta
}

// IsRedactedPlaceholder 判断字符串是否为敏感字段哈希占位符。
func IsRedactedPlaceholder(s string) bool {
	return strings.HasPrefix(s, RedactedPrefix) && strings.HasSuffix(s, RedactedSuffix) && len(s) > len(RedactedPrefix)+len(RedactedSuffix)
}

// RedactString 将敏感明文转换为确定性哈希占位符（空字符串与已占位值保持原样）。
func RedactString(s string) string {
	if s == "" || IsRedactedPlaceholder(s) {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return RedactedPrefix + hex.EncodeToString(sum[:6]) + RedactedSuffix
}

var sensitiveKeyTokens = []string{
	"password",
	"passwd",
	"secret",
	"private_key",
	"privatekey",
	"token",
	"psk",
	"preshared_key",
	"pre_shared_key",
	"key_pem",
	"decryption",
	"api_key",
	"apikey",
	"access_key",
	"credential",
	"enc_password",
	"enc_secret_key",
	"enc_pre_shared_key",
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	for _, tok := range sensitiveKeyTokens {
		if k == tok || strings.HasSuffix(k, "_"+tok) || strings.Contains(k, tok) {
			return true
		}
	}
	return false
}

func redactValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			if isSensitiveKey(k) {
				if s, ok := val.(string); ok {
					out[k] = RedactString(s)
					continue
				}
			}
			out[k] = redactValue(val)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = redactValue(elem)
		}
		return out
	default:
		return v
	}
}

// MarshalAndRedactSnapshot 将对象快照序列化为 JSON 并脱敏所有敏感字段。
func MarshalAndRedactSnapshot(v any) (string, error) {
	if v == nil {
		return "", nil
	}
	var raw []byte
	var err error
	switch tv := v.(type) {
	case json.RawMessage:
		if len(tv) == 0 || string(tv) == "null" {
			return "", nil
		}
		raw = tv
	case []byte:
		if len(tv) == 0 || string(tv) == "null" {
			return "", nil
		}
		raw = tv
	case string:
		trimmed := strings.TrimSpace(tv)
		if trimmed == "" || trimmed == "null" {
			return "", nil
		}
		raw = []byte(trimmed)
	default:
		raw, err = json.Marshal(v)
		if err != nil {
			return "", err
		}
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return "", err
	}
	if decoded == nil {
		return "", nil
	}
	redacted := redactValue(decoded)
	out, err := json.Marshal(redacted)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ParseRawOrEmptyObject 将 JSON 字符串解析为 json.RawMessage（无效或空时返回 "{}"），用于快照结构化展开。
func ParseRawOrEmptyObject(raw string) json.RawMessage {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return json.RawMessage("{}")
	}
	return json.RawMessage(trimmed)
}

func loadHistoryMaxPerObjectTx(ctx context.Context, tx *sql.Tx) int {
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, SettingHistoryMaxPerObject).Scan(&raw)
	if err == nil && raw != "" {
		if n, perr := strconv.Atoi(strings.TrimSpace(raw)); perr == nil && n > 0 {
			return n
		}
	}
	return DefaultHistoryMaxPerObject
}

// LoadHistoryRetention 加载配置变更历史的保留策略设置。
func (s *Store) LoadHistoryRetention(ctx context.Context) HistoryRetention {
	ret := HistoryRetention{
		MaxPerObject: DefaultHistoryMaxPerObject,
		MaxDays:      DefaultHistoryMaxDays,
	}
	if raw, err := s.GetSetting(ctx, SettingHistoryMaxPerObject); err == nil && raw != "" {
		if n, perr := strconv.Atoi(strings.TrimSpace(raw)); perr == nil && n > 0 {
			ret.MaxPerObject = n
		}
	}
	if raw, err := s.GetSetting(ctx, SettingHistoryMaxDays); err == nil && raw != "" {
		if n, perr := strconv.Atoi(strings.TrimSpace(raw)); perr == nil && n > 0 {
			ret.MaxDays = n
		}
	}
	return ret
}

// RecordConfigHistoryTx 在当前事务内写入一条配置变更历史，并按单对象上限裁剪旧记录。
// 对外暴露以便后续对象类型（如 V9C 访问规则）在自身事务内一行接入。
func RecordConfigHistoryTx(ctx context.Context, tx *sql.Tx, in ConfigHistoryInput) (int64, error) {
	meta := HistoryMetaFromContext(ctx)
	if meta.Skip {
		return 0, nil
	}
	if in.ObjectType == "" || in.ObjectID == "" {
		return 0, fmt.Errorf("store: config history requires object_type and object_id")
	}

	action := in.Action
	if meta.ActionOverride != "" {
		action = meta.ActionOverride
	}
	actor := meta.Actor
	if actor == "" {
		actor = "system"
	}

	beforeJSON, err := MarshalAndRedactSnapshot(in.Before)
	if err != nil {
		return 0, fmt.Errorf("store: marshal history before (%s/%s): %w", in.ObjectType, in.ObjectID, err)
	}
	afterJSON, err := MarshalAndRedactSnapshot(in.After)
	if err != nil {
		return 0, fmt.Errorf("store: marshal history after (%s/%s): %w", in.ObjectType, in.ObjectID, err)
	}

	var rollbackOf any
	if meta.RollbackOf > 0 {
		rollbackOf = meta.RollbackOf
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO config_history (object_type, object_id, object_name, action, before_json, after_json, actor, ip, rollback_of, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		in.ObjectType, in.ObjectID, in.ObjectName, action, beforeJSON, afterJSON, actor, meta.IP, rollbackOf, Now(),
	)
	if err != nil {
		return 0, fmt.Errorf("store: insert config_history (%s/%s): %w", in.ObjectType, in.ObjectID, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("store: config_history last insert id: %w", err)
	}

	maxPerObj := loadHistoryMaxPerObjectTx(ctx, tx)
	if maxPerObj > 0 {
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM config_history
			 WHERE object_type = ? AND object_id = ?
			   AND id NOT IN (
			     SELECT id FROM config_history
			      WHERE object_type = ? AND object_id = ?
			      ORDER BY id DESC
			      LIMIT ?
			   )`,
			in.ObjectType, in.ObjectID, in.ObjectType, in.ObjectID, maxPerObj,
		); err != nil {
			return 0, fmt.Errorf("store: prune config_history (%s/%s): %w", in.ObjectType, in.ObjectID, err)
		}
	}

	return id, nil
}

func scanConfigHistory(scan func(dest ...any) error) (ConfigHistory, error) {
	var h ConfigHistory
	var rollbackOf sql.NullInt64
	if err := scan(
		&h.ID, &h.ObjectType, &h.ObjectID, &h.ObjectName, &h.Action,
		&h.BeforeJSON, &h.AfterJSON, &h.Actor, &h.IP, &rollbackOf, &h.CreatedAt,
	); err != nil {
		return ConfigHistory{}, err
	}
	if rollbackOf.Valid {
		v := rollbackOf.Int64
		h.RollbackOf = &v
	}
	return h, nil
}

// GetConfigHistory 按 ID 查询单条配置变更历史。
func (s *Store) GetConfigHistory(ctx context.Context, id int64) (ConfigHistory, error) {
	h, err := scanConfigHistory(s.DB.QueryRowContext(ctx, `
		SELECT id, object_type, object_id, object_name, action, before_json, after_json, actor, ip, rollback_of, created_at
		  FROM config_history
		 WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return ConfigHistory{}, ErrNotFound
	}
	if err != nil {
		return ConfigHistory{}, fmt.Errorf("store: get config_history %d: %w", id, err)
	}
	return h, nil
}

// ListConfigHistory 按筛选条件游标分页查询配置变更历史。
func (s *Store) ListConfigHistory(ctx context.Context, f ConfigHistoryFilter) ([]ConfigHistory, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	query := `SELECT id, object_type, object_id, object_name, action, before_json, after_json, actor, ip, rollback_of, created_at
	            FROM config_history
	           WHERE 1 = 1`
	var args []any
	if f.ObjectType != "" {
		query += ` AND object_type = ?`
		args = append(args, f.ObjectType)
	}
	if f.ObjectID != "" {
		query += ` AND object_id = ?`
		args = append(args, f.ObjectID)
	}
	if f.Action != "" {
		query += ` AND action = ?`
		args = append(args, f.Action)
	}
	if f.Actor != "" {
		query += ` AND actor = ?`
		args = append(args, f.Actor)
	}
	if f.From > 0 {
		query += ` AND created_at >= ?`
		args = append(args, f.From)
	}
	if f.To > 0 {
		query += ` AND created_at <= ?`
		args = append(args, f.To)
	}
	if f.BeforeID > 0 {
		query += ` AND id < ?`
		args = append(args, f.BeforeID)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list config_history: %w", err)
	}
	defer rows.Close()
	out := make([]ConfigHistory, 0)
	for rows.Next() {
		h, err := scanConfigHistory(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan config_history: %w", err)
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list config_history rows: %w", err)
	}
	return out, nil
}

// CleanupConfigHistory 删除早于 cutoffUnix 的历史记录。
func (s *Store) CleanupConfigHistory(ctx context.Context, cutoffUnix int64) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM config_history WHERE created_at < ?`, cutoffUnix)
	if err != nil {
		return 0, fmt.Errorf("store: cleanup config_history: %w", err)
	}
	return res.RowsAffected()
}

// SetSettingsBatch 在同一事务内批量更新系统设置，并写入一条 setting 变更历史。
func (s *Store) SetSettingsBatch(ctx context.Context, updates map[string]string) error {
	if len(updates) == 0 {
		return nil
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin set settings batch: %w", err)
	}
	defer tx.Rollback()

	keys := make([]string, 0, len(updates))
	for k := range updates {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	before := make(map[string]string, len(keys))
	after := make(map[string]string, len(keys))
	changed := false
	for _, k := range keys {
		var oldVal string
		err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, k).Scan(&oldVal)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: read setting %q before update: %w", k, err)
		}
		newVal := updates[k]
		before[k] = oldVal
		after[k] = newVal
		if oldVal != newVal {
			changed = true
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			k, newVal,
		); err != nil {
			return fmt.Errorf("store: set setting %q: %w", k, err)
		}
	}

	if changed {
		if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "setting",
			ObjectID:   "global",
			ObjectName: "系统设置",
			Action:     HistoryActionUpdate,
			Before:     before,
			After:      after,
		}); err != nil {
			return err
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit set settings batch: %w", err)
	}
	return nil
}

// ---------- 各配置对象的标准化快照构造 ----------

// InboundSnapshot 用于 config_history 的入站快照（不含易变时间戳，settings 展开为对象）。
type InboundSnapshot struct {
	ID        int64           `json:"id"`
	NodeID    int64           `json:"node_id"`
	Tag       string          `json:"tag"`
	Name      string          `json:"name"`
	Protocol  string          `json:"protocol"`
	Listen    string          `json:"listen"`
	Port      int             `json:"port"`
	Settings  json.RawMessage `json:"settings"`
	AccessLog bool            `json:"access_log"`
	AllUsers  bool            `json:"all_users"`
	UserIDs   []int64         `json:"user_ids"`
	Enabled   bool            `json:"enabled"`
	Sort      int             `json:"sort"`
}

func makeInboundSnapshot(inb Inbound) InboundSnapshot {
	uids := inb.UserIDs
	if uids == nil {
		uids = []int64{}
	}
	return InboundSnapshot{
		ID:        inb.ID,
		NodeID:    inb.NodeID,
		Tag:       inb.Tag,
		Name:      inb.Name,
		Protocol:  inb.Protocol,
		Listen:    inb.Listen,
		Port:      inb.Port,
		Settings:  ParseRawOrEmptyObject(inb.SettingsJSON),
		AccessLog: inb.AccessLog,
		AllUsers:  inb.AllUsers,
		UserIDs:   uids,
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
	Port           int             `json:"port"`
	PortSpan       int             `json:"port_span"`
	Network        string          `json:"network"`
	Targets        json.RawMessage `json:"targets"`
	Balance        string          `json:"balance"`
	HealthCheck    bool            `json:"health_check"`
	ConnLog        bool            `json:"conn_log"`
	UDPIdleSec     int             `json:"udp_idle_sec"`
	Enabled        bool            `json:"enabled"`
	Remark         string          `json:"remark"`
	Kind           string          `json:"kind"`
	RelayInboundID *int64          `json:"relay_inbound_id,omitempty"`
	RelayForwardID *int64          `json:"relay_forward_id,omitempty"`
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
		Port:           f.Port,
		PortSpan:       span,
		Network:        f.Network,
		Targets:        targets,
		Balance:        f.Balance,
		HealthCheck:    f.HealthCheck,
		ConnLog:        f.ConnLog,
		UDPIdleSec:     f.UDPIdleSec,
		Enabled:        f.Enabled,
		Remark:         f.Remark,
		Kind:           f.Kind,
		RelayInboundID: f.RelayInboundID,
		RelayForwardID: f.RelayForwardID,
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
	InboundIDs     []int64 `json:"inbound_ids"`
}

func makePlanSnapshot(p Plan) PlanSnapshot {
	inbs := p.InboundIDs
	if inbs == nil {
		inbs = []int64{}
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
		InboundIDs:     inbs,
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
