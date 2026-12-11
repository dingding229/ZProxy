package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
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
	"server_key",
	"passphrase",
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

func redactProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || IsRedactedPlaceholder(trimmed) {
		return raw
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.User == nil {
		return raw
	}
	return RedactString(trimmed)
}

func redactValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			lk := strings.ToLower(strings.TrimSpace(k))
			if s, ok := val.(string); ok {
				if lk == "agent_release_proxy" {
					out[k] = redactProxyURL(s)
					continue
				}
				// H4：VLESS decryption/encryption 为空或 "none" 时非敏感，仅真正密钥脱敏。
				if (lk == "decryption" || lk == "encryption") && (s == "" || strings.EqualFold(strings.TrimSpace(s), "none")) {
					out[k] = val
					continue
				}
				if isSensitiveKey(k) {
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
	if limit > 201 {
		limit = 201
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
	for k := range updates {
		s.onSettingWritten(k)
	}
	return nil
}

// SanitizeConfigHistoryProxySecrets 清理历史表中已落库的 agent_release_proxy 明文账密（M10）。
func (s *Store) SanitizeConfigHistoryProxySecrets(ctx context.Context) (int64, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id, before_json, after_json
		   FROM config_history
		  WHERE object_type = 'setting'
		    AND (before_json LIKE '%agent_release_proxy%' OR after_json LIKE '%agent_release_proxy%')`,
	)
	if err != nil {
		return 0, fmt.Errorf("store: query config_history proxy secrets: %w", err)
	}
	type item struct {
		id         int64
		beforeJSON string
		afterJSON  string
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.beforeJSON, &it.afterJSON); err != nil {
			_ = rows.Close()
			return 0, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()

	var updated int64
	for _, it := range items {
		newBefore, berr := MarshalAndRedactSnapshot(it.beforeJSON)
		if berr != nil {
			newBefore = it.beforeJSON
		}
		newAfter, aerr := MarshalAndRedactSnapshot(it.afterJSON)
		if aerr != nil {
			newAfter = it.afterJSON
		}
		if newBefore == it.beforeJSON && newAfter == it.afterJSON {
			continue
		}
		res, err := s.DB.ExecContext(ctx,
			`UPDATE config_history SET before_json = ?, after_json = ? WHERE id = ?`,
			newBefore, newAfter, it.id,
		)
		if err != nil {
			return updated, fmt.Errorf("store: sanitize config_history %d: %w", it.id, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			updated += n
		}
	}
	return updated, nil
}
