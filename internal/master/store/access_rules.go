package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"

	"zproxy/internal/wire"
)

// AccessRule 表示一条 V9C 访问控制规则。
type AccessRule struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	MatchType string `json:"match_type"` // domain | domain_suffix | domain_keyword | ip_cidr | port | protocol
	Pattern   string `json:"pattern"`
	Action    string `json:"action"`     // block | log
	ScopeType string `json:"scope_type"` // global | plan | user
	ScopeID   int64  `json:"scope_id"`
	Priority  int    `json:"priority"`
	Enabled   bool   `json:"enabled"`
	Remark    string `json:"remark"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

const accessRuleCols = `id, name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at`

func scanAccessRule(scan func(...any) error) (AccessRule, error) {
	var r AccessRule
	var enabled int
	if err := scan(
		&r.ID, &r.Name, &r.MatchType, &r.Pattern, &r.Action,
		&r.ScopeType, &r.ScopeID, &r.Priority, &enabled, &r.Remark,
		&r.CreatedAt, &r.UpdatedAt,
	); err != nil {
		return AccessRule{}, err
	}
	r.Enabled = enabled != 0
	return r, nil
}

func (s *Store) ListAccessRules(ctx context.Context) ([]AccessRule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+accessRuleCols+` FROM access_rules ORDER BY priority ASC, id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list access_rules: %w", err)
	}
	defer rows.Close()
	out := make([]AccessRule, 0)
	for rows.Next() {
		r, err := scanAccessRule(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("store: scan access_rule: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetAccessRule(ctx context.Context, id int64) (AccessRule, error) {
	r, err := scanAccessRule(s.DB.QueryRowContext(ctx, `SELECT `+accessRuleCols+` FROM access_rules WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return AccessRule{}, ErrNotFound
	}
	if err != nil {
		return AccessRule{}, fmt.Errorf("store: get access_rule %d: %w", id, err)
	}
	return r, nil
}

func accessRuleHistoryName(r AccessRule) string {
	if r.Name != "" {
		return r.Name
	}
	return r.Pattern
}

func (s *Store) CreateAccessRule(ctx context.Context, r AccessRule) (AccessRule, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return AccessRule{}, fmt.Errorf("store: begin create access_rule: %w", err)
	}
	defer tx.Rollback()

	now := Now()
	res, err := tx.ExecContext(ctx,
		`INSERT INTO access_rules (name, match_type, pattern, action, scope_type, scope_id, priority, enabled, remark, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Name, r.MatchType, r.Pattern, r.Action, r.ScopeType, r.ScopeID, r.Priority, boolToInt(r.Enabled), r.Remark, now, now,
	)
	if err != nil {
		return AccessRule{}, fmt.Errorf("store: create access_rule: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return AccessRule{}, fmt.Errorf("store: create access_rule last id: %w", err)
	}
	created, err := scanAccessRule(tx.QueryRowContext(ctx, `SELECT `+accessRuleCols+` FROM access_rules WHERE id = ?`, id).Scan)
	if err != nil {
		return AccessRule{}, fmt.Errorf("store: load created access_rule %d: %w", id, err)
	}
	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "access_rule",
		ObjectID:   strconv.FormatInt(created.ID, 10),
		ObjectName: accessRuleHistoryName(created),
		Action:     HistoryActionCreate,
		Before:     nil,
		After:      makeAccessRuleSnapshot(created),
	}); err != nil {
		return AccessRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return AccessRule{}, fmt.Errorf("store: commit create access_rule: %w", err)
	}
	return created, nil
}

func (s *Store) UpdateAccessRule(ctx context.Context, r AccessRule) (AccessRule, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return AccessRule{}, fmt.Errorf("store: begin update access_rule %d: %w", r.ID, err)
	}
	defer tx.Rollback()

	before, err := scanAccessRule(tx.QueryRowContext(ctx, `SELECT `+accessRuleCols+` FROM access_rules WHERE id = ?`, r.ID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return AccessRule{}, ErrNotFound
	}
	if err != nil {
		return AccessRule{}, fmt.Errorf("store: load access_rule %d before update: %w", r.ID, err)
	}

	now := Now()
	if _, err := tx.ExecContext(ctx,
		`UPDATE access_rules
		    SET name = ?, match_type = ?, pattern = ?, action = ?, scope_type = ?, scope_id = ?,
		        priority = ?, enabled = ?, remark = ?, updated_at = ?
		  WHERE id = ?`,
		r.Name, r.MatchType, r.Pattern, r.Action, r.ScopeType, r.ScopeID,
		r.Priority, boolToInt(r.Enabled), r.Remark, now, r.ID,
	); err != nil {
		return AccessRule{}, fmt.Errorf("store: update access_rule %d: %w", r.ID, err)
	}
	after, err := scanAccessRule(tx.QueryRowContext(ctx, `SELECT `+accessRuleCols+` FROM access_rules WHERE id = ?`, r.ID).Scan)
	if err != nil {
		return AccessRule{}, fmt.Errorf("store: load updated access_rule %d: %w", r.ID, err)
	}
	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "access_rule",
		ObjectID:   strconv.FormatInt(after.ID, 10),
		ObjectName: accessRuleHistoryName(after),
		Action:     HistoryActionUpdate,
		Before:     makeAccessRuleSnapshot(before),
		After:      makeAccessRuleSnapshot(after),
	}); err != nil {
		return AccessRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return AccessRule{}, fmt.Errorf("store: commit update access_rule %d: %w", r.ID, err)
	}
	return after, nil
}

func (s *Store) DeleteAccessRule(ctx context.Context, id int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin delete access_rule %d: %w", id, err)
	}
	defer tx.Rollback()

	before, err := scanAccessRule(tx.QueryRowContext(ctx, `SELECT `+accessRuleCols+` FROM access_rules WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: load access_rule %d before delete: %w", id, err)
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM access_rules WHERE id = ?`, id); err != nil {
		return fmt.Errorf("store: delete access_rule %d: %w", id, err)
	}
	if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
		ObjectType: "access_rule",
		ObjectID:   strconv.FormatInt(before.ID, 10),
		ObjectName: accessRuleHistoryName(before),
		Action:     HistoryActionDelete,
		Before:     makeAccessRuleSnapshot(before),
		After:      nil,
	}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit delete access_rule %d: %w", id, err)
	}
	return nil
}

// ReorderAccessRules 按给定 ID 顺序重写 priority（10, 20, 30, ...），并在同一事务内记录变更历史。
func (s *Store) ReorderAccessRules(ctx context.Context, ids []int64) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin reorder access_rules: %w", err)
	}
	defer tx.Rollback()
	now := Now()
	for idx, id := range ids {
		newPrio := (idx + 1) * 10
		before, err := scanAccessRule(tx.QueryRowContext(ctx, `SELECT `+accessRuleCols+` FROM access_rules WHERE id = ?`, id).Scan)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("store: load access_rule %d for reorder: %w", id, err)
		}
		if before.Priority == newPrio {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE access_rules SET priority = ?, updated_at = ? WHERE id = ?`, newPrio, now, id); err != nil {
			return fmt.Errorf("store: reorder access_rule %d: %w", id, err)
		}
		after := before
		after.Priority = newPrio
		after.UpdatedAt = now
		if _, err := RecordConfigHistoryTx(ctx, tx, ConfigHistoryInput{
			ObjectType: "access_rule",
			ObjectID:   strconv.FormatInt(after.ID, 10),
			ObjectName: accessRuleHistoryName(after),
			Action:     HistoryActionUpdate,
			Before:     makeAccessRuleSnapshot(before),
			After:      makeAccessRuleSnapshot(after),
		}); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListEffectiveAccessRulesForUser 返回对指定用户生效的全部启用访问控制规则（全局 + 活跃套餐 + 用户级）。
func (s *Store) ListEffectiveAccessRulesForUser(ctx context.Context, userID int64) ([]AccessRule, error) {
	all, err := s.ListAccessRules(ctx)
	if err != nil {
		return nil, err
	}
	planSet := make(map[int64]bool)
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT plan_id FROM user_plans WHERE user_id = ? AND status = 'active'`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list active plans for user %d: %w", userID, err)
	}
	defer rows.Close()
	for rows.Next() {
		var pid int64
		if err := rows.Scan(&pid); err != nil {
			return nil, fmt.Errorf("store: scan active plan for user %d: %w", userID, err)
		}
		planSet[pid] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate active plans for user %d: %w", userID, err)
	}

	out := make([]AccessRule, 0)
	for _, r := range all {
		if !r.Enabled {
			continue
		}
		switch r.ScopeType {
		case wire.AccessRuleScopeGlobal:
			out = append(out, r)
		case wire.AccessRuleScopePlan:
			if planSet[r.ScopeID] {
				out = append(out, r)
			}
		case wire.AccessRuleScopeUser:
			if r.ScopeID == userID {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

// HasEnabledPlanAccessRules 判断当前是否存在启用的「按套餐生效」访问控制规则。
func (s *Store) HasEnabledPlanAccessRules(ctx context.Context) (bool, error) {
	var exists int
	err := s.DB.QueryRowContext(ctx,
		`SELECT 1 FROM access_rules WHERE enabled = 1 AND scope_type = ? LIMIT 1`,
		wire.AccessRuleScopePlan,
	).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: check enabled plan access rules: %w", err)
	}
	return true, nil
}

// SettingAccessControlMode 控制节点访问控制模式（strict | remote_dns_compat，默认 strict）。
const SettingAccessControlMode = "access_control_mode"

// LoadAccessControlMode 读取全局访问控制模式，未设置或未知值均按严格模式处理。
func (s *Store) LoadAccessControlMode(ctx context.Context) string {
	v, err := s.GetSetting(ctx, SettingAccessControlMode)
	if err != nil {
		slog.Warn("store: load access_control_mode failed, falling back to strict", "err", err)
		return wire.AccessControlModeStrict
	}
	if strings.EqualFold(strings.TrimSpace(v), wire.AccessControlModeRemoteDNSCompat) {
		return wire.AccessControlModeRemoteDNSCompat
	}
	return wire.AccessControlModeStrict
}

// SettingSnellSniffEnabled 控制是否启用 Snell 流量协议识别（默认开启，SNELLSNIFF）。
const SettingSnellSniffEnabled = "snell_sniff_enabled"

// LoadSnellSniffEnabled 读取 Snell 流量协议识别全局开关（默认 true）。
func (s *Store) LoadSnellSniffEnabled(ctx context.Context) bool {
	v, err := s.GetSetting(ctx, SettingSnellSniffEnabled)
	if err != nil {
		slog.Warn("store: load snell_sniff_enabled failed, falling back to true", "err", err)
		return true
	}
	t := strings.TrimSpace(v)
	if strings.EqualFold(t, "false") || t == "0" {
		return false
	}
	return true
}

// BuildAccessRulesApply 构建下发给 Agent 的全量访问控制规则快照（将 plan 作用域展开为当前活跃用户 ID 列表）。
func (s *Store) BuildAccessRulesApply(ctx context.Context) (wire.AccessRulesApply, error) {
	all, err := s.ListAccessRules(ctx)
	if err != nil {
		return wire.AccessRulesApply{}, err
	}

	planUsers := make(map[int64][]int64)
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT plan_id, user_id FROM user_plans WHERE status = 'active' ORDER BY plan_id ASC, user_id ASC`)
	if err != nil {
		return wire.AccessRulesApply{}, fmt.Errorf("store: list active plan users for access rules: %w", err)
	}
	for rows.Next() {
		var pid, uid int64
		if err := rows.Scan(&pid, &uid); err != nil {
			rows.Close()
			return wire.AccessRulesApply{}, fmt.Errorf("store: scan active plan user for access rules: %w", err)
		}
		planUsers[pid] = append(planUsers[pid], uid)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return wire.AccessRulesApply{}, fmt.Errorf("store: iterate active plan users for access rules: %w", err)
	}
	rows.Close()

	var maxRev int64
	specs := make([]wire.AccessRuleSpec, 0, len(all))
	for _, r := range all {
		if r.UpdatedAt > maxRev {
			maxRev = r.UpdatedAt
		}
		if !r.Enabled {
			continue
		}
		sp := wire.AccessRuleSpec{
			ID:        r.ID,
			Name:      r.Name,
			MatchType: r.MatchType,
			Pattern:   r.Pattern,
			Action:    r.Action,
			Priority:  r.Priority,
		}
		switch r.ScopeType {
		case wire.AccessRuleScopeGlobal:
			sp.AllUsers = true
		case wire.AccessRuleScopePlan:
			uids := planUsers[r.ScopeID]
			if len(uids) == 0 {
				continue
			}
			sp.UserIDs = append([]int64(nil), uids...)
			sort.Slice(sp.UserIDs, func(i, j int) bool { return sp.UserIDs[i] < sp.UserIDs[j] })
		case wire.AccessRuleScopeUser:
			if r.ScopeID <= 0 {
				continue
			}
			sp.UserIDs = []int64{r.ScopeID}
		}
		specs = append(specs, sp)
	}
	rawMode, err := s.GetSetting(ctx, SettingAccessControlMode)
	if err != nil {
		return wire.AccessRulesApply{}, fmt.Errorf("store: load access_control_mode for apply: %w", err)
	}
	mode := wire.AccessControlModeStrict
	if strings.EqualFold(strings.TrimSpace(rawMode), wire.AccessControlModeRemoteDNSCompat) {
		mode = wire.AccessControlModeRemoteDNSCompat
	}
	snellSniff := s.LoadSnellSniffEnabled(ctx)
	return wire.AccessRulesApply{
		Revision:          maxRev,
		Rules:             specs,
		AccessControlMode: mode,
		SnellSniffEnabled: &snellSniff,
	}, nil
}
