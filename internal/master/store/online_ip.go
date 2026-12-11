package store

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

const (
	SettingOnlineIPWindowSec = "online_ip_window_sec"
	DefaultOnlineIPWindowSec = 300
)

// EffectiveOnlineIPLimit 描述某用户合并「用户覆盖 > 最高优先级活跃套餐」后的在线 IP 限制。
type EffectiveOnlineIPLimit struct {
	UserID       int64
	UserName     string
	MaxOnlineIPs int    // 0 = 不限
	Action       string // alert | reject
}

// UpdateUserOnlineIPLimit 更新用户级的 max_online_ips（nil=继承套餐，0=不限，>0=上限）与 online_ip_action（""=继承套餐）。
func (s *Store) UpdateUserOnlineIPLimit(ctx context.Context, userID int64, maxOnlineIPs *int, action string) error {
	var maxVal any
	if maxOnlineIPs != nil {
		maxVal = *maxOnlineIPs
	}
	res, err := s.DB.ExecContext(ctx,
		`UPDATE users SET max_online_ips = ?, online_ip_action = ?, updated_at = ? WHERE id = ?`,
		maxVal, action, Now(), userID,
	)
	if err != nil {
		return fmt.Errorf("store: update user %d online ip limit: %w", userID, err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	s.InvalidateOnlineIPLimitsCache()
	return nil
}

// InvalidateOnlineIPLimitsCache 在用户/套餐/在线 IP 限制变更或数据库恢复时清空生效限制缓存。
func (s *Store) InvalidateOnlineIPLimitsCache() {
	if s == nil {
		return
	}
	s.onlineIPMu.Lock()
	s.onlineIPGen++
	s.onlineIPLoaded = false
	s.onlineIPMap = nil
	s.onlineIPMu.Unlock()
}

// LoadOnlineIPWindowSec 读取在线 IP 判定窗口秒数（默认 300 秒，范围 60–3600）。
func (s *Store) LoadOnlineIPWindowSec(ctx context.Context) int {
	raw, err := s.GetSetting(ctx, SettingOnlineIPWindowSec)
	if err != nil || strings.TrimSpace(raw) == "" {
		return DefaultOnlineIPWindowSec
	}
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 60 || v > 3600 {
		return DefaultOnlineIPWindowSec
	}
	return v
}

// LoadEffectiveOnlineIPLimits 批量计算所有用户的生效在线 IP 限制（用户显式配置覆盖套餐，未设时取最高优先级 active 套餐）。
// 结果按变更版本号缓存；调用方不得修改返回的 map。
func (s *Store) LoadEffectiveOnlineIPLimits(ctx context.Context) (map[int64]EffectiveOnlineIPLimit, error) {
	s.onlineIPMu.RLock()
	if s.onlineIPLoaded {
		cached := s.onlineIPMap
		s.onlineIPMu.RUnlock()
		return cached, nil
	}
	gen := s.onlineIPGen
	s.onlineIPMu.RUnlock()

	type userLimitRow struct {
		id             int64
		name           string
		maxOnlineIPs   *int
		onlineIPAction string
	}
	urows, err := s.DB.QueryContext(ctx, `SELECT id, name, max_online_ips, online_ip_action FROM users`)
	if err != nil {
		return nil, fmt.Errorf("store: load users online ip limits: %w", err)
	}
	var users []userLimitRow
	for urows.Next() {
		var u userLimitRow
		var maxPtr *int
		if err := urows.Scan(&u.id, &u.name, &maxPtr, &u.onlineIPAction); err != nil {
			urows.Close()
			return nil, fmt.Errorf("store: scan user online ip limit: %w", err)
		}
		u.maxOnlineIPs = maxPtr
		users = append(users, u)
	}
	if err := urows.Err(); err != nil {
		urows.Close()
		return nil, err
	}
	urows.Close()

	// 读取每个用户最高优先级 active 套餐的 max_online_ips 与 online_ip_action
	type planLimit struct {
		maxIPs int
		action string
	}
	planByUser := make(map[int64]planLimit)
	rows, err := s.DB.QueryContext(ctx, `
		SELECT up.user_id, p.max_online_ips, p.online_ip_action
		  FROM user_plans up
		  JOIN plans p ON p.id = up.plan_id
		 WHERE up.status = 'active'
		 ORDER BY up.user_id ASC, up.priority ASC, up.id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: load active plan online ip limits: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var uid int64
		var maxIPs int
		var action string
		if err := rows.Scan(&uid, &maxIPs, &action); err != nil {
			return nil, fmt.Errorf("store: scan active plan online ip limit: %w", err)
		}
		if _, exists := planByUser[uid]; !exists {
			if action == "" {
				action = "alert"
			}
			planByUser[uid] = planLimit{maxIPs: maxIPs, action: action}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make(map[int64]EffectiveOnlineIPLimit, len(users))
	for _, u := range users {
		pl := planByUser[u.id]
		effMax := pl.maxIPs
		effAction := pl.action
		if effAction == "" {
			effAction = "alert"
		}
		if u.maxOnlineIPs != nil {
			effMax = *u.maxOnlineIPs
		}
		if u.onlineIPAction != "" {
			effAction = u.onlineIPAction
		}
		out[u.id] = EffectiveOnlineIPLimit{
			UserID:       u.id,
			UserName:     u.name,
			MaxOnlineIPs: effMax,
			Action:       effAction,
		}
	}

	s.onlineIPMu.Lock()
	if s.onlineIPGen == gen {
		s.onlineIPMap = out
		s.onlineIPLoaded = true
	}
	s.onlineIPMu.Unlock()
	return out, nil
}
