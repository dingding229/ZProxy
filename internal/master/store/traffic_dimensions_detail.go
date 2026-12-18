package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ---------- 查询：按用户 ----------

type DailyTrafficPoint struct {
	Day   int64 `json:"day"`
	Up    int64 `json:"up"`
	Down  int64 `json:"down"`
	Total int64 `json:"total"`
}

type UserInboundBreakdown struct {
	InboundID  int64  `json:"inbound_id"`
	InboundTag string `json:"inbound_tag"`
	NodeID     int64  `json:"node_id"`
	NodeName   string `json:"node_name"`
	Protocol   string `json:"protocol"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	Total      int64  `json:"total"`
}

type UserTrafficDetailItem struct {
	UserID   int64                  `json:"user_id"`
	UserName string                 `json:"user_name"`
	Up       int64                  `json:"up"`
	Down     int64                  `json:"down"`
	Total    int64                  `json:"total"`
	Inbounds []UserInboundBreakdown `json:"inbounds"`
}

type UserTrafficDetailReport struct {
	Users []UserTrafficDetailItem `json:"users"`
	Daily []DailyTrafficPoint     `json:"daily"`
}

// QueryUserTrafficDetail 按用户维度聚合原始上下行、按入站拆分及每日序列（基于 traffic_daily）。
func (s *Store) QueryUserTrafficDetail(ctx context.Context, fromDay, toDay, nodeID, userID int64) (UserTrafficDetailReport, error) {
	q := `SELECT td.user_id, COALESCE(u.name, 'user#' || td.user_id),
	             td.inbound_id, COALESCE(i.tag, 'inbound#' || td.inbound_id),
	             COALESCE(i.node_id, 0), COALESCE(n.name, 'node#' || COALESCE(i.node_id, 0)),
	             COALESCE(i.protocol, ''),
	             COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
	        FROM traffic_daily td
	        LEFT JOIN users u ON u.id = td.user_id
	        LEFT JOIN inbounds i ON i.id = td.inbound_id
	        LEFT JOIN nodes n ON n.id = i.node_id
	       WHERE td.day >= ? AND td.day <= ?`
	args := []any{fromDay, toDay}
	if nodeID > 0 {
		q += ` AND i.node_id = ?`
		args = append(args, nodeID)
	}
	if userID > 0 {
		q += ` AND td.user_id = ?`
		args = append(args, userID)
	}
	q += ` GROUP BY td.user_id, td.inbound_id`

	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return UserTrafficDetailReport{}, fmt.Errorf("store: query user traffic detail: %w", err)
	}
	byUser := make(map[int64]*UserTrafficDetailItem)
	for rows.Next() {
		var uid, inbID, nid, up, down int64
		var uname, tag, nname, proto string
		if err := rows.Scan(&uid, &uname, &inbID, &tag, &nid, &nname, &proto, &up, &down); err != nil {
			rows.Close()
			return UserTrafficDetailReport{}, fmt.Errorf("store: scan user traffic detail: %w", err)
		}
		item := byUser[uid]
		if item == nil {
			item = &UserTrafficDetailItem{UserID: uid, UserName: uname}
			byUser[uid] = item
		}
		item.Up = saturatingAddInt64(item.Up, up)
		item.Down = saturatingAddInt64(item.Down, down)
		item.Total = saturatingAddInt64(item.Up, item.Down)
		item.Inbounds = append(item.Inbounds, UserInboundBreakdown{
			InboundID:  inbID,
			InboundTag: tag,
			NodeID:     nid,
			NodeName:   nname,
			Protocol:   proto,
			Up:         up,
			Down:       down,
			Total:      saturatingAddInt64(up, down),
		})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return UserTrafficDetailReport{}, err
	}
	rows.Close()

	users := make([]UserTrafficDetailItem, 0, len(byUser))
	for _, it := range byUser {
		sort.Slice(it.Inbounds, func(i, j int) bool {
			if it.Inbounds[i].Total != it.Inbounds[j].Total {
				return it.Inbounds[i].Total > it.Inbounds[j].Total
			}
			return it.Inbounds[i].InboundID < it.Inbounds[j].InboundID
		})
		users = append(users, *it)
	}
	sort.Slice(users, func(i, j int) bool {
		if users[i].Total != users[j].Total {
			return users[i].Total > users[j].Total
		}
		return users[i].UserID < users[j].UserID
	})

	// 每日序列
	dq := `SELECT td.day, COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
	         FROM traffic_daily td`
	dargs := []any{}
	if nodeID > 0 {
		dq += ` JOIN inbounds i ON i.id = td.inbound_id`
	}
	dq += ` WHERE td.day >= ? AND td.day <= ?`
	dargs = append(dargs, fromDay, toDay)
	if nodeID > 0 {
		dq += ` AND i.node_id = ?`
		dargs = append(dargs, nodeID)
	}
	if userID > 0 {
		dq += ` AND td.user_id = ?`
		dargs = append(dargs, userID)
	}
	dq += ` GROUP BY td.day ORDER BY td.day ASC`
	drows, err := s.DB.QueryContext(ctx, dq, dargs...)
	if err != nil {
		return UserTrafficDetailReport{}, fmt.Errorf("store: query user traffic daily: %w", err)
	}
	defer drows.Close()
	daily := make([]DailyTrafficPoint, 0)
	for drows.Next() {
		var p DailyTrafficPoint
		if err := drows.Scan(&p.Day, &p.Up, &p.Down); err != nil {
			return UserTrafficDetailReport{}, fmt.Errorf("store: scan user traffic daily: %w", err)
		}
		p.Total = saturatingAddInt64(p.Up, p.Down)
		daily = append(daily, p)
	}
	return UserTrafficDetailReport{Users: users, Daily: daily}, drows.Err()
}

// ---------- 查询：按入站（含用户排行） ----------

type InboundTopUser struct {
	UserID   int64  `json:"user_id"`
	UserName string `json:"user_name"`
	Up       int64  `json:"up"`
	Down     int64  `json:"down"`
	Total    int64  `json:"total"`
}

type InboundTrafficDetailItem struct {
	InboundID  int64            `json:"inbound_id"`
	InboundTag string           `json:"inbound_tag"`
	NodeID     int64            `json:"node_id"`
	NodeName   string           `json:"node_name"`
	Protocol   string           `json:"protocol"`
	Port       int              `json:"port"`
	Up         int64            `json:"up"`
	Down       int64            `json:"down"`
	Total      int64            `json:"total"`
	TopUsers   []InboundTopUser `json:"top_users"`
}

type InboundTrafficDetailReport struct {
	Inbounds []InboundTrafficDetailItem `json:"inbounds"`
	Daily    []DailyTrafficPoint        `json:"daily"`
}

// QueryInboundTrafficDetail 按入站维度聚合上下行、每入站用户排行及每日序列（基于 traffic_daily）。
func (s *Store) QueryInboundTrafficDetail(ctx context.Context, fromDay, toDay, nodeID, userID, inboundID int64) (InboundTrafficDetailReport, error) {
	q := `SELECT td.inbound_id, COALESCE(i.tag, 'inbound#' || td.inbound_id),
	             COALESCE(i.node_id, 0), COALESCE(n.name, 'node#' || COALESCE(i.node_id, 0)),
	             COALESCE(i.protocol, ''), COALESCE(i.port, 0),
	             td.user_id, COALESCE(u.name, 'user#' || td.user_id),
	             COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
	        FROM traffic_daily td
	        LEFT JOIN inbounds i ON i.id = td.inbound_id
	        LEFT JOIN nodes n ON n.id = i.node_id
	        LEFT JOIN users u ON u.id = td.user_id
	       WHERE td.day >= ? AND td.day <= ?`
	args := []any{fromDay, toDay}
	if nodeID > 0 {
		q += ` AND i.node_id = ?`
		args = append(args, nodeID)
	}
	if userID > 0 {
		q += ` AND td.user_id = ?`
		args = append(args, userID)
	}
	if inboundID > 0 {
		q += ` AND td.inbound_id = ?`
		args = append(args, inboundID)
	}
	q += ` GROUP BY td.inbound_id, td.user_id`

	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return InboundTrafficDetailReport{}, fmt.Errorf("store: query inbound traffic detail: %w", err)
	}
	byInb := make(map[int64]*InboundTrafficDetailItem)
	for rows.Next() {
		var inbID, nid, uid, up, down int64
		var tag, nname, proto, uname string
		var port int
		if err := rows.Scan(&inbID, &tag, &nid, &nname, &proto, &port, &uid, &uname, &up, &down); err != nil {
			rows.Close()
			return InboundTrafficDetailReport{}, fmt.Errorf("store: scan inbound traffic detail: %w", err)
		}
		item := byInb[inbID]
		if item == nil {
			item = &InboundTrafficDetailItem{
				InboundID:  inbID,
				InboundTag: tag,
				NodeID:     nid,
				NodeName:   nname,
				Protocol:   proto,
				Port:       port,
			}
			byInb[inbID] = item
		}
		item.Up = saturatingAddInt64(item.Up, up)
		item.Down = saturatingAddInt64(item.Down, down)
		item.Total = saturatingAddInt64(item.Up, item.Down)
		item.TopUsers = append(item.TopUsers, InboundTopUser{
			UserID:   uid,
			UserName: uname,
			Up:       up,
			Down:     down,
			Total:    saturatingAddInt64(up, down),
		})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return InboundTrafficDetailReport{}, err
	}
	rows.Close()

	const maxTopUsers = 20
	inbounds := make([]InboundTrafficDetailItem, 0, len(byInb))
	for _, it := range byInb {
		sort.Slice(it.TopUsers, func(i, j int) bool {
			if it.TopUsers[i].Total != it.TopUsers[j].Total {
				return it.TopUsers[i].Total > it.TopUsers[j].Total
			}
			return it.TopUsers[i].UserID < it.TopUsers[j].UserID
		})
		if len(it.TopUsers) > maxTopUsers {
			it.TopUsers = it.TopUsers[:maxTopUsers]
		}
		inbounds = append(inbounds, *it)
	}
	sort.Slice(inbounds, func(i, j int) bool {
		if inbounds[i].Total != inbounds[j].Total {
			return inbounds[i].Total > inbounds[j].Total
		}
		return inbounds[i].InboundID < inbounds[j].InboundID
	})

	dq := `SELECT td.day, COALESCE(SUM(td.up), 0), COALESCE(SUM(td.down), 0)
	         FROM traffic_daily td`
	dargs := []any{}
	if nodeID > 0 {
		dq += ` JOIN inbounds i ON i.id = td.inbound_id`
	}
	dq += ` WHERE td.day >= ? AND td.day <= ?`
	dargs = append(dargs, fromDay, toDay)
	if nodeID > 0 {
		dq += ` AND i.node_id = ?`
		dargs = append(dargs, nodeID)
	}
	if userID > 0 {
		dq += ` AND td.user_id = ?`
		dargs = append(dargs, userID)
	}
	if inboundID > 0 {
		dq += ` AND td.inbound_id = ?`
		dargs = append(dargs, inboundID)
	}
	dq += ` GROUP BY td.day ORDER BY td.day ASC`
	drows, err := s.DB.QueryContext(ctx, dq, dargs...)
	if err != nil {
		return InboundTrafficDetailReport{}, fmt.Errorf("store: query inbound traffic daily: %w", err)
	}
	defer drows.Close()
	daily := make([]DailyTrafficPoint, 0)
	for drows.Next() {
		var p DailyTrafficPoint
		if err := drows.Scan(&p.Day, &p.Up, &p.Down); err != nil {
			return InboundTrafficDetailReport{}, fmt.Errorf("store: scan inbound traffic daily: %w", err)
		}
		p.Total = saturatingAddInt64(p.Up, p.Down)
		daily = append(daily, p)
	}
	return InboundTrafficDetailReport{Inbounds: inbounds, Daily: daily}, drows.Err()
}

// ---------- 查询：连接 IP ----------

type UserIPDailyRow struct {
	UserID    int64  `json:"user_id"`
	UserName  string `json:"user_name"`
	Day       int64  `json:"day"`
	IP        string `json:"ip"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
	MaxConns  int    `json:"max_conns"`
}

// QueryUserIPDaily 查询用户连接 IP 明细（支持用户、IP 精确/前缀过滤与分页）。
func (s *Store) QueryUserIPDaily(ctx context.Context, fromDay, toDay, userID int64, ipFilter string, limit, offset int, excluded ...string) ([]UserIPDailyRow, int, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}

	where := ` WHERE d.day >= ? AND d.day <= ?`
	args := []any{fromDay, toDay}
	if userID > 0 {
		where += ` AND d.user_id = ?`
		args = append(args, userID)
	}
	// Exclude infrastructure before computing either count or pagination.
	if len(excluded) > 0 {
		raw, err := json.Marshal(excluded)
		if err != nil {
			return nil, 0, fmt.Errorf("encode protected IPs: %w", err)
		}
		where += ` AND d.ip NOT IN (SELECT value FROM json_each(?))`
		args = append(args, string(raw))
	}
	ipFilter = strings.ToLower(strings.TrimSpace(ipFilter))
	if ipFilter != "" {
		// 使用字节范围比较替代 LIKE 'prefix%'，避免通配符注入并允许 SQLite 走 idx_user_ip_daily_ip_day 索引
		upper, hasUpper := asciiPrefixUpperBound(ipFilter)
		if hasUpper {
			where += ` AND d.ip >= ? AND d.ip < ?`
			args = append(args, ipFilter, upper)
		} else {
			where += ` AND d.ip >= ?`
			args = append(args, ipFilter)
		}
	}

	var total int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_ip_daily d`+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("store: count user_ip_daily: %w", err)
	}

	q := `SELECT d.user_id, COALESCE(u.name, 'user#' || d.user_id),
	             d.day, d.ip, d.first_seen, d.last_seen, d.max_conns
	        FROM user_ip_daily d
	        LEFT JOIN users u ON u.id = d.user_id` + where +
		` ORDER BY d.day DESC, d.last_seen DESC, d.user_id ASC, d.ip ASC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), limit, offset)

	rows, err := s.DB.QueryContext(ctx, q, qargs...)
	if err != nil {
		return nil, 0, fmt.Errorf("store: query user_ip_daily: %w", err)
	}
	defer rows.Close()

	out := make([]UserIPDailyRow, 0)
	for rows.Next() {
		var r UserIPDailyRow
		if err := rows.Scan(&r.UserID, &r.UserName, &r.Day, &r.IP, &r.FirstSeen, &r.LastSeen, &r.MaxConns); err != nil {
			return nil, 0, fmt.Errorf("store: scan user_ip_daily: %w", err)
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// asciiPrefixUpperBound 计算前缀字符串在二进制字典序下的最小严格上界，
// 使得 s >= prefix AND s < upper 等价于前缀匹配；若所有字节均为 0xFF 则无上界。
func asciiPrefixUpperBound(prefix string) (string, bool) {
	b := []byte(prefix)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xff {
			b[i]++
			return string(b[:i+1]), true
		}
	}
	return "", false
}
