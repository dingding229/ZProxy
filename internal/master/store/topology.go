package store

import (
	"context"
	"fmt"
	"strings"
)

// ListActiveSubNodeUsers 一次性批量查询每个订阅节点当前有效授权的启用用户列表（无 N+1）。
// 返回 map[sub_node_id][]UserIDName（按 user_id 升序去重）。
func (s *Store) ListActiveSubNodeUsers(ctx context.Context) (map[int64][]UserIDName, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT DISTINCT psn.sub_node_id, u.id, u.name
		  FROM plan_sub_nodes psn
		  JOIN user_plans up ON up.plan_id = psn.plan_id
		  JOIN users u ON u.id = up.user_id
		 WHERE up.status = 'active' AND u.enabled = 1
		 ORDER BY psn.sub_node_id ASC, u.id ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list active sub_node users: %w", err)
	}
	defer rows.Close()

	out := make(map[int64][]UserIDName)
	for rows.Next() {
		var snID, uid int64
		var uname string
		if err := rows.Scan(&snID, &uid, &uname); err != nil {
			return nil, fmt.Errorf("store: scan active sub_node user: %w", err)
		}
		out[snID] = append(out[snID], UserIDName{ID: uid, Name: uname})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate active sub_node users: %w", err)
	}
	return out, nil
}

// InboundUserPort 表示端口段入站上的单条 (inbound_id, user_id, port) 映射。
type InboundUserPort struct {
	InboundID int64
	UserID    int64
	Port      int
}

// ListAllUserPorts 一次性批量加载所有端口段入站的用户独占端口分配表（无 N+1）。
func (s *Store) ListAllUserPorts(ctx context.Context) ([]InboundUserPort, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT inbound_id, user_id, port
		  FROM user_ports
		 ORDER BY inbound_id ASC, port ASC`)
	if err != nil {
		return nil, fmt.Errorf("store: list all user_ports: %w", err)
	}
	defer rows.Close()

	out := make([]InboundUserPort, 0)
	for rows.Next() {
		var up InboundUserPort
		if err := rows.Scan(&up.InboundID, &up.UserID, &up.Port); err != nil {
			return nil, fmt.Errorf("store: scan user_port: %w", err)
		}
		out = append(out, up)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate user_ports: %w", err)
	}
	return out, nil
}

// ListAllRouteSetOutbounds 批量查询每个路由方案引用的全部出站 tag（含 default_outbound 与启用规则）。
func (s *Store) ListAllRouteSetOutbounds(ctx context.Context) (map[int64][]string, error) {
	out := make(map[int64][]string)
	seen := make(map[int64]map[string]struct{})
	addTag := func(rsID int64, tag string) {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			return
		}
		m := seen[rsID]
		if m == nil {
			m = make(map[string]struct{})
			seen[rsID] = m
		}
		if _, exists := m[tag]; exists {
			return
		}
		m[tag] = struct{}{}
		out[rsID] = append(out[rsID], tag)
	}

	rsRows, err := s.DB.QueryContext(ctx, `SELECT id, default_outbound FROM route_sets`)
	if err != nil {
		return nil, fmt.Errorf("store: list route_sets default_outbound: %w", err)
	}
	for rsRows.Next() {
		var id int64
		var defOut string
		if err := rsRows.Scan(&id, &defOut); err != nil {
			rsRows.Close()
			return nil, fmt.Errorf("store: scan route_set default_outbound: %w", err)
		}
		addTag(id, defOut)
	}
	rsRows.Close()
	if err := rsRows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate route_sets default_outbound: %w", err)
	}

	ruleRows, err := s.DB.QueryContext(ctx, `SELECT route_set_id, outbound FROM route_rules WHERE enabled = 1`)
	if err != nil {
		return nil, fmt.Errorf("store: list enabled route_rules outbounds: %w", err)
	}
	defer ruleRows.Close()
	for ruleRows.Next() {
		var rsID int64
		var ob string
		if err := ruleRows.Scan(&rsID, &ob); err != nil {
			return nil, fmt.Errorf("store: scan route_rule outbound: %w", err)
		}
		addTag(rsID, ob)
	}
	if err := ruleRows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate route_rules outbounds: %w", err)
	}
	return out, nil
}

// ListRecentForwardConnLogsBatch 批量查询指定转发规则在 sinceUnix 之后的近期连接日志。
// 按 (forward_id, target, source) 去重取最新一条，并对每条转发单独限额（perForwardLimit），
// 避免一条繁忙转发挤掉其他转发的日志；单条 SQL 完成。
func (s *Store) ListRecentForwardConnLogsBatch(ctx context.Context, forwardIDs []int64, sinceUnix int64, perForwardLimit int) ([]ForwardConnLog, error) {
	if len(forwardIDs) == 0 {
		return []ForwardConnLog{}, nil
	}
	if perForwardLimit <= 0 {
		perForwardLimit = 200
	}
	if perForwardLimit > 2000 {
		perForwardLimit = 2000
	}
	args := make([]any, 0, len(forwardIDs)+2)
	for _, id := range forwardIDs {
		args = append(args, id)
	}
	args = append(args, sinceUnix, perForwardLimit)

	// forward_conn_logs.source 存的是 "ip:port"（如 "1.2.3.4:5678" 或 "[2001:db8::1]:5678"）。
	// 当含冒号时用 rtrim(source, '0123456789') 去掉末尾端口号，得到带冒号的地址前缀（"1.2.3.4:" / "[2001:db8::1]:"），
	// 使同一来源 IP 的不同临时端口连接在单条 SQL 内正确去重，避免高频用户占满每转发限额挤掉其他用户。
	query := `
		WITH dedup AS (
			SELECT id, ts, forward_id, network, source, target,
			       ROW_NUMBER() OVER (
			           PARTITION BY forward_id, target,
			                        CASE WHEN instr(source, ':') > 0 THEN rtrim(source, '0123456789') ELSE source END
			           ORDER BY ts DESC, id DESC
			       ) AS rn_src
			  FROM forward_conn_logs
			 WHERE forward_id IN (` + sqlPlaceholders(len(forwardIDs)) + `)
			   AND ts >= ?
		),
		per_fwd AS (
			SELECT id, ts, forward_id, network, source, target,
			       ROW_NUMBER() OVER (PARTITION BY forward_id ORDER BY ts DESC, id DESC) AS rn_fwd
			  FROM dedup
			 WHERE rn_src = 1
		)
		SELECT id, ts, forward_id, network, source, target
		  FROM per_fwd
		 WHERE rn_fwd <= ?
		 ORDER BY ts DESC, id DESC`

	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list recent forward_conn_logs batch: %w", err)
	}
	defer rows.Close()

	out := make([]ForwardConnLog, 0)
	for rows.Next() {
		var r ForwardConnLog
		if err := rows.Scan(&r.ID, &r.Ts, &r.ForwardID, &r.Network, &r.Source, &r.Target); err != nil {
			return nil, fmt.Errorf("store: scan recent forward_conn_log: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate recent forward_conn_logs: %w", err)
	}
	return out, nil
}
