package store

import (
	"context"
	"database/sql"
	"fmt"
)

// sqlUserAuthorizedForInbound 返回判定某用户对某入站是否具备「当前有效访问授权」的统一 SQL 条件：
// 仅当用户存在 status='active' 的套餐且该套餐勾选了该入站的任一订阅节点（直连或中转）时授权。
// 当 userExpr 为 "?" 时，调用方需提供 1 个 userID 参数。
func sqlUserAuthorizedForInbound(userExpr, inboundAlias string) string {
	return `EXISTS (
	          SELECT 1
	            FROM user_plans up
	            JOIN plan_sub_nodes psn ON psn.plan_id = up.plan_id
	            JOIN sub_nodes sn ON sn.id = psn.sub_node_id
	           WHERE up.user_id = ` + userExpr + ` AND up.status = 'active' AND sn.inbound_id = ` + inboundAlias + `.id
	        )`
}

// sqlUserAnyScopeForInbound 返回判定某用户是否曾或当前通过任意状态套餐关联到某入站的 SQL 条件
// （用于停用/删除/重置凭据时完整覆盖受影响节点）。
// 当 userExpr 为 "?" 时，调用方需提供 1 个 userID 参数。
func sqlUserAnyScopeForInbound(userExpr, inboundAlias string) string {
	return `EXISTS (
	          SELECT 1
	            FROM user_plans up
	            JOIN plan_sub_nodes psn ON psn.plan_id = up.plan_id
	            JOIN sub_nodes sn ON sn.id = psn.sub_node_id
	           WHERE up.user_id = ` + userExpr + ` AND sn.inbound_id = ` + inboundAlias + `.id
	        )`
}

// listAuthorizedUserIDsForInboundTx 返回指定入站当前拥有有效授权的全部启用用户 ID（升序，覆盖直授与套餐授权，FA-D H2）。
func listAuthorizedUserIDsForInboundTx(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, inboundID int64) ([]int64, error) {
	rows, err := q.QueryContext(ctx,
		`SELECT u.id
		   FROM users u
		   JOIN inbounds i ON i.id = ?
		  WHERE u.enabled = 1
		    AND `+sqlUserAuthorizedForInbound("u.id", "i")+`
		  ORDER BY u.id ASC`,
		inboundID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: query authorized users for inbound %d: %w", inboundID, err)
	}
	defer rows.Close()

	var out []int64
	for rows.Next() {
		var uid int64
		if err := rows.Scan(&uid); err != nil {
			return nil, fmt.Errorf("store: scan authorized user for inbound %d: %w", inboundID, err)
		}
		out = append(out, uid)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate authorized users for inbound %d: %w", inboundID, err)
	}
	return out, nil
}

// ListAuthorizedNodeIDsForUser 返回某用户当前拥有有效访问授权（active 套餐 plan_sub_nodes）的全部启用节点 ID（升序）。
func (s *Store) ListAuthorizedNodeIDsForUser(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT DISTINCT i.node_id
		   FROM inbounds i
		   JOIN nodes n ON n.id = i.node_id
		  WHERE n.enabled = 1
		    AND i.enabled = 1
		    AND `+sqlUserAuthorizedForInbound("?", "i")+`
		  ORDER BY i.node_id ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list authorized nodes for user %d: %w", userID, err)
	}
	defer rows.Close()

	var out []int64
	for rows.Next() {
		var nid int64
		if err := rows.Scan(&nid); err != nil {
			return nil, fmt.Errorf("store: scan authorized node for user %d: %w", userID, err)
		}
		out = append(out, nid)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate authorized nodes for user %d: %w", userID, err)
	}
	return out, nil
}
