package store

import (
	"context"
	"database/sql"
	"fmt"
)

// sqlUserAuthorizedForInbound 返回判定某用户对某入站是否具备「当前有效访问授权」的统一 SQL 条件（FA-D H1/H2）：
//   - 若用户存在任意 user_plans 记录（无论状态），仅当存在 status='active' 且 plan_inbounds 包含该入站的套餐时授权；
//   - 若用户无任何 user_plans 记录，沿用入站直授规则（all_users=1 或存在 inbound_users 记录）。
//
// 当 userExpr 为 "?" 时，调用方需按顺序提供 4 个相同的 userID 参数。
func sqlUserAuthorizedForInbound(userExpr, inboundAlias string) string {
	return `((EXISTS (SELECT 1 FROM user_plans up0 WHERE up0.user_id = ` + userExpr + `)
	          AND EXISTS (
	                SELECT 1
	                  FROM user_plans up
	                  JOIN plan_inbounds pi ON pi.plan_id = up.plan_id
	                 WHERE up.user_id = ` + userExpr + ` AND up.status = 'active' AND pi.inbound_id = ` + inboundAlias + `.id
	              ))
	         OR
	         (NOT EXISTS (SELECT 1 FROM user_plans up0 WHERE up0.user_id = ` + userExpr + `)
	          AND (` + inboundAlias + `.all_users = 1 OR EXISTS (
	                SELECT 1 FROM inbound_users iu
	                 WHERE iu.inbound_id = ` + inboundAlias + `.id AND iu.user_id = ` + userExpr + `
	              ))))`
}

// sqlUserAnyScopeForInbound 返回判定某用户是否曾或当前关联到某入站的 SQL 条件（含直授与任意状态套餐，用于停用/删除/重置凭据时完整覆盖受影响节点，FA-D H1）。
// 当 userExpr 为 "?" 时，调用方需按顺序提供 2 个相同的 userID 参数。
func sqlUserAnyScopeForInbound(userExpr, inboundAlias string) string {
	return `(` + inboundAlias + `.all_users = 1
	         OR EXISTS (
	              SELECT 1 FROM inbound_users iu
	               WHERE iu.inbound_id = ` + inboundAlias + `.id AND iu.user_id = ` + userExpr + `
	            )
	         OR EXISTS (
	              SELECT 1 FROM user_plans up
	              JOIN plan_inbounds pi ON pi.plan_id = up.plan_id
	             WHERE up.user_id = ` + userExpr + ` AND pi.inbound_id = ` + inboundAlias + `.id
	            ))`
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

// ListAuthorizedNodeIDsForUser 返回某用户当前拥有有效访问授权（直授或 active 套餐 plan_inbounds）的全部启用节点 ID（升序）。
func (s *Store) ListAuthorizedNodeIDsForUser(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT DISTINCT i.node_id
		   FROM inbounds i
		   JOIN nodes n ON n.id = i.node_id
		  WHERE n.enabled = 1
		    AND i.enabled = 1
		    AND `+sqlUserAuthorizedForInbound("?", "i")+`
		  ORDER BY i.node_id ASC`,
		userID, userID, userID, userID,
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
