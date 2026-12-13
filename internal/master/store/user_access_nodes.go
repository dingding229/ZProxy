package store

import (
	"context"
	"fmt"
)

// ListNodeIDsByUserPlans 返回用户通过任意状态套餐（user_plans JOIN plan_sub_nodes JOIN sub_nodes）关联的全部节点 ID（用于访问日志/统计查询）。
func (s *Store) ListNodeIDsByUserPlans(ctx context.Context, userID int64) ([]int64, error) {
	if userID <= 0 {
		return nil, nil
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT DISTINCT i.node_id
		   FROM user_plans up
		   JOIN plan_sub_nodes psn ON psn.plan_id = up.plan_id
		   JOIN sub_nodes sn ON sn.id = psn.sub_node_id
		   JOIN inbounds i ON i.id = sn.inbound_id
		  WHERE up.user_id = ?
		  ORDER BY i.node_id ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list node ids by user plans %d: %w", userID, err)
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: scan plan node id: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
