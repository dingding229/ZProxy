package store

import (
	"context"
	"fmt"
)

// GetUserSubOrder 读取指定用户的自定义订阅节点排序（item_key -> position）。
// 若用户未保存自定义排序，返回空 map。
func (s *Store) GetUserSubOrder(ctx context.Context, userID int64) (map[string]int, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT item_key, position FROM user_sub_order WHERE user_id = ? ORDER BY position ASC, item_key ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: get user %d sub order: %w", userID, err)
	}
	defer rows.Close()

	out := make(map[string]int)
	for rows.Next() {
		var key string
		var pos int
		if err := rows.Scan(&key, &pos); err != nil {
			return nil, fmt.Errorf("store: scan user %d sub order: %w", userID, err)
		}
		out[key] = pos
	}
	return out, rows.Err()
}

// HasUserSubOrder 快速判断用户是否已保存自定义订阅节点排序。
func (s *Store) HasUserSubOrder(ctx context.Context, userID int64) (bool, error) {
	var exists int
	err := s.DB.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM user_sub_order WHERE user_id = ?)`,
		userID,
	).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("store: check user %d sub order exists: %w", userID, err)
	}
	return exists == 1, nil
}

// ReplaceUserSubOrder 在单事务内替换指定用户的自定义订阅节点排序（自动清理历史失效键）。
func (s *Store) ReplaceUserSubOrder(ctx context.Context, userID int64, keys []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin replace user %d sub order: %w", userID, err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_sub_order WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: clear user %d sub order: %w", userID, err)
	}

	if len(keys) > 0 {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO user_sub_order (user_id, item_key, position) VALUES (?, ?, ?)`)
		if err != nil {
			return fmt.Errorf("store: prepare insert user %d sub order: %w", userID, err)
		}
		defer stmt.Close()

		seen := make(map[string]struct{}, len(keys))
		pos := 0
		for _, k := range keys {
			if k == "" {
				continue
			}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			pos += 10
			if _, err := stmt.ExecContext(ctx, userID, k, pos); err != nil {
				return fmt.Errorf("store: insert user %d sub order key %q: %w", userID, k, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit replace user %d sub order: %w", userID, err)
	}
	return nil
}

// DeleteUserSubOrder 清除指定用户的自定义订阅节点排序（恢复默认顺序）。
func (s *Store) DeleteUserSubOrder(ctx context.Context, userID int64) error {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM user_sub_order WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: delete user %d sub order: %w", userID, err)
	}
	return nil
}
