-- +goose Up
-- FA-D M1：user_plan_usage_buckets.node_id 声明了 REFERENCES nodes(id) ON DELETE CASCADE，
-- 补充以 node_id 为前导列的索引，避免删除节点时全表扫描计费桶表。
CREATE INDEX IF NOT EXISTS idx_user_plan_usage_buckets_node_id
    ON user_plan_usage_buckets(node_id);

-- R4-H05：在 user_plan_terms_history 记录套餐状态历史，避免停用再启用后重置 deactivated_at 导致迟报改归。
ALTER TABLE user_plan_terms_history ADD COLUMN status TEXT NOT NULL DEFAULT 'active';

UPDATE user_plan_terms_history
   SET status = COALESCE((SELECT up.status FROM user_plans up WHERE up.id = user_plan_terms_history.user_plan_id), 'active')
 WHERE id IN (
       SELECT MAX(id) FROM user_plan_terms_history GROUP BY user_plan_id
 );

-- R4-H06：在 user_plan_usage 记录清零截止小时水位（reset_before_hour），防止清零前产生、清零后迟到的旧小时样本重建已清桶。
ALTER TABLE user_plan_usage ADD COLUMN reset_before_hour INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE user_plan_usage DROP COLUMN reset_before_hour;
ALTER TABLE user_plan_terms_history DROP COLUMN status;
DROP INDEX IF EXISTS idx_user_plan_usage_buckets_node_id;
