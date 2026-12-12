-- +goose Up
-- R5-08: 迁移前先将同一节点除最新记录外的陈旧非终态记录收敛为 failed，确保唯一索引可安全建立。
UPDATE agent_upgrades
   SET state = 'failed',
       message = CASE WHEN message = '' THEN 'superseded before slot mutex migration' ELSE message END,
       finished_at = CASE WHEN finished_at = 0 THEN started_at ELSE finished_at END
 WHERE state IN ('pending', 'downloading', 'switching', 'connected', 'ready', 'installed')
   AND id NOT IN (
       SELECT MAX(id)
         FROM agent_upgrades
        WHERE state IN ('pending', 'downloading', 'switching', 'connected', 'ready', 'installed')
        GROUP BY node_id
   );

-- R5-08: 节点级活跃升级任务槽互斥（含 installed 观察期），防止并发或观察期内二次派发覆盖 .prev 与未确认状态。
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_upgrades_active_node_slot
    ON agent_upgrades(node_id)
    WHERE state IN ('pending', 'downloading', 'switching', 'connected', 'ready', 'installed');

-- +goose Down
DROP INDEX IF EXISTS idx_agent_upgrades_active_node_slot;
