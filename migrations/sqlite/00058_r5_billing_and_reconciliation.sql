-- +goose Up
-- R5-04：补救早期已执行旧版 00055 的数据库回填行（revision = 0 且 granted_at >= 0）。
-- 线上 SyncNodeIssuedScopes 仅写入 revision > 0 的区间，revision = 0 仅来自 00055 历史迁移回填；
-- 转为负值哨兵与新版 00055 对齐，避免升级起点不同导致同一批旧样本出现「确定拒绝」与「待对账」分歧。
UPDATE node_scope_user_intervals
   SET granted_at = CASE WHEN granted_at > 0 THEN -granted_at ELSE -1 END
 WHERE revision = 0 AND granted_at >= 0;

UPDATE node_scope_rule_intervals
   SET granted_at = CASE WHEN granted_at > 0 THEN -granted_at ELSE -1 END
 WHERE revision = 0 AND granted_at >= 0;

-- R5-04：持久化「永久缺历史授权证据」的不确定样本，允许队列推进并由管理员受控补记或拒绝（全程审计）。
CREATE TABLE IF NOT EXISTS traffic_scope_reconciliations (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id          INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    seq              INTEGER NOT NULL DEFAULT 0,
    kind             TEXT    NOT NULL, -- 'traffic_item' | 'rule_hit'
    sample_at        INTEGER NOT NULL,
    inbound_tag      TEXT    NOT NULL DEFAULT '',
    user_id          INTEGER NOT NULL DEFAULT 0,
    rule_id          INTEGER NOT NULL DEFAULT 0,
    up_bytes         INTEGER NOT NULL DEFAULT 0,
    down_bytes       INTEGER NOT NULL DEFAULT 0,
    peak_up_bps      INTEGER NOT NULL DEFAULT 0,
    peak_down_bps    INTEGER NOT NULL DEFAULT 0,
    hits             INTEGER NOT NULL DEFAULT 0,
    reason           TEXT    NOT NULL, -- 例如 'legacy_unknown_grant_start'
    status           TEXT    NOT NULL DEFAULT 'pending', -- 'pending' | 'approved' | 'rejected'
    skip_plan_charge INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL,
    resolved_at      INTEGER NOT NULL DEFAULT 0,
    resolved_by      TEXT    NOT NULL DEFAULT '',
    resolution_note  TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_traffic_scope_reconciliations_status_created
    ON traffic_scope_reconciliations(status, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_traffic_scope_reconciliations_node_status
    ON traffic_scope_reconciliations(node_id, status, id DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_traffic_scope_reconciliations_node_status;
DROP INDEX IF EXISTS idx_traffic_scope_reconciliations_status_created;
DROP TABLE IF EXISTS traffic_scope_reconciliations;
