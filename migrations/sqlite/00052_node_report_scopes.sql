-- +goose Up
-- H13：持久化各节点已成功应用过的配置授权范围（入站/用户、分流规则），
-- 用于主控重启或 Agent 离线补报（最长 ~7 天）后仍能放行 8 天保留窗口内的合法尾流量。
CREATE TABLE IF NOT EXISTS node_issued_user_scopes (
    node_id        INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    inbound_tag    TEXT    NOT NULL,
    user_id        INTEGER NOT NULL,
    last_issued_at INTEGER NOT NULL,
    PRIMARY KEY (node_id, inbound_tag, user_id)
);

CREATE INDEX IF NOT EXISTS idx_node_issued_user_scopes_ts
    ON node_issued_user_scopes(last_issued_at);

CREATE TABLE IF NOT EXISTS node_issued_rule_scopes (
    node_id        INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rule_id        INTEGER NOT NULL,
    last_issued_at INTEGER NOT NULL,
    PRIMARY KEY (node_id, rule_id)
);

CREATE INDEX IF NOT EXISTS idx_node_issued_rule_scopes_ts
    ON node_issued_rule_scopes(last_issued_at);

-- +goose Down
DROP INDEX IF EXISTS idx_node_issued_rule_scopes_ts;
DROP TABLE IF EXISTS node_issued_rule_scopes;
DROP INDEX IF EXISTS idx_node_issued_user_scopes_ts;
DROP TABLE IF EXISTS node_issued_user_scopes;
