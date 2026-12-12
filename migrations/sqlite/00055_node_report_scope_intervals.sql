-- +goose Up
-- N12：按配置 revision 与生效起止区间持久化节点授权历史。
-- revoked_at = 0 表示当前仍有效（永不因久无配置变更而自然过期）；
-- 撤销时写入 revoked_at，8 天尾账保留窗口从 revoked_at 起算，样本按采样时刻判定。
CREATE TABLE IF NOT EXISTS node_scope_user_intervals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id     INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    inbound_tag TEXT    NOT NULL,
    user_id     INTEGER NOT NULL,
    revision    INTEGER NOT NULL DEFAULT 0,
    granted_at  INTEGER NOT NULL,
    revoked_at  INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_node_scope_user_intervals_node
    ON node_scope_user_intervals(node_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_node_scope_user_intervals_revoked
    ON node_scope_user_intervals(revoked_at) WHERE revoked_at > 0;

CREATE TABLE IF NOT EXISTS node_scope_rule_intervals (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rule_id    INTEGER NOT NULL,
    revision   INTEGER NOT NULL DEFAULT 0,
    granted_at INTEGER NOT NULL,
    revoked_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_node_scope_rule_intervals_node
    ON node_scope_rule_intervals(node_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_node_scope_rule_intervals_revoked
    ON node_scope_rule_intervals(revoked_at) WHERE revoked_at > 0;

-- 兼容旧库：将 00052 已有行迁移为开放区间（revoked_at = 0）。
-- 00052 的 last_issued_at 是最近一次下发时间而非初次授权时间，以负值 (-last_issued_at) 标记「历史授权起点未知」（R4-H07）：
-- 采样时刻 >= last_issued_at - 容差 明确放行；早于该时刻因缺乏原始区间标记为不确定（scopeIndeterminate）留待对账，不静默丢弃也不过度放行。
INSERT INTO node_scope_user_intervals (node_id, inbound_tag, user_id, revision, granted_at, revoked_at)
SELECT node_id, inbound_tag, user_id, 0, CASE WHEN last_issued_at > 0 THEN -last_issued_at ELSE -1 END, 0
  FROM node_issued_user_scopes;

INSERT INTO node_scope_rule_intervals (node_id, rule_id, revision, granted_at, revoked_at)
SELECT node_id, rule_id, 0, CASE WHEN last_issued_at > 0 THEN -last_issued_at ELSE -1 END, 0
  FROM node_issued_rule_scopes;

-- +goose Down
-- 回滚前将当前有效（revoked_at = 0）区间回写至 00052 旧表，避免回滚后旧表为空（FA-D L12）。
INSERT OR REPLACE INTO node_issued_user_scopes (node_id, inbound_tag, user_id, last_issued_at)
SELECT node_id, inbound_tag, user_id, MAX(CASE WHEN granted_at > 0 THEN granted_at WHEN granted_at < -1 THEN -granted_at ELSE CAST(strftime('%s', 'now') AS INTEGER) END)
  FROM node_scope_user_intervals
 WHERE revoked_at = 0
 GROUP BY node_id, inbound_tag, user_id;

INSERT OR REPLACE INTO node_issued_rule_scopes (node_id, rule_id, last_issued_at)
SELECT node_id, rule_id, MAX(CASE WHEN granted_at > 0 THEN granted_at WHEN granted_at < -1 THEN -granted_at ELSE CAST(strftime('%s', 'now') AS INTEGER) END)
  FROM node_scope_rule_intervals
 WHERE revoked_at = 0
 GROUP BY node_id, rule_id;

DROP INDEX IF EXISTS idx_node_scope_rule_intervals_revoked;
DROP INDEX IF EXISTS idx_node_scope_rule_intervals_node;
DROP TABLE IF EXISTS node_scope_rule_intervals;
DROP INDEX IF EXISTS idx_node_scope_user_intervals_revoked;
DROP INDEX IF EXISTS idx_node_scope_user_intervals_node;
DROP TABLE IF EXISTS node_scope_user_intervals;
