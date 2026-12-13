-- +goose Up
-- SUBNODES：引入订阅节点实体（sub_nodes）与套餐订阅节点关联（plan_sub_nodes），
-- 移除入站 all_users 开放与 inbound_users 单独授权，统一改为只按套餐授权。

CREATE TABLE sub_nodes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT    NOT NULL CHECK (kind IN ('direct', 'relay')),
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    forward_id INTEGER NULL     REFERENCES forwards(id) ON DELETE CASCADE,
    visible    INTEGER NOT NULL DEFAULT 1,
    sort       INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK ((kind = 'direct' AND forward_id IS NULL) OR (kind = 'relay' AND forward_id IS NOT NULL))
);
CREATE UNIQUE INDEX idx_sub_nodes_direct_inbound ON sub_nodes(inbound_id) WHERE kind = 'direct';
CREATE UNIQUE INDEX idx_sub_nodes_relay_forward ON sub_nodes(forward_id) WHERE kind = 'relay';
CREATE INDEX idx_sub_nodes_inbound_id ON sub_nodes(inbound_id);
CREATE INDEX idx_sub_nodes_sort ON sub_nodes(sort ASC, id ASC);

CREATE TABLE plan_sub_nodes (
    plan_id     INTEGER NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
    sub_node_id INTEGER NOT NULL REFERENCES sub_nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (plan_id, sub_node_id)
);
CREATE INDEX idx_plan_sub_nodes_sub_node_id ON plan_sub_nodes(sub_node_id);

-- 1. 为现有全部入站生成直连订阅节点（按节点 sort/id、入站 sort/id 赋予初始递增 sort）
INSERT INTO sub_nodes (kind, inbound_id, forward_id, visible, sort, created_at, updated_at)
SELECT 'direct', i.id, NULL, 1,
       ROW_NUMBER() OVER (ORDER BY n.sort ASC, n.id ASC, i.sort ASC, i.id ASC) * 10,
       i.created_at, i.updated_at
  FROM inbounds i
  JOIN nodes n ON n.id = i.node_id;

-- 2. 为现有全部中转转发解析最终落地入站并生成中转订阅节点
WITH RECURSIVE fwd_landing(fwd_id, cur_id, landing_inbound_id, depth) AS (
    SELECT f.id, f.id, f.relay_inbound_id, 0
      FROM forwards f
     WHERE f.relay_inbound_id IS NOT NULL OR f.relay_forward_id IS NOT NULL
    UNION ALL
    SELECT fl.fwd_id, p.id, p.relay_inbound_id, fl.depth + 1
      FROM fwd_landing fl
      JOIN forwards c ON c.id = fl.cur_id
      JOIN forwards p ON p.id = c.relay_forward_id
     WHERE fl.landing_inbound_id IS NULL AND fl.depth < 16
)
INSERT INTO sub_nodes (kind, inbound_id, forward_id, visible, sort, created_at, updated_at)
SELECT 'relay', fl.landing_inbound_id, f.id, 1,
       COALESCE((SELECT MAX(sort) FROM sub_nodes), 0)
         + ROW_NUMBER() OVER (ORDER BY n.sort ASC, n.id ASC, f.id ASC) * 10,
       f.created_at, f.updated_at
  FROM fwd_landing fl
  JOIN forwards f ON f.id = fl.fwd_id
  JOIN inbounds i ON i.id = fl.landing_inbound_id
  JOIN nodes n ON n.id = i.node_id
 WHERE fl.landing_inbound_id IS NOT NULL;

-- 3. 将已有 plan_inbounds 转换为该入站的全部订阅节点（直连 + 所有中转），保证升级后每个用户的订阅内容不变
INSERT OR IGNORE INTO plan_sub_nodes (plan_id, sub_node_id)
SELECT pi.plan_id, sn.id
  FROM plan_inbounds pi
  JOIN sub_nodes sn ON sn.inbound_id = pi.inbound_id;

-- 4. 删除旧表与旧列
DROP TABLE IF EXISTS plan_inbounds;
DROP TABLE IF EXISTS inbound_users;
ALTER TABLE inbounds DROP COLUMN all_users;

-- +goose Down
ALTER TABLE inbounds ADD COLUMN all_users INTEGER NOT NULL DEFAULT 1;

CREATE TABLE inbound_users (
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (inbound_id, user_id)
);
CREATE INDEX idx_inbound_users_user_id ON inbound_users(user_id);

CREATE TABLE plan_inbounds (
    plan_id    INTEGER NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (plan_id, inbound_id)
);
CREATE INDEX idx_plan_inbounds_inbound_id ON plan_inbounds(inbound_id);

INSERT OR IGNORE INTO plan_inbounds (plan_id, inbound_id)
SELECT DISTINCT psn.plan_id, sn.inbound_id
  FROM plan_sub_nodes psn
  JOIN sub_nodes sn ON sn.id = psn.sub_node_id;

DROP TABLE IF EXISTS plan_sub_nodes;
DROP TABLE IF EXISTS sub_nodes;
