-- +goose Up
-- EXTUSER：外部入口支持绑定单个用户（仅转发该用户在端口段入站上的独占端口）。
-- 旧数据 user_id=NULL，保持整段转发行为不变。

ALTER TABLE ext_entries ADD COLUMN user_id INTEGER NULL REFERENCES users(id) ON DELETE CASCADE;
CREATE INDEX idx_ext_entries_user_id ON ext_entries(user_id) WHERE user_id IS NOT NULL;

-- +goose Down
-- SQLite 的 ALTER TABLE DROP COLUMN 不支持删除带 FOREIGN KEY 约束的列，
-- 因此先暂存受外键级联影响的 external 订阅节点与套餐分配，再重建 ext_entries 并完整还原。

DROP INDEX IF EXISTS idx_ext_entries_user_id;

CREATE TABLE _tmp_ext_sub_nodes_00015 (
    id           INTEGER NOT NULL,
    kind         TEXT    NOT NULL,
    inbound_id   INTEGER NOT NULL,
    forward_id   INTEGER NULL,
    ext_entry_id INTEGER NULL,
    name         TEXT    NOT NULL,
    visible      INTEGER NOT NULL,
    sort         INTEGER NOT NULL,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);
INSERT INTO _tmp_ext_sub_nodes_00015 (id, kind, inbound_id, forward_id, ext_entry_id, name, visible, sort, created_at, updated_at)
SELECT id, kind, inbound_id, forward_id, ext_entry_id, name, visible, sort, created_at, updated_at
  FROM sub_nodes
 WHERE kind = 'external';

CREATE TABLE _tmp_ext_plan_sub_nodes_00015 (
    plan_id     INTEGER NOT NULL,
    sub_node_id INTEGER NOT NULL
);
INSERT INTO _tmp_ext_plan_sub_nodes_00015 (plan_id, sub_node_id)
SELECT psn.plan_id, psn.sub_node_id
  FROM plan_sub_nodes psn
  JOIN sub_nodes sn ON sn.id = psn.sub_node_id
 WHERE sn.kind = 'external';

CREATE TABLE ext_entries_old (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    inbound_id INTEGER NULL     REFERENCES inbounds(id) ON DELETE CASCADE,
    forward_id INTEGER NULL     REFERENCES forwards(id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    host       TEXT    NOT NULL,
    port       INTEGER NOT NULL CHECK (port >= 1 AND port <= 65535),
    source_ips TEXT    NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    remark     TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK ((inbound_id IS NOT NULL AND forward_id IS NULL) OR (inbound_id IS NULL AND forward_id IS NOT NULL))
);

INSERT INTO ext_entries_old (id, inbound_id, forward_id, name, host, port, source_ips, enabled, remark, created_at, updated_at)
SELECT id, inbound_id, forward_id, name, host, port, source_ips, enabled, remark, created_at, updated_at
  FROM ext_entries;

DROP TABLE ext_entries;
ALTER TABLE ext_entries_old RENAME TO ext_entries;

CREATE UNIQUE INDEX idx_ext_entries_inbound_host_port ON ext_entries(inbound_id, lower(host), port) WHERE inbound_id IS NOT NULL;
CREATE UNIQUE INDEX idx_ext_entries_forward_host_port ON ext_entries(forward_id, lower(host), port) WHERE forward_id IS NOT NULL;
CREATE INDEX idx_ext_entries_inbound_id ON ext_entries(inbound_id) WHERE inbound_id IS NOT NULL;
CREATE INDEX idx_ext_entries_forward_id ON ext_entries(forward_id) WHERE forward_id IS NOT NULL;

INSERT OR IGNORE INTO sub_nodes (id, kind, inbound_id, forward_id, ext_entry_id, name, visible, sort, created_at, updated_at)
SELECT id, kind, inbound_id, forward_id, ext_entry_id, name, visible, sort, created_at, updated_at
  FROM _tmp_ext_sub_nodes_00015;

INSERT OR IGNORE INTO plan_sub_nodes (plan_id, sub_node_id)
SELECT plan_id, sub_node_id
  FROM _tmp_ext_plan_sub_nodes_00015;

DROP TABLE _tmp_ext_plan_sub_nodes_00015;
DROP TABLE _tmp_ext_sub_nodes_00015;
