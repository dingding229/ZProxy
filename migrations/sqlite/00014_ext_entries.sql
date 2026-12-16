-- +goose Up
-- EXTENTRY：新增外部入口表（ext_entries，目标为入站或中转转发二选一）并扩展 sub_nodes 支持 external 类型。
-- 注意：运行时开启 PRAGMA foreign_keys=1，重建 sub_nodes 前先暂存 plan_sub_nodes，重建后完整还原，避免级联清空套餐分配。

CREATE TABLE ext_entries (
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
CREATE UNIQUE INDEX idx_ext_entries_inbound_host_port ON ext_entries(inbound_id, lower(host), port) WHERE inbound_id IS NOT NULL;
CREATE UNIQUE INDEX idx_ext_entries_forward_host_port ON ext_entries(forward_id, lower(host), port) WHERE forward_id IS NOT NULL;
CREATE INDEX idx_ext_entries_inbound_id ON ext_entries(inbound_id) WHERE inbound_id IS NOT NULL;
CREATE INDEX idx_ext_entries_forward_id ON ext_entries(forward_id) WHERE forward_id IS NOT NULL;

CREATE TABLE _tmp_plan_sub_nodes_00014 (
    plan_id     INTEGER NOT NULL,
    sub_node_id INTEGER NOT NULL
);
INSERT INTO _tmp_plan_sub_nodes_00014 (plan_id, sub_node_id)
SELECT plan_id, sub_node_id FROM plan_sub_nodes;

CREATE TABLE sub_nodes_new (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT    NOT NULL CHECK (kind IN ('direct', 'relay', 'external')),
    inbound_id   INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    forward_id   INTEGER NULL     REFERENCES forwards(id) ON DELETE CASCADE,
    ext_entry_id INTEGER NULL     REFERENCES ext_entries(id) ON DELETE CASCADE,
    name         TEXT    NOT NULL DEFAULT '',
    visible      INTEGER NOT NULL DEFAULT 1,
    sort         INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    CHECK (
        (kind = 'direct'   AND forward_id IS NULL     AND ext_entry_id IS NULL) OR
        (kind = 'relay'    AND forward_id IS NOT NULL AND ext_entry_id IS NULL) OR
        (kind = 'external' AND forward_id IS NULL     AND ext_entry_id IS NOT NULL)
    )
);

INSERT INTO sub_nodes_new (id, kind, inbound_id, forward_id, ext_entry_id, name, visible, sort, created_at, updated_at)
SELECT id, kind, inbound_id, forward_id, NULL, name, visible, sort, created_at, updated_at
  FROM sub_nodes;

DROP TABLE sub_nodes;
ALTER TABLE sub_nodes_new RENAME TO sub_nodes;

CREATE UNIQUE INDEX idx_sub_nodes_direct_inbound ON sub_nodes(inbound_id) WHERE kind = 'direct';
CREATE UNIQUE INDEX idx_sub_nodes_relay_forward ON sub_nodes(forward_id) WHERE kind = 'relay';
CREATE UNIQUE INDEX idx_sub_nodes_external_entry ON sub_nodes(ext_entry_id) WHERE kind = 'external';
CREATE INDEX idx_sub_nodes_inbound_id ON sub_nodes(inbound_id);
CREATE INDEX idx_sub_nodes_sort ON sub_nodes(sort ASC, id ASC);

INSERT INTO plan_sub_nodes (plan_id, sub_node_id)
SELECT plan_id, sub_node_id FROM _tmp_plan_sub_nodes_00014;
DROP TABLE _tmp_plan_sub_nodes_00014;

-- +goose Down
CREATE TABLE _tmp_plan_sub_nodes_00014_down (
    plan_id     INTEGER NOT NULL,
    sub_node_id INTEGER NOT NULL
);
INSERT INTO _tmp_plan_sub_nodes_00014_down (plan_id, sub_node_id)
SELECT psn.plan_id, psn.sub_node_id
  FROM plan_sub_nodes psn
  JOIN sub_nodes sn ON sn.id = psn.sub_node_id
 WHERE sn.kind != 'external';

CREATE TABLE sub_nodes_old (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT    NOT NULL CHECK (kind IN ('direct', 'relay')),
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    forward_id INTEGER NULL     REFERENCES forwards(id) ON DELETE CASCADE,
    visible    INTEGER NOT NULL DEFAULT 1,
    sort       INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    name       TEXT    NOT NULL DEFAULT '',
    CHECK ((kind = 'direct' AND forward_id IS NULL) OR (kind = 'relay' AND forward_id IS NOT NULL))
);

INSERT INTO sub_nodes_old (id, kind, inbound_id, forward_id, visible, sort, created_at, updated_at, name)
SELECT id, kind, inbound_id, forward_id, visible, sort, created_at, updated_at, name
  FROM sub_nodes
 WHERE kind != 'external';

DROP TABLE sub_nodes;
ALTER TABLE sub_nodes_old RENAME TO sub_nodes;

CREATE UNIQUE INDEX idx_sub_nodes_direct_inbound ON sub_nodes(inbound_id) WHERE kind = 'direct';
CREATE UNIQUE INDEX idx_sub_nodes_relay_forward ON sub_nodes(forward_id) WHERE kind = 'relay';
CREATE INDEX idx_sub_nodes_inbound_id ON sub_nodes(inbound_id);
CREATE INDEX idx_sub_nodes_sort ON sub_nodes(sort ASC, id ASC);

INSERT INTO plan_sub_nodes (plan_id, sub_node_id)
SELECT plan_id, sub_node_id FROM _tmp_plan_sub_nodes_00014_down;
DROP TABLE _tmp_plan_sub_nodes_00014_down;

DROP TABLE IF EXISTS ext_entries;
