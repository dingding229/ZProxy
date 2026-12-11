-- +goose Up
CREATE TABLE ip_blocks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    prefix      TEXT    NOT NULL UNIQUE,
    remark      TEXT    NOT NULL DEFAULT '',
    source      TEXT    NOT NULL DEFAULT 'manual' CHECK (source IN ('manual','auto')),
    reason      TEXT    NOT NULL DEFAULT '',
    all_nodes   INTEGER NOT NULL DEFAULT 1,
    enabled     INTEGER NOT NULL DEFAULT 1,
    expires_at  INTEGER NOT NULL DEFAULT 0,
    hit_count   INTEGER NOT NULL DEFAULT 0,
    last_hit_at INTEGER NOT NULL DEFAULT 0,
    created_by  TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE ip_block_nodes (
    block_id INTEGER NOT NULL REFERENCES ip_blocks(id) ON DELETE CASCADE,
    node_id  INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (block_id, node_id)
);

CREATE INDEX idx_ip_blocks_enabled_exp ON ip_blocks(enabled, expires_at);
CREATE INDEX idx_ip_blocks_source_exp ON ip_blocks(source, expires_at);
CREATE INDEX idx_ip_block_nodes_node ON ip_block_nodes(node_id);

-- +goose Down
DROP INDEX IF EXISTS idx_ip_block_nodes_node;
DROP INDEX IF EXISTS idx_ip_blocks_source_exp;
DROP INDEX IF EXISTS idx_ip_blocks_enabled_exp;
DROP TABLE IF EXISTS ip_block_nodes;
DROP TABLE IF EXISTS ip_blocks;
