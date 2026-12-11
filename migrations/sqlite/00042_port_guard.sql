-- +goose Up
CREATE TABLE node_port_guard (
    node_id               INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    enabled               INTEGER NOT NULL DEFAULT 0,
    config_json           TEXT    NOT NULL DEFAULT '{}',
    revision              INTEGER NOT NULL DEFAULT 0,
    confirmed_revision    INTEGER NOT NULL DEFAULT 0,
    confirmed_config_json TEXT    NOT NULL DEFAULT '{}',
    last_state            TEXT    NOT NULL DEFAULT 'off',
    last_reason           TEXT    NOT NULL DEFAULT '',
    updated_at            INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE node_port_guard_drops (
    node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    proto   TEXT    NOT NULL,
    port    INTEGER NOT NULL,
    ip      TEXT    NOT NULL,
    count   INTEGER NOT NULL DEFAULT 0,
    last_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, proto, port, ip)
);

CREATE INDEX idx_node_port_guard_drops_node_last ON node_port_guard_drops(node_id, last_at DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_node_port_guard_drops_node_last;
DROP TABLE IF EXISTS node_port_guard_drops;
DROP TABLE IF EXISTS node_port_guard;
