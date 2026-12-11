-- +goose Up
CREATE TABLE ip_lists (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    name               TEXT    NOT NULL UNIQUE,
    kind               TEXT    NOT NULL CHECK (kind IN ('country','asn','url')),
    country_codes_json TEXT    NOT NULL DEFAULT '[]',
    asns_json          TEXT    NOT NULL DEFAULT '[]',
    url                TEXT    NOT NULL DEFAULT '',
    refresh_hours      INTEGER NOT NULL DEFAULT 24,
    action             TEXT    NOT NULL DEFAULT 'block' CHECK (action IN ('block','observe')),
    enabled            INTEGER NOT NULL DEFAULT 1,
    all_nodes          INTEGER NOT NULL DEFAULT 1,
    sha256             TEXT    NOT NULL DEFAULT '',
    prefix_count_v4    INTEGER NOT NULL DEFAULT 0,
    prefix_count_v6    INTEGER NOT NULL DEFAULT 0,
    last_fetch_at      INTEGER NOT NULL DEFAULT 0,
    last_success_at    INTEGER NOT NULL DEFAULT 0,
    last_error         TEXT    NOT NULL DEFAULT '',
    hit_count          INTEGER NOT NULL DEFAULT 0,
    hit_packets        INTEGER NOT NULL DEFAULT 0,
    last_hit_at        INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);

CREATE TABLE ip_list_nodes (
    list_id INTEGER NOT NULL REFERENCES ip_lists(id) ON DELETE CASCADE,
    node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (list_id, node_id)
);

CREATE INDEX idx_ip_lists_kind_enabled ON ip_lists(kind, enabled);
CREATE INDEX idx_ip_list_nodes_node ON ip_list_nodes(node_id);

-- +goose Down
DROP INDEX IF EXISTS idx_ip_list_nodes_node;
DROP INDEX IF EXISTS idx_ip_lists_kind_enabled;
DROP TABLE IF EXISTS ip_list_nodes;
DROP TABLE IF EXISTS ip_lists;
