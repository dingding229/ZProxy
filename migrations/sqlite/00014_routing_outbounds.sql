-- +goose Up
CREATE TABLE outbounds (
    id                INTEGER PRIMARY KEY,
    name              TEXT    NOT NULL UNIQUE,
    type              TEXT    NOT NULL, -- direct | socks5 | http | node | wireguard
    node_id           INTEGER REFERENCES nodes(id) ON DELETE CASCADE,
    target_inbound_id INTEGER REFERENCES inbounds(id) ON DELETE SET NULL,
    via_user_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    settings_json     TEXT    NOT NULL DEFAULT '{}',
    needs_reentry     INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
CREATE INDEX idx_outbounds_node ON outbounds(node_id);
CREATE INDEX idx_outbounds_target_inbound ON outbounds(target_inbound_id);
CREATE INDEX idx_outbounds_via_user ON outbounds(via_user_id);

CREATE TABLE route_sets (
    id               INTEGER PRIMARY KEY,
    name             TEXT    NOT NULL UNIQUE,
    default_outbound TEXT    NOT NULL DEFAULT 'direct',
    domain_strategy  TEXT    NOT NULL DEFAULT '',
    sniffing_json    TEXT    NOT NULL DEFAULT '{}',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE route_rules (
    id              INTEGER PRIMARY KEY,
    route_set_id    INTEGER NOT NULL REFERENCES route_sets(id) ON DELETE CASCADE,
    position        INTEGER NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 1,
    outbound        TEXT    NOT NULL,
    conditions_json TEXT    NOT NULL DEFAULT '{}',
    remark          TEXT    NOT NULL DEFAULT '',
    hit_count       INTEGER NOT NULL DEFAULT 0,
    last_hit_at     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_route_rules_set_pos ON route_rules(route_set_id, position);

ALTER TABLE nodes ADD COLUMN route_set_id INTEGER REFERENCES route_sets(id) ON DELETE SET NULL;
ALTER TABLE nodes ADD COLUMN capabilities_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE warp_accounts (
    outbound_id  INTEGER NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    node_id      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    status       TEXT    NOT NULL DEFAULT 'pending', -- pending | ready | failed
    error        TEXT    NOT NULL DEFAULT '',
    device_id    TEXT    NOT NULL DEFAULT '',
    token_enc    TEXT    NOT NULL DEFAULT '',
    license      TEXT    NOT NULL DEFAULT '',
    settings_enc TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (outbound_id, node_id)
);
CREATE INDEX idx_warp_accounts_node ON warp_accounts(node_id);

CREATE TABLE geodata (
    kind       TEXT    PRIMARY KEY, -- geosite | geoip
    sha256     TEXT    NOT NULL,
    size       INTEGER NOT NULL,
    source_url TEXT    NOT NULL,
    fetched_at INTEGER NOT NULL
);

CREATE TABLE outbound_traffic_daily (
    node_id      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    outbound_tag TEXT    NOT NULL,
    day          TEXT    NOT NULL,
    up           INTEGER NOT NULL DEFAULT 0,
    down         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, outbound_tag, day)
);
CREATE INDEX idx_outbound_traffic_daily_day ON outbound_traffic_daily(day);

-- +goose Down
DROP TABLE outbound_traffic_daily;
DROP TABLE geodata;
DROP TABLE warp_accounts;
ALTER TABLE nodes DROP COLUMN capabilities_json;
ALTER TABLE nodes DROP COLUMN route_set_id;
DROP TABLE route_rules;
DROP TABLE route_sets;
DROP TABLE outbounds;
