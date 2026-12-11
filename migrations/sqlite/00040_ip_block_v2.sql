-- +goose Up
ALTER TABLE ip_blocks ADD COLUMN hit_packets INTEGER NOT NULL DEFAULT 0;

CREATE TABLE known_client_ips (
    ip          TEXT    NOT NULL,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_prefix64 TEXT    NOT NULL DEFAULT '',
    last_seen   INTEGER NOT NULL,
    PRIMARY KEY (ip, user_id)
);

CREATE INDEX idx_known_client_ips_last_seen ON known_client_ips(last_seen);
CREATE INDEX idx_known_client_ips_user ON known_client_ips(user_id);
CREATE INDEX idx_known_client_ips_prefix64 ON known_client_ips(ip_prefix64, last_seen);

CREATE TABLE ip_block_candidates (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    prefix        TEXT    NOT NULL,
    node_id       INTEGER NOT NULL DEFAULT 0,
    node_name     TEXT    NOT NULL DEFAULT '',
    verdict       TEXT    NOT NULL CHECK (verdict IN ('would_block','known_user')),
    fail_count    INTEGER NOT NULL DEFAULT 0,
    port_count    INTEGER NOT NULL DEFAULT 0,
    trigger_count INTEGER NOT NULL DEFAULT 1,
    users_json    TEXT    NOT NULL DEFAULT '[]',
    reason        TEXT    NOT NULL DEFAULT '',
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    UNIQUE (prefix, node_id)
);

CREATE INDEX idx_ip_block_candidates_last_seen ON ip_block_candidates(last_seen DESC, id DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_ip_block_candidates_last_seen;
DROP TABLE IF EXISTS ip_block_candidates;
DROP INDEX IF EXISTS idx_known_client_ips_prefix64;
DROP INDEX IF EXISTS idx_known_client_ips_user;
DROP INDEX IF EXISTS idx_known_client_ips_last_seen;
DROP TABLE IF EXISTS known_client_ips;
ALTER TABLE ip_blocks DROP COLUMN hit_packets;
