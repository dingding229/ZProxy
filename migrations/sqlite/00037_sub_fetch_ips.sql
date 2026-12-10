-- +goose Up
CREATE TABLE IF NOT EXISTS sub_fetch_ips (
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip           TEXT NOT NULL,
    ip_key       TEXT NOT NULL DEFAULT '',
    country_code TEXT NOT NULL DEFAULT '',
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    count        INTEGER NOT NULL DEFAULT 1,
    last_ua      TEXT NOT NULL DEFAULT '',
    via_node     INTEGER NOT NULL DEFAULT 0,
    UNIQUE(user_id, ip)
);

CREATE INDEX IF NOT EXISTS idx_sub_fetch_ips_user_last_seen
    ON sub_fetch_ips(user_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_sub_fetch_ips_last_seen
    ON sub_fetch_ips(last_seen);

-- +goose Down
DROP INDEX IF EXISTS idx_sub_fetch_ips_last_seen;
DROP INDEX IF EXISTS idx_sub_fetch_ips_user_last_seen;
DROP TABLE IF EXISTS sub_fetch_ips;
