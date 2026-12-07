-- +goose Up
-- SEC1: 订阅短链接、IP 封禁持久化表及事件表（若 PK1 尚未合入则幂等建表）

CREATE TABLE IF NOT EXISTS sub_short_codes (
    user_id    INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    code       TEXT    NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sub_short_codes_code ON sub_short_codes(code);

CREATE TABLE IF NOT EXISTS sub_ip_bans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ip         TEXT    NOT NULL UNIQUE,
    reason     TEXT    NOT NULL DEFAULT '',
    source     TEXT    NOT NULL DEFAULT 'auto', -- auto | manual
    attempts   INTEGER NOT NULL DEFAULT 0,
    banned_at  INTEGER NOT NULL,
    expires_at INTEGER NOT NULL DEFAULT 0,      -- 0 表示永久封禁
    created_by TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sub_ip_bans_expires ON sub_ip_bans(expires_at);

CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    type         TEXT    NOT NULL,
    user_id      INTEGER NOT NULL DEFAULT 0,
    user_plan_id INTEGER NOT NULL DEFAULT 0,
    node_id      INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT    NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_type_created ON events(type, created_at);

-- +goose Down
DROP INDEX IF EXISTS idx_events_type_created;
DROP INDEX IF EXISTS idx_sub_ip_bans_expires;
DROP TABLE IF EXISTS sub_ip_bans;
DROP INDEX IF EXISTS idx_sub_short_codes_code;
DROP TABLE IF EXISTS sub_short_codes;
