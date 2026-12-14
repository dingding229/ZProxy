-- +goose Up
-- EXTSUB：用户门户外部代理来源、解析缓存与用户开关/排序偏好。

CREATE TABLE IF NOT EXISTS user_ext_sources (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id              INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind                 TEXT    NOT NULL CHECK (kind IN ('url', 'manual')),
    name                 TEXT    NOT NULL DEFAULT '',
    url_enc              TEXT    NOT NULL DEFAULT '',
    content_enc          TEXT    NOT NULL DEFAULT '',
    ua_mode              TEXT    NOT NULL DEFAULT 'default',
    enabled              INTEGER NOT NULL DEFAULT 1,
    sort                 INTEGER NOT NULL DEFAULT 0,
    options_json         TEXT    NOT NULL DEFAULT '{}',
    refresh_interval_min INTEGER NOT NULL DEFAULT 360,
    last_fetch_at        INTEGER NOT NULL DEFAULT 0,
    last_status          TEXT    NOT NULL DEFAULT 'never' CHECK (last_status IN ('ok', 'error', 'never')),
    last_error           TEXT    NOT NULL DEFAULT '',
    node_count           INTEGER NOT NULL DEFAULT 0,
    skipped_count        INTEGER NOT NULL DEFAULT 0,
    created_at           INTEGER NOT NULL DEFAULT 0,
    updated_at           INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_user_ext_sources_user_sort
    ON user_ext_sources (user_id, sort ASC, id ASC);

CREATE TABLE IF NOT EXISTS user_ext_cache (
    source_id       INTEGER PRIMARY KEY REFERENCES user_ext_sources(id) ON DELETE CASCADE,
    fetched_at      INTEGER NOT NULL DEFAULT 0,
    parsed_json_enc TEXT    NOT NULL DEFAULT '',
    etag            TEXT    NOT NULL DEFAULT ''
);

ALTER TABLE users ADD COLUMN ext_sources_allowed TEXT    NOT NULL DEFAULT 'inherit';
ALTER TABLE users ADD COLUMN ext_merge_enabled   INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN ext_merge_position  TEXT    NOT NULL DEFAULT 'after';

-- +goose Down
DROP TABLE IF EXISTS user_ext_cache;
DROP INDEX IF EXISTS idx_user_ext_sources_user_sort;
DROP TABLE IF EXISTS user_ext_sources;
ALTER TABLE users DROP COLUMN ext_merge_position;
ALTER TABLE users DROP COLUMN ext_merge_enabled;
ALTER TABLE users DROP COLUMN ext_sources_allowed;
