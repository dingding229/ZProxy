-- +goose Up
CREATE TABLE IF NOT EXISTS config_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    object_type     TEXT NOT NULL,
    object_id       TEXT NOT NULL,
    object_name     TEXT NOT NULL DEFAULT '',
    action          TEXT NOT NULL,
    before_json     TEXT NOT NULL DEFAULT '',
    after_json      TEXT NOT NULL DEFAULT '',
    actor           TEXT NOT NULL DEFAULT '',
    ip              TEXT NOT NULL DEFAULT '',
    rollback_of     INTEGER NULL,
    created_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_config_history_type_obj_id
    ON config_history(object_type, object_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_config_history_created_at
    ON config_history(created_at);
CREATE INDEX IF NOT EXISTS idx_config_history_type_id
    ON config_history(object_type, id DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_config_history_type_id;
DROP INDEX IF EXISTS idx_config_history_created_at;
DROP INDEX IF EXISTS idx_config_history_type_obj_id;
DROP TABLE IF EXISTS config_history;
