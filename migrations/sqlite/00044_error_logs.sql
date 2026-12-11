-- +goose Up
CREATE TABLE error_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    source          TEXT    NOT NULL,
    node_id         INTEGER NOT NULL DEFAULT 0,
    level           TEXT    NOT NULL,
    component       TEXT    NOT NULL DEFAULT '',
    message         TEXT    NOT NULL,
    fingerprint     TEXT    NOT NULL UNIQUE,
    count           INTEGER NOT NULL DEFAULT 1,
    first_at        INTEGER NOT NULL,
    last_at         INTEGER NOT NULL,
    last_request_id TEXT    NOT NULL DEFAULT '',
    detail          TEXT    NOT NULL DEFAULT '',
    resolved_at     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_error_logs_last_at ON error_logs(last_at DESC);
CREATE INDEX idx_error_logs_filter ON error_logs(source, level, resolved_at, last_at DESC);
CREATE INDEX idx_error_logs_node_id ON error_logs(node_id);

-- +goose Down
DROP INDEX IF EXISTS idx_error_logs_node_id;
DROP INDEX IF EXISTS idx_error_logs_filter;
DROP INDEX IF EXISTS idx_error_logs_last_at;
DROP TABLE IF EXISTS error_logs;
