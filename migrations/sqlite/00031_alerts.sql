-- +goose Up
CREATE TABLE alert_channels (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL UNIQUE,
    type          TEXT    NOT NULL, -- telegram | webhook
    enabled       INTEGER NOT NULL DEFAULT 1,
    config_json   TEXT    NOT NULL DEFAULT '{}',
    secret_enc    TEXT    NOT NULL DEFAULT '',
    needs_reentry INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE TABLE alert_rules (
    event_type       TEXT    PRIMARY KEY,
    enabled          INTEGER NOT NULL DEFAULT 1,
    channel_ids_json TEXT    NOT NULL DEFAULT '[]',
    threshold_json   TEXT    NOT NULL DEFAULT '{}',
    cooldown_minutes INTEGER NOT NULL DEFAULT 30,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE alert_deliveries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type   TEXT    NOT NULL,
    severity     TEXT    NOT NULL,
    subject_kind TEXT    NOT NULL DEFAULT '',
    subject_id   TEXT    NOT NULL DEFAULT '',
    subject_name TEXT    NOT NULL DEFAULT '',
    message      TEXT    NOT NULL,
    payload_json TEXT    NOT NULL DEFAULT '{}',
    dedup_key    TEXT    NOT NULL DEFAULT '',
    channel_id   INTEGER NOT NULL DEFAULT 0,
    channel_name TEXT    NOT NULL DEFAULT '',
    channel_type TEXT    NOT NULL DEFAULT '',
    status       TEXT    NOT NULL, -- sent | failed
    attempts     INTEGER NOT NULL DEFAULT 1,
    error        TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL
);

CREATE INDEX idx_alert_deliveries_created_at ON alert_deliveries(created_at DESC);
CREATE INDEX idx_alert_deliveries_event_type ON alert_deliveries(event_type, created_at DESC);
CREATE INDEX idx_alert_deliveries_channel_id ON alert_deliveries(channel_id, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_alert_deliveries_channel_id;
DROP INDEX IF EXISTS idx_alert_deliveries_event_type;
DROP INDEX IF EXISTS idx_alert_deliveries_created_at;
DROP TABLE IF EXISTS alert_deliveries;
DROP TABLE IF EXISTS alert_rules;
DROP TABLE IF EXISTS alert_channels;
