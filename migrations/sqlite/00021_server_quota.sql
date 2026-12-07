-- +goose Up
ALTER TABLE nodes ADD COLUMN quota_bytes        INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN quota_reset_day    INTEGER NOT NULL DEFAULT 1;
ALTER TABLE nodes ADD COLUMN quota_mode         TEXT    NOT NULL DEFAULT 'both';
ALTER TABLE nodes ADD COLUMN quota_calib_bytes  INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN quota_action       TEXT    NOT NULL DEFAULT 'none';
ALTER TABLE nodes ADD COLUMN quota_exceeded     INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN quota_warned_80    INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN quota_warned_100   INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN quota_period_start INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN renew_price        TEXT    NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN renew_at           INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN last_net_rx        INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN last_net_tx        INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes ADD COLUMN last_net_at        INTEGER NOT NULL DEFAULT 0;

CREATE TABLE node_quota_periods (
    id           INTEGER PRIMARY KEY,
    node_id      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    period_start INTEGER NOT NULL,
    period_end   INTEGER NOT NULL,
    used_bytes   INTEGER NOT NULL DEFAULT 0,
    rx_bytes     INTEGER NOT NULL DEFAULT 0,
    tx_bytes     INTEGER NOT NULL DEFAULT 0,
    calib_bytes  INTEGER NOT NULL DEFAULT 0,
    quota_bytes  INTEGER NOT NULL DEFAULT 0,
    quota_mode   TEXT    NOT NULL DEFAULT 'both',
    created_at   INTEGER NOT NULL,
    UNIQUE(node_id, period_start)
);
CREATE INDEX idx_node_quota_periods_node ON node_quota_periods(node_id, period_start DESC);

-- 与 PK1（plans.md §1.4）保持一致的 events 表（若 PK1 尚未合入则先行创建）
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY,
    type         TEXT    NOT NULL,
    user_id      INTEGER NOT NULL DEFAULT 0,
    user_plan_id INTEGER NOT NULL DEFAULT 0,
    node_id      INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT    NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_node ON events(node_id, created_at DESC);

-- +goose Down
DROP INDEX IF EXISTS idx_events_node;
DROP INDEX IF EXISTS idx_events_created;
DROP INDEX IF EXISTS idx_node_quota_periods_node;
DROP TABLE IF EXISTS node_quota_periods;
ALTER TABLE nodes DROP COLUMN last_net_at;
ALTER TABLE nodes DROP COLUMN last_net_tx;
ALTER TABLE nodes DROP COLUMN last_net_rx;
ALTER TABLE nodes DROP COLUMN renew_at;
ALTER TABLE nodes DROP COLUMN renew_price;
ALTER TABLE nodes DROP COLUMN quota_period_start;
ALTER TABLE nodes DROP COLUMN quota_warned_100;
ALTER TABLE nodes DROP COLUMN quota_warned_80;
ALTER TABLE nodes DROP COLUMN quota_exceeded;
ALTER TABLE nodes DROP COLUMN quota_action;
ALTER TABLE nodes DROP COLUMN quota_calib_bytes;
ALTER TABLE nodes DROP COLUMN quota_mode;
ALTER TABLE nodes DROP COLUMN quota_reset_day;
ALTER TABLE nodes DROP COLUMN quota_bytes;
