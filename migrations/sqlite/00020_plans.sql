-- +goose Up
CREATE TABLE plans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL UNIQUE,
    quota_bytes   INTEGER NOT NULL DEFAULT 0,
    period_kind   TEXT    NOT NULL DEFAULT 'monthly', -- monthly | days | none
    period_days   INTEGER NOT NULL DEFAULT 30,
    reset_day     INTEGER NOT NULL DEFAULT 0,         -- 0 = binding day, 1..31
    count_mode    TEXT    NOT NULL DEFAULT 'both',    -- both | down | up | max
    multiplier    REAL    NOT NULL DEFAULT 1.0,
    rate_mbps     REAL    NOT NULL DEFAULT 0,
    max_conns     INTEGER NOT NULL DEFAULT 0,
    duration_days INTEGER NOT NULL DEFAULT 30,        -- 0 = permanent
    sort          INTEGER NOT NULL DEFAULT 0,
    note          TEXT    NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE TABLE plan_inbounds (
    plan_id    INTEGER NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (plan_id, inbound_id)
);
CREATE INDEX idx_plan_inbounds_inbound_id ON plan_inbounds(inbound_id);

CREATE TABLE user_plans (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    plan_id           INTEGER NOT NULL REFERENCES plans(id) ON DELETE RESTRICT,
    quota_bytes       INTEGER NOT NULL DEFAULT 0,
    period_kind       TEXT    NOT NULL DEFAULT 'monthly',
    period_days       INTEGER NOT NULL DEFAULT 30,
    reset_day         INTEGER NOT NULL DEFAULT 0,
    count_mode        TEXT    NOT NULL DEFAULT 'both',
    multiplier        REAL    NOT NULL DEFAULT 1.0,
    rate_mbps         REAL    NOT NULL DEFAULT 0,
    max_conns         INTEGER NOT NULL DEFAULT 0,
    starts_at         INTEGER NOT NULL,
    expires_at        INTEGER NOT NULL DEFAULT 0,     -- 0 = permanent
    priority          INTEGER NOT NULL DEFAULT 0,
    status            TEXT    NOT NULL DEFAULT 'active', -- active | exhausted | expired | disabled
    warned_80         INTEGER NOT NULL DEFAULT 0,
    warned_100        INTEGER NOT NULL DEFAULT 0,
    warned_expiring   INTEGER NOT NULL DEFAULT 0,
    last_period_start INTEGER NOT NULL DEFAULT 0,
    deactivated_at    INTEGER NOT NULL DEFAULT 0,
    note              TEXT    NOT NULL DEFAULT '',
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
CREATE INDEX idx_user_plans_user_id ON user_plans(user_id);
CREATE INDEX idx_user_plans_plan_id ON user_plans(plan_id);
CREATE INDEX idx_user_plans_status  ON user_plans(status);

CREATE TABLE user_plan_usage (
    user_plan_id INTEGER NOT NULL REFERENCES user_plans(id) ON DELETE CASCADE,
    period_start INTEGER NOT NULL,
    period_end   INTEGER NOT NULL DEFAULT 0,
    used_bytes   INTEGER NOT NULL DEFAULT 0,
    extra_bytes  INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (user_plan_id, period_start)
);

CREATE TABLE events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    type         TEXT    NOT NULL,
    user_id      INTEGER NOT NULL DEFAULT 0,
    user_plan_id INTEGER NOT NULL DEFAULT 0,
    node_id      INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT    NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL
);
CREATE INDEX idx_events_created_at ON events(created_at DESC);
CREATE INDEX idx_events_type       ON events(type);
CREATE INDEX idx_events_user_id    ON events(user_id);

-- +goose Down
DROP INDEX idx_events_user_id;
DROP INDEX idx_events_type;
DROP INDEX idx_events_created_at;
DROP TABLE events;
DROP TABLE user_plan_usage;
DROP INDEX idx_user_plans_status;
DROP INDEX idx_user_plans_plan_id;
DROP INDEX idx_user_plans_user_id;
DROP TABLE user_plans;
DROP INDEX idx_plan_inbounds_inbound_id;
DROP TABLE plan_inbounds;
DROP TABLE plans;
