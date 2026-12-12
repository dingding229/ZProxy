-- +goose Up
-- N02：新增套餐入站关联历史与用户套餐条款历史，并为计费差分桶加入 terms_version 键；
-- 扣费时一律按样本 UTC 小时起点（hour-floor）查询当时生效条款，条款切换后进入新桶不与旧桶差分。
CREATE TABLE IF NOT EXISTS plan_inbounds_history (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id        INTEGER NOT NULL,
    effective_from INTEGER NOT NULL,
    inbound_ids    TEXT    NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_plan_inbounds_history_plan_eff
    ON plan_inbounds_history(plan_id, effective_from DESC, id DESC);

INSERT INTO plan_inbounds_history (plan_id, effective_from, inbound_ids)
SELECT p.id,
       0,
       COALESCE(
         (SELECT '[' || group_concat(inbound_id, ',') || ']'
            FROM (SELECT inbound_id FROM plan_inbounds WHERE plan_id = p.id ORDER BY inbound_id ASC)),
         '[]'
       )
  FROM plans p;

CREATE TABLE IF NOT EXISTS user_plan_terms_history (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_plan_id   INTEGER NOT NULL REFERENCES user_plans(id) ON DELETE CASCADE,
    plan_id        INTEGER NOT NULL,
    effective_from INTEGER NOT NULL,
    priority       INTEGER NOT NULL DEFAULT 100,
    count_mode     TEXT    NOT NULL DEFAULT 'both',
    multiplier     REAL    NOT NULL DEFAULT 1.0,
    period_kind    TEXT    NOT NULL DEFAULT 'monthly',
    period_days    INTEGER NOT NULL DEFAULT 30,
    reset_day      INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_user_plan_terms_history_up_eff
    ON user_plan_terms_history(user_plan_id, effective_from DESC, id DESC);

INSERT INTO user_plan_terms_history
    (user_plan_id, plan_id, effective_from, priority, count_mode, multiplier, period_kind, period_days, reset_day)
SELECT id, plan_id, 0, priority, count_mode, multiplier, period_kind, period_days, reset_day
  FROM user_plans;

CREATE TABLE IF NOT EXISTS user_plan_usage_buckets_v2 (
    user_plan_id  INTEGER NOT NULL REFERENCES user_plans(id) ON DELETE CASCADE,
    period_start  INTEGER NOT NULL,
    node_id       INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    hour          INTEGER NOT NULL,
    terms_version INTEGER NOT NULL DEFAULT 0,
    up_bytes      INTEGER NOT NULL DEFAULT 0,
    down_bytes    INTEGER NOT NULL DEFAULT 0,
    updated_at    INTEGER NOT NULL,
    PRIMARY KEY (user_plan_id, period_start, node_id, hour, terms_version)
);

INSERT INTO user_plan_usage_buckets_v2
    (user_plan_id, period_start, node_id, hour, terms_version, up_bytes, down_bytes, updated_at)
SELECT b.user_plan_id,
       b.period_start,
       b.node_id,
       b.hour,
       COALESCE((SELECT h.id FROM user_plan_terms_history h WHERE h.user_plan_id = b.user_plan_id ORDER BY h.id ASC LIMIT 1), 0),
       b.up_bytes,
       b.down_bytes,
       b.updated_at
  FROM user_plan_usage_buckets b;

DROP TABLE user_plan_usage_buckets;
ALTER TABLE user_plan_usage_buckets_v2 RENAME TO user_plan_usage_buckets;

CREATE INDEX IF NOT EXISTS idx_user_plan_usage_buckets_hour
    ON user_plan_usage_buckets(hour);

-- +goose Down
DROP INDEX IF EXISTS idx_user_plan_usage_buckets_hour;

CREATE TABLE IF NOT EXISTS user_plan_usage_buckets_v1 (
    user_plan_id INTEGER NOT NULL REFERENCES user_plans(id) ON DELETE CASCADE,
    period_start INTEGER NOT NULL,
    node_id      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    hour         INTEGER NOT NULL,
    up_bytes     INTEGER NOT NULL DEFAULT 0,
    down_bytes   INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (user_plan_id, period_start, node_id, hour)
);

INSERT INTO user_plan_usage_buckets_v1
    (user_plan_id, period_start, node_id, hour, up_bytes, down_bytes, updated_at)
SELECT user_plan_id, period_start, node_id, hour, SUM(up_bytes), SUM(down_bytes), MAX(updated_at)
  FROM user_plan_usage_buckets
 GROUP BY user_plan_id, period_start, node_id, hour;

DROP TABLE user_plan_usage_buckets;
ALTER TABLE user_plan_usage_buckets_v1 RENAME TO user_plan_usage_buckets;

CREATE INDEX IF NOT EXISTS idx_user_plan_usage_buckets_hour
    ON user_plan_usage_buckets(hour);

DROP INDEX IF EXISTS idx_user_plan_terms_history_up_eff;
DROP TABLE IF EXISTS user_plan_terms_history;
DROP INDEX IF EXISTS idx_plan_inbounds_history_plan_eff;
DROP TABLE IF EXISTS plan_inbounds_history;
