-- +goose Up
-- R2-03：以 (user_plan_id, period_start, node_id, hour) 为最小计费单元持久化每桶累计 up/down，
-- 每次入账扣费 = f(new_up, new_down) - f(old_up, old_down)，保证同一流量轨迹经在线逐批、
-- 离线压缩或任意拆分/乱序入账后，count_mode=max 与倍率取整扣费结果严格一致。
CREATE TABLE IF NOT EXISTS user_plan_usage_buckets (
    user_plan_id INTEGER NOT NULL REFERENCES user_plans(id) ON DELETE CASCADE,
    period_start INTEGER NOT NULL,
    node_id      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    hour         INTEGER NOT NULL,
    up_bytes     INTEGER NOT NULL DEFAULT 0,
    down_bytes   INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (user_plan_id, period_start, node_id, hour)
);

CREATE INDEX IF NOT EXISTS idx_user_plan_usage_buckets_hour
    ON user_plan_usage_buckets(hour);

-- +goose Down
DROP INDEX IF EXISTS idx_user_plan_usage_buckets_hour;
DROP TABLE IF EXISTS user_plan_usage_buckets;
