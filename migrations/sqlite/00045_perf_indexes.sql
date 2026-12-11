-- +goose Up
-- PERF1: 为热点流量查询补齐不含 up/down 列的窄复合索引（避免每次流量 upsert 重写索引），
-- 并移除已被其前缀覆盖的旧单列索引。

CREATE INDEX IF NOT EXISTS idx_traffic_daily_day_user_inb
  ON traffic_daily(day, user_id, inbound_id);
DROP INDEX IF EXISTS idx_traffic_daily_day;

CREATE INDEX IF NOT EXISTS idx_traffic_hourly_hour_inb_user
  ON traffic_hourly(hour, inbound_id, user_id);
DROP INDEX IF EXISTS idx_traffic_hourly_hour;

CREATE INDEX IF NOT EXISTS idx_traffic_peak_hourly_hour_user_inb
  ON traffic_peak_hourly(hour, user_id, inbound_id);
DROP INDEX IF EXISTS idx_traffic_peak_hourly_hour;

CREATE INDEX IF NOT EXISTS idx_forward_traffic_hourly_ts_fwd
  ON forward_traffic_hourly(hour_ts, forward_id);
DROP INDEX IF EXISTS idx_forward_traffic_hourly_ts;

-- +goose Down
CREATE INDEX IF NOT EXISTS idx_forward_traffic_hourly_ts ON forward_traffic_hourly(hour_ts);
DROP INDEX IF EXISTS idx_forward_traffic_hourly_ts_fwd;

CREATE INDEX IF NOT EXISTS idx_traffic_peak_hourly_hour ON traffic_peak_hourly(hour);
DROP INDEX IF EXISTS idx_traffic_peak_hourly_hour_user_inb;

CREATE INDEX IF NOT EXISTS idx_traffic_hourly_hour ON traffic_hourly(hour);
DROP INDEX IF EXISTS idx_traffic_hourly_hour_inb_user;

CREATE INDEX IF NOT EXISTS idx_traffic_daily_day ON traffic_daily(day);
DROP INDEX IF EXISTS idx_traffic_daily_day_user_inb;
