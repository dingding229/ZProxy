-- +goose Up
-- TD1：流量明细多维度（用户连接 IP 日表、用户×入站峰值小时表、节点网卡峰值小时表）。

CREATE TABLE user_ip_daily (
    user_id    INTEGER NOT NULL,
    day        INTEGER NOT NULL,
    ip         TEXT    NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    max_conns  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day, ip)
);
CREATE INDEX idx_user_ip_daily_day ON user_ip_daily(day);
CREATE INDEX idx_user_ip_daily_ip_day ON user_ip_daily(ip, day);

CREATE TABLE traffic_peak_hourly (
    user_id    INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL,
    hour       INTEGER NOT NULL,
    peak_up    INTEGER NOT NULL DEFAULT 0,
    peak_down  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, inbound_id, hour)
);
CREATE INDEX idx_traffic_peak_hourly_hour ON traffic_peak_hourly(hour);

CREATE TABLE node_peak_hourly (
    node_id INTEGER NOT NULL,
    hour    INTEGER NOT NULL,
    peak_rx INTEGER NOT NULL DEFAULT 0,
    peak_tx INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, hour)
);
CREATE INDEX idx_node_peak_hourly_hour ON node_peak_hourly(hour);

-- +goose Down
DROP TABLE node_peak_hourly;
DROP TABLE traffic_peak_hourly;
DROP TABLE user_ip_daily;
