-- +goose Up
CREATE TABLE forwards (
    id           INTEGER PRIMARY KEY,
    node_id      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    listen       TEXT    NOT NULL DEFAULT '::',
    port         INTEGER NOT NULL,
    network      TEXT    NOT NULL DEFAULT 'tcp', -- tcp | udp | tcp+udp
    targets      TEXT    NOT NULL DEFAULT '[]',  -- JSON []wire.ForwardTarget
    balance      TEXT    NOT NULL DEFAULT 'roundrobin', -- failover | roundrobin | iphash
    health_check INTEGER NOT NULL DEFAULT 0,
    conn_log     INTEGER NOT NULL DEFAULT 0,
    udp_idle_sec INTEGER NOT NULL DEFAULT 0,
    enabled      INTEGER NOT NULL DEFAULT 1,
    remark       TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);
CREATE INDEX idx_forwards_node ON forwards(node_id);

CREATE TABLE forward_traffic_hourly (
    forward_id INTEGER NOT NULL REFERENCES forwards(id) ON DELETE CASCADE,
    hour_ts    INTEGER NOT NULL,
    up         INTEGER NOT NULL DEFAULT 0,
    down       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (forward_id, hour_ts)
);
CREATE INDEX idx_forward_traffic_hourly_ts ON forward_traffic_hourly(hour_ts);

CREATE TABLE forward_conn_logs (
    id         INTEGER PRIMARY KEY,
    ts         INTEGER NOT NULL,
    forward_id INTEGER NOT NULL REFERENCES forwards(id) ON DELETE CASCADE,
    network    TEXT    NOT NULL,
    source     TEXT    NOT NULL,
    target     TEXT    NOT NULL
);
CREATE INDEX idx_forward_conn_logs_fwd_id ON forward_conn_logs(forward_id, id DESC);
CREATE INDEX idx_forward_conn_logs_ts ON forward_conn_logs(ts);

-- +goose Down
DROP TABLE forward_conn_logs;
DROP TABLE forward_traffic_hourly;
DROP TABLE forwards;
