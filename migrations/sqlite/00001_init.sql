-- +goose Up
-- 约定：时间一律存 unix 秒（INTEGER），布尔存 0/1，JSON 存 TEXT。
-- 这样将来迁移到 PostgreSQL 只需改 DDL 的自增主键写法。

CREATE TABLE admins (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,           -- bcrypt
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE TABLE sessions (
    token_hash  TEXT    PRIMARY KEY,          -- sha256(会话令牌) hex
    admin_id    INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    ip          TEXT    NOT NULL DEFAULT '',
    user_agent  TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE users (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    enabled     INTEGER NOT NULL DEFAULT 1,
    sub_token   TEXT    NOT NULL UNIQUE,      -- 订阅令牌（明文，订阅 URL 需要）
    uuid        TEXT    NOT NULL UNIQUE,      -- vless
    ss_key      TEXT    NOT NULL,             -- ss2022 用户密钥 base64（32 字节，aes-128 取前 16）
    anytls_pass TEXT    NOT NULL,
    socks_user  TEXT    NOT NULL UNIQUE,
    socks_pass  TEXT    NOT NULL,
    snell_psk   TEXT    NOT NULL,
    note        TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE nodes (
    id            INTEGER PRIMARY KEY,
    name          TEXT    NOT NULL UNIQUE,
    address       TEXT    NOT NULL,           -- 客户端连接用的域名或 IP
    token_hash    TEXT    NOT NULL UNIQUE,    -- sha256(节点令牌) hex
    enabled       INTEGER NOT NULL DEFAULT 1,
    revision      INTEGER NOT NULL DEFAULT 0, -- 期望配置版本，入站/用户变更时 +1
    applied_rev   INTEGER NOT NULL DEFAULT 0, -- Agent 已应用版本
    agent_version TEXT    NOT NULL DEFAULT '',
    sysinfo_json  TEXT    NOT NULL DEFAULT '{}',
    last_seen_at  INTEGER NOT NULL DEFAULT 0,
    last_traffic_seq INTEGER NOT NULL DEFAULT 0, -- traffic.report 去重
    sort          INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE TABLE inbounds (
    id            INTEGER PRIMARY KEY,
    node_id       INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    tag           TEXT    NOT NULL,
    protocol      TEXT    NOT NULL,           -- socks5|ss2022|vless_reality|anytls|snell
    listen        TEXT    NOT NULL DEFAULT '::',
    port          INTEGER NOT NULL DEFAULT 0, -- snell 为 0，端口见 snell_ports
    settings_json TEXT    NOT NULL DEFAULT '{}',
    access_log    INTEGER NOT NULL DEFAULT 0,
    all_users     INTEGER NOT NULL DEFAULT 1, -- 1 = 所有启用用户；0 = 仅 inbound_users
    enabled       INTEGER NOT NULL DEFAULT 1,
    sort          INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    UNIQUE (node_id, tag)
);

CREATE TABLE inbound_users (
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id)    ON DELETE CASCADE,
    PRIMARY KEY (inbound_id, user_id)
);

CREATE TABLE snell_ports (
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id)    ON DELETE CASCADE,
    port       INTEGER NOT NULL,
    PRIMARY KEY (inbound_id, user_id)
);

-- 流量：hour/day 为该时段起点的 unix 秒（UTC 对齐；展示时按设置的时区换算）。
CREATE TABLE traffic_hourly (
    user_id    INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL,
    hour       INTEGER NOT NULL,
    up         INTEGER NOT NULL DEFAULT 0,
    down       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, inbound_id, hour)
);
CREATE INDEX idx_traffic_hourly_hour ON traffic_hourly(hour);

CREATE TABLE traffic_daily (
    user_id    INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL,
    day        INTEGER NOT NULL,
    up         INTEGER NOT NULL DEFAULT 0,
    down       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, inbound_id, day)
);
CREATE INDEX idx_traffic_daily_day ON traffic_daily(day);

CREATE TABLE node_traffic_daily (
    node_id INTEGER NOT NULL,
    day     INTEGER NOT NULL,
    rx      INTEGER NOT NULL DEFAULT 0,
    tx      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, day)
);

CREATE TABLE audit_logs (
    id          INTEGER PRIMARY KEY,
    actor       TEXT    NOT NULL,             -- 管理员用户名或 "system"
    action      TEXT    NOT NULL,             -- 例如 user.create / inbound.update
    target      TEXT    NOT NULL DEFAULT '',
    detail_json TEXT    NOT NULL DEFAULT '{}',
    ip          TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);
CREATE INDEX idx_audit_logs_created ON audit_logs(created_at);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- +goose Down
DROP TABLE settings;
DROP TABLE audit_logs;
DROP TABLE node_traffic_daily;
DROP TABLE traffic_daily;
DROP TABLE traffic_hourly;
DROP TABLE snell_ports;
DROP TABLE inbound_users;
DROP TABLE inbounds;
DROP TABLE nodes;
DROP TABLE users;
DROP TABLE sessions;
DROP TABLE admins;
