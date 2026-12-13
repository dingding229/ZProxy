-- +goose Up
-- ZProxy v1.0.0 全新初始化 SQLite 表结构（合并自原 00001-00059 全部迁移）。

-- ============================================================
-- 1. 管理员、会话、系统设置与审计
-- ============================================================

CREATE TABLE admins (
    id            INTEGER PRIMARY KEY,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,           -- bcrypt
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
, totp_enabled    INTEGER NOT NULL DEFAULT 0, totp_secret_enc TEXT    NOT NULL DEFAULT '', totp_last_step  INTEGER NOT NULL DEFAULT -1, credential_version INTEGER NOT NULL DEFAULT 1);

CREATE TABLE sessions (
    token_hash  TEXT    PRIMARY KEY,          -- sha256(会话令牌) hex
    admin_id    INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    ip          TEXT    NOT NULL DEFAULT '',
    user_agent  TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
);
CREATE INDEX idx_sessions_admin_id ON sessions(admin_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE admin_recovery_codes (
    id         INTEGER PRIMARY KEY,
    admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    code_hash  TEXT    NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_admin_recovery_codes_admin ON admin_recovery_codes(admin_id);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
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
CREATE INDEX idx_audit_logs_action_id ON audit_logs(action, id DESC);
CREATE INDEX idx_audit_logs_actor_action_ip ON audit_logs(actor, action, ip);
CREATE INDEX idx_audit_logs_created ON audit_logs(created_at);

CREATE TABLE config_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    object_type     TEXT NOT NULL,
    object_id       TEXT NOT NULL,
    object_name     TEXT NOT NULL DEFAULT '',
    action          TEXT NOT NULL,
    before_json     TEXT NOT NULL DEFAULT '',
    after_json      TEXT NOT NULL DEFAULT '',
    actor           TEXT NOT NULL DEFAULT '',
    ip              TEXT NOT NULL DEFAULT '',
    rollback_of     INTEGER NULL,
    created_at      INTEGER NOT NULL
);
CREATE INDEX idx_config_history_created_at
    ON config_history(created_at);
CREATE INDEX idx_config_history_type_id
    ON config_history(object_type, id DESC);
CREATE INDEX idx_config_history_type_obj_id
    ON config_history(object_type, object_id, id DESC);

CREATE TABLE events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    type         TEXT    NOT NULL,
    user_id      INTEGER NOT NULL DEFAULT 0,
    user_plan_id INTEGER NOT NULL DEFAULT 0,
    node_id      INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT    NOT NULL DEFAULT '{}',
    created_at   INTEGER NOT NULL
);
CREATE INDEX idx_events_created_id ON events(created_at DESC, id DESC);
CREATE INDEX idx_events_node_created_id ON events(node_id, created_at DESC, id DESC);
CREATE INDEX idx_events_type_created ON events(type, created_at);
CREATE INDEX idx_events_user_id    ON events(user_id);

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
CREATE INDEX idx_error_logs_filter ON error_logs(source, level, resolved_at, last_at DESC);
CREATE INDEX idx_error_logs_last_at ON error_logs(last_at DESC);
CREATE INDEX idx_error_logs_node_id ON error_logs(node_id);
CREATE INDEX idx_error_logs_resolved_last
  ON error_logs(resolved_at, last_at DESC, id DESC);
CREATE INDEX idx_error_logs_resolved_level_last
  ON error_logs(resolved_at, level, last_at DESC, id DESC);

-- ============================================================
-- 2. 路由集合、规则、地理数据与全局访问控制
-- ============================================================

CREATE TABLE route_sets (
    id               INTEGER PRIMARY KEY,
    name             TEXT    NOT NULL UNIQUE,
    default_outbound TEXT    NOT NULL DEFAULT 'direct',
    domain_strategy  TEXT    NOT NULL DEFAULT '',
    sniffing_json    TEXT    NOT NULL DEFAULT '{}',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE route_rules (
    id              INTEGER PRIMARY KEY,
    route_set_id    INTEGER NOT NULL REFERENCES route_sets(id) ON DELETE CASCADE,
    position        INTEGER NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 1,
    outbound        TEXT    NOT NULL,
    conditions_json TEXT    NOT NULL DEFAULT '{}',
    remark          TEXT    NOT NULL DEFAULT '',
    hit_count       INTEGER NOT NULL DEFAULT 0,
    last_hit_at     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_route_rules_set_pos ON route_rules(route_set_id, position);

CREATE TABLE geodata (
    kind       TEXT    PRIMARY KEY, -- geosite | geoip
    sha256     TEXT    NOT NULL,
    size       INTEGER NOT NULL,
    source_url TEXT    NOT NULL,
    fetched_at INTEGER NOT NULL
);

CREATE TABLE access_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL DEFAULT '',
    match_type TEXT    NOT NULL CHECK (match_type IN ('domain','domain_suffix','domain_keyword','ip_cidr','port','protocol')),
    pattern    TEXT    NOT NULL,
    action     TEXT    NOT NULL DEFAULT 'block' CHECK (action IN ('block','log')),
    scope_type TEXT    NOT NULL DEFAULT 'global' CHECK (scope_type IN ('global','plan','user')),
    scope_id   INTEGER NOT NULL DEFAULT 0,
    priority   INTEGER NOT NULL DEFAULT 100,
    enabled    INTEGER NOT NULL DEFAULT 1,
    remark     TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX idx_access_rules_priority ON access_rules(priority ASC, id ASC);
CREATE INDEX idx_access_rules_scope ON access_rules(scope_type, scope_id);

-- ============================================================
-- 3. 节点、证书、ACME 与 DNS 凭据
-- ============================================================

CREATE TABLE dns_credentials (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL UNIQUE,
    provider      TEXT    NOT NULL,
    token_enc     TEXT    NOT NULL,
    zone_hint     TEXT    NOT NULL DEFAULT '',
    needs_reentry INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);

CREATE TABLE acme_accounts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    directory_url TEXT    NOT NULL,
    email         TEXT    NOT NULL,
    key_pem_enc   TEXT    NOT NULL,
    kid           TEXT    NOT NULL DEFAULT '',
    needs_reentry INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    UNIQUE (directory_url, email)
);

CREATE TABLE certificates (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    name               TEXT    NOT NULL UNIQUE,
    domains            TEXT    NOT NULL,
    source             TEXT    NOT NULL,
    cert_pem           TEXT    NOT NULL,
    key_pem_enc        TEXT    NOT NULL,
    not_before         INTEGER NOT NULL DEFAULT 0,
    not_after          INTEGER NOT NULL DEFAULT 0,
    issuer             TEXT    NOT NULL DEFAULT '',
    fingerprint_sha256 TEXT    NOT NULL DEFAULT '',
    acme_account_id    INTEGER REFERENCES acme_accounts(id) ON DELETE SET NULL,
    dns_credential_id  INTEGER REFERENCES dns_credentials(id) ON DELETE SET NULL,
    auto_renew         INTEGER NOT NULL DEFAULT 0,
    last_renew_at      INTEGER NOT NULL DEFAULT 0,
    last_renew_error   TEXT    NOT NULL DEFAULT '',
    next_renew_at      INTEGER NOT NULL DEFAULT 0,
    renew_failures     INTEGER NOT NULL DEFAULT 0,
    needs_reentry      INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);
CREATE INDEX idx_certificates_acme_account ON certificates(acme_account_id);
CREATE INDEX idx_certificates_dns_cred ON certificates(dns_credential_id);
CREATE INDEX idx_certificates_next_renew ON certificates(auto_renew, next_renew_at);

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
, relay_address TEXT NOT NULL DEFAULT '', route_set_id INTEGER REFERENCES route_sets(id) ON DELETE SET NULL, capabilities_json TEXT NOT NULL DEFAULT '[]', quota_bytes        INTEGER NOT NULL DEFAULT 0, quota_reset_day    INTEGER NOT NULL DEFAULT 1, quota_mode         TEXT    NOT NULL DEFAULT 'both', quota_calib_bytes  INTEGER NOT NULL DEFAULT 0, quota_action       TEXT    NOT NULL DEFAULT 'none', quota_exceeded     INTEGER NOT NULL DEFAULT 0, quota_warned_80    INTEGER NOT NULL DEFAULT 0, quota_warned_100   INTEGER NOT NULL DEFAULT 0, quota_period_start INTEGER NOT NULL DEFAULT 0, renew_price        TEXT    NOT NULL DEFAULT '', renew_at           INTEGER NOT NULL DEFAULT 0, last_net_rx        INTEGER NOT NULL DEFAULT 0, last_net_tx        INTEGER NOT NULL DEFAULT 0, last_net_at        INTEGER NOT NULL DEFAULT 0, reported_ipv4 TEXT NOT NULL DEFAULT '', reported_ipv6 TEXT NOT NULL DEFAULT '', reported_ip_at INTEGER NOT NULL DEFAULT 0, token_enc TEXT NOT NULL DEFAULT '', country_code TEXT NOT NULL DEFAULT '');
CREATE INDEX idx_nodes_route_set_id ON nodes(route_set_id);

CREATE TABLE agent_upgrades (
    id             INTEGER PRIMARY KEY,
    node_id        INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_version TEXT    NOT NULL,
    state          TEXT    NOT NULL, -- pending | downloading | switching | succeeded | failed | rolled_back
    message        TEXT    NOT NULL DEFAULT '',
    started_at     INTEGER NOT NULL,
    finished_at    INTEGER NOT NULL DEFAULT 0
, task_uid TEXT NOT NULL DEFAULT '', db_instance_id TEXT NOT NULL DEFAULT '', expected_sha256 TEXT NOT NULL DEFAULT '', generation TEXT NOT NULL DEFAULT '', conflict_note TEXT NOT NULL DEFAULT '');
CREATE UNIQUE INDEX idx_agent_upgrades_active_node_slot
    ON agent_upgrades(node_id)
    WHERE state IN ('pending', 'downloading', 'switching', 'connected', 'ready', 'installed');
CREATE INDEX idx_agent_upgrades_node ON agent_upgrades(node_id, id DESC);
CREATE INDEX idx_agent_upgrades_task_uid ON agent_upgrades(task_uid) WHERE task_uid != '';

-- ============================================================
-- 4. 用户、用户门户与订阅安全
-- ============================================================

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
, last_active_at INTEGER NOT NULL DEFAULT 0, sub_entries TEXT NOT NULL DEFAULT 'both', password_hash TEXT NOT NULL DEFAULT '', login_enabled INTEGER NOT NULL DEFAULT 0, totp_secret_enc TEXT NOT NULL DEFAULT '', totp_enabled INTEGER NOT NULL DEFAULT 0, max_online_ips INTEGER NULL, online_ip_action TEXT NOT NULL DEFAULT '', shadowtls_pass TEXT NOT NULL DEFAULT '', totp_last_step INTEGER NOT NULL DEFAULT 0, credential_version INTEGER NOT NULL DEFAULT 1);

CREATE TABLE user_sessions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash   TEXT    NOT NULL UNIQUE,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip           TEXT    NOT NULL DEFAULT '',
    user_agent   TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);
CREATE INDEX idx_user_sessions_expires ON user_sessions(expires_at);
CREATE INDEX idx_user_sessions_user ON user_sessions(user_id);

CREATE TABLE user_recovery_codes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT    NOT NULL,
    used_at   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_user_recovery_codes_user ON user_recovery_codes(user_id);

CREATE TABLE user_batch_requests (
    request_id    TEXT PRIMARY KEY,
    fingerprint   TEXT NOT NULL,
    status        TEXT NOT NULL, -- in_progress | completed | unknown
    response_json TEXT NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
);
CREATE INDEX idx_user_batch_requests_expires ON user_batch_requests(expires_at);

CREATE TABLE sub_fetches (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fetched_at INTEGER NOT NULL,
    ip         TEXT    NOT NULL DEFAULT '',
    user_agent TEXT    NOT NULL DEFAULT '',
    target     TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_sub_fetches_user ON sub_fetches(user_id, id DESC);

CREATE TABLE sub_fetch_ips (
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip           TEXT NOT NULL,
    ip_key       TEXT NOT NULL DEFAULT '',
    country_code TEXT NOT NULL DEFAULT '',
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    count        INTEGER NOT NULL DEFAULT 1,
    last_ua      TEXT NOT NULL DEFAULT '',
    via_node     INTEGER NOT NULL DEFAULT 0,
    UNIQUE(user_id, ip)
);
CREATE INDEX idx_sub_fetch_ips_last_seen
    ON sub_fetch_ips(last_seen);
CREATE INDEX idx_sub_fetch_ips_risk ON sub_fetch_ips(via_node, user_id, last_seen, ip_key, country_code, ip);
CREATE INDEX idx_sub_fetch_ips_user_last_seen
    ON sub_fetch_ips(user_id, last_seen DESC);

CREATE TABLE sub_ip_bans (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ip         TEXT    NOT NULL UNIQUE,
    reason     TEXT    NOT NULL DEFAULT '',
    source     TEXT    NOT NULL DEFAULT 'auto', -- auto | manual
    attempts   INTEGER NOT NULL DEFAULT 0,
    banned_at  INTEGER NOT NULL,
    expires_at INTEGER NOT NULL DEFAULT 0,      -- 0 表示永久封禁
    created_by TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_sub_ip_bans_expires ON sub_ip_bans(expires_at);

CREATE TABLE known_client_ips (
    ip          TEXT    NOT NULL,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_prefix64 TEXT    NOT NULL DEFAULT '',
    last_seen   INTEGER NOT NULL,
    PRIMARY KEY (ip, user_id)
);
CREATE INDEX idx_known_client_ips_ip_last_seen ON known_client_ips(ip, last_seen, user_id);
CREATE INDEX idx_known_client_ips_last_seen ON known_client_ips(last_seen);
CREATE INDEX idx_known_client_ips_prefix64 ON known_client_ips(ip_prefix64, last_seen);
CREATE INDEX idx_known_client_ips_user ON known_client_ips(user_id);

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

-- ============================================================
-- 5. 入站、出站、WARP、转发、授权与拨测
-- ============================================================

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
    updated_at    INTEGER NOT NULL, cert_id INTEGER REFERENCES certificates(id), name TEXT NOT NULL DEFAULT '',
    UNIQUE (node_id, tag)
);
CREATE INDEX idx_inbounds_cert_id ON inbounds(cert_id);

CREATE TABLE inbound_xhttp_splits (
    inbound_id           INTEGER PRIMARY KEY REFERENCES inbounds(id) ON DELETE CASCADE,
    download_inbound_id  INTEGER NOT NULL REFERENCES inbounds(id),
    cdn_host             TEXT    NOT NULL,
    cdn_port             INTEGER NOT NULL DEFAULT 443,
    download_host        TEXT    NOT NULL DEFAULT '',
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL
);
CREATE INDEX idx_inbound_xhttp_splits_download ON inbound_xhttp_splits(download_inbound_id);

CREATE TABLE outbounds (
    id                INTEGER PRIMARY KEY,
    name              TEXT    NOT NULL UNIQUE,
    type              TEXT    NOT NULL, -- direct | socks5 | http | node | wireguard
    node_id           INTEGER REFERENCES nodes(id) ON DELETE CASCADE,
    target_inbound_id INTEGER REFERENCES inbounds(id) ON DELETE SET NULL,
    via_user_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    settings_json     TEXT    NOT NULL DEFAULT '{}',
    needs_reentry     INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
CREATE INDEX idx_outbounds_node ON outbounds(node_id);
CREATE INDEX idx_outbounds_target_inbound ON outbounds(target_inbound_id);
CREATE INDEX idx_outbounds_via_user ON outbounds(via_user_id);

CREATE TABLE warp_accounts (
    outbound_id  INTEGER NOT NULL REFERENCES outbounds(id) ON DELETE CASCADE,
    node_id      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    status       TEXT    NOT NULL DEFAULT 'pending', -- pending | ready | failed
    error        TEXT    NOT NULL DEFAULT '',
    device_id    TEXT    NOT NULL DEFAULT '',
    token_enc    TEXT    NOT NULL DEFAULT '',
    license      TEXT    NOT NULL DEFAULT '',
    settings_enc TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (outbound_id, node_id)
);
CREATE INDEX idx_warp_accounts_node ON warp_accounts(node_id);

CREATE TABLE inbound_users (
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id)    ON DELETE CASCADE,
    PRIMARY KEY (inbound_id, user_id)
);
CREATE INDEX idx_inbound_users_user_id ON inbound_users(user_id);

CREATE TABLE user_ports (
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    port       INTEGER NOT NULL,
    PRIMARY KEY (inbound_id, user_id),
    UNIQUE (node_id, port)
);
CREATE INDEX idx_user_ports_user_id ON user_ports(user_id);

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
, kind TEXT NOT NULL DEFAULT 'generic'
    CHECK (kind IN ('generic', 'relay')), relay_inbound_id INTEGER REFERENCES inbounds(id) ON DELETE CASCADE
    CHECK ((kind = 'relay' AND relay_inbound_id IS NOT NULL) OR (kind = 'generic' AND relay_inbound_id IS NULL)), port_span INTEGER NOT NULL DEFAULT 1, relay_forward_id INTEGER NULL REFERENCES forwards(id) ON DELETE CASCADE);
CREATE INDEX idx_forwards_node ON forwards(node_id);
CREATE INDEX idx_forwards_relay_forward_id ON forwards(relay_forward_id);
CREATE INDEX idx_forwards_relay_inbound ON forwards(relay_inbound_id);

CREATE TABLE forward_traffic_hourly (
    forward_id INTEGER NOT NULL REFERENCES forwards(id) ON DELETE CASCADE,
    hour_ts    INTEGER NOT NULL,
    up         INTEGER NOT NULL DEFAULT 0,
    down       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (forward_id, hour_ts)
);
CREATE INDEX idx_forward_traffic_hourly_ts_fwd
  ON forward_traffic_hourly(hour_ts, forward_id);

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

CREATE TABLE probe_targets (
    id         INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL,
    kind       TEXT    NOT NULL, -- node | custom
    node_id    INTEGER REFERENCES nodes(id) ON DELETE CASCADE,
    addr       TEXT    NOT NULL, -- host:port
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_probe_targets_node ON probe_targets(node_id);

CREATE TABLE probe_results (
    node_id   INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_id INTEGER NOT NULL REFERENCES probe_targets(id) ON DELETE CASCADE,
    ts        INTEGER NOT NULL,
    sent      INTEGER NOT NULL,
    lost      INTEGER NOT NULL,
    min_ms    REAL    NOT NULL DEFAULT 0,
    avg_ms    REAL    NOT NULL DEFAULT 0,
    max_ms    REAL    NOT NULL DEFAULT 0,
    jitter_ms REAL    NOT NULL DEFAULT 0,
    error     TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (node_id, target_id, ts)
);
CREATE INDEX idx_probe_results_node_ts ON probe_results(node_id, ts, target_id);
CREATE INDEX idx_probe_results_target_ts ON probe_results(target_id, ts);
CREATE INDEX idx_probe_results_ts ON probe_results(ts);

-- ============================================================
-- 6. 套餐、条款历史、用量桶与节点配额
-- ============================================================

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
, max_online_ips INTEGER NOT NULL DEFAULT 0, online_ip_action TEXT NOT NULL DEFAULT 'alert');

CREATE TABLE plan_inbounds (
    plan_id    INTEGER NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
    inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
    PRIMARY KEY (plan_id, inbound_id)
);
CREATE INDEX idx_plan_inbounds_inbound_id ON plan_inbounds(inbound_id);

CREATE TABLE plan_inbounds_history (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id        INTEGER NOT NULL,
    effective_from INTEGER NOT NULL,
    inbound_ids    TEXT    NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_plan_inbounds_history_plan_eff
    ON plan_inbounds_history(plan_id, effective_from DESC, id DESC);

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
CREATE INDEX idx_user_plans_plan_id ON user_plans(plan_id);
CREATE INDEX idx_user_plans_status  ON user_plans(status);
CREATE INDEX idx_user_plans_user_status_prio ON user_plans(user_id, status, priority, id);

CREATE TABLE user_plan_terms_history (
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
, status TEXT NOT NULL DEFAULT 'active');
CREATE INDEX idx_user_plan_terms_history_up_eff
    ON user_plan_terms_history(user_plan_id, effective_from DESC, id DESC);

CREATE TABLE user_plan_usage (
    user_plan_id INTEGER NOT NULL REFERENCES user_plans(id) ON DELETE CASCADE,
    period_start INTEGER NOT NULL,
    period_end   INTEGER NOT NULL DEFAULT 0,
    used_bytes   INTEGER NOT NULL DEFAULT 0,
    extra_bytes  INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL, reset_before_hour INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_plan_id, period_start)
);

CREATE TABLE "user_plan_usage_buckets" (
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
CREATE INDEX idx_user_plan_usage_buckets_hour
    ON user_plan_usage_buckets(hour);
CREATE INDEX idx_user_plan_usage_buckets_node_id
    ON user_plan_usage_buckets(node_id);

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

-- ============================================================
-- 7. 流量统计、峰值与上报授权对账
-- ============================================================

CREATE TABLE traffic_hourly (
    user_id    INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL,
    hour       INTEGER NOT NULL,
    up         INTEGER NOT NULL DEFAULT 0,
    down       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, inbound_id, hour)
);
CREATE INDEX idx_traffic_hourly_hour_inb_user
  ON traffic_hourly(hour, inbound_id, user_id);
CREATE INDEX idx_traffic_hourly_inbound_hour ON traffic_hourly(inbound_id, hour);

CREATE TABLE traffic_daily (
    user_id    INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL,
    day        INTEGER NOT NULL,
    up         INTEGER NOT NULL DEFAULT 0,
    down       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, inbound_id, day)
);
CREATE INDEX idx_traffic_daily_day_user_inb
  ON traffic_daily(day, user_id, inbound_id);
CREATE INDEX idx_traffic_daily_inbound_day ON traffic_daily(inbound_id, day);

CREATE TABLE traffic_peak_hourly (
    user_id    INTEGER NOT NULL,
    inbound_id INTEGER NOT NULL,
    hour       INTEGER NOT NULL,
    peak_up    INTEGER NOT NULL DEFAULT 0,
    peak_down  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, inbound_id, hour)
);
CREATE INDEX idx_traffic_peak_hourly_hour_user_inb
  ON traffic_peak_hourly(hour, user_id, inbound_id);
CREATE INDEX idx_traffic_peak_hourly_inbound_hour ON traffic_peak_hourly(inbound_id, hour);

CREATE TABLE node_traffic_daily (
    node_id INTEGER NOT NULL,
    day     INTEGER NOT NULL,
    rx      INTEGER NOT NULL DEFAULT 0,
    tx      INTEGER NOT NULL DEFAULT 0, unapportioned INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, day)
);
CREATE INDEX idx_node_traffic_daily_day ON node_traffic_daily(day);

CREATE TABLE node_peak_hourly (
    node_id INTEGER NOT NULL,
    hour    INTEGER NOT NULL,
    peak_rx INTEGER NOT NULL DEFAULT 0,
    peak_tx INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, hour)
);
CREATE INDEX idx_node_peak_hourly_hour ON node_peak_hourly(hour);

CREATE TABLE outbound_traffic_daily (
    node_id      INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    outbound_tag TEXT    NOT NULL,
    day          TEXT    NOT NULL,
    up           INTEGER NOT NULL DEFAULT 0,
    down         INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, outbound_tag, day)
);
CREATE INDEX idx_outbound_traffic_daily_day ON outbound_traffic_daily(day);

CREATE TABLE node_issued_user_scopes (
    node_id        INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    inbound_tag    TEXT    NOT NULL,
    user_id        INTEGER NOT NULL,
    last_issued_at INTEGER NOT NULL,
    PRIMARY KEY (node_id, inbound_tag, user_id)
);
CREATE INDEX idx_node_issued_user_scopes_ts
    ON node_issued_user_scopes(last_issued_at);

CREATE TABLE node_issued_rule_scopes (
    node_id        INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rule_id        INTEGER NOT NULL,
    last_issued_at INTEGER NOT NULL,
    PRIMARY KEY (node_id, rule_id)
);
CREATE INDEX idx_node_issued_rule_scopes_ts
    ON node_issued_rule_scopes(last_issued_at);

CREATE TABLE node_scope_user_intervals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id     INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    inbound_tag TEXT    NOT NULL,
    user_id     INTEGER NOT NULL,
    revision    INTEGER NOT NULL DEFAULT 0,
    granted_at  INTEGER NOT NULL,
    revoked_at  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_node_scope_user_intervals_node
    ON node_scope_user_intervals(node_id, revoked_at);
CREATE INDEX idx_node_scope_user_intervals_revoked
    ON node_scope_user_intervals(revoked_at) WHERE revoked_at > 0;

CREATE TABLE node_scope_rule_intervals (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    rule_id    INTEGER NOT NULL,
    revision   INTEGER NOT NULL DEFAULT 0,
    granted_at INTEGER NOT NULL,
    revoked_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_node_scope_rule_intervals_node
    ON node_scope_rule_intervals(node_id, revoked_at);
CREATE INDEX idx_node_scope_rule_intervals_revoked
    ON node_scope_rule_intervals(revoked_at) WHERE revoked_at > 0;

CREATE TABLE traffic_scope_reconciliations (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id          INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    seq              INTEGER NOT NULL DEFAULT 0,
    kind             TEXT    NOT NULL, -- 'traffic_item' | 'rule_hit'
    sample_at        INTEGER NOT NULL,
    inbound_tag      TEXT    NOT NULL DEFAULT '',
    user_id          INTEGER NOT NULL DEFAULT 0,
    rule_id          INTEGER NOT NULL DEFAULT 0,
    up_bytes         INTEGER NOT NULL DEFAULT 0,
    down_bytes       INTEGER NOT NULL DEFAULT 0,
    peak_up_bps      INTEGER NOT NULL DEFAULT 0,
    peak_down_bps    INTEGER NOT NULL DEFAULT 0,
    hits             INTEGER NOT NULL DEFAULT 0,
    reason           TEXT    NOT NULL, -- 例如 'legacy_unknown_grant_start'
    status           TEXT    NOT NULL DEFAULT 'pending', -- 'pending' | 'approved' | 'rejected'
    skip_plan_charge INTEGER NOT NULL DEFAULT 0,
    created_at       INTEGER NOT NULL,
    resolved_at      INTEGER NOT NULL DEFAULT 0,
    resolved_by      TEXT    NOT NULL DEFAULT '',
    resolution_note  TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_traffic_scope_reconciliations_node_status
    ON traffic_scope_reconciliations(node_id, status, id DESC);
CREATE INDEX idx_traffic_scope_reconciliations_status_created
    ON traffic_scope_reconciliations(status, created_at DESC, id DESC);

-- ============================================================
-- 8. IP 封禁、IP 列表、端口防护与告警
-- ============================================================

CREATE TABLE ip_blocks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    prefix      TEXT    NOT NULL UNIQUE,
    remark      TEXT    NOT NULL DEFAULT '',
    source      TEXT    NOT NULL DEFAULT 'manual' CHECK (source IN ('manual','auto')),
    reason      TEXT    NOT NULL DEFAULT '',
    all_nodes   INTEGER NOT NULL DEFAULT 1,
    enabled     INTEGER NOT NULL DEFAULT 1,
    expires_at  INTEGER NOT NULL DEFAULT 0,
    hit_count   INTEGER NOT NULL DEFAULT 0,
    last_hit_at INTEGER NOT NULL DEFAULT 0,
    created_by  TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
, hit_packets INTEGER NOT NULL DEFAULT 0);
CREATE INDEX idx_ip_blocks_created_id ON ip_blocks(created_at DESC, id DESC);
CREATE INDEX idx_ip_blocks_enabled_exp ON ip_blocks(enabled, expires_at);
CREATE INDEX idx_ip_blocks_source_exp ON ip_blocks(source, expires_at);

CREATE TABLE ip_block_nodes (
    block_id INTEGER NOT NULL REFERENCES ip_blocks(id) ON DELETE CASCADE,
    node_id  INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (block_id, node_id)
);
CREATE INDEX idx_ip_block_nodes_node ON ip_block_nodes(node_id);

CREATE TABLE ip_block_candidates (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    prefix        TEXT    NOT NULL,
    node_id       INTEGER NOT NULL DEFAULT 0,
    node_name     TEXT    NOT NULL DEFAULT '',
    verdict       TEXT    NOT NULL CHECK (verdict IN ('would_block','known_user')),
    fail_count    INTEGER NOT NULL DEFAULT 0,
    port_count    INTEGER NOT NULL DEFAULT 0,
    trigger_count INTEGER NOT NULL DEFAULT 1,
    users_json    TEXT    NOT NULL DEFAULT '[]',
    reason        TEXT    NOT NULL DEFAULT '',
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    UNIQUE (prefix, node_id)
);
CREATE INDEX idx_ip_block_candidates_last_seen ON ip_block_candidates(last_seen DESC, id DESC);

CREATE TABLE ip_lists (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    name               TEXT    NOT NULL UNIQUE,
    kind               TEXT    NOT NULL CHECK (kind IN ('country','asn','url')),
    country_codes_json TEXT    NOT NULL DEFAULT '[]',
    asns_json          TEXT    NOT NULL DEFAULT '[]',
    url                TEXT    NOT NULL DEFAULT '',
    refresh_hours      INTEGER NOT NULL DEFAULT 24,
    action             TEXT    NOT NULL DEFAULT 'block' CHECK (action IN ('block','observe')),
    enabled            INTEGER NOT NULL DEFAULT 1,
    all_nodes          INTEGER NOT NULL DEFAULT 1,
    sha256             TEXT    NOT NULL DEFAULT '',
    prefix_count_v4    INTEGER NOT NULL DEFAULT 0,
    prefix_count_v6    INTEGER NOT NULL DEFAULT 0,
    last_fetch_at      INTEGER NOT NULL DEFAULT 0,
    last_success_at    INTEGER NOT NULL DEFAULT 0,
    last_error         TEXT    NOT NULL DEFAULT '',
    hit_count          INTEGER NOT NULL DEFAULT 0,
    hit_packets        INTEGER NOT NULL DEFAULT 0,
    last_hit_at        INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);
CREATE INDEX idx_ip_lists_kind_enabled ON ip_lists(kind, enabled);

CREATE TABLE ip_list_nodes (
    list_id INTEGER NOT NULL REFERENCES ip_lists(id) ON DELETE CASCADE,
    node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    PRIMARY KEY (list_id, node_id)
);
CREATE INDEX idx_ip_list_nodes_node ON ip_list_nodes(node_id);

CREATE TABLE node_port_guard (
    node_id               INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    enabled               INTEGER NOT NULL DEFAULT 0,
    config_json           TEXT    NOT NULL DEFAULT '{}',
    revision              INTEGER NOT NULL DEFAULT 0,
    confirmed_revision    INTEGER NOT NULL DEFAULT 0,
    confirmed_config_json TEXT    NOT NULL DEFAULT '{}',
    last_state            TEXT    NOT NULL DEFAULT 'off',
    last_reason           TEXT    NOT NULL DEFAULT '',
    updated_at            INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE node_port_guard_drops (
    node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    proto   TEXT    NOT NULL,
    port    INTEGER NOT NULL,
    ip      TEXT    NOT NULL,
    count   INTEGER NOT NULL DEFAULT 0,
    last_at INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, proto, port, ip)
);
CREATE INDEX idx_node_port_guard_drops_node_last ON node_port_guard_drops(node_id, last_at DESC);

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
CREATE INDEX idx_alert_deliveries_channel_created_id ON alert_deliveries(channel_id, created_at DESC, id DESC);
CREATE INDEX idx_alert_deliveries_created_id ON alert_deliveries(created_at DESC, id DESC);
CREATE INDEX idx_alert_deliveries_dedup_status ON alert_deliveries (dedup_key, status);
CREATE INDEX idx_alert_deliveries_event_type_created_id ON alert_deliveries(event_type, created_at DESC, id DESC);
CREATE INDEX idx_alert_deliveries_status_created ON alert_deliveries(status, created_at DESC, id DESC);

-- +goose Down
-- 按外键逆序删除全部业务表。
DROP TABLE IF EXISTS alert_deliveries;
DROP TABLE IF EXISTS alert_rules;
DROP TABLE IF EXISTS alert_channels;
DROP TABLE IF EXISTS node_port_guard_drops;
DROP TABLE IF EXISTS node_port_guard;
DROP TABLE IF EXISTS ip_list_nodes;
DROP TABLE IF EXISTS ip_lists;
DROP TABLE IF EXISTS ip_block_candidates;
DROP TABLE IF EXISTS ip_block_nodes;
DROP TABLE IF EXISTS ip_blocks;
DROP TABLE IF EXISTS traffic_scope_reconciliations;
DROP TABLE IF EXISTS node_scope_rule_intervals;
DROP TABLE IF EXISTS node_scope_user_intervals;
DROP TABLE IF EXISTS node_issued_rule_scopes;
DROP TABLE IF EXISTS node_issued_user_scopes;
DROP TABLE IF EXISTS outbound_traffic_daily;
DROP TABLE IF EXISTS node_peak_hourly;
DROP TABLE IF EXISTS node_traffic_daily;
DROP TABLE IF EXISTS traffic_peak_hourly;
DROP TABLE IF EXISTS traffic_daily;
DROP TABLE IF EXISTS traffic_hourly;
DROP TABLE IF EXISTS node_quota_periods;
DROP TABLE IF EXISTS user_plan_usage_buckets;
DROP TABLE IF EXISTS user_plan_usage;
DROP TABLE IF EXISTS user_plan_terms_history;
DROP TABLE IF EXISTS user_plans;
DROP TABLE IF EXISTS plan_inbounds_history;
DROP TABLE IF EXISTS plan_inbounds;
DROP TABLE IF EXISTS plans;
DROP TABLE IF EXISTS probe_results;
DROP TABLE IF EXISTS probe_targets;
DROP TABLE IF EXISTS forward_conn_logs;
DROP TABLE IF EXISTS forward_traffic_hourly;
DROP TABLE IF EXISTS forwards;
DROP TABLE IF EXISTS user_ports;
DROP TABLE IF EXISTS inbound_users;
DROP TABLE IF EXISTS warp_accounts;
DROP TABLE IF EXISTS outbounds;
DROP TABLE IF EXISTS inbound_xhttp_splits;
DROP TABLE IF EXISTS inbounds;
DROP TABLE IF EXISTS user_ip_daily;
DROP TABLE IF EXISTS known_client_ips;
DROP TABLE IF EXISTS sub_ip_bans;
DROP TABLE IF EXISTS sub_fetch_ips;
DROP TABLE IF EXISTS sub_fetches;
DROP TABLE IF EXISTS user_batch_requests;
DROP TABLE IF EXISTS user_recovery_codes;
DROP TABLE IF EXISTS user_sessions;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS agent_upgrades;
DROP TABLE IF EXISTS nodes;
DROP TABLE IF EXISTS certificates;
DROP TABLE IF EXISTS acme_accounts;
DROP TABLE IF EXISTS dns_credentials;
DROP TABLE IF EXISTS access_rules;
DROP TABLE IF EXISTS geodata;
DROP TABLE IF EXISTS route_rules;
DROP TABLE IF EXISTS route_sets;
DROP TABLE IF EXISTS error_logs;
DROP TABLE IF EXISTS events;
DROP TABLE IF EXISTS config_history;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS settings;
DROP TABLE IF EXISTS admin_recovery_codes;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS admins;
