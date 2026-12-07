-- +goose Up
-- CLEAN1：对照 store 实际查询补齐缺失索引，并移除重复索引。

-- 跨节点按天聚合与清理（QueryServerTraffic / QueryUnattributedTraffic / CleanupTrafficDimensions）
CREATE INDEX IF NOT EXISTS idx_node_traffic_daily_day ON node_traffic_daily(day);

-- 路由方案引用节点查询（ListNodesByRouteSet / ListNodeIDsWithRouting）
CREATE INDEX IF NOT EXISTS idx_nodes_route_set_id ON nodes(route_set_id);

-- 用户删除级联及按用户查入站/端口（ListEnabledInboundsForUser / ListUserPortsByUser）
CREATE INDEX IF NOT EXISTS idx_inbound_users_user_id ON inbound_users(user_id);
CREATE INDEX IF NOT EXISTS idx_user_ports_user_id ON user_ports(user_id);

-- 按入站/节点聚合日流量与峰值（NodeTodayTraffic / QueryServerTraffic / QueryInboundTrafficDetail / QueryTrafficPeaks）
CREATE INDEX IF NOT EXISTS idx_traffic_daily_inbound_day ON traffic_daily(inbound_id, day);
CREATE INDEX IF NOT EXISTS idx_traffic_peak_hourly_inbound_hour ON traffic_peak_hourly(inbound_id, hour);

-- 证书自动续期调度与外键引用（ListDueForRenewal / DeleteACMEAccount / DeleteDNSCredential）
CREATE INDEX IF NOT EXISTS idx_certificates_next_renew ON certificates(auto_renew, next_renew_at);
CREATE INDEX IF NOT EXISTS idx_certificates_acme_account ON certificates(acme_account_id);
CREATE INDEX IF NOT EXISTS idx_certificates_dns_cred ON certificates(dns_credential_id);

-- 订阅拉取按时间查询
CREATE INDEX IF NOT EXISTS idx_sub_fetches_fetched_at ON sub_fetches(fetched_at);

-- 移除 00021 与 00020 重复创建的 events(created_at DESC) 索引（保留 idx_events_created_at）
DROP INDEX IF EXISTS idx_events_created;

-- +goose Down
CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
DROP INDEX IF EXISTS idx_sub_fetches_fetched_at;
DROP INDEX IF EXISTS idx_certificates_dns_cred;
DROP INDEX IF EXISTS idx_certificates_acme_account;
DROP INDEX IF EXISTS idx_certificates_next_renew;
DROP INDEX IF EXISTS idx_traffic_peak_hourly_inbound_hour;
DROP INDEX IF EXISTS idx_traffic_daily_inbound_day;
DROP INDEX IF EXISTS idx_user_ports_user_id;
DROP INDEX IF EXISTS idx_inbound_users_user_id;
DROP INDEX IF EXISTS idx_nodes_route_set_id;
DROP INDEX IF EXISTS idx_node_traffic_daily_day;
