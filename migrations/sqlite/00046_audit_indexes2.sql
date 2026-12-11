-- +goose Up
-- AUDIT4 (L13-L16 & L5): 清理冗余索引、修正 (created_at DESC, id DESC) 混向排序索引、补齐覆盖索引与分页/单 IP 查询索引。

-- L13: 移除被 idx_alert_deliveries_created_id 严格覆盖的冗余旧索引
DROP INDEX IF EXISTS idx_alert_deliveries_created_at;

-- L14: 重建 events 与 alert_deliveries 索引，显式声明 id DESC 消除 ORDER BY created_at DESC, id DESC 的 TEMP B-TREE
DROP INDEX IF EXISTS idx_events_created_at;
CREATE INDEX IF NOT EXISTS idx_events_created_id ON events(created_at DESC, id DESC);

DROP INDEX IF EXISTS idx_events_node;
CREATE INDEX IF NOT EXISTS idx_events_node_created_id ON events(node_id, created_at DESC, id DESC);

DROP INDEX IF EXISTS idx_alert_deliveries_event_type;
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_event_type_created_id ON alert_deliveries(event_type, created_at DESC, id DESC);

DROP INDEX IF EXISTS idx_alert_deliveries_channel_id;
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_channel_created_id ON alert_deliveries(channel_id, created_at DESC, id DESC);

-- L15: 补齐 ip 列使 ComputeAllUsersSubRisk 真正走 COVERING INDEX 免回表
DROP INDEX IF EXISTS idx_sub_fetch_ips_risk;
CREATE INDEX IF NOT EXISTS idx_sub_fetch_ips_risk ON sub_fetch_ips(via_node, user_id, last_seen, ip_key, country_code, ip);

-- L16: 加速 ip_blocks 默认分页 (ORDER BY created_at DESC, id DESC)
CREATE INDEX IF NOT EXISTS idx_ip_blocks_created_id ON ip_blocks(created_at DESC, id DESC);

-- L5: 加速按单个归一化 IP 查询近 30 天关联用户
CREATE INDEX IF NOT EXISTS idx_known_client_ips_ip_last_seen ON known_client_ips(ip, last_seen, user_id);

-- +goose Down
DROP INDEX IF EXISTS idx_known_client_ips_ip_last_seen;
DROP INDEX IF EXISTS idx_ip_blocks_created_id;

DROP INDEX IF EXISTS idx_sub_fetch_ips_risk;
CREATE INDEX IF NOT EXISTS idx_sub_fetch_ips_risk ON sub_fetch_ips(via_node, user_id, last_seen, ip_key, country_code);

DROP INDEX IF EXISTS idx_alert_deliveries_channel_created_id;
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_channel_id ON alert_deliveries(channel_id, created_at DESC);

DROP INDEX IF EXISTS idx_alert_deliveries_event_type_created_id;
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_event_type ON alert_deliveries(event_type, created_at DESC);

DROP INDEX IF EXISTS idx_events_node_created_id;
CREATE INDEX IF NOT EXISTS idx_events_node ON events(node_id, created_at DESC);

DROP INDEX IF EXISTS idx_events_created_id;
CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_alert_deliveries_created_at ON alert_deliveries(created_at DESC);
