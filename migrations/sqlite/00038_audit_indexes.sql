-- +goose Up
-- AUDIT2-L4: 补齐热点查询索引、清理历史孤儿访问规则、移除冗余/无用索引。

-- DB-02: 清理历史上因删除用户或套餐残留的孤儿访问控制规则
DELETE FROM access_rules
 WHERE (scope_type = 'user' AND scope_id NOT IN (SELECT id FROM users))
    OR (scope_type = 'plan' AND scope_id NOT IN (SELECT id FROM plans));

-- DB-05: 加速管理员登录新 IP 检查与登录历史分页
CREATE INDEX IF NOT EXISTS idx_audit_logs_action_id ON audit_logs(action, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_action_ip ON audit_logs(actor, action, ip);

-- DB-06: 加速按节点查全目标探测序列并消除临时排序
CREATE INDEX IF NOT EXISTS idx_probe_results_node_ts ON probe_results(node_id, ts, target_id);

-- DB-11: 加速 ComputeAllUsersSubRisk 批量风险聚合（覆盖索引，按 via_node + user_id 排序免 GROUP BY 临时表）
CREATE INDEX IF NOT EXISTS idx_sub_fetch_ips_risk ON sub_fetch_ips(via_node, user_id, last_seen, ip_key, country_code);

-- DB-13: 补齐 traffic_hourly 按入站查小时流量索引
CREATE INDEX IF NOT EXISTS idx_traffic_hourly_inbound_hour ON traffic_hourly(inbound_id, hour);

-- DB-17: 加速 alert_deliveries 按状态筛选与 (created_at DESC, id DESC) 排序
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_status_created ON alert_deliveries(status, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_created_id ON alert_deliveries(created_at DESC, id DESC);

-- DB-20: 用复合索引替代单列 idx_user_plans_user_id，消除 chargeTrafficItemsTx 临时排序
CREATE INDEX IF NOT EXISTS idx_user_plans_user_status_prio ON user_plans(user_id, status, priority, id);
DROP INDEX IF EXISTS idx_user_plans_user_id;

-- DB-18: 移除冗余/无用索引
DROP INDEX IF EXISTS idx_user_ports_node_id;
DROP INDEX IF EXISTS idx_events_type;
DROP INDEX IF EXISTS idx_sub_fetches_fetched_at;

-- +goose Down
CREATE INDEX IF NOT EXISTS idx_sub_fetches_fetched_at ON sub_fetches(fetched_at);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
CREATE INDEX IF NOT EXISTS idx_user_ports_node_id ON user_ports(node_id);
CREATE INDEX IF NOT EXISTS idx_user_plans_user_id ON user_plans(user_id);

DROP INDEX IF EXISTS idx_user_plans_user_status_prio;
DROP INDEX IF EXISTS idx_alert_deliveries_created_id;
DROP INDEX IF EXISTS idx_alert_deliveries_status_created;
DROP INDEX IF EXISTS idx_traffic_hourly_inbound_hour;
DROP INDEX IF EXISTS idx_sub_fetch_ips_risk;
DROP INDEX IF EXISTS idx_probe_results_node_ts;
DROP INDEX IF EXISTS idx_audit_logs_actor_action_ip;
DROP INDEX IF EXISTS idx_audit_logs_action_id;
