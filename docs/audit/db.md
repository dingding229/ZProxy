# AUDIT1 数据库区域审查报告（db）

> 审查范围：`internal/master/store/**`、`migrations/sqlite/**`，以及 `internal/master/server/**` / `cmd/master/main.go` 对 `store` 的调用与清理模式。
>
> 实测环境：测试服务器 SQLite `3.40.1`，基于全部 31 个迁移（`00001_init.sql`–`00037_sub_fetch_ips.sql`）灌入真实规模假数据（30 节点、200 用户、120 入站、80 转发、250 用户套餐、1,500 套餐用量、28,800 小时流量、27,000 日流量、57,600 转发小时流量、36,000 用户 IP 日记录、90,000 探测结果、50,000 审计日志、20,000 事件、15,000 告警投递、10,000 订阅拉取 IP），执行 `ANALYZE` 后采集 `EXPLAIN QUERY PLAN` 与耗时。
>
> 统计：共 **23** 条（**P0: 3** / **P1: 14** / **P2: 6**）。

---

## P0 缺陷 / 安全

### DB-01 备份恢复后未清空门户用户会话（`user_sessions`），旧用户会话仍有效
- 级别：P0 缺陷/安全
- 位置：`internal/master/store/backup.go:42-48`、`internal/master/backup/backup.go:815`
- 问题：`DeleteAllSessions` 仅执行 `DELETE FROM sessions`（管理员会话表），漏掉了 V9G 新增的 `user_sessions`（用户门户会话表）。数据库恢复后，原备份里的旧门户会话 Cookie 在过期前仍可直接访问 `/api/portal/*`，与管理员恢复后强制重新登录的安全语义不一致。
- 建议：在 `DeleteAllSessions` 内同一事务中同时执行 `DELETE FROM sessions` 与 `DELETE FROM user_sessions`（或新增 `DeleteAllPortalSessions` 并在 `backup.go:815` 一并调用）。
- 影响面/风险：改动 `internal/master/store/backup.go`（及测试）；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-02 删除用户或套餐未清理 `access_rules`，用户 ID 复用后孤儿规则会静默套用到新用户
- 级别：P0 缺陷/安全
- 位置：`internal/master/store/users.go:210-255`、`internal/master/store/plans.go:327-390`、`migrations/sqlite/00034_access_rules.sql`、`migrations/sqlite/00001_init.sql:23`
- 问题：`access_rules` 使用多态引用 `scope_type IN ('global','plan','user')` + `scope_id`，数据库层无外键约束；代码层 `DeleteUser` 和 `DeletePlan` 也均未删除对应的 `access_rules`。更严重的是 `users.id` 为 `INTEGER PRIMARY KEY`（未声明 `AUTOINCREMENT`），删除最大 ID 的用户后新建用户时 SQLite 会复用该 ID，导致旧用户的 `block` / `log` 访问控制规则静默生效到新用户身上。
- 建议：
  1. 在 `DeleteUser` 同一事务中执行 `DELETE FROM access_rules WHERE scope_type = 'user' AND scope_id = ?`。
  2. 在 `DeletePlan` 同一事务中：若 `migrateToPlanID > 0` 按需迁移或清理，否则 `DELETE FROM access_rules WHERE scope_type = 'plan' AND scope_id = ?`。
  3. 补充一次性清理孤儿规则的迁移或启动修复（`DELETE FROM access_rules WHERE (scope_type='user' AND scope_id NOT IN (SELECT id FROM users)) OR (scope_type='plan' AND scope_id NOT IN (SELECT id FROM plans))`）。
- 影响面/风险：改动 `internal/master/store/users.go`、`plans.go` 及单测；不触及契约文件，可选数据清理迁移，无需新 Agent。
- 工作量：S

### DB-03 `DeleteExpiredUserSessions` 为死代码，过期门户会话永久堆积
- 级别：P0 缺陷/安全
- 位置：`internal/master/store/user_portal.go:209-212`、`internal/master/auth/auth.go:286`、`cmd/master/main.go:235`
- 问题：`store.DeleteExpiredUserSessions(ctx, now)` 已实现但全仓无任何调用点。`authSvc.StartSessionCleanup` 只清理管理员 `sessions` 表，未清理 `user_sessions`。虽然认证中间件在命中过期 token 时会惰性删除该条，但用户登出前关闭浏览器或换设备后不再携带的过期会话会永久残留。
- 建议：在 `auth.Service.StartSessionCleanup` 的每小时清理协程（或 `cmd/master/main.go` 的 `runDailyCleanup`）中调用 `st.DeleteExpiredUserSessions(ctx, store.Now())`。
- 影响面/风险：改动 `internal/master/auth/auth.go` 或 `cmd/master/main.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

---

## P1 性能 / 数据

### DB-04 `audit_logs` 无保留期清理策略，表体积无限增长
- 级别：P1 性能/数据
- 位置：`migrations/sqlite/00001_init.sql:115-124`、`cmd/master/main.go:412-488`
- 问题：`audit_logs` 记录所有写操作、登录、Agent 断连/重连、用户访问日志查询与统计查询，但在 `runDailyCleanup` 中没有任何清理逻辑，长期运行会成为库中最大的无界表，拖慢备份（`VACUUM INTO`）与查询（见 DB-05）。
- 建议：在 `store/audit.go` 新增 `CleanupOldAuditLogs(ctx, cutoffUnix)`（复用已有 `idx_audit_logs_created`），在 `runDailyCleanup` 中按可配置保留天数（如默认 180 天，设置项 `audit_log_keep_days`）定期清理。
- 影响面/风险：改动 `internal/master/store/audit.go`、`cmd/master/main.go`（及可选设置项）；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-05 `audit_logs` 缺少 `action`/`actor` 索引，管理员登录与登录历史全表扫描
- 级别：P1 性能/数据
- 位置：`internal/master/store/alerts.go:404-420`、`internal/master/store/admins.go:304-330`、`migrations/sqlite/00001_init.sql:124`
- 问题：`audit_logs` 仅有 `idx_audit_logs_created(created_at)`。
  - 每次管理员登录都会调用 `CheckAdminLoginIPHistory`，连续执行 2 条按 `actor` + `action`（及 `ip`）过滤的 `COUNT(*)`；
  - 「登录历史」页面 `ListAdminLoginHistory` 按 `action IN (...) ORDER BY id DESC LIMIT 50` 过滤。
  - 实测 `EXPLAIN QUERY PLAN`（50,000 行）：
    ```
    Q1 CheckAdminLoginIPHistory: SCAN audit_logs (10.58ms × 2 = ~21ms/登录)
    Q2 ListAdminLoginHistory:    SCAN audit_logs (2.01ms，随表增长线性退化)
    ```
- 建议：新增迁移创建 `CREATE INDEX idx_audit_logs_action_id ON audit_logs(action, id DESC)` 与 `CREATE INDEX idx_audit_logs_actor_action_ip ON audit_logs(actor, action, ip)`；并将 `CheckAdminLoginIPHistory` 合并为单条查询（`SELECT COUNT(*), COALESCE(SUM(CASE WHEN ip = ? THEN 1 ELSE 0 END), 0) FROM audit_logs WHERE actor = ? AND action = 'auth.login'`），或用 `EXISTS` 避免全量计数。
- 影响面/风险：新增迁移（1 个）+ 改动 `internal/master/store/alerts.go`；不触及契约文件，无需新 Agent。
- 工作量：S

### DB-06 `probe_results` 缺少 `(node_id, ts)` 索引，按节点查全目标探测耗时高
- 级别：P1 性能/数据
- 位置：`migrations/sqlite/00009_probes.sql:14-27`、`internal/master/store/probes.go:284-320`
- 问题：`probe_results` 仅有 `PK(node_id, target_id, ts)`、`idx_probe_results_ts(ts)` 与 `idx_probe_results_target_ts(target_id, ts)`。节点详情页调用 `QueryNodeProbes(nodeID, targetID=0, from, to)` 时，条件为 `WHERE node_id = ? AND ts >= ? AND ts <= ? ORDER BY ts ASC, target_id ASC`，无法同时利用 `node_id` 与 `ts` 范围。
  - 实测 `EXPLAIN QUERY PLAN`（90,000 行）：
    ```
    SEARCH probe_results USING INDEX idx_probe_results_ts (ts>? AND ts<?)
    USE TEMP B-TREE FOR RIGHT PART OF ORDER BY
    ROWS=3000 TIME=73.90ms
    ```
    SQLite 被迫扫描全网 30 个节点在时间窗内的全部样本再过滤出单个节点。
- 建议：新增迁移创建 `CREATE INDEX idx_probe_results_node_ts ON probe_results(node_id, ts, target_id)`，同时满足筛选与 `ORDER BY ts ASC, target_id ASC`，消除临时排序。
- 影响面/风险：新增迁移（1 个）；不触及契约文件，无需新 Agent。
- 工作量：S

### DB-07 `QueryProbeMatrix` 触发 skip-scan 且每格执行相关子查询
- 级别：P1 性能/数据
- 位置：`internal/master/store/probes.go:357-378`
- 问题：探测矩阵页每次加载执行 `QueryProbeMatrix`，主查询对 `PK(node_id, target_id, ts)` 做 skip-scan，同时对每个 `(node_id, target_id)` 组合在 `SELECT` 中执行一条 `CORRELATED SCALAR SUBQUERY` 取最近一次 `error`（30×15 = 450 次子查询）。
  - 实测 `EXPLAIN QUERY PLAN`（90,000 行）：
    ```
    SEARCH pr USING INDEX sqlite_autoindex_probe_results_1 (ANY(node_id) AND ANY(target_id) AND ts>?)
    CORRELATED SCALAR SUBQUERY 1
    SEARCH pr2 USING INDEX sqlite_autoindex_probe_results_1 (node_id=? AND target_id=? AND ts>?)
    ROWS=450 TIME=79.83ms
    ```
    并且第 402 行在 `Sent > Lost` 时直接丢弃了 `c.Error`，意味着绝大多数正常单元格的相关子查询都是白跑。
- 建议：
  1. 仅对 `SUM(sent) = SUM(lost)`（全部失败）的单元格再批量查最新 `error`，或用窗口函数 `ROW_NUMBER() OVER (PARTITION BY node_id, target_id ORDER BY ts DESC)` 一次扫描取出。
  2. 若高频访问 1h/24h 矩阵，配合 `idx_probe_results_ts` 或覆盖索引减少回表。
- 影响面/风险：改动 `internal/master/store/probes.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-08 `attachCurrentUsage` 存在 N+1 查询，影响 `GET /api/users` 与每分钟套餐状态机
- 级别：P1 性能/数据
- 位置：`internal/master/store/user_plans.go:224-241,272-296`、`internal/master/server/users.go:159`、`internal/master/plans/service.go:99`
- 问题：`ListAllUserPlans`（被每分钟 `plans.Service.EvaluateAll` 与 `GET /api/users` → `GetUserPlanSummaries` 调用）先全量查 `user_plans`，随后 `attachCurrentUsage` 在循环中对**每一条** `user_plan` 单独执行 `SELECT used_bytes, extra_bytes FROM user_plan_usage WHERE user_plan_id = ? AND period_start = ?`。250 条绑定即 251 次 SQL 往返。
- 建议：在 `attachCurrentUsage` 中收集所有 `(user_plan_id, period_start)` 或先按 `user_plan_id IN (...)`（取 `period_start >= minPS`）单次批量查询 `user_plan_usage` 装入 `map[[2]int64][2]int64` 后内存回填，将 N+1 降为恒定 2 次查询。
- 影响面/风险：改动 `internal/master/store/user_plans.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-09 `handleListNodes` 存在 N+1 查询（每节点查额度与 WARP 出站）
- 级别：P1 性能/数据
- 位置：`internal/master/server/nodes.go:107,202-215`、`internal/master/store/node_quota.go:747-793`
- 问题：`GET /api/nodes`（前端高频轮询）在遍历节点列表时：
  1. 对每个节点调用 `s.store.BuildNodeQuotaSummary` → `listNodeTrafficDailyRange`，逐节点查一次 `node_traffic_daily`（30 节点 = 30 次查询）；
  2. `toNodeDTO`（`nodes.go:107`）对每个 WARP 账户循环调用 `s.store.GetOutbound`（且使用 `context.Background()` 丢失请求取消信号）。
- 建议：新增 `store.BuildNodeQuotaSummariesBatch(ctx, nodes, now, loc)` 按所有节点最早 `period_start` 单次查询 `node_traffic_daily` 并在内存按节点分组计算；`handleListNodes` 预先批量加载 `outbounds` 映射传入 `toNodeDTO`。
- 影响面/风险：改动 `internal/master/store/node_quota.go`、`internal/master/server/nodes.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：M

### DB-10 `QueryUserIPDaily` 的 `LIKE 'prefix%'` 无法利用索引且未转义通配符
- 级别：P1 性能/数据
- 位置：`internal/master/store/traffic_dimensions.go:984-999`
- 问题：按 IP 前缀筛选时使用 `d.ip LIKE ?`（参数 `ipFilter + "%"`）：
  1. SQLite 默认 `LIKE` 大小写不敏感，导致优化器**完全放弃** `idx_user_ip_daily_ip_day(ip, day)`，回退扫描整个日期区间（实测 36,000 行耗时 6.30 ms + `USE TEMP B-TREE`）；
  2. 用户输入中的 `%`、`_` 未转义，可能构造意外通配匹配。
- 建议：IP 前缀查询改为 ASCII 范围条件 `d.ip >= ? AND d.ip < ?`（将前缀最后字节 +1 得到上界，IP 地址均为小写 ASCII 字符），可直接走 `idx_user_ip_daily_ip_day(ip, day)` 索引范围扫描且无通配符注入问题。
- 影响面/风险：改动 `internal/master/store/traffic_dimensions.go` 及单测；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-11 `ComputeAllUsersSubRisk` 每次 `GET /api/users` 触发 skip-scan 与双临时 B-Tree
- 级别：P1 性能/数据
- 位置：`internal/master/store/sub_fetch_ips.go:226-261`、`migrations/sqlite/00037_sub_fetch_ips.sql`、`internal/master/server/users.go:161`
- 问题：`GET /api/users` 每次都执行 `ComputeAllUsersSubRisk`（`WHERE via_node = 0 AND last_seen >= ? GROUP BY user_id`）。当前仅有 `(user_id, last_seen DESC)` 与 `(last_seen)` 索引。
  - 实测 `EXPLAIN QUERY PLAN`（10,000 行）：
    ```
    SEARCH sub_fetch_ips USING INDEX idx_sub_fetch_ips_user_last_seen (ANY(user_id) AND last_seen>?)
    USE TEMP B-TREE FOR count(DISTINCT)
    USE TEMP B-TREE FOR count(DISTINCT)
    ROWS=200 TIME=17.03ms
    ```
- 建议：新增迁移将 `idx_sub_fetch_ips_last_seen` 替换为覆盖索引 `CREATE INDEX idx_sub_fetch_ips_risk ON sub_fetch_ips(via_node, last_seen, user_id, ip_key, country_code)`（或在 `sub_fetch_ips` 清理时也保留 `last_seen` 前导索引视写入频率权衡），消除全表回表与 skip-scan。
- 影响面/风险：新增迁移（1 个）；不触及契约文件，无需新 Agent。
- 工作量：S

### DB-12 `NodeTodayTraffic` 每节点重复扫描 4 次相关子查询
- 级别：P1 性能/数据
- 位置：`internal/master/store/traffic.go:388-416`
- 问题：`NodeTodayTraffic` 在 `SELECT` 列表中为每个节点分别跑了 4 条相关子查询：查两遍 `inbounds JOIN traffic_daily`（一次 `SUM(up)`、一次 `SUM(down)`）和两遍 `forwards JOIN forward_traffic_hourly`（一次 `SUM(up)`、一次 `SUM(down)`），纯属双倍扫描（EQP 显示 4 个 `CORRELATED SCALAR SUBQUERY`）。
- 建议：改写为 2 条独立的聚合查询（按 `i.node_id` 一次同时 `SUM(td.up), SUM(td.down)`，按 `f.node_id` 一次同时 `SUM(ft.up), SUM(ft.down)`）在 Go 中与 `nodes` 合并，或使用 2 个 `LEFT JOIN` 派生表。
- 影响面/风险：改动 `internal/master/store/traffic.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-13 `traffic_hourly` 缺少 `(inbound_id, hour)` 索引
- 级别：P1 性能/数据
- 位置：`migrations/sqlite/00001_init.sql:87-95`、`migrations/sqlite/00024_indexes.sql:15-16`、`internal/master/store/traffic.go:433-543`
- 问题：`00024_indexes.sql` 为 `traffic_daily` 补了 `(inbound_id, day)`，为 `traffic_peak_hourly` 补了 `(inbound_id, hour)`，但遗漏了 `traffic_hourly`。当 `QueryTrafficSeries` / `QueryTrafficSeriesGrouped` 以 `granularity=hour` 按 `inbound_id` 或 `node_id` 查询时，EQP 只能走 `idx_traffic_hourly_hour(hour)` 扫描时间窗内全部用户×入站行再过滤。
- 建议：新增迁移创建 `CREATE INDEX IF NOT EXISTS idx_traffic_hourly_inbound_hour ON traffic_hourly(inbound_id, hour)`。
- 影响面/风险：新增迁移（1 个）；不触及契约文件，无需新 Agent。
- 工作量：S

### DB-14 `AddUserPlanTraffic` 与 `ResetUserPlanUsage` 跨表写入无事务，且前者吞掉错误
- 级别：P1 性能/数据
- 位置：`internal/master/store/user_plans.go:539-598`
- 问题：
  1. `AddUserPlanTraffic`（546、558 行）与 `ResetUserPlanUsage`（576、587 行）均先写 `user_plan_usage`、再写 `user_plans`（清零 `warned_80/warned_100`），两步未包裹在事务内，中途失败会造成用量与告警标记状态不一致；
  2. `AddUserPlanTraffic` 第 558 行 `_, _ = s.DB.ExecContext(...)` 违反错误不得吞掉的约定，静默忽略了 `UPDATE user_plans` 的失败。
- 建议：将两个方法改为单个 `BeginTx` 事务包裹，并正确检查与返回第二条 `UPDATE` 的错误。
- 影响面/风险：改动 `internal/master/store/user_plans.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-15 `DeleteCertificate` 存在 TOCTOU 竞态，并发时暴露原始外键错误
- 级别：P1 性能/数据
- 位置：`internal/master/store/certificates.go:518-534`
- 问题：`DeleteCertificate` 先在事务外调用 `ListInboundsByCertID`，若为空再执行 `DELETE FROM certificates WHERE id = ?`。在并发创建/更新入站绑定该证书时，存在检查与删除之间的窗口期，触发 `inbounds.cert_id REFERENCES certificates(id)` 外键约束报错，导致接口返回 500 而非 409 `ErrCertInUse`。
- 建议：使用 `BeginTx`（在 `_txlock=immediate` 下获取写锁）将引用检查与 `DELETE` 放入同一事务。
- 影响面/风险：改动 `internal/master/store/certificates.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-16 `EvaluateAllNodeQuotas` 每分钟逐节点独立开启写事务，易与流量上报争锁
- 级别：P1 性能/数据
- 位置：`internal/master/store/node_quota.go:559-579`、`cmd/master/main.go:305-324`
- 问题：`EvaluateAllNodeQuotas` 每分钟执行一次，对每个配置了额度的节点循环调用 `EvaluateNodeQuota`，而后者每次都 `BeginTx`（`_txlock=immediate` 立即抢占写锁）并查询 `node_traffic_daily`，即使该节点本周期没有任何状态变化或跨期。节点数增多时每分钟产生 N 次无意义写锁争用，增加 `IngestTrafficReport` 触发 `SQLITE_BUSY` 的概率。
- 建议：先用只读查询批量计算需跨期或状态变更的节点集合，仅对确实需要写库（跨期归档或超额状态切换）的节点才开启写事务。
- 影响面/风险：改动 `internal/master/store/node_quota.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：M

### DB-17 `alert_deliveries` 与 `config_history` 部分筛选条件缺索引且排序产生临时 B-Tree
- 级别：P1 性能/数据
- 位置：`migrations/sqlite/00031_alerts.sql:42-44`、`internal/master/store/alerts.go:355`、`migrations/sqlite/00032_config_history.sql:16-20`、`internal/master/store/config_history.go:371-404`
- 问题：
  1. `ListAlertDeliveries` 排序为 `ORDER BY created_at DESC, id DESC`，但 `idx_alert_deliveries_created_at(created_at DESC)` 未含 `id DESC`，且按 `status` 筛选无索引（EQP：`SCAN alert_deliveries USING INDEX idx_alert_deliveries_created_at` + `USE TEMP B-TREE FOR RIGHT PART OF ORDER BY`）；
  2. `ListConfigHistory` 支持按 `action` / `actor` 筛选，未建索引时触发 `SCAN config_history`。
- 建议：在下次统一索引优化迁移中补充 `idx_alert_deliveries_status_created ON alert_deliveries(status, created_at DESC, id DESC)`；`config_history` 因单对象上限 100 条总行数较小，可按需补 `(actor, id DESC)` 或保持只对 `object_type`/`created_at` 建索引。
- 影响面/风险：新增迁移（可与其他索引合并）；不触及契约文件，无需新 Agent。
- 工作量：S

---

## P2 可维护性 / 结构

### DB-18 存在 3 个冗余或从未使用的索引，增加写入维护开销
- 级别：P2 可维护性/体验
- 位置：`migrations/sqlite/00004_user_ports.sql:10`、`migrations/sqlite/00020_plans.sql:76`、`migrations/sqlite/00024_indexes.sql:24`
- 问题：
  1. `idx_user_ports_node_id ON user_ports(node_id)`：表已有 `UNIQUE(node_id, port)` 自动索引，`node_id` 为严格前缀，完全冗余；
  2. `idx_events_type ON events(type)`：`00023_sub_security.sql` 新增了 `idx_events_type_created ON events(type, created_at)`，`type` 为严格前缀，完全冗余；
  3. `idx_sub_fetches_fetched_at ON sub_fetches(fetched_at)`：全仓无任何查询按 `fetched_at` 过滤或排序（`sub_fetches` 按每用户保留 20 条在写入时剪枝，仅查 `WHERE user_id = ? ORDER BY id DESC`）。
- 建议：在索引优化迁移中 `DROP INDEX IF EXISTS` 移除这 3 个冗余/无用索引。
- 影响面/风险：新增迁移（1 个，Down 段重建）；不触及契约文件，无需新 Agent。
- 工作量：S

### DB-19 `server` 层存在零散 N+1 与循环逐条写库
- 级别：P2 可维护性/体验
- 位置：`internal/master/server/routing.go:955`、`internal/master/server/users.go:131`
- 问题：
  1. `routing.go:955` 遍历全部 `route_sets` 逐个调用 `s.store.ListRouteRules(ctx, rs.ID)`；
  2. `users.go:131` 在变更影响所有节点时循环逐个调用 `s.store.BumpNodeRevision(ctx, id)`，每次独立写事务。
- 建议：新增 `ListAllRouteRulesGrouped(ctx)` 一次加载并按 `route_set_id` 分组；新增 `BumpNodesRevision(ctx, nodeIDs)` 在单事务/单条 `UPDATE nodes SET revision = revision + 1 WHERE id IN (...)` 中批量递增。
- 影响面/风险：改动 `store/routing.go`、`store/nodes.go`、`server/routing.go`、`server/users.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-20 `chargeTrafficItemsTx` 热点写入循环中套餐查询触发 `TEMP B-TREE`
- 级别：P2 可维护性/体验
- 位置：`internal/master/store/user_plans.go:807-834`、`migrations/sqlite/00020_plans.sql:52-54`
- 问题：每 30 秒流量上报事务内，`chargeTrafficItemsTx` 对每个 `(user_id, inbound_id)` 执行 `WHERE up.user_id = ? AND pi.inbound_id = ? AND up.status = 'active' ORDER BY up.priority ASC, up.id ASC LIMIT 1`。因 `user_plans` 仅有单列 `idx_user_plans_user_id` 和 `idx_user_plans_status`，EQP 显示 `USE TEMP B-TREE FOR ORDER BY`。
- 建议：在索引迁移中用复合索引 `idx_user_plans_user_status_prio ON user_plans(user_id, status, priority, id)` 替代单列 `idx_user_plans_user_id`（前缀兼容）。
- 影响面/风险：新增迁移（可合并）；不触及契约文件，无需新 Agent。
- 工作量：S

### DB-21 SQLite 连接池与 PRAGMA 配置细节可微调
- 级别：P2 可维护性/体验
- 位置：`internal/master/store/store.go:56-88`、`internal/master/store/backup.go:244-247`
- 问题：
  1. `Open()` 设置了 `SetMaxOpenConns(4)` 但未显式设置 `SetMaxIdleConns`（Go 默认 2，与 `resumeConnections()` 的 2 隐式一致，若将来调整 `MaxOpenConns` 易不一致）；
  2. 未显式配置 `PRAGMA temp_store=MEMORY`（排序/临时 B-Tree 默认可能落盘）与合理的 `PRAGMA cache_size`（如 `-16000` 即 16 MiB）。
- 建议：在 `Open()` 中显式 `db.SetMaxIdleConns(4)`，并追加 `_pragma=temp_store(MEMORY)` 与 `_pragma=cache_size(-16000)`；`resumeConnections()` 同步恢复为 `SetMaxIdleConns(4)`。
- 影响面/风险：改动 `internal/master/store/store.go`、`backup.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

### DB-22 超大 `store` 文件职责过重，后续维护成本高
- 级别：P2 可维护性/体验
- 位置：`internal/master/store/traffic_dimensions.go`（1,635 行）、`routing.go`（1,126 行）、`relay.go`（1,080 行）、`relay_chain.go`（988 行）
- 问题：单个文件超过千行，读写、聚合、清理与端口展开逻辑混杂（例如 `traffic_dimensions.go` 同时承载 7 个统计维度查询 + 峰值写入 + 清理）。
- 建议：实施阶段按纯读写/查询域拆分为小文件（如 `traffic_dim_ingest.go`、`traffic_dim_server.go`、`traffic_dim_user.go`、`traffic_dim_peaks.go`），纯内部重构不改导出签名。
- 影响面/风险：仅 `internal/master/store/` 内部文件拆分；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：M

### DB-23 低频历史表（`agent_upgrades` / `node_quota_periods` / `user_plan_usage`）无清理策略
- 级别：P2 可维护性/体验
- 位置：`migrations/sqlite/00012_agent_upgrades.sql`、`00020_plans.sql:56`、`00021_server_quota.sql:18`、`cmd/master/main.go:412`
- 问题：这 3 张表虽增长缓慢（按月或按升级次数），但目前没有任何保留期裁剪，数年运行后会保留陈旧周期记录。
- 建议：在 `runDailyCleanup` 中为 `agent_upgrades` 保留最近 180 天（或每节点最近 50 条）；`node_quota_periods` 与 `user_plan_usage` 可按需保留最近 24 个月（约 730 天）。
- 影响面/风险：改动 `store/upgrades.go`、`node_quota.go`、`user_plans.go`、`cmd/master/main.go`；不触及契约文件，无需新迁移，无需新 Agent。
- 工作量：S

---

## 跨区问题

以下问题涉及 `db` 与 `master`（`cmd/master`、`auth`、`backup`）交界，实施时建议由 `db` 线或 `master` 线统一协调：
- **DB-01**：`internal/master/backup/backup.go:815` 恢复后吊销会话，需确保管理员 `sessions` 与门户 `user_sessions` 一并清空。
- **DB-03**：`internal/master/auth/auth.go:286`（`StartSessionCleanup`）或 `cmd/master/main.go:412`（`runDailyCleanup`）需接入 `DeleteExpiredUserSessions`。
- **DB-04 / DB-23**：`cmd/master/main.go:412`（`runDailyCleanup`）需追加 `audit_logs`（及可选低频表）定期清理。

---

## 建议分批

1. **第一批（安全与数据一致性修复，优先立即实施，可单人一次合入）**：
   - **DB-01**（恢复清空 `user_sessions`）、**DB-02**（删用户/套餐级联清理 `access_rules`）、**DB-03**（接入 `DeleteExpiredUserSessions`）、**DB-14**（`AddUserPlanTraffic` / `ResetUserPlanUsage` 事务化与错误返回）、**DB-15**（`DeleteCertificate` 事务化消除 TOCTOU）。
   - 全部工作量 S，无新表结构风险，直接消除 P0 隐患。

2. **第二批（统一索引优化迁移 + 慢查询改写，必须合并在同一个迁移文件内实施）**：
   - 合并为单个迁移 `00038_audit_indexes.sql`（按实施时最新编号）：**DB-05**（`audit_logs` 索引）、**DB-06**（`probe_results(node_id, ts, target_id)`）、**DB-11**（`sub_fetch_ips` 风险覆盖索引）、**DB-13**（`traffic_hourly(inbound_id, hour)`）、**DB-17**（`alert_deliveries` 复合索引）、**DB-18**（删除 3 个冗余/无用索引）、**DB-20**（`user_plans` 复合索引）。
   - 配套查询优化可与该批并行或同批提交：**DB-07**（`QueryProbeMatrix`）、**DB-10**（`QueryUserIPDaily` 范围前缀查询）、**DB-12**（`NodeTodayTraffic` 去重相关子查询）、**DB-21**（SQLite 连接池与 PRAGMA）。

3. **第三批（消除 N+1、降低写锁争用与补齐清理，可与第二批并行）**：
   - **DB-04**（`audit_logs` 定期清理）、**DB-08**（`attachCurrentUsage` 批量化）、**DB-09**（`handleListNodes` 批量额度与出站加载）、**DB-16**（`EvaluateAllNodeQuotas` 读前过滤减少写事务）、**DB-19**（`ListRouteRules` / `BumpNodesRevision` 批量化）、**DB-23**（低频历史表保留期）。

4. **第四批（纯结构整理，低优先级，独立 PR 避免合并冲突）**：
   - **DB-22**（超大 `store` 文件拆分）。
