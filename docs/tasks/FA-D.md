# FA-D：v1.0.0 发布前最终审核报告（主控存储与计费）

- **审核基线**：`int19`（`2b52c14`），工作区 `/Volumes/SSD/项目/ZProxy/.wt/w13`
- **审核范围**：`internal/master/store/**`（全部 65 个非测试源码文件）、`internal/master/plans/service.go`、`migrations/sqlite/**`（全部 49 个迁移脚本 `00001`–`00055`），重点覆盖计费、套餐、小时桶、节点日账与数据一致性
- **审核方式**：只读逐文件通读 + 跨模块调用方核验（未修改产品代码、未执行 commit）
- **发现统计**：共 **26** 条确认发现（**高 3 条 / 中 11 条 / 低 12 条**），待验证 **0** 条

---

## 一、高危发现（3 条）

### H1. `affectedNodeIDsForUserTx` 漏掉套餐授权（`user_plans` + `plan_inbounds`），停用/删除/重置凭据的用户仍保留节点访问权限
- **位置**：`internal/master/store/users.go:245-293`
- **触发条件**：某入站 `all_users = 0` 且用户不在 `inbound_users` 中，而是通过 `user_plans` + `plan_inbounds` 获得该入站访问权限；管理员停用用户、删除用户或重置用户凭据时，`server/users.go` 依赖 `AffectedNodeIDsForUser` 决定重推配置与 `ConnKill` 的目标节点。
- **后果**：`affectedNodeIDsForUserTx` 仅查询 `i.all_users = 1`、`inbound_users` 以及中转侧 `user_ports`，完全遗漏 `user_plans JOIN plan_inbounds` 对应的落地节点及其范围中转节点。上述节点不会递增 `revision`、不会收到配置重推、也不会断开该用户的既有连接，已停用/已删除/旧凭据用户可继续使用代理，直到其他无关变更触发节点重推。
- **建议修法**：在 `affectedNodeIDsForUserTx` 的两个 `UNION` 分支中均补充：
  ```sql
  OR EXISTS (
       SELECT 1 FROM user_plans up
       JOIN plan_inbounds pi ON pi.plan_id = up.plan_id
      WHERE up.user_id = ? AND pi.inbound_id = i.id
     )
  ```
  （不限 `up.status`，覆盖刚过期/刚停用边缘状态，避免漏推）。

### H2. `syncInboundUserPortsWithDiffTx` 忽略套餐授权体系，端口范围入站（SS2022 chacha20 / Snell）在套餐模式下不分配端口或端口耗尽
- **位置**：`internal/master/store/user_ports.go:143-175`
- **触发条件**：
  1. 端口范围入站设为 `all_users = 0`，通过 `user_plans (status='active')` + `plan_inbounds` 授权给用户（而非 `inbound_users`）；或
  2. 端口范围入站设为 `all_users = 1`，但用户持有不含该入站（或已过期/耗尽）的 `user_plans`。
- **后果**：`syncInboundUserPortsWithDiffTx` 仅依据 `all_users` / `inbound_users` 计算目标用户，与 `ListEnabledInboundsForUser`（`subscriptions.go:76-90`）和 `LoadPlanAccessForNode`（`user_plans_usage.go:743-749`）权限语义不一致。情况 1 中套餐用户永远不会被分配 `user_ports`，Agent 不起监听且订阅不生成该节点；情况 2 中无权用户持续占用有限端口段，易触发 `ErrPortRangeExhausted`。
- **建议修法**：将 `targetUsers` 查询与 `ListEnabledInboundsForUser` 对齐（有 `user_plans` 记录的用户仅当存在 `status='active'` 且 `plan_inbounds` 包含该入站时分配；无 `user_plans` 的用户沿用 `all_users` / `inbound_users`），并在套餐/用户套餐变更及状态切换路径中同步调用 `syncAllRangeInboundsTx`。

### H3. 迁移 `00055` 将 `00052` 的 `last_issued_at` 误回填为 `granted_at`，升级后合法离线补报流量与规则命中被误判越权丢弃
- **位置**：`migrations/sqlite/00055_node_report_scope_intervals.sql:35-41`（关联 `internal/master/hub/report_scope.go:39-47`）
- **触发条件**：从包含 `00052` 数据的非空旧库升级至 `00055` 后，Agent 上报任意采样时刻早于 `last_issued_at - 300s`（`scopeGrantClockSkewSec`）的离线缓存流量、在线 IP 或分流规则命中（即使该用户/规则在升级前已持续授权数周且当前依然有效）。
- **后果**：`00052` 的 `last_issued_at` 记录的是**最近一次**配置下发时间（每次无关配置推送均刷新），而非首次授权时间。`00055` 将其直接回填为 `granted_at > 0` 后，`scopeInterval.allows()` 校验 `iv.grantedAt > 0 && sampleAt+300 < iv.grantedAt` 返回 `false`，且因持久化表已存在记录不再回退 `ent.latest`，导致合法离线补报被误判 `scopeDenied` 并永久丢弃。
- **建议修法**：将 `00055` 回填语句中的 `granted_at` 改为 `0`（表示从 `00052` 继承的历史授权、原始授予起点未知，跳过下界拦截，同时下次配置确认仍可精确收口 `revoked_at`）：
  ```sql
  INSERT INTO node_scope_user_intervals (node_id, inbound_tag, user_id, revision, granted_at, revoked_at)
  SELECT node_id, inbound_tag, user_id, 0, 0, 0 FROM node_issued_user_scopes;
  INSERT INTO node_scope_rule_intervals (node_id, rule_id, revision, granted_at, revoked_at)
  SELECT node_id, rule_id, 0, 0, 0 FROM node_issued_rule_scopes;
  ```

---

## 二、中危发现（11 条）

### M1. `user_plan_usage_buckets.node_id` 缺少前导列索引，删除节点时级联触发全表扫描
- **位置**：`migrations/sqlite/00053_billing_buckets.sql:5-17`、`migrations/sqlite/00054_plan_terms_history.sql:45-73`
- **触发条件**：`user_plan_usage_buckets` 积累数十万行计费桶（14 天保留期 × 多用户 × 多节点 × 24h）后，在 `PRAGMA foreign_keys = ON` 下删除任一节点。
- **后果**：`node_id` 声明了 `REFERENCES nodes(id) ON DELETE CASCADE`，但表上仅有 `PK(user_plan_id, period_start, node_id, hour, terms_version)` 与 `idx_user_plan_usage_buckets_hour(hour)`，缺少以 `node_id` 为前导列的索引；删节点将全表扫描该表并在事务内长时间持有 SQLite 写锁。
- **建议修法**：补充索引 `CREATE INDEX IF NOT EXISTS idx_user_plan_usage_buckets_node_id ON user_plan_usage_buckets(node_id);`。

### M2. `ResetNodeQuotaUsage` 非事务执行，与并发流量入库/改配置/跨周期存在 TOCTOU 竞态
- **位置**：`internal/master/store/node_quota_report.go:114-140`
- **触发条件**：管理员点击重置节点本周期额度时，并发发生该节点的 `UpdateNodeQuota`（修改 `quota_mode`/`quota_reset_day`）、流量上报写入 `node_traffic_daily` 或跨周期 `EvaluateNodeQuota` 归档。
- **后果**：函数分 4 次独立 DB 调用（`GetNode` → `SUM(node_traffic_daily)` → `UPDATE nodes SET quota_calib_bytes = -rawUsed` → `EvaluateNodeQuota`），无事务保护。若期间 `quota_mode` 变更或发生跨周期滚动，写入的负校准值可能落入错误周期或按旧模式计算，导致当期或已归档周期用量偏差。
- **建议修法**：将 `getNodeTx`、`sumNodeTrafficRangeTx` 与更新 `quota_calib_bytes`/告警标记合并到单一写事务内，并校验/复用当前 `quota_period_start` 后再调用评估。

### M3. `UpdatePlan` 吞掉 `user_plans` 引用计数查询错误，且模板变更未在事务内递增节点 `revision`
- **位置**：`internal/master/store/plans.go:303-307`（及 `246-331`、`335-402`、`406-477`）
- **触发条件**：`UpdatePlan` 执行中 `SELECT COUNT(*) FROM user_plans WHERE plan_id = ?` 返回错误（如超时/I/O 错误）；或 `UpdatePlan` / `DeletePlan` / `SyncPlanToUserPlans` 提交事务后、HTTP 层 `applyChange` 尚未执行前主控进程异常退出。
- **后果**：第 304 行 `_ = tx.QueryRowContext(...).Scan(&refCount)` 静默吞错导致 `refCount == 0`、`affected` 被置 `nil`，受影响节点完全不重推配置；此外三者均未像 `user_plans.go` / `user_batch.go` 那样在事务内调用 `bumpNodesRevisionTx`，存在提交后崩溃导致 Agent 永不拉取最新模板变更的窗口。
- **建议修法**：第 304 行显式检查并返回错误；在 `UpdatePlan`、`DeletePlan`、`SyncPlanToUserPlans` 事务内调用 `bumpNodesRevisionTx(ctx, tx, affected, now)`（HTTP 层改为仅触发推送，与 `user_plans.go` 一致）。

### M4. 用户门户 TOTP 防重放与重置逻辑存在三处不一致
- **位置**：`internal/master/store/user_portal.go:73-85, 298-325, 373-383`
- **触发条件**：
  1. 用户开启 2FA 完成绑定确认后，攻击者在同一 30 秒时间步内重放同一 6 位验证码登录门户；
  2. 管理员调用 `UpdateUserPortalConfig(..., resetTOTP=true)` 重置用户 TOTP 后，用户在同时间步内重新绑定并登录；
  3. 对已关闭 TOTP 的用户调用 `ConsumeUserTOTPStep`。
- **后果**：(1) `EnableUserTOTP` 未接收并写入 `totp_last_step`（对比 `EnableAdminTOTP` 已记录），允许绑定验证码在同窗口被重放；(2) `resetTOTP` 未将 `totp_last_step` 归零（对比 `DisableUserTOTP:335` 已归零），可能误拒合法重绑登录；(3) `ConsumeUserTOTPStep` 缺少 `AND totp_enabled = 1` 条件（对比 `ConsumeAdminTOTPStep:250`）。
- **建议修法**：`EnableUserTOTP` 增加 `lastStep int64` 参数写入 `totp_last_step`；`UpdateUserPortalConfig` 的 `resetTOTP` 分支补充 `totp_last_step = 0`；`ConsumeUserTOTPStep` 补充 `AND totp_enabled = 1`。

### M5. `UpsertKnownClientIPsBatch` 对所有 SQL 错误无条件 `continue`，静默吞掉真实数据库错误
- **位置**：`internal/master/store/ip_blocks_v2.go:92-95`
- **触发条件**：批量写入 `known_client_ips` 时遭遇非外键错误（如 `SQLITE_BUSY`、磁盘满 `SQLITE_FULL`、I/O 错误或 `ctx` 取消）。
- **后果**：注释意图仅忽略并发删用户引发的外键错误，但实际对一切 `err != nil` 直接 `continue`，随后空事务 `tx.Commit()` 可能返回 `nil`；真实写失败被静默隐藏，已知用户 IP 丢失会增大自动封禁误伤正常用户的风险。
- **建议修法**：在 `errors.go` 新增 `isForeignKeyErr(err)`（匹配 `"FOREIGN KEY constraint failed"`），仅对外键错误 `continue`，其他错误立即返回 `fmt.Errorf("store: upsert known_client_ip (user_id=%d): %w", r.UserID, err)`。

### M6. `RestoreIPListSnapshot` 吞掉非外键错误、目标节点全删时违背停用不变式、且未映射 `ErrConflict`
- **位置**：`internal/master/store/ip_lists.go:588-590, 609-637, 642-657`
- **触发条件**：
  1. 回滚过程中 `INSERT INTO ip_list_nodes` 或 `loadIPListNodesTx` 发生非外键 DB 错误；
  2. 回滚一条 `all_nodes=false, enabled=true` 的名单，其历史目标节点已全部被删；
  3. 回滚快照的 `Name` 与现存另一条名单重名。
- **后果**：(1) 非外键错误被静默吞掉导致节点关联丢失或历史快照记录异常；(2) 节点全删后名单以 `enabled=1, all_nodes=0, NodeIDs=[], last_error=""` 落库，违背 `DeleteNode`（`nodes.go:374-382`）维护的不变式，界面显示“已启用”实则对任何节点不生效；(3) 名称冲突未映射为 `ErrConflict`，HTTP 层返回 500 而非 409。
- **建议修法**：643 行仅跳过 `isForeignKeyErr`；588/654 行返回 `loadIPListNodesTx` 错误；若 `!restored.AllNodes && len(restored.NodeIDs) == 0 && restored.Enabled` 则事务内置 `enabled=0, last_error=IPListScopeEmptyErrMsg`；609/620/635 行将 `isUniqueErr(err)` 映射为 `ErrConflict`。

### M7. `replaceIPBlockNodesTx` 使用 `INSERT OR IGNORE` 静默吞掉外键失败并返回幽灵 `NodeIDs`
- **位置**：`internal/master/store/ip_blocks.go:157-171`
- **触发条件**：`UpsertIPBlock` 或 `UpdateIPBlock` 传入的 `NodeIDs` 包含不存在或并发刚被删除的 `node_id`。
- **后果**：SQLite 下 `INSERT OR IGNORE` 会静默抑制 `FOREIGN KEY` 约束失败（插入 0 行且不报错），函数仍返回未过滤的 `clean` 切片，导致接口返回与 `config_history` 快照记录了实际未落库的幽灵节点 ID；若目标节点全不存在则以 `all_nodes=0, enabled=1` 落库却不生效。
- **建议修法**：前一行已 `DELETE` 且 `clean` 已去重，无需 `OR IGNORE`，改为普通 `INSERT INTO ip_block_nodes` 显式暴露外键错误（与 `ip_lists.go` 一致）；若需容忍并发删节点，应仅跳过 `isForeignKeyErr` 并只返回实际写入成功的节点 ID。

### M8. `inbounds_write.go` 吞掉 `loadInboundForHistoryTx` 错误，可能写入损坏快照或漏记配置历史
- **位置**：`internal/master/store/inbounds_write.go:77, 118, 244, 304`
- **触发条件**：创建/更新/删除入站事务中 `loadInboundForHistoryTx` 因上下文取消或 DB 异常返回错误。
- **后果**：118/304 行 `oldInbFull, _ := ...` 丢弃错误后将零值 `Inbound{}` 写入 `config_history.Before`，破坏历史回滚快照；77/244 行 `if newInb, err := ...; err == nil` 静默跳过配置历史记录而不回滚事务。
- **建议修法**：四处均显式检查 `err != nil` 并返回带上下文错误。

### M9. `UpdateForward` 与 `UpdateInboundWithRelaysAndSplit` 使用入参 `NodeID` 而非不可变的库内 `old.NodeID` 做冲突校验
- **位置**：`internal/master/store/forwards.go:302, 308`（同模式：`internal/master/store/inbounds_write.go:127, 169, 202`）
- **触发条件**：调用方传入的 `f.NodeID` / `inb.NodeID` 为 0 或与数据库原 `node_id` 不一致（当前 HTTP handler 会复制原 `NodeID`，但 store 自身未强制保证）。
- **后果**：后续 `UPDATE` 语句均不修改 `node_id`，记录仍属于原节点；但端口冲突检测（`nodePortUsageQuery` / `checkNodePortConflictTx`）与 split 校验使用了入参 `NodeID`，可彻底绕过原节点的端口冲突检查。
- **建议修法**：读取 `oldFwd` / `oldInb` 后立即强制使用 `oldFwd.NodeID` / `oldInb.NodeID`（与 `UpdateForwardWithCascade` 在 `relay_chain_cascade.go:300` 保持一致）。

### M10. `LoadAccessControlMode` 吞掉 DB 错误并静默降级为 `strict` 模式且无日志
- **位置**：`internal/master/store/access_rules.go:306-312`（被 `BuildAccessRulesApply:378` 调用）
- **触发条件**：集群已配置 `remote_dns_compat` 模式，但在构建规则快照下发给 Agent 时 `s.GetSetting(ctx, SettingAccessControlMode)` 遭遇瞬时 DB 错误或超时（key 缺失时 `GetSetting` 返回 `("", nil)`，因此 `err != nil` 必为真实错误）。
- **后果**：错误被静默吞掉且无任何日志，直接回退为 `strict` 并下发到在线 Agent，导致依赖 `remote_dns_compat` 的代理连接被误拦截且难以排查。
- **建议修法**：在 `BuildAccessRulesApply` 中直接读取 `s.GetSetting` 并将非 nil 错误向上返回以中止下发降级快照；`LoadAccessControlMode` 在 `err != nil` 时至少打 `slog.Warn("store: load access_control_mode failed, falling back to strict", "err", err)`。

### M11. `QueryProbeMatrix` 在批量全丢包场景存在 N+1 查询并静默吞掉 DB 错误
- **位置**：`internal/master/store/probes.go:406-415`
- **触发条件**：多节点对多探测目标出现全丢包（`c.Sent == c.Lost && c.LastTS > 0`），网络抖动期间最多可达 `节点数 × 64` 个单元格。
- **后果**：循环逐条执行 `SELECT error FROM probe_results WHERE node_id = ? AND target_id = ? AND ts = ?` 产生 N+1 次查询放大接口延迟，且第 412 行 `err == nil` 静默吞掉真实 DB 错误。
- **建议修法**：在主聚合 SQL（第 358 行）中通过条件标量子查询一次带出 `err_msg`（`CASE WHEN SUM(pr.sent) = SUM(pr.lost) THEN COALESCE((SELECT e.error ...), '') ELSE '' END`），消除 N+1 循环并统一返回错误。

---

## 三、低危发现（12 条）

### L1. `ComputeNetCounterDelta` 异常增量钳位日志缺少 `node_id`
- **位置**：`internal/master/store/node_quota.go:235-242`
- **触发条件**：某节点网卡计数器单次增量超过 `MaxSingleTrafficDelta`（1 PiB）被钳位为 0。
- **后果**：`slog.Warn("store: node net rx delta exceeds max delta, clamping to 0", "delta_rx", drx)` 未输出 `node_id`，线上出现告警时无法直接定位故障节点。
- **建议修法**：由调用方（`RecordNodeNetCounters` / `recordNodeNetCounterSnapshotsTx`）传入 `nodeID` 或在调用处附带 `"node_id", nodeID` 打日志。

### L2. `node_quota.go` 多处 `insertEventTx` 吞掉写入错误且无日志
- **位置**：`internal/master/store/node_quota.go:530, 749, 787, 797, 806`
- **触发条件**：节点周期归档调整（`node.quota_period_adjusted`）、周期重置或 80%/100%/超额事件写入 `events` 表失败。
- **后果**：5 处均 `_ = insertEventTx(...)` 静默忽略错误且无日志，导致对账审计事件或告警事件悄无声息丢失。
- **建议修法**：事务内关键审计事件（尤其是第 530 行 `EventNodeQuotaPeriodAdjusted`）返回错误，其余至少记录带 `node_id` 与 `event_type` 的 `slog.Warn`。

### L3. 三个高频/大表清理方法未使用 `deleteBatched` 分批删除
- **位置**：`internal/master/store/traffic.go:515-525`（`CleanupOldHourlyTraffic`）、`internal/master/store/node_report_scopes.go:325-346`（`CleanupOldNodeIssuedScopes`）、`internal/master/store/config_history.go:451-457`（`CleanupConfigHistory`）
- **触发条件**：大表积累大量过期行或调小保留天数后执行清理。
- **后果**：单条无 `LIMIT` 的 `DELETE` 在 `synchronous(FULL)` 下可能长时间持有 SQLite 写锁阻塞并发流量入库（对比同包 `CleanupTrafficDimensions`、`CleanupOldEvents`、`CleanupOldAuditLogs` 等均已使用 `s.deleteBatched`）。
- **建议修法**：统一改为调用 `s.deleteBatched(...)`（`CleanupOldNodeIssuedScopes` 对旧表清理同样可用分批并记录非预期错误日志）。

### L4. 转发流量按日查询使用 `toDay + 86400`，在夏令时（DST）秋季回拨日漏掉最后 1 小时
- **位置**：`internal/master/store/traffic_dimensions_peaks.go:244, 440`、`internal/master/store/traffic_dimensions_server.go:224`
- **触发条件**：主控时区设置为有夏令时的时区（如 `America/New_York`），且查询区间结束日 `toDay` 恰为秋季回拨日（当天 25 小时 = 90,000 秒）。
- **后果**：`ft.hour_ts < toDay + 86400` 漏掉当天最后一个小时的 `forward_traffic_hourly` 记录。
- **建议修法**：将上界改为 `time.Unix(toDay, 0).In(loc).AddDate(0, 0, 1).Unix()`。

### L5. `QueryTrafficPeaks` 与 `ListKnownClientIPsSince` 缺少结果上限
- **位置**：`internal/master/store/traffic_dimensions_peaks.go:62-152`、`internal/master/store/ip_lists.go:870-892`
- **触发条件**：高活跃实例查询大时间范围网速峰值（`UserInboundSeries` 无条数限制）或预览 IP 名单命中（`known_client_ips` 30 天内积累数万至数十万行）。
- **后果**：一次性将全量明细读入 Go 内存切片，可能造成不必要的内存峰值与 GC 压力。
- **建议修法**：`ListKnownClientIPsSince` 改为流式回调遍历（不构造全量切片）或加上限；`QueryTrafficPeaks` 为 `UserInboundSeries` 设定安全上限或按需分页/裁剪。

### L6. `UpdateUserWithSubEntries` 禁用用户时未吊销既有 `user_sessions`
- **位置**：`internal/master/store/users.go:129-157`
- **触发条件**：管理员禁用用户（`enabled=false`），期间该用户未访问门户，随后管理员又重新启用该用户。
- **后果**：仅递增 `credential_version`（拦截新登录），未像关闭 `login_enabled` 时那样删除 `user_sessions`；此前被盗的门户会话 Cookie 在重新启用后仍可继续使用。
- **建议修法**：当 `!enabled` 时同事务执行 `DELETE FROM user_sessions WHERE user_id = ?`。

### L7. `ListEnabledInboundsForUser` 排序漏掉 `i.sort ASC`
- **位置**：`internal/master/store/subscriptions.go:91`
- **触发条件**：管理员在节点内调整入站 `sort` 顺序。
- **后果**：SQL 使用 `ORDER BY n.sort ASC, n.id ASC, i.id ASC`（与 `ListAllInbounds`/`ListInboundsByNode` 的 `i.sort ASC, i.id ASC` 不一致），订阅输出忽略入站自定义排序。
- **建议修法**：改为 `ORDER BY n.sort ASC, n.id ASC, i.sort ASC, i.id ASC`。

### L8. 按字节截断错误信息可能破坏多字节 UTF-8 中文字符
- **位置**：`internal/master/store/ip_lists.go:692-695`、`internal/master/store/port_guard.go:145-147`
- **触发条件**：`lastErr` 超过 500 字节或 `LastReason` 超过 300 字节且截断点落在 UTF-8 多字节字符中间。
- **后果**：入库非法 UTF-8 字节序列，前端展示出现替换符乱码。
- **建议修法**：按 UTF-8 rune 边界截断（不超过字节上限的最后一个完整 rune 位置）。

### L9. `DeleteIPBlockCandidate` 非原子先查后删（TOCTOU）
- **位置**：`internal/master/store/ip_blocks_v2.go:319-332`
- **触发条件**：两个请求并发删除同一候选 `id`。
- **后果**：先 `SELECT prefix` 再单独 `DELETE`（无事务），两次并发请求可能均返回成功并记录重复审计日志而非第二次返回 `ErrNotFound`。
- **建议修法**：改用 `DELETE FROM ip_block_candidates WHERE id = ? RETURNING prefix`（与 `error_logs.go:130` 一致）。

### L10. Store 层端口下界校验与递归 CTE 深度上限防护不足
- **位置**：`internal/master/store/relay.go:320-325`、`relay_chain.go:456-461`、`forwards.go:147`、`relay_chain_cascade.go:409-415`、`relay_sync.go:361-372, 402-412`
- **触发条件**：非 HTTP 内部调用传入负端口（HTTP 层已校验 `0..65535`）；或历史/手工脏数据导致 `forwards.relay_forward_id` 成环。
- **后果**：负端口在 `NodePorts.Conflict` 中因 `start <= 0` 直接跳过冲突检查；无深度限制的 `WITH RECURSIVE ... UNION ALL` 遇环将无限递归。
- **建议修法**：`relay.go:322`/`relay_chain.go:458` 改为 `port < 1 || portEnd > 65535`，`forwards.go:143` 补 `f.Port < 1 || f.Port > 65535`；三处递归 CTE 参照 `maxDescendantDepthTx` 增加 `depth < 16` 保护。

### L11. 若干辅助回查、历史记录与统计查询静默吞错或缺少上下文包装
- **位置**：
  - `forwards.go:172, 336`、`relay.go:500`、`relay_chain_cascade.go:356, 439`、`routing_sets.go:73, 274, 330`、`plans.go:206, 309`：事务内回查对象写 `ConfigHistory` 时仅在 `err == nil` 才记录，出错静默跳过历史；
  - `certificates.go:361`：`GetCertificate` 忽略 `in_use_count` 查询错误；
  - `user_portal.go:335-341`：`DisableUserTOTP` 未检查 `RowsAffected() == 0`；`268, 293` 行直接返回原始 `err` 无 `store:` 上下文；
  - `xhttp_split.go:413-415`：`removeFallbackRuleTx` 在 `json.Unmarshal` 失败时静默 `return nil`（对比 `ensureFallbackRuleTx:368` 返回错误）。
- **建议修法**：统一检查错误并附带对象 ID 上下文返回。

### L12. SQLite 迁移回滚与默认值轻微不一致
- **位置**：
  - `migrations/sqlite/00055_node_report_scope_intervals.sql:43-49`：`Down` 直接 `DROP TABLE` 未将开放区间（`revoked_at = 0`）回写至 `node_issued_*_scopes`，运行一段时间（旧表被清理）后再回滚会导致 `00052` 旧表为空；
  - `migrations/sqlite/00004_user_ports.sql:8, 12-15`：极早期历史库若 `snell_ports` 存在同节点重复端口，迁移新增 `UNIQUE(node_id, port)` 会失败；
  - `migrations/sqlite/00054_plan_terms_history.sql:29, 34`：`priority DEFAULT 100`、`reset_day DEFAULT 1` 与 `00020_plans.sql` 的 `DEFAULT 0` 略有差异（当前写入均显式传参，暂不触发缺陷）。
- **建议修法**：在 `00055 Down` 删表前增加 `INSERT OR REPLACE INTO node_issued_*_scopes ... WHERE revoked_at = 0`；其余按需记录即可。

---

## 四、待验证项
无（所有疑似项均已对照源码、迁移脚本及调用方核实）。

---

## 五、覆盖清单与无问题模块

- **计费/套餐/小时桶/节点日账核心（已逐文件细读）**：
  - `billing_buckets.go`：已审，无问题（差分扣费键含 `terms_version`、排序防死锁、单人/批量共用 `resetUserPlanUsageTx`、分块 5000 行清理均正确）
  - `plan_terms_history.go`：已审，无问题（去重与按 `hourStart` 批量查询逻辑正确）
  - `user_plans.go` / `user_plans_usage.go` / `user_batch.go` / `user_batch_idempotency.go`：已审，无问题（hour-floor 归属、R-10 保护、CAS 状态更新、饱和加法、幂等持久化均正确）
  - `internal/master/plans/service.go`：已审，无问题（持锁评估与锁外派发、CAS 冲突跳过、pendingKills 重试均正确）
  - `store.go` / `helpers.go` / `errors.go` / `backup.go`：已审，无问题（`synchronous(FULL)` + `busy_timeout(15000)` + `db_instance_id` + 恢复维护屏障与全量 schema 指纹校验均正确）
  - `traffic_query.go` / `traffic_dimensions.go` / `traffic_dimensions_detail.go`：已审，无问题
- **其他已审无问题存储文件**：
  - `admins.go`、`sessions.go`、`nodes.go`、`nodes_update.go`、`inbounds.go`、`online_ip.go`、`sub_security.go`、`sub_fetch_ips.go`、`status_page.go`、`forwards_ports.go`、`forwards_traffic.go`、`routing.go`、`routing_nodes.go`、`upgrades.go`、`alerts.go`、`audit.go`、`config_history_snapshots.go`、`error_logs.go`、`events.go`、`ip_blocks_settings.go`（日志均未发现明文泄露令牌/密码/密钥）
- **SQLite 迁移（49/49 全覆盖）**：
  - `00001_init.sql` 至 `00055_node_report_scope_intervals.sql` 全部通读；除 H3、M1、L12 外，其余 46 个迁移 Up/Down 对称、非空库升级与外键级联安全、索引覆盖充分。
