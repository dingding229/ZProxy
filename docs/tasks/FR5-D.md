# FR5-D 交付报告（R5-04 主控部分 + R5-05/R5-06 已知限制与文案）

> 工作区：`/Volumes/SSD/项目/ZProxy/.wt/w13`（基线 `int19 a036323`，未提交 git）

## 完成情况
- [x] **R5-04 主控部分（必修）**：
  - 新增迁移 `migrations/sqlite/00058_r5_billing_and_reconciliation.sql`：
    1. 补救早期已执行旧版 `00055` 的历史回填行（`revision = 0 AND granted_at >= 0`），将其纠正为负值哨兵（`-granted_at` / `-1`），与新版 `00055` 对齐；不影响线上 `SyncNodeIssuedScopes` 写入的 `revision > 0` 真实区间。
    2. 新建 `traffic_scope_reconciliations` 表及状态/节点覆盖索引，持久化因历史授权起点缺失而无法自动判定的待对账条目（含 `node_id`、`seq`、`kind`、`sample_at`、`inbound_tag`、`user_id`、`rule_id`、`up_bytes`/`down_bytes`/`peak_*`/`hits`、`reason`、`status`、`skip_plan_charge`、处置人/时间/备注）。
  - 分离「瞬时依赖失败」与「永久缺历史授权证据」：
    - `internal/master/hub/report_scope.go` 新增 `scopeNeedsReconciliation` 结论；瞬时加载失败或处于退避期仍返回 `scopeIndeterminate`（不入账、不落盘伪待对账、不 ACK，退避起点修正为查询结束后 `h.now()`）；
    - 永久缺证据条目从 `rep.Items` / `rep.RuleHits` 拆出，同帧确定合法条目正常入账，越权条目正常丢弃并记入 `error_logs`；
    - `IngestTrafficReportFullWithNetAndReconciliations` 在同一 SQLite 事务内原子提交合法流量、待对账记录与 `last_traffic_seq`，落盘成功后发送 `traffic.ack` 推进队列，杜绝旧账卡死队列至 7 天过期丢弃，同时保证重复 `seq` 幂等不重复落盘。
  - 提供查询与受控补记/拒绝 API 及全程审计（`internal/master/server/traffic_reconciliation.go`）：
    - `GET /api/traffic/reconciliations`（支持 `status`/`node_id`/`user_id`/`kind`/`limit`/`offset` 过滤分页）；
    - `POST /api/traffic/reconciliations/{id}/approve`（单事务 `pending -> approved` 单向跃迁防重复扣费，补记流量明细、套餐用量或路由命中，并触发套餐评估与 `traffic.reconciliation.approve` 审计日志）；
    - `POST /api/traffic/reconciliations/{id}/reject`（单事务 `pending -> rejected`，记录 `traffic.reconciliation.reject` 审计日志）。
- [x] **R5-05 / R5-06（按补充通知降为已知限制与文案/文档明确，不改计费逻辑）**：
  - 未修改计费归属、周期计算或清零代次逻辑；
  - 更新单人/批量清零前端确认弹窗文案（`UserPlansCard.tsx`、`UserBatchDialog.tsx`）、审计动作名（`audit.ts`）、`handleResetUserPlanUsage` 注释，以及 `docs/DESIGN.md` 与 `CHANGELOG.md`，明确清零语义、收窄离在线等价声明并记录已知限制。
- [x] **回归测试（旧代码必败、新代码通过）**：
  - `TestR5_04_Migration00058RemediatesLegacy00055AndReconciliations`（旧 00055 正值回填行补救 + 00058 Up/Down/重 Up）
  - `TestR5_04_StoreReconciliationApproveRejectAndIdempotency`（同事务原子落盘、重复 `seq` 幂等、受控补记防二次扣费、拒绝闭环）
  - `TestR5_04_MixedFramePersistsLegacyUnknownAndAdvancesQueue`（混合帧确定条目入账 + 不确定条目落盘待对账 + 越权丢弃 + 队列 ACK 推进 + 瞬时 DB 故障退避不 ACK）
  - `TestR5_04_TrafficReconciliationAPIAndAudit`（查询、补记、409 幂等保护、拒绝与审计日志）

## 已知限制（供汇总至发布说明）

### 1. 同 UTC 小时内新增入站授权的迟报归属（R5-05）
- **现象**：用户同时持有高优先级套餐 A 与低优先级套餐 B（均在整点前已生效），若原仅 B 覆盖入站 X，管理员在某 UTC 小时中途（如 14:30）为 A 新增入站 X，则该小时内早于 14:30 产生但 14:30 后才到达的迟报（或离线同小时压缩样本）可能归属套餐 A 而非原在线扣费的套餐 B。
- **触发条件**：同一用户存在多个覆盖重叠入站的活跃套餐，且在 UTC 小时中途对更高优先级套餐模板追加了入站关联，同时节点存在该小时内的迟报或断线补报。
- **发现方式**：核对 `traffic_hourly` 与 `user_plan_usage` 周期用量及 `audit_logs` 中套餐入站变更记录。
- **人工处理办法**：建议在整点前后调整高优先级套餐的入站范围；若发生偏差，可通过「追加流量」或「重置本周期用量」对受影响套餐实例进行人工调整。

### 2. 非整小时时区的月/日周期边界（R5-06）
- **现象**：在非整小时偏移时区（如 `UTC+05:30`、`UTC+05:45`、`UTC-03:30`）下，跨本地午夜的单个 UTC 小时内，月结套餐的展示/加量/清零边界（按真实时刻判定）与按 UTC 小时起点（hour-floor）扣费或离线按小时压缩后的归属可能相差 1 个周期/1 天。
- **触发条件**：系统全局时区设置为非整小时偏移时区，且流量发生在本地午夜至下一个 UTC 整点之间的窗口内。
- **发现方式**：在非整小时时区跨月/跨日交界窗口对比仪表盘日账、套餐周期起止时间与 `user_plan_usage`。
- **人工处理办法**：当前版本计费周期严格一致性仅保证整小时时区（如 `UTC`、`Asia/Shanghai`、`America/New_York` 等）；非整小时时区部署若需严格月结对齐，建议将计费时区设为相邻整小时或 `UTC`。

### 3. 套餐用量清零的同小时迟报语义（R5-06）
- **现象**：执行单人或批量「重置本周期用量」后，仅清零当前**已入账余额**并阻断早于本 UTC 小时的旧小时迟报；同一 UTC 小时内尚未送达的在途或迟报流量到达后仍按原规则扣费（离在线严格等价不涵盖清零边界上的同小时混合样本）。
- **触发条件**：管理员在某 UTC 小时内执行用量清零，而节点尚有同 UTC 小时内产生的在途或断线补报流量在清零后送达。
- **发现方式**：清零后短时间内 `user_plan_usage.used_bytes` 出现少量新增扣费（对应清零前同小时在途流量）。
- **人工处理办法**：属预期设计（已在面板弹窗、文档与更新日志明确）；如需彻底归零，可在节点完全在线并完成当小时上报后再清零，或在次小时确认后追加对应补偿流量。

## 修改的文件
- `migrations/sqlite/00058_r5_billing_and_reconciliation.sql`：补救旧版 00055 正值回填行，新增 `traffic_scope_reconciliations` 待对账表与索引及 Down 回滚。
- `internal/master/store/traffic_reconciliation.go`：实现待对账记录落盘、分页检索、单事务受控补记（含明细/套餐/规则命中）与受控拒绝。
- `internal/master/store/traffic.go`：新增 `IngestTrafficReportFullWithNetAndReconciliations`，将待对账记录与正常流量、`last_traffic_seq` 纳入同一原子事务。
- `internal/master/hub/report_scope.go`：拆分 `scopeIndeterminate`（瞬时依赖失败）与 `scopeNeedsReconciliation`（永久缺证据），修正失败退避起点为查询完成后时刻。
- `internal/master/hub/session_dispatch.go`：接入 `filterTrafficReportForNodeWithReconciliations` 与 `IngestTrafficReportFullWithNetAndReconciliations`，确保同帧确定条目入账、待对账落盘后发 ACK 推进队列。
- `internal/master/server/traffic_reconciliation.go`：新增 `GET /api/traffic/reconciliations` 与 `POST /api/traffic/reconciliations/{id}/approve|reject` 接口及审计日志。
- `internal/master/server/server.go`：注册流量待对账路由。
- `internal/master/server/plans_user.go`：补充 `handleResetUserPlanUsage` 清零语义注释。
- `web/src/components/users/UserPlansCard.tsx`、`web/src/pages/users/UserBatchDialog.tsx`、`web/src/lib/audit.ts`：明确清零文案（仅清已入账余额，同 UTC 小时迟报仍扣费），补充待对账审计动作中文名。
- `docs/DESIGN.md`、`CHANGELOG.md`：更新 `00058` 待对账设计、清零语义及 R5-05/R5-06 已知限制与等价声明收窄。
- `internal/master/hub/r4_h07_scope_test.go`：同步旧行哨兵预期为 `scopeNeedsReconciliation`。
- `internal/master/store/r5_04_reconciliation_test.go`、`internal/master/hub/r5_04_reconciliation_test.go`、`internal/master/server/r5_04_reconciliation_test.go`：新增 R5-04 迁移、存储、Hub 混合帧/瞬时故障与 API/审计回归测试。

## 验证
- `./scripts/dev/go.sh vet ./...`：通过（0 警告/错误）。
- `CGO_ENABLED=1 ./scripts/dev/go.sh test -race -count=1 -v ./internal/master/store ./internal/master/hub ./internal/master/server -run 'R5_04|R4_H07|N12|N22|FXD_H3'`：全部 PASS
  - `TestFXD_H3_And_M1_Migration00055And00056` — PASS (11.22s)
  - `TestR5_04_Migration00058RemediatesLegacy00055AndReconciliations` — PASS (10.39s)
  - `TestR5_04_StoreReconciliationApproveRejectAndIdempotency` — PASS (8.24s)
  - `TestN12_ScopeIntervalsStableConfigAndRevokeWindow` — PASS (12.33s)
  - `TestN22_IndeterminateScopeFailureBackoffAndSharedError` — PASS (0.35s)
  - `TestR4_H07_ScopeIntervalSeparationAndLegacyIndeterminate` — PASS (0.00s)
  - `TestR5_04_MixedFramePersistsLegacyUnknownAndAdvancesQueue` — PASS (0.58s)
  - `TestR5_04_TrafficReconciliationAPIAndAudit` — PASS (5.08s)
  - `ok zproxy/internal/master/store 30.920s` / `ok zproxy/internal/master/hub 14.397s` / `ok zproxy/internal/master/server 6.199s`

## 偏离与问题
- 无（严格按补充通知的两档收窄范围执行，未提交 git）。
