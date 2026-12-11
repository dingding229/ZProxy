# PREAUDIT-019：int19 预发只读审核报告

- **审核范围**：`int19`（HEAD `ccfba58`）新增/大改模块——用户批量操作（`server/users_batch.go`、`store/user_batch.go`、前端批量弹窗与工具栏）、用户门户（`server/portal*.go`、`store/user_portal.go`、`web/src/pages/portal/**`）、UI 统一改版页面、AUDIT1～4 新逻辑（`hub/config_sync.go`、`internal/safego/*`、`alerts` 去重、`store/backup.go` `ReplaceDB`、`ip_list_manager.go` / `ip_block_manager.go`）、测试模板库（`store/test_template.go`）。已排除 LOG1 以避免自审。
- **结论概览**：共确认 **6 条有效问题**（高 1 / 中 3 / 低 2），均已逐条核对源码并做反驳校验；其余审查面（门户与管理 API 隔离、`config_sync` 锁序、`ReplaceDB` 排空与回滚、`alerts` 重启去重、`safego`、`test_template.go`、门户/批量前端 390px 与慢网基础保护）未发现站得住的缺陷。

---

## 问题清单

### 1. [高] 门户登录限流/锁定后仍同步写 SQLite 审计日志，可被未认证请求触发写放大

- **位置**：`internal/master/server/portal_auth.go:39-48`
- **触发条件**：`POST /api/portal/auth/login` 为公开接口且豁免 `admin_path`（`internal/master/server/admin_path.go:105`）。当客户端连续触发限流（`!s.portal.limiter.Allow("portal-ip:" + ip)` 返回 429 `rate_limited`）或账号锁定（`s.portal.isLocked(...)` 返回 429 `account_locked`）后，攻击者继续高频请求该接口。
- **后果**：每次已被内存限流器拦截的 429 请求仍会同步调用 `s.audit(...)` 向 SQLite `audit_logs` 表执行 `INSERT`，且直接落盘攻击者可控的 `req.Username` 与 `User-Agent`。由于 SQLite 单写锁特性，低成本 HTTP 洪泛即可放大为持续磁盘写与锁竞争（影响正常管理/业务写入并撑大 `audit_logs` 表）。
- **修法**：
  1. 在 `rate_limited` / `account_locked` 分支不再逐次写 `audit_logs`（仅在首次触发锁定/限流窗口内记 1 次，或降级为内存/限频日志）；
  2. 写入 `audit_logs` 前对未校验通过的 `req.Username`（例如限 64 字符）和 `ua`（例如限 256 字符）做长度截断。

---

### 2. [中] `ipListManager.OnDatabaseRestored` 与 `workerLoop` 存在竞态，恢复后可能漏推全节点

- **位置**：`internal/master/server/ip_list_manager.go:372-378`、`internal/master/server/ip_list_manager.go:281-287`
- **触发条件**：数据库备份恢复时 `OnDatabaseRestored` 先调用 `missingEnabled := m.enqueueMissingFiles(ctx)`，该函数逐条调用 `m.EnqueueRefresh(l.ID)` 并向 `m.queueWake` 发信号；直到 `enqueueMissingFiles` 返回后，第 377 行才执行 `m.pushAfterRestore.Store(true)`。若缺失的是本地生成较快的国家/ASN 名单或快速失败的 URL，后台 `workerLoop` 可能在 `enqueueMissingFiles` 尚未返回、第 377 行尚未执行前就完成全部队列消费并执行第 283 行 `m.pushAfterRestore.Swap(false)`。
- **后果**：`Swap(false)` 读到 `false` 跳过 `SchedulePushAll()`，随后第 377 行把 `pushAfterRestore` 置为 `true` 但队列已空，`workerLoop` 进入阻塞等待。若被重建的名单是单节点范围或拉取失败，其余在线节点在恢复后不会收到新版本清单推送，残留恢复前的旧 IP 拦截名单，直到下一次无关刷新才顺带触发。
- **修法**：将 `pushAfterRestore` 纳入 `m.queueMu` 保护：在调用 `enqueueMissingFiles` 之前先置位，或在 `enqueueMissingFiles` 批量入队时持有同一状态逻辑——若 `missingEnabled == 0` 则清除标记并直接 `SchedulePushAll()`；若 `missingEnabled > 0` 则在 `queueMu` 下检查队列是否已空，已空则立即消费标记并调用 `SchedulePushAll()`。

---

### 3. [中] 批量换套餐 `ChangeUserPlans` 缺少事务内重读与 `RowsAffected` 校验（TOCTOU）

- **位置**：`internal/master/store/user_batch.go:262-324`
- **触发条件**：`s.userBatch.execMu` 仅串行化批量任务之间，不阻塞单用户套餐接口（`POST/PUT/DELETE /api/users/{id}/plans/...`）及后台套餐评估。与同文件内其余三个批量方法（`BatchRenewUserPlans`、`BatchAddUserPlanTraffic`、`BatchResetUserPlanUsage` 均在 `_txlock=immediate` 事务内重读 `user_plans`）不同，`ChangeUserPlans` 在 `BeginTx` 之前用调用方传入的旧快照 `replaced` 计算 `expiresAt`，且事务内 `DELETE FROM user_plans WHERE user_id = ? AND plan_id = ?`（第 288 行）未检查 `RowsAffected()`，也未检查该用户是否已并发开通 `toPlanID`。
- **后果**：并发场景下若原套餐已被删除/替换，仍会无条件插入新套餐（凭空赠送）；若原套餐刚被续期，`keepExpiry=true` 会用过期快照覆盖新到期时间；若并发已开通目标套餐，会插入重复的 `toPlanID` 记录。
- **修法**：在 `tx` 内先查询该用户当前的 `fromPlanID` 与 `toPlanID` 行：若 `fromPlanID` 不存在则返回 `ErrNotFound`（由上层记为 skipped/failed）；若 `toPlanID` 已存在则跳过/报错；`keepExpiry=true` 时基于事务内重读出的最新 `expires_at` 和 `priority` 计算新记录字段，并对 `DELETE` 校验 `RowsAffected() > 0`。

---

### 4. [中] 批量套餐变更提交后读回失败误报失败，且影响节点查询吞错导致节点配置漂移

- **位置**：`internal/master/store/user_batch.go:86-97`、`164-175`、`226-237`、`326-334`
- **触发条件**：`BatchRenewUserPlans`、`BatchAddUserPlanTraffic`、`BatchResetUserPlanUsage`、`ChangeUserPlans` 在 `tx.Commit()` 成功后：
  1. 均执行 `nodes, _ := s.PlanNodeIDs(ctx, u.PlanID)` / `userNodes, _ := s.AffectedNodeIDsForUser(ctx, userID)`，直接丢弃错误；
  2. 前三个方法在 `tx.Commit()` 之后仍用可取消的 `ctx` 调用 `s.GetUserPlan(ctx, u.ID)` 读回快照，若此时恰好触发 `batchExecTimeout`（90s）或连接异常导致读回报错，会向 `users_batch.go` 返回 error。
- **后果**：
  - 当 `PlanNodeIDs` / `AffectedNodeIDsForUser` 失败被吞错时，数据库已提交且接口返回 `ok`，但 `affectedNodes` 缺失，主控不会递增对应节点的 `nodes.revision` 也不会推送配置；且由于 `nodes.revision` 未变，后续 `hub/config_sync` 的自愈巡检也无法察觉配置漂移；
  - 当 `tx.Commit()` 后 `GetUserPlan` 失败时，数据库变更已真实生效，但接口将该用户标记为 `failed`，同时跳过审计、`EvaluateUsers` 与节点下发，前端若点击「只重试失败的」还会导致续期/加流量被重复累加。
- **修法**：
  1. 将 `PlanNodeIDs` / `AffectedNodeIDsForUser` 移入 `tx` 内执行（提交前即拿到完整受影响节点集合，失败则回滚，不吞错）；
  2. `tx.Commit()` 之后不再用可取消 `ctx` 读回结果作为成功/失败判据——改为在事务内构造或查询更新后的 `UserPlan` 快照再提交。

---

### 5. [低] 用户门户前端密码错误码判断与后端不一致，导致校验失败时直接显示英文原文

- **位置**：
  - 前端：`web/src/pages/portal/PortalSubscriptionTab.tsx:99`、`web/src/pages/portal/PortalSecurityTab.tsx:77`、`web/src/pages/portal/PortalSecurityTab.tsx:95`、`web/src/pages/portal/PortalSecurityTab.tsx:128`
  - 后端：`internal/master/server/portal_overview.go:172`、`internal/master/server/portal_auth.go:293`、`382`、`486`
- **触发条件**：门户用户在「更换订阅链接」「修改登录密码」「开启两步验证」「关闭两步验证」中输入错误的当前密码。
- **后果**：后端四个接口均返回 HTTP 401 且 `code: "invalid_password"`、`message: "password is incorrect"` / `"current password is incorrect"`，而前端前三处判断的是 `err.code === 'invalid_credentials'`，第四处（关闭两步验证）未做错误码映射，导致界面直接透出英文提示而非中文「当前密码不正确」。
- **修法**：前端四处统一映射 `invalid_password`（及关闭两步验证时的 `invalid_totp`）为中文提示，或在 `portalUtils.ts` 抽公共错误映射函数复用。

---

### 6. [低] 数据库备份恢复后未清理批量操作幂等缓存

- **位置**：`internal/master/server/server.go:601-640`、`internal/master/server/users_batch.go:1273-1296`
- **触发条件**：管理员在执行一次用户批量操作后 10 分钟（`batchIdempotencyTTL`）内恢复了数据库备份，随后以相同 `request_id` 重试请求。
- **后果**：`Server.OnDatabaseRestored` 重置了 `portal`、`subSec`、`subLeak`、`diagCache`、`ipBlock`、`ipList`、`portGuard` 等全部内存状态，但遗漏了 `s.userBatch.entries`。在恢复后的库上重试同 `request_id` 会直接命中恢复前的缓存响应，实际未对恢复后的数据库执行操作。
- **修法**：为 `userBatchManager` 增加 `Reset()`（清空 `entries`），并在 `Server.OnDatabaseRestored` 中调用。

---

## 已核查且未发现站得住问题的区域（简记）

- **门户越权与路由隔离**：`withAPIGuard`（`auth.go:29-72`）对携带门户 Cookie 访问任意非 `/api/portal/*` 的管理 API 一律返回 404；门户会话删除/查询均按 `user.ID` 绑定；TOTP 重放防护受 `portal.mu` 与原子 `ConsumeUserRecoveryCode` 保护。
- **`hub/config_sync.go`**：`ns.mu`、`h.mu`、`h.cfgSyncMu`、`ns.coalesceMu` 锁序一致，无反向持锁；`recordBuildSkipped` 去重表随活跃跳过项清理，无界增长风险可控。
- **`store/backup.go` (`ReplaceDB`)**：排空超时、独立单连接迁移与 `rollbackAfterResume` 的 `defer s.resumeConnections()` 均已闭环，不会遗留永久暂停的连接池。
- **`alerts` 去重与 `00043_alert_dedup_index.sql`**：复合索引 `(dedup_key, status)` 覆盖 `HasSentAlertDelivery`，内存 `lastSent` 有容量上限与淘汰逻辑。
- **`store/test_template.go` 与 `internal/safego/*`**：仅在 `test.v` 存在且目标库不存在时启用模板字节复制，失败自动回退完整迁移；`WriteFileAtomicSync` 完成 temp 写入、`Sync`、关闭、原子 `Rename` 与父目录 `Sync`。
- **`ip_block_manager.go`**：AUDIT4 将 `SnapshotOnlineSourceAddrs` 提前至 `failMu` 之外消除循环内 N+1，`failWin` 与 `recentOK` 均有 `ipBlockMaxFailKeys` 上限淘汰，`StartExpiryWatcher` 失败时不推进 `lastCheck`。
