# REVIEW-v1-perf3：主控性能改动（`370d0ad..int19`）交叉复查报告

- **审查范围**：`git diff 370d0ad..int19 -- internal/master internal/core/xray`（HEAD `769dfe5`），重点审查管理员会话 30s 缓存、系统设置缓存、在线 IP 限额缓存、心跳合并、流量入库批量化、`ip_block` 按需到期监视器及 `xray/conn.go` 定时器复用。
- **结论概览**：共确认 **7 条问题**（高 1 / 中 4 / 低 2）。流量入库批量化（`chargeTrafficItemsTx`）与心跳合并（`handleHeartbeat`）的计费与在线判定语义已核对一致，未发现数据错误。

---

## 问题清单

### 1. [高] 管理员会话 30s 缓存缺少失效版本号，并发 `Authenticate` 回填可复活已登出/已撤销会话

- **位置**：`internal/master/auth/auth.go:286-324`、`internal/master/auth/auth.go:388-393`
- **触发条件**：
  1. 协程 A 携带令牌 `T` 调用 `Authenticate`，缓存未命中后执行 `s.store.GetSessionWithAdmin` 拿到有效会话；
  2. 在协程 A 写回 `s.sessionCache[hash]`（第 316 行）之前，协程 B 执行登出（`Logout`）、撤销单条/其他会话（`handleRevokeSession` / `handleRevokeOtherSessions`）、改密（`ChangePasswordWithTOTP`）或开关 TOTP（`EnableTOTP` / `DisableTOTP`），完成删库并调用 `InvalidateSession*`；
  3. 协程 A 随后获取 `sessionCacheMu.Lock()`，仅校验了未变化的 `restoreGen`（而非失效版本号），将已删除的旧会话（或旧的 `admin.TOTPEnabled` 状态）写回缓存；
  4. 此外 `Logout`（第 389-390 行）先调用 `InvalidateSession(tokenHash)` 再执行 `DeleteSession`，在两者之间进入的并发请求可直接从库中读出未删除的会话并回填缓存。
- **后果**：已主动登出或被管理员撤销的会话、或改密/开关 TOTP 前的旧管理员快照被复活并在缓存中持续生效最长 **30 秒**（`sessionCacheTTL`）。
- **修法**：
  1. 在 `auth.Service` 增加 `sessionCacheGen uint64`（受 `sessionCacheMu` 保护），所有 `Invalidate*` 方法均递增 `sessionCacheGen`；`Authenticate` 查库前读取 `gen`，写回缓存前校验 `s.sessionCacheGen == gen && s.store.RestoreGeneration() == restoreGen` 才写入；
  2. `Logout` 改为先 `DeleteSession` 删库，再调用 `InvalidateSession`（或删库前后各失效一次）。

---

### 2. [中] CLI 跨进程重置（`reset-admin` / `admin reset-totp`）无法触发运行中主控的 30s 会话缓存失效

- **位置**：`internal/master/auth/auth.go:38, 150-175, 286-324`、`internal/master/auth/totp_service.go:704-712`、`cmd/master/main.go:147-176`
- **触发条件**：管理员在主控仍在运行时，于宿主机执行 `zproxy-master reset-admin`（紧急重置密码并清空 `sessions` 表）或 `zproxy-master admin reset-totp`（关闭 TOTP）。因 CLI 是独立进程，直接修改 SQLite 文件，不会递增运行中主控的内存 `restoreGen` 或调用 `InvalidateAllSessions()`。
- **后果**：
  - `reset-admin` 后，已被窃取且命中内存缓存的旧管理员会话在运行中主控上仍可继续通过鉴权最长 **30 秒**（`sessionCacheTTL = 30s`），无法做到紧急响应时的「立即踢出」；
  - `admin reset-totp` 后，已有会话在最长 **30 秒** 内仍读取到缓存的 `TOTPEnabled=true`；
  - CLI 输出未提示「需重启主控或等待最多 30 秒生效」。
- **修法**：
  1. 在 `Authenticate` 命中缓存前（或每 1–2 秒节流）检查 SQLite `PRAGMA data_version`（跨进程写入会自动递增，纯读内存页头无锁开销），一旦变化立即清空 `sessionCache`（可顺带覆盖所有跨进程改库）；
  2. 同步在 `runResetAdmin` / `runResetAdminTOTP` 输出中明确提示「运行中的主控最多 30 秒内生效，如需立即生效请重启 `zproxy-master`」；对高危写操作（改密、关闭 TOTP、恢复备份）可选择绕过会话缓存直查库。

---

### 3. [中] 单用户续期 `RenewUserPlan` 与批量续期 `BatchRenewUserPlans` 恢复过期套餐为 `active` 时漏清在线 IP 限额缓存

- **位置**：`internal/master/store/user_plans_usage.go:143-163`、`internal/master/store/user_batch.go:78-115`
- **触发条件**：用户原有带在线 IP 限额（`max_online_ips > 0`）的套餐已到期（`status = 'expired'`），此时 `LoadEffectiveOnlineIPLimits` 缓存了该用户的生效限额为 `0`（不限）。随后管理员通过单用户续期（`RenewUserPlan`）或批量续期（`BatchRenewUserPlans`）将其续期，两条路径均将 `user_plans.status` 从 `expired` 改回 `active`，但均**未调用** `s.InvalidateOnlineIPLimitsCache()`。
- **后果**：缓存长期保留旧的 `MaxOnlineIPs = 0`，续期恢复生效后的用户将绕过在线 IP 数量限制与超限告警/踢出策略，直到系统发生其他无关的用户或套餐增删改操作才顺带失效。
- **修法**：在 `RenewUserPlan`（`user_plans_usage.go:154` 之后）和 `BatchRenewUserPlans`（`user_batch.go:108` `tx.Commit()` 之后）均调用 `s.InvalidateOnlineIPLimitsCache()`（若 `curStatus == PlanStatusExpired` 或无条件调用均可）。

---

### 4. [中] `ipBlockManager.runExpiryWatcher` 在 `nextExp <= now` 且查库失败时无退避死循环，且 `Stop()` 未被监听

- **位置**：`internal/master/server/ip_block_manager.go:166-172`、`internal/master/server/ip_block_manager.go:292-340`
- **触发条件**：
  1. 存在已到期条目（`nextExp <= now`），第 299 行置 `wait = 0` 跳过定时器；紧接着第 334 行 `ListRecentlyExpiredIPBlocks(ctx, lastCheck, now)` 返回错误（例如数据库恢复暂停窗口或瞬时 `SQLITE_BUSY`），第 338 行 `continue` 且未推进 `lastCheck`；
  2. 调用方调用 `m.Stop()` 但未取消 `ctx`（例如单元测试或独立组件停机），`Stop()` 置 `watchStopped = true` 并向 `watchWake` 发信号，但 `runExpiryWatcher` 收到 `<-m.watchWake` 后直接 `continue`，未检查 `m.watchStopped`。
- **后果**：
  1. 场景 1 触发 **零退避 100% CPU 紧循环**，以每秒数万次频率持续打库并刷爆 `check expired ip_blocks failed` 警告日志，直至数据库恢复；
  2. 场景 2 导致监视协程在 `Stop()` 后无法退出；此外若循环体发生意外 panic，`watchRunning` 缺少 `defer` 复位，后续无法再通过 `NotifyExpiryChanged` 重启。
- **修法**：
  1. 第 334 行 `ListRecentlyExpiredIPBlocks` 失败后走与第 251-273 行相同的退避等待（`ipBlockExpiryPollPeriod`）再 `continue`；
  2. 在 `runExpiryWatcher` 收到 `<-m.watchWake` 及循环头部检查 `m.watchStopped`，为 `true` 时退出；并在函数入口加 `defer` 确保退出时必清 `watchRunning = false`。

---

### 5. [中] `ReplaceDB` 在 `resumeConnections()` 之后才递增 `restoreGen`，恢复瞬间存在旧会话缓存命中窗口

- **位置**：`internal/master/store/backup.go:225-245`
- **触发条件**：备份恢复执行 `Store.ReplaceDB` 时，第 225 行调用 `s.resumeConnections()` 立即放开 SQLite 连接池并接收并发请求，第 229 行执行 `PingContext`，直到第 244 行才执行 `s.restoreGen.Add(1)`。
- **后果**：在第 225 行到第 244 行之间（以及 `backup_restore.go:152` 清会话之前）到达的管理员请求，其 `auth.Service.Authenticate` 看到的 `restoreGen` 仍与旧缓存一致，会直接命中恢复前的管理员会话缓存通过鉴权。
- **修法**：将 `s.restoreGen.Add(1)` 移入 `Store.resumeConnections()` 内、位于 `s.conn.setPaused(false)` 之前（紧挨 `s.InvalidateTimezoneCache()`），保证连接池恢复对外服务前 `restoreGen` 与全部库级缓存已完成原子失效。

---

### 6. [低] `settings` 缓存通过特判跳过 `block_private_ip` 掩盖了跨进程改库边界（`reset-admin-path` 等 CLI 同样直接写 `settings`）

- **位置**：`internal/master/store/traffic.go:68-70`、`cmd/master/main.go:186-202`
- **触发条件**：
  - 进程内所有写 `settings` 的 Go 路径均已核对：`SetSetting`（`traffic.go:86`）、`SetSettingsBatch`（`config_history.go:514`）、`ReplaceDB`（`backup.go` -> `InvalidateTimezoneCache`）均会失效 `settingsCache`；迁移仅在 `Open`/`ReplaceDB` 期间运行，无漏失效；
  - `traffic.go:69` 跳过 `block_private_ip` 仅因 E2E 测试脚本会用外部 `sqlite3` 直接改库；同理，`zproxy-master reset-admin-path`（`cmd/master/main.go:186-200`）也会在独立 CLI 进程中直接写 `admin_path`、`portal_path`、`status_page_enabled`（该命令已提示需重启主控，但若运维忘记重启则不会热生效）。
- **后果**：进程内无漏失效风险；但若未来有其他测试/运维脚本直接改库（除 `block_private_ip` 外的键），运行中主控会永久读到旧缓存直到重启。
- **修法**：与问题 2 一致，若需要统一感知跨进程直写，可基于 `PRAGMA data_version` 做轻量失效；否则在 `traffic.go` 注释中明确约束「禁止跨进程直接修改 `settings`（须通过 API 或重启主控）」，不再继续按 key 堆白名单。

---

### 7. [低] `xray/conn.go` 的 `armIdleTimer` 与 `<=2s` 短超时分支并存时，残余定时器可能误中断底层 pipe

- **位置**：`internal/core/xray/conn.go:93-105, 193-210, 224-240`
- **触发条件**：调用方先调用 `SetReadDeadline(now + 3s)`（触发 `armIdleTimer`），在剩余时间落入 `<= 2s` 后调用 `Read()`（走 `ReadMultiBufferTimeout(d)` 期望超时不中断底层 pipe）；或超时后调用 `SetReadDeadline(time.Time{})` 尝试继续使用连接。
- **后果**：
  - `readMultiBuffer` 进入 `<= 2s` 分支时 `idleTimer` 仍处于激活状态，到期时会触发 `common.Interrupt(c.link.Reader)` 永久关闭底层 pipe；
  - `SetReadDeadline` 未复位 `c.readTimedOut`，若在短超时或清零截止时间后触发错误可能误报超时。
- **修法**：`SetReadDeadline` 更新截止时间时复位 `c.readTimedOut.Store(false)`；若 `readMultiBuffer` 走 `d <= 2*time.Second` 分支，确保 `idleTimer` 仅在 `curDL` 仍大于 2s 语义时才执行 `Interrupt`（或直接由 `SetReadDeadline` 的阈值决定，不与 `readMultiBuffer` 出现同一 deadline 的双路径竞争）。

---

## 已核查且确认等价/安全项

- **流量入库批量化（`internal/master/store/user_plans_usage.go:580-776`）**：
  - `chargeTrafficItemsTx` 按 400×400 分块执行 `IN` 查询规避 SQLite 999 变量上限；
  - `isBetterChargeCandidate` 严格复现原双查询的优先级（`active` > 非 `active`；`active` 按 `priority ASC, id ASC`；非 `active` 按 `deactivated_at DESC, updated_at DESC, id DESC`）；
  - 逐条调用 `CalcCountedBytes` 与 `CalcPeriodWindow` 累加写入 `user_plan_usage`，多入站、多套餐、跨小时与溢出处理与原逻辑逐字节一致。
- **心跳合并（`internal/master/hub/session_dispatch.go:175-232`、`store/node_quota.go:278-285, 506-516`）**：
  - `s.hub.setHeartbeat` 仍每次心跳实时更新，节点在线/离线判定与延迟展示时效无变化；
  - 活跃流量（累计增量 `>= 64 KiB`）及网卡计数器回绕/重启仍每次心跳（15s）立即入库并评估额度/告警；
  - 仅空载或 `< 64 KiB` 微小控制面流量合并至最长 60s 落库，对节点流量额度统计与告警时效影响上限为 60s / `< 64 KiB`，且断线重连后首次心跳 `hasFlushedNet=false` 会立即补齐。
- **其余在线 IP 限额缓存路径**：`CreateUser`、`UpdateUserWithSubEntries`、`DeleteUser`、`UpdateUserOnlineIPLimit`、`CreatePlan`、`UpdatePlan`、`DeletePlan`、`CreateUserPlan`、`UpdateUserPlan`、`DeleteUserPlan`、`SetUserPlanDisabled`、`UpdateUserPlanStateFlagsAndBumpNodesTx`、`UpdateUserPlanStateFlags`、`ChangeUserPlans` 及 `ReplaceDB` 均已调用 `InvalidateOnlineIPLimitsCache()`（仅遗漏上述问题 3 的两条续期路径）。
