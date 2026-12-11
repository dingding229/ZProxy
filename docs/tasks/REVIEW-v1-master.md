# REVIEW-v1-master：主控侧 `main..int19` 独立回归审查报告

- **审查范围**：`git diff main..int19 -- internal/master cmd/master migrations`（HEAD `edf2402`），涵盖多分支合并热点（`cmd/master/main.go`、`server.go`、`store`、`hub`、`backup`）、PERF1 缓存/节流/连接池/懒加载、迁移 `00043–00046` 与查询计划、新增接口权限/审计/错误码。
- **排除项**：安全专项（可信代理、SSRF、登录枚举、TOTP 并发、日志脱敏）由 `.wt/w11` 处理，本报告不重复列报。
- **结论概览**：共确认 **7 条问题**（高 1 / 中 3 / 低 3，其中 2 条标注「待验证」并附验证方法）。多分支合并热点（11 项看门狗注册与接线、`errlog` 暂停/恢复、Agent `log.report` 回调、`ReplaceDB` 连接池恢复）整体保留完整，未发现明显的合并覆盖丢失。

---

## 问题清单

### 1. [高] `ipgeo` 懒加载 `ensureLoaded()` 与远端 `Update()` 共用 `updateMu`，未加载时触发更新会长时间阻塞所有依赖 `ipgeo` 的请求与退出

- **位置**：`internal/master/ipgeo/geo.go:422-453`、`internal/master/ipgeo/update.go:113-129`、`internal/master/ipgeo/geo.go:510-518`
- **触发条件**：PERF1 将 `ipgeo.Open` 改为懒加载（`loaded=false`）。若主控启动后尚未发生任何 IP 归属地查询（或首次加载失败后处于重尝周期），管理员手动触发或 6 小时定时任务（`cmd/master/main.go:490-495`，超时 3 分钟）调用 `ipgeoSvc.Update(ctx)`，此时任意并发 HTTP 请求调用 `LookupBatch` / `Available` / `Info` / `ListCountries` / `SearchASNs` / `LookupASNName` / `ExtractCountryRanges` / `ExtractASNRanges`，或进程收到退出信号调用 `ipgeoSvc.Close()`。
- **后果**：`Update(ctx)` 在第 117 行即持有 `s.updateMu.Lock()`，随后在整个 GitHub 远端下载（最大 64 MiB、最长 3 分钟）期间持续占锁；而 `ensureLoaded()`（第 430 行）与 `Close()`（第 514 行）均无 `ctx` 取消地阻塞等待 `s.updateMu.Lock()`。这会导致所有经过 `ipgeo` 的面板接口（节点、连接、IP 名单、用户详情等）集体挂死直至下载结束，且优雅退出被阻塞。
- **修法**：
  1. 在 `Update(ctx)` 中将锁粒度缩小到「落盘切换阶段」：用 `updating atomic.Bool`（CAS 防并发更新）替代全程持锁，仅在 `fetchDefaultUpstream` 与 `validateBundle` 完成之后再获取 `s.updateMu.Lock()` 执行 `active.json` 切换与 `swapDataset`；
  2. 或将本地懒加载锁 `loadMu` 与远端更新锁 `updateMu` 拆分，避免远端网络 I/O 阻塞本地读取路径。

---

### 2. [中] `handleResolveErrorLog` / `handleResolveAllErrorLogs` 用 `r.ContentLength > 0` 判断请求体，反代/HTTP2 分块传输下会静默忽略参数

- **位置**：`internal/master/server/system_logs.go:150-157`、`internal/master/server/system_logs.go:173-176`
- **触发条件**：前端或调用方通过 Nginx/Caddy 反代或 HTTP/2 发送 `POST /api/system/error-logs/{id}/resolve`（携带 `{"resolved": false}` 重新打开）或 `POST /api/system/error-logs/resolve-all`（携带 `{"source": "agent"}` 仅解决节点问题），且请求为 `Transfer-Encoding: chunked` 或未带 `Content-Length` 头（此时 Go `r.ContentLength == -1`）。
- **后果**：`if r.ContentLength > 0` 分支被跳过，请求体被静默丢弃：
  - 重新打开单条问题（`resolved: false`）会被按默认值 `resolved = true` 处理；
  - 按来源批量解决（`source: "agent"`）会退化为 `source == ""`，直接把 **全部来源（master/agent/web）** 的未解决问题一并标记为已解决。
- **修法**：复用 `internal/master/server/auth.go:374` 已有的 `decodeOptionalJSON(r, &req)`，并对非法 JSON 返回 400 `bad_request`（而非静默吞错）。

---

### 3. [中][待验证] 迁移 00043/00045/00046 合计重建 12 个历史大表索引，恢复旧版本大备份时可能超过 `ReplaceDB` 60 秒迁移超时

- **位置**：`internal/master/store/backup.go:216-223`、`migrations/sqlite/00043_alert_dedup_index.sql`、`migrations/sqlite/00045_perf_indexes.sql`、`migrations/sqlite/00046_audit_indexes2.sql`
- **触发条件**：升级到 0.0.19 后，从 0.0.18 或更早版本的大库备份（例如长期运行积累了数十万～数百万行 `traffic_hourly`、`traffic_daily`、`traffic_peak_hourly`、`events`、`alert_deliveries`、`sub_fetch_ips`、`known_client_ips`）执行在线备份恢复；或在低 IOPS VPS 上首次升级启动。
- **后果**：
  - 在线恢复路径 `verifyAndMigrateStandalone` 硬编码了 `60*time.Second` 超时（`backup.go:216`）。若 12 个 `CREATE INDEX` 合计耗时超过 60 秒，迁移会被强制取消并触发回滚，导致旧备份永远无法通过 Web 界面恢复；
  - 正常升级启动时 `store.Open` 同步执行迁移（此时 HTTP/Hub 尚未启动，无读写锁竞争，但会拉长冷启动时间，可能触及 systemd 默认 `TimeoutStartSec=90s`）。
- **待验证与验证方法**：在测试服务器 1–2 核限速容器内生成包含 100 万行 `traffic_hourly` + 20 万行 `events`/`alert_deliveries` 的 0.0.18 模板库，实测执行 `00043–00046` 迁移的总耗时与磁盘 I/O，确认是否逼近 60 秒上限。
- **修法**：将 `verifyAndMigrateStandalone` 的迁移超时放宽（例如 5 分钟）并在迁移开始/结束打印耗时日志；systemd 服务单元如未设置则显式给出充裕的 `TimeoutStartSec`。

---

### 4. [中] 数据库恢复后的时区缓存失效与 `lastActiveTouch` 重置未下沉到 `ReplaceDB` / `KickAll`，存在恢复窗口读旧值及默认构造遗漏

- **位置**：`internal/master/store/backup.go:225`、`internal/master/backup/backup_restore.go:147-167`、`internal/master/server/server.go:220-228`、`internal/master/hub/hub_state.go:163-182`
- **触发条件**：
  1. 正常通过 `cmd/master/main.go` 启动并执行备份恢复时：`ReplaceDB` 在第 225 行即调用 `s.resumeConnections()` 放开连接池读写，而 `st.InvalidateTimezoneCache()` 与 `h.ResetLastActiveTouch()` 直到 `backup_restore.go:165` 的 `onRestored` 钩子才执行（中间还隔着 `DeleteAllSessions`、`DeleteExpiredUserSessions`、`ReloadKeyCache`）；
  2. 当 `server.New` 未通过 `WithBackup` 注入外部 `backup.Service` 时（`server.go:220-228`），默认回调只调用了 `h.KickAll()` 与 `authSvc.OnDatabaseRestored`，遗漏了 `st.InvalidateTimezoneCache()` 与 `h.ResetLastActiveTouch()`。
- **后果**：
  - 恢复完成的短暂窗口内，并发进入的定时任务/请求会命中恢复前的旧时区缓存；
  - 通过 `server.New` 默认 `backup.Service` 执行恢复时，新库若配置了不同 `timezone`，`LoadTimezone` 会持续返回旧时区直至进程重启，且 60 秒内重复活跃用户的 `last_active_at` 会被旧节流表跳过。
- **修法**：
  1. 在 `store.ReplaceDB` 调用 `s.resumeConnections()` **之前**（以及回滚路径中）直接调用 `s.InvalidateTimezoneCache()`；
  2. 在 `hub.KickAll()` 内部直接调用 `h.ResetLastActiveTouch()`（与已有的 `clearNodeConfigSyncs()`、`onlineIP.Reset()` 保持一致）。

---

### 5. [低] `00044_error_logs.sql` 的复合索引列序无法被高频轮询 `CountUnresolvedErrors` 与默认未解决列表命中

- **位置**：`migrations/sqlite/00044_error_logs.sql:18-19`、`internal/master/store/error_logs.go:175-204`、`internal/master/store/error_logs.go:288-294`
- **触发条件**：
  - 所有打开管理后台的浏览器标签页每 60 秒轮询 `GET /api/system/error-logs/summary`，执行 `SELECT COUNT(*) FROM error_logs WHERE level = 'error' AND resolved_at = 0`；
  - 打开日志页默认列表（仅筛选 `resolved=unresolved`，不选 `source`/`level`）执行 `WHERE resolved_at = 0 ORDER BY last_at DESC, id DESC`。
- **后果**：`idx_error_logs_filter(source, level, resolved_at, last_at DESC)` 以 `source` 为前导列，上述两条高频查询均未带 `source` 条件，无法按前缀定位该索引：`CountUnresolvedErrors` 只能全扫索引/表，默认列表退化为扫 `idx_error_logs_last_at` 逐行过滤 `resolved_at = 0`。因 `error_logs` 有 5000 行上限，实际耗时可控，但属于无效索引设计。
- **修法**：新增窄索引 `CREATE INDEX idx_error_logs_resolved_level_last ON error_logs(resolved_at, level, last_at DESC, id DESC)`（或在下一迁移中替换 `idx_error_logs_filter`），同时覆盖 `CountUnresolvedErrors` 与默认未解决分页排序。

---

### 6. [低] 问题库解决接口缺少操作审计日志

- **位置**：`internal/master/server/system_logs.go:143-182`
- **触发条件**：管理员调用 `POST /api/system/error-logs/{id}/resolve` 或 `POST /api/system/error-logs/resolve-all`。
- **后果**：同文件内的 `PUT /api/system/log-level`（第 620 行）和 `GET /api/system/diagnostics.zip` 均调用 `s.recordAudit` 记入审计日志，而上述两个写状态接口未记录审计，发生误点「全部已解决」时无法追溯操作者与时间。
- **修法**：在 `handleResolveErrorLog` 与 `handleResolveAllErrorLogs` 成功返回前调用 `s.recordAudit(r, "system.error_log_resolve", ...)` / `s.recordAudit(r, "system.error_log_resolve_all", ...)`。

---

### 7. [低][待验证] 大库每日清理单条大 `DELETE` 与 5 秒 `busy_timeout` 在连接池缩容后的并发写排队风险

- **位置**：`internal/master/store/store.go:22-26, 79, 87`、`cmd/master/main.go:537`
- **触发条件**：`store.go` 配置 `MaxOpenConns=4`、`MaxIdleConns=2`、`busy_timeout(5000)`、`_txlock=immediate`。当每日清理 `runDailyCleanup`（`CleanupTrafficDimensions` 等 15+ 个表清理）在历史数据量极大（如首次开启保留期裁剪或长期积累后一次性删除数十万行）时，与多节点高频 `IngestTrafficReport`、批量用户操作或登录写入并发执行。
- **后果**：SQLite WAL 模式下同一时刻仅允许 1 个写事务；若单条未分批的 `DELETE` 持续超过 5 秒，并发到达的流量上报、批量操作或管理写请求会在 `busy_timeout(5000)` 后返回 `SQLITE_BUSY`。
- **待验证与验证方法**：在测试环境构造 50 万行过期 `traffic_hourly` 数据，同时启动 8 路并发 `IngestTrafficReport` 与 `CleanupTrafficDimensions`，观察是否出现 `SQLITE_BUSY`；如出现，将大表清理改为按 `LIMIT 5000` 循环分批删除（每批提交释放写锁）。

---

## 已核查且确认通过的合并与回归面

- **多分支合并完整性**：
  - `cmd/master/main.go`：11 项看门狗（含 `config_reconcile`）全部注册且与各模块 `Begin()` 一一对应；`errCol` 已接入 `logFanout`、`backup.WithRestorePause(errCol.Pause, errCol.Resume)` 与 `server.WithErrorCollector`；`daily_cleanup` 末尾保留了 PERF1 的 `st.ShrinkMemory(ctx)`。
  - `internal/master/server/server.go`：`withRecover` 中间件、`SetOnLogReport`、`registerSystemLogRoutes`、`POST /api/users/batch`、`OnDatabaseRestored` 中 `portal`/`loginAudit`/`userBatch`/`ipList`/`portGuard` 等重置、以及 `waitBgTasks` 优雅退出超时均完整保留。
  - `internal/master/store/backup.go`：`resumeConnections()` 已同步使用 PERF1 的 `defaultMaxIdleConns`（2），不会在恢复后反弹回 4。
- **PERF1 时区缓存与节流**：`SetSetting`（`traffic.go:86`）与批量 `SetSettings`（`config_history.go:514`）均调用了 `onSettingWritten` 触发 `InvalidateTimezoneCache`，且带 `tzGen` 版本号防并发旧值回填；`lastActiveTouch` 有 `maxEntries=20000` 上限与淘汰。
- **迁移 00043/00045/00046 索引命中**：`TestExplainQueryPlanPerfIndexes`（`sqlite_perf_test.go`）与 `TestAudit4_00046_ExplainQueryPlans`（`audit4_indexes_test.go`）已通过 `EXPLAIN QUERY PLAN` 验证 `00045` 与 `00046` 的全部索引命中且消除 `TEMP B-TREE`；`00043` 复合索引覆盖 `HasSentAlertDelivery`。
- **新增接口鉴权**：`/api/users/batch`、`/api/system/*`、`/api/client-errors` 均受 `withAPIGuard` 管理员会话保护（门户 Cookie 访问返回 404）；`/api/portal/client-errors` 受 `withPortalAuth` 与每会话 10 次/分钟限流、8KB 包体上限保护；`POST /api/system/test-500` 仅在显式设置 `ZPROXY_ENABLE_LOG1_TEST_HOOK=1` 时注册。
