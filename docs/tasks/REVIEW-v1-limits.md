# ZProxy 主控 HTTP 接口资源与输入边界审查报告

- **审查范围**：`internal/master/server/` 全部 HTTP Handler、`internal/master/hub/`（SSE/WS 边界）及对应 `internal/master/store/` 查询（只读审查，未修改源码；认证/SSRF/脱敏由 B 会话负责，本报告不重复）
- **审查基准**：`.wt/w10` 最新 `int19`

---

## 一、总览与严重度分布

| 严重度 | 数量 | 核心问题摘要 |
|---|---:|---|
| **P0（可直接致 OOM/卡死）** | 0 | 核心写接口均已接 `MaxBytesReader`/`LimitReader`，上传恢复已流式落盘，批量操作与备份恢复已有互斥与幂等 |
| **P1（高：资源耗尽/慢连接/数值溢出）** | 5 | `diagnostics.zip` 全量内存缓冲且无并发限制（叠加 STW）；SSE 日志流无连接数上限且无单次写超时；`access_stats` / `user_access` 无时间跨度上限可触发全节点全量扫日志；`add-traffic`/`plans`/`node_quota` 流量字节无上限可致 `int64` 溢出 |
| **P2（中：分页/扫描/并发队列堆积）** | 6 | `config_history` 传入 `limit > 200` 时 `has_more` 误判为 `false`；深 `OFFSET` 分页与前导通配符 `LIKE '%...%'` 触发全表扫描；`user_access_export` 与 `system/logs?download=1` 无并发上限；`releasesync`/`geodata`/`ipgeo`/`backup-remote` 并发触发缺少非阻塞互斥（409/429） |
| **P3（低：协议细节/长尾边界）** | 3 | `decodeJSON`/`decodeOptionalJSON` 传 `MaxBytesReader(nil, ...)` 未在超限时强制关连接且返回 400 而非 413；`handleRenewUserPlan` 重复续期无绝对截止年份上限；`handleDownloadBackup` 无并发流控与单次写超时 |

---

## 二、逐项审查发现

### A. 请求体大小上限与上传流式处理

> **正向确认**：
> - 全部 JSON 写接口统一经 `decodeJSON` / `decodeOptionalJSON`（1 MiB 上限）或显式 `http.MaxBytesReader`（1 MiB）/ `io.LimitReader`（4 KiB–`maxClientErrorBodyBytes`），未发现裸读 `r.Body` 的写接口。
> - `POST /api/backups/restore`（`internal/master/server/backup.go:247-385`）使用 `http.MaxBytesReader(w, r.Body, backup.MaxUploadSize+(1<<20))` + `r.MultipartReader()` 流式写入临时文件，未将 512 MiB 文件读入内存。

#### [P3-1] `decodeJSON` / `decodeOptionalJSON` 向 `MaxBytesReader` 传入 `nil` ResponseWriter
- **文件:行号**：`internal/master/server/auth.go:360-391`
- **触发方式**：客户端在 HTTP/1.1 Keep-Alive 连接上持续发送 >1 MiB 的超大 JSON 请求体到任意写接口。
- **后果**：`http.MaxBytesReader(nil, r.Body, 1<<20)` 因 `w == nil` 不会触发 `net/http` 的 `requestTooLarge()`（不会在读超限时标记关闭 TCP 连接），且调用方统一返回 `400 bad_request` 而非 `413 Payload Too Large`。
- **严重度**：**P3**
- **修法**：将签名改为 `decodeJSON(w http.ResponseWriter, r *http.Request, dst any)` 传入真实 `w`，并在检测到 `*http.MaxBytesError` 时返回 `413`。

---

### B. 列表分页、时间范围与全表扫描风险

> **正向确认**：
> - `stats.go`、`traffic_dimensions.go`、`forwards_ops.go`、`probes.go` 均已校验 `from <= to` 与最大时间跨度（`maxDailySpanSec` / `maxHourlySpanSec` / `maxTDQuerySpanSec` / 31 天），`group_by`/`granularity`/`range` 均为白名单校验。
> - `store.ListAuditLogs`（200）、`ListEvents`（200）、`ListAlertDeliveries`（200）、`ListErrorLogs`（200）、`ListIPBlocks`（200）、`ListForwardConnLogs`（500）均在 store 层兜底截断 `limit`。

#### [P1-1] `access_stats`、`user_access` 与 `user_access_export` 缺少 `from <= to` 与最大时间跨度限制
- **文件:行号**：`internal/master/server/access_stats.go:89-104`；`internal/master/server/user_access.go:92-105`；`internal/master/server/user_access_export.go:37-46`
- **触发方式**：调用 `GET /api/access/stats?from=0&to=9999999999` 或 `GET /api/users/{id}/access/export?from=0&to=9999999999`（或 `from > to`）。
- **后果**：主控未拦截超长跨度，直接向全部在线节点扇出 RPC，要求每个 Agent 扫描本地全部保留天数的 JSONL 访问日志并聚合回传；在日志保留 90 天 + 多节点场景下会显著拉高节点磁盘 I/O、CPU 与主控内存。
- **严重度**：**P1**
- **修法**：在 `handleAccessStats` 与 `parseUserAccessParams` 中统一校验 `from <= to`（当 `to > 0`），并强制最大时间跨度（如 `maxAccessQuerySpanSec = 90 * 86400`，对齐访问日志最大保留 90 天；未传 `from` 时默认最近 7 天或 30 天）。

#### [P2-1] `config_history` 传入 `limit > 200` 时 `has_more` 恒为 `false`
- **文件:行号**：`internal/master/server/config_history.go:173-189, 212-216`；`internal/master/store/config_history.go:386-393`
- **触发方式**：调用 `GET /api/config-history?limit=500`。
- **后果**：Handler 将 `filter.Limit = 501` 传给 store，store 静默截断为 `201` 条返回；随后 Handler 判断 `if len(rows) > limit`（`201 > 500` 为 `false`），导致即使后面还有数千条历史记录，接口仍返回 `"has_more": false` 截断分页。同时 `config_history.go:190-205` 未校验 `from <= to`。
- **严重度**：**P2**
- **修法**：在 `parseCursorPagination`（或 `handleListConfigHistory`）中将 `limit` 上限显式夹紧到 `200`（与 store 对齐），并校验 `from > 0 && to > 0 && from > to` 返回 `400`。

#### [P2-2] 深 `OFFSET` 分页与前导通配符 `LIKE '%...%'` 触发 SQLite 全表扫描
- **文件:行号**：`internal/master/server/plans_user.go:457-461`（`ListEvents`）；`internal/master/server/alerts.go:198-205`（`ListAlertDeliveries`）；`internal/master/server/system_logs.go:94-99, 111-119`（`ListErrorLogs`）；`internal/master/server/traffic_dimensions.go:221-231`（`QueryUserIPDaily`）；`internal/master/server/ip_blocks.go:112-125`（`page` 无上限）
- **触发方式**：传入极大 `offset=1000000` / `page=50000`，或对 `error_logs`/`ip_blocks`/`traffic_ip_daily` 传 `q`/`ip` 模糊搜索。
- **后果**：`OFFSET` 在 SQLite 中必须顺序扫描并丢弃前面全部行；`LIKE '%kw%'` 无法命中 B-Tree 索引导致全表扫描，在数十万行事件/日志表上会长时间占用 SQLite 连接池（共 4 条连接）。
- **严重度**：**P2**
- **修法**：对 `offset` 增加合理上限（如 `offset <= 50000` 或 `page <= 500`，超出返回 `400` 引导缩小筛选条件或使用游标分页）；对关键字 `q` 限制最大长度（如 128 字节）。

---

### C. 导出 / 诊断包 / 日志下载与 SSE / WebSocket 边界

#### [P1-2] `GET /api/system/diagnostics.zip` 全量内存缓冲 + 无并发限制 + 双 STW
- **文件:行号**：`internal/master/server/diagnostics.go:44-120`
- **触发方式**：同时发起 3–5 个 `GET /api/system/diagnostics.zip` 请求。
- **后果**：每个请求独立执行 `runtime.ReadMemStats`（STW）、`watchdog.CaptureAllStacks`（STW）、读取最多 5000 行主控日志，并将最高 20 MiB 的 ZIP 完整缓存在 `var buf bytes.Buffer` 中后再写出。在 256 MiB / 512 MiB 小内存 VPS 上并发触发极易导致内存瞬间飙升 80–120 MiB 触发 OOM Kill。
- **严重度**：**P1**
- **修法**：① 增加并发信号量（如 `diagSem` 容量 `1` 或 `2`，超限时立即返回 `429 Too Many Requests` / `503`）；② 直接用 `zip.NewWriter(w)` 流式输出（或写临时文件后 `io.Copy` 并在 `defer` 删除），消除 20 MiB 堆缓冲峰值。

#### [P1-3] SSE 日志流无连接数上限且无单次写超时（慢客户端永久占协程）
- **文件:行号**：`internal/master/server/logs.go:68-124`；`internal/master/hub/logs.go:51-104`；`internal/master/server/server.go:416-421`
- **触发方式**：反复打开多个日志标签页，或通过半开/慢速 TCP 连接订阅 `GET /api/nodes/{id}/logs` 且停止读取响应。
- **后果**：
  1. `LogBroker.SubscribeEvents` 无单节点/全局最大订阅数限制，可无限累积订阅通道与 goroutine；
  2. `http.Server.WriteTimeout` 为 `0`（为长连接保留），且 `handleNodeLogsSSE` 每次 `fmt.Fprintf`/`Flush` 前未调用 `http.NewResponseController(w).SetWriteDeadline(...)`，慢客户端会永久阻塞 SSE 写协程，导致 `defer unsub()` 长期不执行、Agent 持续推送日志不停止。
- **严重度**：**P1**
- **修法**：① 在 `LogBroker` 中增加每节点（如 16）与全局（如 64）最大订阅数限制，超出返回 `429`；② 在 `handleNodeLogsSSE` 每次写出前设置 `rc.SetWriteDeadline(time.Now().Add(15 * time.Second))`，写超时即断开并触发 `unsub()`。

#### [P2-3] 日志下载与访问记录 CSV 导出无并发限制
- **文件:行号**：`internal/master/server/system_logs.go:355-416`（`GET /api/system/logs?download=1`）；`internal/master/server/user_access_export.go:19-94`（`GET /api/users/{id}/access/export`）
- **触发方式**：并发发起多个日志下载或用户访问记录 CSV 导出请求。
- **后果**：`handleGetMasterLogs` 每次下载读取最多 `masterLogReadMaxBytes` 到内存并切分 5000 行；`handleUserAccessExportCSV` 每次向全部在线节点扇出查询并在内存中聚合最多 `maxAccessQueryLimit` 条后再写 CSV。并发请求会叠加内存与节点 RPC 负载。
- **严重度**：**P2**
- **修法**：为导出/下载类接口增加共享并发信号量（如最多 2–3 并发，超限返回 `429`）。

#### [P3-2] 备份文件下载无并发限流与写超时保护
- **文件:行号**：`internal/master/server/backup.go:126-154`
- **触发方式**：慢速客户端同时发起多个 `GET /api/backups/{name}/download`（单文件可达数百 MiB）。
- **后果**：虽然已通过 `io.Copy(w, f)` 流式输出（内存友好），但因 `WriteTimeout=0` 且无并发下载上限，慢速连接会长时间占用文件描述符与带宽。
- **严重度**：**P3**
- **修法**：增加下载并发上限（如 2），并用带单次写超时的 wrapper 包装 `w`。

---

### D. 数值参数溢出 / 负数 / 超大值

#### [P1-4] 套餐额度、追加流量与节点流量额度/校准值缺少上限，可致 `int64` 溢出
- **文件:行号**：
  - `internal/master/server/plans_user.go:294-305`（`handleAddUserPlanTraffic`：`req.Bytes` 仅校验 `<= 0`，无上限）
  - `internal/master/server/plans.go:42-44`（`validatePlanFields`：`quotaBytes` 仅校验 `< 0`，无上限）
  - `internal/master/server/node_quota.go:44-65`（`QuotaBytes` 仅校验 `< 0`；`QuotaCalibBytes` 既无下限也无上限）
- **触发方式**：调用 `POST /api/user-plans/{id}/add-traffic` 传入 `{"bytes": 9223372036854775807}`（`MaxInt64`），或在创建套餐/更新节点额度时传入接近 `MaxInt64` 的 `quota_bytes` / `quota_calib_bytes`。
- **后果**：后续计算 `quota_bytes + extra_bytes` 或 `used + calib_bytes` 发生 `int64` 有符号溢出变成负数，导致套餐被误判为不限量或立即超额停用，节点额度计算失真（对比 `users_batch.go` 已对 `add_traffic` 做了 1 PiB 上限校验）。
- **严重度**：**P1**
- **修法**：统一常量 `maxTrafficBytes = 1 << 50`（1 PiB，或 100 PiB 远小于 `MaxInt64/2`），在 `plans.go`、`plans_user.go`、`node_quota.go` 校验 `quota_bytes`、`bytes`、`quota_calib_bytes`（`[-maxTrafficBytes, maxTrafficBytes]`），并在累加 `extra_bytes` 前做溢出检查。

#### [P3-3] 套餐单次/连续续期缺少绝对到期年份上限
- **文件:行号**：`internal/master/server/plans_user.go:255-260`
- **触发方式**：多次调用 `POST /api/user-plans/{id}/renew` 传入 `{"days": 36500}`。
- **后果**：多次叠加后 `expires_at` 可能超过公元 9999 年，导致部分客户端订阅或前端日期格式化异常。
- **严重度**：**P3**
- **修法**：在 `RenewUserPlan` 中将结果 `expires_at` 夹紧在合理上限（如不超过 `now + 100年` 或 2200-01-01）。

---

### E. 后台任务重复触发的幂等与并发保护

> **正向确认**：
> - **批量用户操作**（`users_batch.go`）：具备单飞行互斥（`409 batch_busy`）+ `request_id` 幂等结果缓存（10 分钟 / 1000 条）+ 500 人上限 + 2 分钟执行超时。
> - **本地备份/恢复**（`backup.go`）：`CreateManual` 与 `Restore` 共享互斥锁，并发触发返回 `409 backup_busy`。
> - **节点探测**（`probes.go`）：并发触发返回 `429 probe_in_progress`。

#### [P2-4] Agent 发布检查（`releasesync`）并发触发阻塞排队而非快速失败，且无冷却时间
- **文件:行号**：`internal/master/server/upgrades.go:187-215`；`internal/master/releasesync/sync.go:190-192`
- **触发方式**：连点「检查 Agent 更新」或并发调用 `POST /api/agent-releases/check`。
- **后果**：`CheckNow` 使用阻塞式 `s.mu.Lock()`（且 HTTP 层无冷却限制，对比 `updatecheck.CheckNow` 有 30s 冷却返回 `429`）；并发请求会排队逐个重复请求 GitHub API 与下载校验，占用 HTTP 协程并易触发 GitHub 匿名速率限制（60 次/小时）。
- **严重度**：**P2**
- **修法**：改为 `s.mu.TryLock()`，已被占用时返回 `ErrBusy`（HTTP `409` / `429`），并增加 30s 手动检查冷却窗口。

#### [P2-5] GeoData 更新、IPGeo 更新与远程备份上传缺少非阻塞并发互斥（409）
- **文件:行号**：`internal/master/server/routing_geodata.go:154-168`（`POST /api/geodata/update`，且未设请求超时）；`internal/master/server/ipgeo.go:71-86`（`POST /api/ipgeo/update`）；`internal/master/server/backup_remote.go:244-273`（`POST /api/backups/remote/upload`）
- **触发方式**：短时间内重复点击更新 GeoData / 更新 IP 归属地库 / 上传本地备份到远程存储。
- **后果**：并发触发多个外部大文件下载（geosite/geoip/mmdb）或数百 MiB 远程上传，浪费带宽与临时磁盘空间，且 `handleUpdateGeoData` 直接使用无超时的 `r.Context()`。
- **严重度**：**P2**
- **修法**：为三者分别增加 `TryLock` / `atomic.Bool` 非阻塞互斥，进行中返回 `409 Conflict`；为 `handleUpdateGeoData` 补充 `context.WithTimeout(r.Context(), 5*time.Minute)`。

---

## 三、优先修复建议

1. **优先修（P1，防小内存 VPS OOM / 慢连接 / 溢出）**：
   - `diagnostics.go`：并发限流（1–2）+ 流式写 ZIP（去掉 20 MiB `bytes.Buffer`）。
   - `logs.go` + `hub/logs.go`：SSE 订阅数上限（每节点 16 / 全局 64）+ 每次写出前 `SetWriteDeadline(15s)`。
   - `access_stats.go` + `user_access.go`：补 `from <= to` 与最大 90 天跨度限制。
   - `plans.go` + `plans_user.go` + `node_quota.go`：统一流量字节上限（1 PiB）防 `int64` 溢出。
2. **次优先修（P2）**：
   - `config_history.go`：`limit` 上限与 store 对齐（200），修复 `has_more` 误判。
   - `releasesync` / `routing_geodata` / `ipgeo` / `backup_remote`：`TryLock` 返回 `409` + 冷却/超时。
   - `offset` / `page` 上限与导出/日志下载并发信号量。
