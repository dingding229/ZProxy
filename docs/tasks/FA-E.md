# FA-E：v1.0.0 发布前最终审核（全局日志与可诊断性）

- **基线提交**：`int19` (`2b52c14`)
- **审核范围**：`cmd/`、`internal/logx/`、`internal/watchdog/`、`internal/master/**`（含 `errlog/`、`server/`、`hub/`、`backup/`、`alerts/`、`certs/`、`plans/`、`store/`、`auth/`、`routing/`、`releasesync/`、`updatecheck/`、`subscription/`、`ipgeo/`、`iplist/` 等）、`internal/agent/**`、`internal/core/**`
- **审核性质**：只读审计，不修改代码、不提交 git
- **结论概览**：共核实 **27 项**问题，其中 **高危 2 项**、**中危 15 项**、**低危 10 项**。核心日志脱敏主链路（`logx` 零分配快路径、问题库聚合、Agent 诊断只读脱敏）整体扎实，但仍存在热路径日志刷屏与 CPU 浪费、局部脱敏绕过（`Basic Auth` / 多 Cookie / `admin_path` / 外部 HTTP 错误直出）、若干吞错与诊断上下文缺失，以及维护模式/SSE 日志流的可观测性缺口。

---

## 一、高危问题（2 项）

### FA-E-01 [高] Xray 日志桥接热路径无条件格式化与正则脱敏，且 Warn/Error 无速率限制
- **位置**：`internal/core/xray/log.go:35-50`
- **触发条件**：任意 Xray 入站（VLESS/VMess/Trojan/REALITY）正常运行时产生 `Debug`/`Info` 级日志，或遭遇端口扫描、非法 TLS/REALITY 握手、畸形包、拨号失败风暴产生 `Warning`/`Error` 级日志。
- **后果**：
  1. 第 40 行在检查 `m.Severity` 之前就无条件执行 `sanitizeLogText(m.String())`（包含字符串格式化、正则 `uuidPattern.ReplaceAllString`、`strings.ToLower`），导致本应丢弃的 `Severity_Debug` 以及默认关闭的 `Severity_Info` 在热路径持续消耗 CPU 与堆分配。
  2. 第 42-45 行将所有 Xray `Warning`/`Error` 无节流直接转发至 `l.Warn`/`l.Error`，攻击或扫描时可迅速刷爆节点磁盘日志，并触发 `logreport.Collector` 持锁执行脱敏/归一化/SHA256，打满 200 条上报缓冲导致真实故障告警被丢弃。
- **建议修法**：先根据 `m.Severity` 映射 `slog.Level`（`Debug` 直接返回）并调用 `l.Enabled(context.Background(), level)`，确认启用后再执行 `m.String()` 与脱敏；对 Xray 的 `Warn`/`Error` 增加按指纹或时间窗口的限流/聚合（或将常见客户端断连/扫描类网络错误降级为 `Debug`）。

### FA-E-02 [高] 路由热路径连接/会话超限与缺失出站无节流 `Warn` 刷屏
- **位置**：`internal/core/router/tcp.go:74-75, 136-139`；`internal/core/router/udp.go:78-79, 212`
- **触发条件**：全局或单用户 TCP 连接数 / UDP 会话数触达上限（DDoS 或客户端死循环重连），或分流规则引用了不存在/启动失败的出站。
- **后果**：每条被拒绝的 TCP 连接或 UDP 会话都会直接输出一条 `Warn` 日志（对比上方 `tcp.go:71`、`udp.go:75` 的单用户单入站限流已是 `Debug`），高并发下既刷爆本地日志磁盘，又触发 Agent `logreport.Collector` 高频加锁和问题库洪泛。
- **建议修法**：对超限拒绝与缺失出站 `Warn` 增加按 `(reason/outbound)` 的速率限制（如每 10s 汇总输出 1 次并附带被抑制计数），或将逐连接拒绝降级为 `Debug`。

---

## 二、中危问题（15 项）

### FA-E-03 [中] `logx.RedactString` 对 HTTP `Basic` 认证与多段 `Cookie` 脱敏不完整
- **位置**：`internal/logx/redact.go:48, 51, 215-238`
- **触发条件**：日志或错误文本中出现 `Authorization: Basic <base64>` 或包含多个键值对的 `Cookie: lang=zh; zproxy_session=<secret>`。
- **后果**：
  1. `reKVSensitive`（第 51 行）在空白符处截断，`Authorization: Basic dXNlcjpwYXNz` 会被替换为 `Authorization:*** dXNlcjpwYXNz`，明文 base64 凭据完整泄漏。
  2. `Cookie: lang=zh; zproxy_session=<secret>` 在 `;` 处截断，仅脱敏第一项 `lang=zh`，后续 `zproxy_session` 因键名不含 `token`/`secret`/`cookie`/`key`/`sig` 而原样泄漏。
- **建议修法**：新增 `reBasicAuth`（`(?i)\bBasic\s+[A-Za-z0-9+/=]{6,}`）替换为 `Basic ***`；在 `sensitiveKeySubstrings` / `reKVSensitive` 中对 `cookie`/`set-cookie` 头整值截断至行尾（或补充 `session` 匹配，同时排除无害的 `session_id` 数字计数类字段）。

### FA-E-04 [中] 敏感路径 `admin_path` / `portal_path` 明文写入主控日志并随日志泄露进诊断包
- **位置**：`internal/master/server/server.go:732`；`internal/master/server/settings.go:635`；`internal/master/server/config_history_handlers_system.go:391`；`internal/master/server/reqlog.go:185`；`internal/master/server/reqid.go:103, 130, 161`
- **触发条件**：管理员配置了非根 `admin_path` 或 `portal_path` 后，主控启动、修改/回滚 `admin_path`，或任意请求访问 `<admin_path>/api/...`、`<portal_path>/api/portal/...`（`withRequestLog`/`withRecover` 位于剥离前缀的 `withAdminPath` 外层，`r.URL.RequestURI()` 保留了原始前缀）。
- **后果**：`logx.IsSensitiveKey("admin_path")` 返回 `false` 且 `RedactString` 不处理自定义路径前缀，`master.log` 与 `error_logs` 会明文记录隐藏后台/门户路径；随后 `diagnostics.go:270-274` 将 `master.log` 打包进 `diagnostics.zip`，绕过了 `diagnostics.go:66` 对 `admin_path`/`portal_path` 的脱敏保护。
- **建议修法**：启动/修改/回滚日志不再输出明文路径（改为 `"custom", ap != "/"` 或 `"***"`）；在 `Server` 上提供 `redactRequestPath(raw string) string`，在 `redactPath` 基础上将当前非根 `s.AdminPath()`/`s.PortalPath()` 前缀替换为 `/<admin_path>`/`/<portal_path>`，供 `reqlog.go` 与 `reqid.go` 统一调用。

### FA-E-05 [中] 外部 HTTP/S3/WebDAV/代理错误未脱敏即透传给 HTTP 响应、事件表或告警
- **位置**：
  - `internal/master/server/backup_remote.go:229, 254, 297`、`dns_credentials.go:204`、`routing_geodata.go:180`、`routing_warp.go:180`、`ipgeo.go:87`、`upgrades.go:205`（及 `reqid.go:138`）
  - `internal/master/releasesync/sync.go:196, 263, 286, 290, 499, 518, 545, 552`、`internal/master/updatecheck/updatecheck.go:301-317`
  - `internal/master/routing/geodata.go:141, 167, 171`
  - `internal/master/backup/remote_s3.go:152, 207, 285, 310`、`remote_webdav.go:109, 140, 188, 263, 285, 314`、`remote_ops.go:270, 280, 284`
- **触发条件**：`agent_release_proxy`、自定义发布源、GeoData 自定义源或 S3/WebDAV Endpoint 包含内嵌凭据或敏感查询串（`RemoteSettings.Validate` 未禁止 `RawQuery`），且解析或 HTTP 请求失败。
- **后果**：`httpCli.Do` 返回的 `*url.Error` 或原始 `srcURL` 绕过 `logx` 脱敏，直接进入 HTTP JSON 响应体（`serverErrorWithCode` 的 `msg` 参数未调用 `RedactString`）、`events` 表、`CheckResult.Rejected[].Reason`、`backup.remote.last_upload` 以及外发的 Telegram/Webhook 告警中。
- **建议修法**：在 `serverErrorWithCode`（`reqid.go:138`）对对外 `msg` 统一做 `logx.RedactString(msg)` 兜底；在 `releasesync`、`updatecheck`、`routing/geodata`、`backup/remote_*` 与 `dns_credentials` 返回/落库/发告警前统一使用 `safehttp.RedactURL` / `logx.RedactString` 清洗错误文本（并在远程备份 `Validate` 中禁止 `RawQuery`）。

### FA-E-06 [中] Agent 维护模式下缺少 `WithLogPathResolver` 与 `CapDiag`，故障时面板无法拉取节点日志与诊断
- **位置**：`cmd/agent/main.go:543-566`
- **触发条件**：Agent 在升级/回滚异常进入 `runMaintenanceMode`（注释明确要求“仅保留日志与只读诊断连接供管理员排障”）。
- **后果**：`runMaintenanceMode` 构造 `client.New` 时未传入 `client.WithLogPathResolver`（对比正常模式第 493-502 行），且能力列表缺少 `wire.CapDiag`。管理员在节点最需要排障的维护模式下，无法在面板查看 `agent.log` 实时日志，也无法触发节点诊断。
- **建议修法**：在 `runMaintenanceMode` 中补充 `client.WithLogPathResolver`（至少映射 `"agent" -> cfg.Log.File`），并按只读诊断能力需求补充 `wire.CapDiag`。

### FA-E-07 [中] 节点实时日志 SSE 与 Agent IP 名单下载未纳入 `isStreamingOrDownloadPath`，持续产生慢请求误报
- **位置**：`internal/master/server/reqlog.go:143-154`；`internal/master/server/logs.go:18`；`internal/master/server/ip_lists.go:26`
- **触发条件**：管理员打开节点实时日志（`GET /api/nodes/{id}/logs`）超过 3 秒后关闭，或 Agent 下载大型 IP 名单（`GET /api/agent/ip-lists/{sha256}`）超过 3 秒。
- **后果**：`isStreamingOrDownloadPath` 仅匹配 `/logs/stream` 而非实际路由 `/api/nodes/{id}/logs`，也未包含 `/api/agent/ip-lists/`，导致每次正常查看节点实时日志都会在关闭连接时写入 `WARN "http slow request"` 并进入 `error_logs` 问题库形成噪音。
- **建议修法**：在 `isStreamingOrDownloadPath` 中补充匹配 `/api/nodes/<id>/logs`（如 `strings.HasPrefix(path, "/api/nodes/") && strings.HasSuffix(path, "/logs")`）以及 `strings.HasPrefix(path, AgentIPListPathPrefix)`。

### FA-E-08 [中] Agent 入站启动/热更新/离线恢复失败未写入本地日志明细
- **位置**：`internal/agent/manager/manager.go:347-348, 493-496, 597-654`
- **触发条件**：`Apply` 或启动阶段 `LoadApplied` 恢复 `applied.json` 时发生入站启动失败、用户热更新失败、Hysteria2 证书热替换失败或 SOCKS5 UDP 端口冲突。
- **后果**：`reconcileInboundsLocked` 仅将错误追加到返回的 `errs` 切片，而 `Apply`（第 494 行）与 `LoadApplied`（第 348 行）仅打印 `"errors", len(errs)` 计数，不输出具体哪个入站、端口、协议或错误原因。离线重启或仅排查 `agent.log` / `logtail` 时无法定位故障入站。
- **建议修法**：在 `reconcileInboundsLocked` 各失败分支及 `LoadApplied` 失败时，逐条记录带 `inbound`、`protocol`、`port`、`err` 的结构化 `Warn`/`Error` 日志。

### FA-E-09 [中] 主控收到 Agent `config.result` 失败仅记录错误数量，未写入错误详情
- **位置**：`internal/master/hub/session_dispatch.go:255`
- **触发条件**：Agent 上报 `config.result` 且 `cr.OK == false`。
- **后果**：`s.hub.log.Warn("agent config apply reported errors", "node_id", s.nodeID, "revision", cr.Revision, "errors", len(cr.Errors))` 未包含紧随其后拼接好的 `summary`（入站 tag + 错误信息）。未配置外部告警渠道时，仅查 `master.log` 与 `error_logs` 无法看到具体失败的入站和原因。
- **建议修法**：先构造 `summary`，在 `Warn` 日志中增加 `"detail", summary` 字段。

### FA-E-10 [中] 节点 WebSocket 异常断开原因仅记录 `Debug`，默认 `Info` 下无法定位掉线原因
- **位置**：`internal/master/hub/session.go:199, 217, 231`（对照 `internal/master/hub/hub.go:618`）
- **触发条件**：节点 WebSocket 因写超时、Ping 心跳超时或对端异常断开而关闭（`s.ctx.Err() == nil`）。
- **后果**：断开原因只在 `Debug` 级别输出，而 `Info` 级的 `agent disconnected` 不携带原因。生产默认 `Info` 级别下只能看到节点掉线，无法区分是网络抖动、Ping 超时还是发送阻塞。
- **建议修法**：在 `session` 中记录首个非主动关闭的 `closeReason` 并在 `agent disconnected` 日志中输出，或将异常断开原因提升为 `Warn`。

### FA-E-11 [中] 节点 SSE 日志流并发首次订阅时 `sendTail` 失败会导致后续订阅者永久挂起
- **位置**：`internal/master/hub/logs.go:104-122`
- **触发条件**：两个 SSE 客户端同时订阅同一 `(nodeID, source)`；订阅者 1 释放 `b.mu` 调用 `b.sendTail(Follow: true)` 期间，订阅者 2 进入 `SubscribeEvents` 看到 `exists == true`（`isFirst == false`）而跳过 `sendTail`，随后订阅者 1 的 `sendTail` 失败。
- **后果**：订阅者 1 清理自身后，因 `len(cur.subs) == 1` 保留了 `b.streams[key]`，但 Agent 从未收到 `Follow: true`，导致订阅者 2 永久卡在空等待中收不到任何日志。
- **建议修法**：`sendTail` 失败时若流尚未启动成功，关闭并清理同 `key` 下所有等待订阅者（或用状态位+条件变量/单飞控制首次 `sendTail`）。

### FA-E-12 [中] Agent `flushLogs` 忽略 `DrainBatch` 的 `hasMore`，积压日志排空慢且易丢新告警
- **位置**：`internal/agent/client/logreport_worker.go:76-90`
- **触发条件**：断线期间 `logreport.Collector` 缓冲接近 200 条且单条 detail 较大（总编码 >128KB），或短时突发多类不同指纹的 Warn/Error。
- **后果**：第 80 行忽略了 `DrainBatch` 返回的 `hasMore`，每个 10 秒周期只发送 1 批；未排空的条目继续占用 200 条上限，重连后 20-40 秒内新产生的不同错误会被 `Collector.Record` 静默丢弃。
- **建议修法**：在 `flushLogs` 中当 `hasMore == true` 时循环发送（设单周期上限如 4 批），任一批 `sendOrReconnect` 返回 `false` 时立即中止。

### FA-E-13 [中] Snell 子进程崩溃缺少退出码与 stderr 摘要，且审计 `chown`/`MkdirAll` 错误被静默吞掉
- **位置**：`internal/agent/snell/supervise.go:194-201, 220-222, 391-393, 426-428`；`internal/agent/snell/shadowtls.go:108-115`
- **触发条件**：`snell-server` 启动/运行异常退出；审计模式下 `chownAuditPath`/`chownAuditFile` 或日志目录 `MkdirAll` 失败；Snell ShadowTLS 热更新用户凭据 `UpdateUsers` 失败。
- **后果**：
  1. 子进程退出日志仅有 `err`（通常仅 `exit status 1`），缺少 `exit_code`、`log_path` 及 `user-<uid>.log` 尾部 stderr 摘要，无法从日志判断是端口占用、配置错误还是权限问题。
  2. `chown` 失败被静默忽略，审计 UID 进程因无法读取 `0640` 配置文件而反复崩溃，根因完全不可见。
  3. `shadowtls.go:108-115` 吞掉 `UpdateUsers` 错误并直接覆写本地缓存 `cur.pass`/`cur.userName`，后续 `Apply` 误判已同步而永不重试。
- **建议修法**：提取 `*exec.ExitError` 的 `ExitCode()` 并读取子进程日志末尾 ≤512B（经 `logx.RedactString`）随 `Warn` 输出；检查并上报/记录 `chown`、`MkdirAll` 与 `UpdateUsers` 错误，仅在成功后更新本地缓存。

### FA-E-14 [中] Agent 访问日志打开/轮转/写入错误全部静默吞掉
- **位置**：`internal/agent/accesslog/accesslog.go:147-151, 206-243`
- **触发条件**：节点磁盘满（`ENOSPC`）、文件系统只读（`EROFS`）或目录权限异常（`EACCES`）。
- **后果**：`accesslog.Logger` 无 `*slog.Logger` 注入，`rotateLocked`、`os.MkdirAll`、`os.OpenFile`、`file.Write` 失败均直接返回或丢弃错误，访问日志静默丢失且 `agent.log`/`log.report` 零告警。
- **建议修法**：为 `accesslog.Logger` 注入可选 `*slog.Logger`，对打开/轮转/写入失败按时间窗口（如每 60s）限流输出 `Warn`（含 `path`、`err` 与期间丢弃条数）。

### FA-E-15 [中] 批量节点升级与核心后台服务多处吞错及缺少 `safego.Recover`
- **位置**：
  - 批量升级吞错：`internal/master/server/upgrades.go:586-612`（`runBatchUpgradeForInstance` 派发失败、90s 超时写库、轮询 DB 失败均无日志）
  - 节点月额度中转联动吞错：`internal/master/hub/session_dispatch.go:226-231`（`ListRangeRelayNodeIDsForLandingNodes` 与 `BumpNodeRevision` 错误被静默忽略）
  - ACME / WARP 吞错：`internal/master/certs/acme_tasks.go:135-139, 157-161, 260`、`acme.go:177`；`internal/master/routing/warp_manager.go:84, 144-169, 186`
  - 缺少 `safego.Recover` 的后台协程：`certs/acme_tasks.go:114, 195`、`backup/remote_ops.go:102`、`routing/warp_manager.go:91, 280`、`routing/geodata.go:277`、`auth/auth.go:724`
- **触发条件**：批量升级失败/超时、中转节点 revision 递增失败、ACME 签发后落库/TXT 清理失败、WARP 自动注册失败，或上述后台协程触发 panic。
- **后果**：故障在主控日志中完全静默，运维无法定位中断节点或残留 DNS 记录；后台协程未捕获 panic 将直接导致 Master 进程崩溃且无结构化堆栈日志。
- **建议修法**：为各失败分支补充带 `node_id`/`cert_id`/`outbound_id`/`err` 的 `Warn`/`Error` 日志；在各后台 goroutine 入口统一添加 `defer safego.Recover(s.log, "<component>")`。

### FA-E-16 [中] Portal 概览接口未区分客户端断连，直接记 `Error` 污染问题库
- **位置**：`internal/master/server/portal_overview.go:73-87`
- **触发条件**：用户门户请求 `/api/portal/overview` 期间客户端关闭页面或取消连接，导致 `GetUserTotalTraffic` 或 `QueryTrafficSeries` 返回 `context.Canceled` / SQLite interrupt。
- **后果**：第 75、85 行直接调用 `s.log.Error`（未检查 `isClientDisconnect(r, err)`），将正常客户端断连写入 `error_logs` 问题库并可能触发系统错误告警。
- **建议修法**：记录前判断 `if isClientDisconnect(r, err)`（降级为 `Debug` 或直接返回），并补充 `"request_id", RequestID(r)`。

### FA-E-17 [中] 每日清理任务（`runDailyCleanup`）永远向看门狗报告成功
- **位置**：`cmd/master/main.go:643-792`（特别是第 644-645 行 `done := watchdog.Begin("daily_cleanup"); defer done(nil)`）
- **触发条件**：每日清理的 20 项表清理中任意一项或多项 SQLite 执行失败。
- **后果**：所有失败仅打印 `log.Warn`，而 `defer done(nil)` 始终向看门狗上报 `err == nil`，导致「后台任务」面板（`/api/system/tasks`）中 `daily_cleanup` 永远显示 `error_count: 0`、`last_error: ""`，掩盖清理持续失败导致的数据库膨胀问题。
- **建议修法**：记录首个/汇总清理错误 `firstErr` 并在 `defer func() { done(firstErr) }()` 中上报给看门狗。

---

## 三、低危问题（10 项）

### FA-E-18 [低] Webhook 路径型密钥（Discord/Slack/Bark/飞书）在推送失败错误中未脱敏
- **位置**：`internal/master/alerts/sender.go:98-118, 196`
- **触发条件**：告警渠道使用将密钥放在 URL Path 中的 Webhook（如 `/api/webhooks/{id}/{token}`、`/services/.../{secret}`）且 HTTP 推送失败。
- **后果**：`redactURLsInText` 仅剥离 `u.User` 与 `u.RawQuery`，不处理路径，导致 `*url.Error` 中的完整 Webhook 路径写入 `alert_deliveries.error`、`TestResult.Error` 与 `s.log.Warn`。
- **建议修法**：在 `sendWebhook` 脱敏错误时仅保留 `scheme://host`（省略 path）或将完整 `cfg.URL` 加入敏感替换列表。

### FA-E-19 [低] Agent 升级错误中的 `rawURL` 未脱敏即回传主控
- **位置**：`internal/agent/upgrade/upgrader.go:545`；`internal/agent/client/handlers.go:535`
- **触发条件**：`master_url` 含内嵌凭据或敏感查询参数，且升级拉取返回非 200 状态码。
- **后果**：`fetchBytes` 直接拼接未脱敏 `rawURL`，`handlers.go:535` 将 `err.Error()` 原样填入 `UpgradeResult.Error` 回传主控并落库。
- **建议修法**：在 `fetchBytes` 中对 URL 做 `RedactString` / `parsed.Redacted()`，并在 `handlers.go:535` 对 `res.Error` 调用 `logx.RedactString`。

### FA-E-20 [低] 诊断包导出静默忽略 `master.log` 读取失败与 `errCollector.FlushNow` 失败
- **位置**：`internal/master/server/diagnostics.go:95, 270-275`
- **触发条件**：导出 `diagnostics.zip` 时问题库刷盘失败，或读取 `master.log` 因权限/IO 失败。
- **后果**：`master.log` 无声缺失于诊断包（其余 4/5/6/7 节均会将错误写入对应文件），且主控日志无任何提示。
- **建议修法**：`readTailLines` 失败时记录 `s.log.Warn` 并在 zip 内写入错误说明；`FlushNow` 非取消错误时记录 `Warn`。

### FA-E-21 [低] `handleSetLogLevel` 调试定时器未在退出时停止，且未保留配置的基准日志级别
- **位置**：`internal/master/server/system_logs.go:592-596, 644-663`；`internal/master/server/server.go:748-765`
- **触发条件**：管理员在 `master.yaml` 配置 `log.level: warn`（或 `error`），或开启临时 Debug 后主控在到期前关闭。
- **后果**：`handleGetLogLevel` 将非 Debug 一律报告为 `"info"`，Debug 到期后回退为 `slog.LevelInfo` 而非配置的基准级别；`Server.Run` 退出时未停止 `s.debugResetTimer`。
- **建议修法**：在 `Server` 中保存初始基准级别并在到期/关闭时回退；在 `Server.Run` 退出路径 `defer` 停止 `s.debugResetTimer`。

### FA-E-22 [低] `clientErrorLimiter` 活跃键超 1024 时无硬上限且每次触发全表扫描
- **位置**：`internal/master/server/system_logs.go:245-251`
- **触发条件**：1 分钟内超过 1024 个不同门户用户或会话向 `/api/portal/client-errors` 上报前端错误。
- **后果**：清理仅删除过期键，若均在窗口内则 `l.buckets` 无硬上限，且后续每次 `Allow` 都会在持锁状态下遍历全表。
- **建议修法**：增加硬上限（如 4096）并在清理后仍超限时按拒绝或节流清理策略兜底。

### FA-E-23 [低] 多处 `serverErrorWithCode` 前有冗余 `Warn` 且错误上下文缺失，Portal 500 缺少 `user_id`
- **位置**：`internal/master/server/logs.go:58, 64, 85`（第 64 行 `flusher` 失败时传入的 `err` 为 `nil` 且缺 `node_id`）；`backup_remote.go:253-254`、`routing_warp.go:179-180`、`routing_geodata.go:174, 180`、`ipgeo.go:86-87`、`upgrades.go:204-205`、`probes.go:209-210`、`port_guard.go:247-248`；`internal/master/server/reqid.go:126-128`
- **触发条件**：上述接口返回 500/502 或门户接口 `/api/portal/*` 触发 500。
- **后果**：同一错误同时写 `Warn` 与 `Error` 两条问题库记录，关键字段（`node_id`/`kind`）仅留在 `Warn` 上而 `Error` 缺失；`logs.go:64` 记录空错误；门户 500 日志不提取 Portal 上下文 `user_id`，无法从日志定位受影响用户。
- **建议修法**：删除 `serverErrorWithCode` 前的冗余 `s.log.Warn`，直接将 `node_id`/`kind` 传入 `attrs`；`logs.go:64` 传入明确错误与 `"node_id", id`；`reqid.go:serverErrorWithCode` 补充从 Portal 上下文提取 `user_id`。

### FA-E-24 [低] 若干后台推送、状态落盘与 `nft` 计数读取静默吞错
- **位置**：
  - `internal/master/server/ip_block_manager.go:583`、`v9c_access_rules.go:46, 59`、`nodes.go:403`、`port_guard.go:555`
  - `internal/master/backup/remote_ops.go:96-99`、`alerts/service.go:484-488`、`alerts/monitors.go:295-303`、`hub/hub.go:556`、`hub/session_dispatch.go:635`、`releasesync/sync.go:395`
  - `internal/agent/nft/ipblock.go:248-252, 573-575`
- **触发条件**：节点发送队列满、DB 写失败、解密渠道密钥失败或 `nft -j list set` 执行/解析失败。
- **后果**：推送/落盘/自动上传/命中计数静默失败，排障时日志无痕迹。
- **建议修法**：对上述错误路径补充结构化 `Warn`（非 `hub.ErrNodeOffline`）或限流 `Debug`/`Warn` 日志，携带 `node_id`/`channel_id`/`set` 与 `err`。

### FA-E-25 [低] `ComputeNetCounterDelta` 告警缺 `node_id`，订阅构建异常入站告警缺少去重
- **位置**：`internal/master/store/node_quota.go:236, 240`；`internal/master/subscription/proto_vless.go:40, 83, 260, 268`、`proto_snell.go:33`
- **触发条件**：某节点网卡流量跳变超过单次上限；或存在配置异常入站且大量用户周期拉取订阅。
- **后果**：前者多节点环境下无法从日志识别异常节点；后者每次订阅请求、每个用户都会产生 `Warn` 并进入 `errlog` 聚合表，造成日志噪音。
- **建议修法**：由 `RecordNodeNetCounters` 携带 `node_id` 记录网卡跳变告警；订阅入站跳过日志降级为 `Debug` 或按 `(inbound_id, reason)` 做时间窗口去重。

### FA-E-26 [低] `shadowtls/server.go` 的 `slogAdapter` 未检查 `Enabled` 即执行 `fmt.Sprint`
- **位置**：`internal/agent/shadowtls/server.go:581-605`
- **触发条件**：默认 `info` 级别下 `sing-shadowtls` 逐连接调用 `Debug`/`Info`/`Warn`/`Error`。
- **后果**：日志被丢弃前仍先执行 `fmt.Sprint(args...)`，产生不必要的热路径堆分配。
- **建议修法**：在调用 `fmt.Sprint` 前先检查 `a.log.Enabled(ctx, level)`。

### FA-E-27 [低] 端口转发 `safego.Recover` 传入 `nil` logger 且缺少转发规则上下文
- **位置**：`internal/agent/forward/tcp.go:95`；`internal/agent/forward/udp.go:134`
- **触发条件**：端口转发 TCP 连接或 UDP 异步拨号协程发生 panic。
- **后果**：panic 日志走 `slog.Default()` 而非实例 logger，且缺少 `forward_id`/`tag`/`port`，难以快速定位触发 panic 的转发规则。
- **建议修法**：传入实例 logger 并附带 `"forward_id", r.id, "tag", r.tag, "port", r.port`。

---

## 四、已审且未发现明显问题的重点模块
- **`internal/logx/fanout.go` & `fingerprint.go`**：`DynamicFanout` 与 `dynamicFanoutChild` 快照缓存、`WithAttrs`/`WithGroup` 顺序保留、单 handler 零克隆快路径、UTF-8 安全截断与指纹归一化逻辑正确。
- **`internal/master/errlog/collector.go`**：`Pause`/`Resume`、`flushMu` 串行化、写库失败合并放回缓冲、空闲零唤醒、计数环 `burstRing` 与 `alertMapHardCap` 有界清理均已到位，写库失败限流写 `stderr` 防递归。
- **`internal/watchdog/watchdog.go`**：卡死判定、最多保留 5 份 `0600` 堆栈文件与 `runSeq` 并发保护实现清晰。
- **`internal/agent/diag/*` & `portguard/scan.go`**：只读诊断仅返回证书到期日、截断的 `nft` 错误、sysctl 与进程 `comm`，未泄露 `nft list ruleset`、环境变量、私钥或 `cmdline`。
- **`internal/core/proto/*`、`hysteria2`、`xray/config.go`、`outbound/*`**：错误字符串与日志调用均未插值用户密码、UUID、Snell PSK 或 TLS/REALITY 私钥。
