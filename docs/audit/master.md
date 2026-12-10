# ZProxy Master 代码审查清单（AUDIT1-master）

> 审查范围：`cmd/master/**`、`internal/master/**`（不含 `internal/master/store`）、`internal/wire` 使用方式。  
> 审查时间：2026-12-10（基于主目录当前代码，v0.0.14 已发布）。  
> 汇总：共 **36** 条（**P0 18 条**、**P1 12 条**、**P2 6 条**），严格按严重级别排序。

---

## P0 — 缺陷与安全漏洞（18 条）

### MASTER-01 用户门户 IP 限频完全失效且 TOTP 登录无尝试上限与锁定检查
- 级别：P0 缺陷/安全
- 位置：`internal/master/server/portal.go:34-38, 350-373, 399-455`
- 问题：`handlePortalLogin`（350 行）和 `handlePortalLoginTOTP`（418 行）调用了 `s.portal.limiter.Allow(...)`，但全仓库**从未调用过** `s.portal.limiter.RecordFailure(...)`，导致 IP 限频永远放行。同时 `handlePortalLoginTOTP` 未检查 `s.portal.isLocked(user.Name, now)`，`portalPendingLogin` 无失败次数上限且仅在成功/过期时删除，5 分钟内攻击者可无限制暴力枚举 6 位 TOTP 与恢复码；`handlePortalLogin` 在用户不存在时直接返回（无 dummy bcrypt），存在用户名枚举时间差。
- 建议：
  1. 在 `handlePortalLogin` 凭证错误及 `handlePortalLoginTOTP` 无效 token/验证码路径调用 `s.portal.limiter.RecordFailure(...)`。
  2. 为 `portalPendingLogin` 增加 `attempts` 字段（上限 5 次，复用管理端 `challengeMaxAttempts` 语义），在 `pm.mu` 下原子递增并在超限时删除；在 `handlePortalLoginTOTP` 校验前检查 `s.portal.isLocked`。
  3. 用户不存在或禁用时执行一次预计算的 dummy bcrypt，消除计时侧信道。
- 影响面/风险：仅改 `internal/master/server/portal.go` 及对应单测；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-02 用户门户 2FA 绕过：`/api/portal/totp/setup` 与 `confirm` 可无视已有 TOTP 直接覆盖
- 级别：P0 缺陷/安全
- 位置：`internal/master/server/portal.go:622-702`
- 问题：`handlePortalTOTPSetup`（622-653 行）仅校验密码、`handlePortalTOTPConfirm`（655-702 行）仅校验新生成的 `pending.secret`，两处均未检查 `user.TOTPEnabled`。已开启 2FA 的账号若会话与密码泄露，攻击者虽无法通过 `/api/portal/totp/disable` 关闭 2FA，却可直接调用 `setup` + `confirm` 覆盖原密钥并重置恢复码，彻底接管账号。
- 建议：在 `handlePortalTOTPSetup` 和 `handlePortalTOTPConfirm` 开头均检查 `if user.TOTPEnabled`，返回 `409 Conflict`（`totp_already_enabled`），与管理端 `auth/totp_service.go:546, 581` 保持一致。
- 影响面/风险：仅改 `internal/master/server/portal.go` 及单测；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-03 `LogBroker.Subscribe` 解锁后向通道发送 replay，存在向已关闭通道写入的 panic 风险
- 级别：P0 缺陷/安全
- 位置：`internal/master/hub/logs.go:55-97`
- 问题：`Subscribe` 在 63 行把 `ch` 注册进 `st.subs`，74 行释放 `b.mu`，随后在 92-97 行无锁执行 `ch <- wire.LogsChunk{...}`。若 74 行至 94 行之间发生 `NodeDisconnected(nodeID)`（166 行执行 `close(ch)`），94 行将触发 **send on closed channel panic** 直接导致主控进程崩溃；若期间有 `Publish()` 执行，还会导致实时日志排在 replay 之前乱序到达。另外，首订阅者 `sendTail` 失败时若已有第二订阅者加入，`streams[key]` 不会被删，第二订阅者会挂死在未启动的日志流上。
- 建议：在将 `ch` 放入 `st.subs` **之前**先往新分配的有缓冲 `ch`（容量 64）写入 `replay`；`isFirst` 调用 `sendTail` 失败时关闭并移除该 stream（或为剩余订阅者重试）。
- 影响面/风险：仅改 `internal/master/hub/logs.go` 及单测；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-04 `alerts.deliverWithRetry` 中 `select` 内 `break` 未跳出重试循环，且关闭流程未等待后台任务导致访问已关闭 DB
- 级别：P0 缺陷/安全
- 位置：`internal/master/alerts/service.go:638-649, 743-751`；`cmd/master/main.go:205, 224-249, 300-328, 365-397`
- 问题：
  1. `service.go:745-749` 在 `for attempt` 循环内写了 `select { case <-ctx.Done(): break; ... }`，Go 中 `break` 仅跳出 `select` 而不退出 `for`，上下文取消后仍继续重试全部次数。
  2. `Emit` 异步派发使用 `context.Background()`，且 `cmd/master/main.go` 从未调用 `alertSvc.Wait()`；`main.go` 中多个后台 goroutine（`runDailyCleanup`、`EvaluateAllNodeQuotas`、`ipgeoSvc.Update`）也未在 `defer st.Close()` / `defer ipgeoSvc.Close()` 前等待退出，收到 `SIGTERM` 后会在已关闭的 SQLite / ipgeo 句柄上继续操作。
- 建议：重试循环加标签 `retryLoop:` 并在 `<-ctx.Done()` 时 `break retryLoop`；`alerts.Service` 保存可取消的生命周期 ctx；`cmd/master/main.go` 用 `sync.WaitGroup` 管理后台循环并注册 `defer alertSvc.Wait()`（在 `defer st.Close()` 之后注册以先于关库执行）。
- 影响面/风险：改 `internal/master/alerts/service.go`、`cmd/master/main.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-05 `certs`/`alerts`/`backup` 密钥缓存无法在轮换或恢复后刷新，且 `backup`/`routing` 密钥失配处理不完整
- 级别：P0 缺陷/安全
- 位置：`internal/master/certs/service.go:202-226`；`internal/master/alerts/service.go:191-214`；`internal/master/backup/remote.go:141-153, 228-243`；`internal/master/routing/crypto.go:302-325`
- 问题：
  1. `certs.Service.ReloadKeyCache()` 与 `alerts.Service.ReloadKeyCache()` 仅清空了派生的 `certKey`/`alertKey`，未清空缓存的 `s.masterKey`，下次调用仍用旧 `s.masterKey` 派生出相同的失效子密钥。
  2. `backup.Service` 缓存的 `s.remoteKey` 无 `ReloadKeyCache()`；`LoadRemoteSettings` 解密失败时静默丢弃错误并将密钥置空，若管理员此时保存其他字段（如保留份数）会用空串覆盖原密文。
  3. `routing.CryptoManager.HandleKeyMismatch` 只扫描 `outbounds`，遗漏了使用同一密钥加密的 `warp_accounts`（`SettingsEnc`/`TokenEnc`），导致 `secret.key` 变更后 WARP 账号仍停留在 `ready` 状态且每次配置下发均解密失败。
- 建议：为 `certs`/`alerts` 增加 `masterKeyPinned` 标记，非注入场景在 `ReloadKeyCache()` 中同步清空 `s.masterKey`；为 `backup.Service` 补 `ReloadKeyCache()` 并记录解密失败（保留原密文或标记需重填）；在 `routing.CryptoManager.HandleKeyMismatch` 中同步扫描 `warp_accounts` 并将无法解密者标为 `failed`。
- 影响面/风险：改 `certs/service.go`、`alerts/service.go`、`backup/remote.go`、`routing/crypto.go`（及 `store/routing.go` 增加 `ListAllWarpAccounts`）；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-06 管理员账号锁定过期后，单次错误即永久重新锁定
- 级别：P0 缺陷/安全
- 位置：`internal/master/auth/totp_service.go:218-249`
- 问题：`recordUserLoginFailure` 读取 `st` 后直接 `st.Failures++` 并判断 `st.Failures >= 10`，从未在 `st.LockedUntil` 过期后归零 `st.Failures`。一旦触发过锁定，15 分钟解锁后只要再错 1 次（11 >= 10）就会立即再次锁定 15 分钟，攻击者每 15 分钟发 1 次请求即可对管理员实施永久账号拒绝服务（且不触发 5 次/5 分钟的 IP 限频）。
- 建议：在 `st.Failures++` 之前增加 `if st.LockedUntil > 0 && s.now().Unix() >= st.LockedUntil { st = userLockoutState{} }`。
- 影响面/风险：仅改 `internal/master/auth/totp_service.go` 及单测；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-07 生产环境恢复数据库备份后未重载 `admin_path`、`trusted_proxies` 且未清空 `portalManager` 内存态
- 级别：P0 缺陷/安全
- 位置：`internal/master/server/server.go:190-208`；`cmd/master/main.go:348-351, 399-400`
- 问题：`server.go:190` 仅在 `s.backup == nil` 时注册了调用 `s.initAdminPath` 的 `onRestored` 回调；而生产入口 `cmd/master/main.go:348` 先构造了 `backupSvc` 并通过 `WithBackup` 注入 `Server`，导致 `server.go:190-208` 在生产环境永远不会执行。恢复备份后 `s.adminPath`、`s.auth.cookiePath`、`trusted_proxies` 仍停留于恢复前状态，且 `s.portal` 中残留的 `pendingLogin` 令牌会继续指向恢复后数据库中的其他用户 ID。
- 建议：提供 `Server.OnDatabaseRestored(ctx)`（重载 `admin_path`、`trusted_proxies`、刷新密钥缓存、清空 `s.portal` 内存 map），并在 `backup.Service` 上提供追加回调机制供 `Server.New` 注册。
- 影响面/风险：改 `server/server.go`、`server/portal.go`、`backup/backup.go`、`cmd/master/main.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-08 告警 Webhook / Telegram 发送器存在 SSRF 与 URL 密钥泄露
- 级别：P0 缺陷/安全
- 位置：`internal/master/alerts/sender.go:64-73, 138-158, 173-212`；`internal/master/alerts/service.go:162, 753-762`
- 问题：
  1. `httpClient` 无自定义 `DialContext` 私网/环回/元数据 IP 过滤，且默认跟随最多 10 次 302 重定向，配置恶意 URL 或经重定向可探测 `127.0.0.1`、`169.254.169.254` 等内网服务；Telegram `APIBaseURL` 若发生重定向还可能将 `/bot<token>/sendMessage` 中的 `botToken` 泄露到第三方主机。
  2. `sendWebhook` 返回的 `*url.Error` 包含完整 `cfg.URL`（含 `?access_token=...` 等 query 密钥），`sanitizeError` 仅替换了 HMAC `secret`，导致含令牌的 Webhook URL 在网络报错时明文写入 `slog.Warn` 与 `alert_deliveries.error`。
- 建议：为 `httpClient` 配置校验目标解析 IP（拒绝 loopback/private/link-local，测试或内网场景显式开关）并禁用或二次校验重定向；在 `sanitizeError` 中剥离 URL 的 `User` 与 `RawQuery`。
- 影响面/风险：改 `internal/master/alerts/sender.go`、`service.go` 及单测；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-09 `withAdminPath` 与 `withAPIGuard` 检查未清洗的 `r.URL.Path`，`/api/portal/../nodes` 可穿透中间件
- 级别：P0 缺陷/安全
- 位置：`internal/master/server/admin_path.go:94-132`；`internal/master/server/auth.go:20-24`
- 问题：两处中间件在 `http.ServeMux` 之前直接用 `strings.HasPrefix(r.URL.Path, "/api/portal/")` 等判断豁免路径。请求 `GET /api/portal/../nodes` 或 `GET /sub/../api/nodes` 会命中豁免、绕过 `withAdminPath` 和 `withAPIGuard` 直达 `ServeMux`，返回 `301/307`（带 `Location: /api/nodes`）而非统一的 404，破坏后台路径隐匿与权限边界。
- 建议：在 `withAdminPath` 和 `withAPIGuard` 判断豁免前检查 `path.Clean(p)`，对含 `..` 段的非规范路径直接拒绝（404）或以清洗后路径判断。
- 影响面/风险：改 `internal/master/server/admin_path.go`、`auth.go` 及单测；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-10 `ipgeo` 校验失败时仍发布篡改/截断的 ASN 数据、错误路径泄漏 FD/临时文件，且并发 `Update`/`Rollback` 竞态
- 级别：P0 缺陷/安全
- 位置：`internal/master/ipgeo/geo.go:663-709`；`internal/master/ipgeo/update.go:113-318, 424-430`
- 问题：
  1. `loadDatasetFromDir` 在检查 `limited.N == 0` 和 SHA-256 之前已把 CSV 行写入 `asnTbl`，校验失败 `continue` 后并未回滚已写入行，只要有任意其他文件加载成功就会将篡改/截断的 ASN 表发布上线。
  2. `validateBundle`、`Update`、`Rollback` 在创建 `xdbSearcher`（持有已 unlink 的 10–64 MiB 临时文件 FD）后，后续报错返回时未关闭 `ds.v4`/`ds.v6`，导致 FD 与磁盘空间持续泄漏。
  3. `Update` 和 `Rollback` 无互斥锁保护，且 `writeFileAtomic` 使用固定临时文件名 `active.json.tmp`，并发调用会互相覆盖或删除刚提交的版本目录。
- 建议：先校验完大小与 SHA-256 再解析合并 ASN 表（`strictHash=true` 时遇错立即失败回退）；为 `dataset` 增加 `closeFiles()` 并在错误路径 `defer` 清理；新增 `updateMu sync.Mutex` 串行化 `Update`/`Rollback`，`writeFileAtomic` 改用 `os.CreateTemp`。
- 影响面/风险：改 `internal/master/ipgeo/geo.go`、`update.go` 及单测；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-11 `session.readLoop` 同步执行全局锁与 DB I/O，可能导致 Agent 心跳超时断连及 RPC 超时
- 级别：P0 缺陷/安全
- 位置：`internal/master/hub/hub.go:1137-1159, 1179-1235, 1294-1376`；`internal/master/plans/service.go:95-148, 167-421`
- 问题：`session.readLoop` 同步处理 `TypeTrafficReport` → `planSvc.EvaluateUsers`（阻塞在全局 `planSvc.mu.Lock()`），而 `planSvc.EvaluateAll` 每分钟持同一把 `planSvc.mu` 执行全量 DB 扫描、告警发送及同步 `NotifyConfigChanged`（每节点最高 5s）。`coder/websocket` 依赖 `conn.Read` 处理 `Ping/Pong`，`readLoop` 被阻塞超过 10s 会导致健康 Agent 被 `writeLoop` 的 Ping 超时踢断，且并发 `Hub.Request` 全部超时。
- 建议：`plans/service.go` 释放 `s.mu` 后再执行 `onNodeChanged`/`onKillUserOnNode`/告警；`hub` 将 `onTrafficApplied` 与配置下发通过有界异步队列处理，避免阻塞 `readLoop`。
- 影响面/风险：改 `internal/master/plans/service.go`、`internal/master/hub/hub.go`、`cmd/master/main.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-12 `Hub.Kick`/`Forget`/`KickAll` 跳过 `LogBroker.NodeDisconnected` 造成 SSE 泄漏，且 `KickAll` 残留 `onlineIP` 状态
- 级别：P0 缺陷/安全
- 位置：`internal/master/hub/hub.go:531-546, 652-696`；`internal/master/hub/v9b_online_ip.go:36-41`
- 问题：`Kick`/`Forget`/`KickAll` 先从 `h.sessions` 删除条目再关闭连接，导致 `unregisterSession` 中 `h.sessions[sess.nodeID] == sess` 为 `false`，`logBroker.NodeDisconnected` 永远不被调用，前端实时日志 SSE 订阅泄漏。此外 `KickAll` 未清空 `h.onlineIP`，数据库恢复后旧库的在线 IP 策略与踢出列表会被下发给重连的 Agent。
- 建议：在 `Kick`/`Forget` 中显式调用 `h.logBroker.NodeDisconnected(nodeID)`，在 `KickAll` 中调用新增的 `LogBroker.CloseAll()` 和 `onlineIPManager.Reset()`。
- 影响面/风险：改 `internal/master/hub/hub.go`、`logs.go`、`v9b_online_ip.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-13 `TypeOnlineIPReport`/`TypeAccessRuleHits` 无限制派生未追踪 goroutine 且缺少载荷上限
- 级别：P0 缺陷/安全
- 位置：`internal/master/hub/hub.go:460-462, 1163-1178, 1315-1321`；`internal/master/hub/v9b_online_ip.go:94-137, 376-421`
- 问题：`handleMessage` 对每帧 `online_ip.report` 和 `access_rule.hits` 直接 `go ...` 派生未纳入 `h.wg` 的 goroutine，且未限制 `Users`/`IPs`/`Hits` 切片长度（`TypeTrafficReport` 中的 `rep.Online` 同理）。异常或受控 Agent 可高频发送大帧打爆 goroutine 与 SQLite，且进程退出时 `h.Close()` 不等待它们完成。
- 建议：参照 `truncateTrafficReport` 增加显式条数上限，所有派生 goroutine 纳入 `h.wg`，并对单节点的 `online_ip.report`/`access_rule.hits` 做有界串行消费。
- 影响面/风险：改 `internal/master/hub/hub.go`、`v9b_online_ip.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-14 `handleUpdateUser`、`handleUpdateCertificate` 在参数校验前提交了部分 DB 写入；`handleUpdateUserPlan` 缺少字段校验
- 级别：P0 缺陷/安全
- 位置：`internal/master/server/users.go:354-393`；`internal/master/server/certificates.go:417-438`；`internal/master/server/plans.go:572-599`
- 问题：
  1. `users.go:354` 先执行 `UpdateUserWithSubEntries`，373-393 行才校验 `MaxOnlineIPs`/`OnlineIPAction`，返回 400 时前半段修改已落库且未通知 Agent、未写审计日志。
  2. `certificates.go:417` 先执行 `UpdateCertificateMeta`，429-438 行才校验 `CertPEM`/`KeyPEM`，返回 400 时 `name`/`auto_renew` 已被修改。
  3. `plans.go:572-599`（`handleUpdateUserPlan`）未校验 `PeriodKind`/`PeriodDays`/`ResetDay`/`CountMode`/`Multiplier`，非法值可直接写入 `user_plans` 破坏周期与配额计算。
- 建议：三处均在任何 store 写入前完成全字段校验；`users`/`certificates` 将两次写操作合并进单事务。
- 影响面/风险：改 `server/users.go`、`certificates.go`、`plans.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-15 用户门户 TOTP 无防重放、密钥加载失败静默降级为随机内存密钥、Cookie `Secure` 轻信未受信任代理头、敏感接口无独立限频
- 级别：P0 缺陷/安全
- 位置：`internal/master/server/portal.go:66-75, 134-158, 256, 496-503, 528-564, 622-729, 852-881`；`internal/master/server/auth.go:215-225`
- 问题：
  1. `verifyPortalTOTPOrRecovery` 忽略 `step`，同一 6 位码在 90 秒内可无限重放；`newPortalManager` 在 `LoadOrCreateSecretKey` 失败时吞错生成随机内存密钥，重启后用户永久无法登录；且未注册 `KeyMismatchHook`。
  2. `setPortalSessionCookie` 直接信任任意客户端的 `X-Forwarded-Proto` 且不兼容多跳逗号分隔值（应复用 `s.auth.IsSecureRequest(r)`）。
  3. 门户改密/TOTP/重置订阅接口无速率限制；改密未校验已开启的 TOTP；密码最短长度按字节而非 rune 检查；管理端 `allowSensitiveOp` 存在 `Allow` 与 `RecordFailure` 之间的 TOCTOU 竞态。
- 建议：增加 `RateLimiter.AllowAndRecord` 用于管理端和门户敏感操作；门户复用 `s.auth.IsSecureRequest(r)` 与 rune 长度校验；为门户 TOTP 补防重放、禁止随机密钥静默降级并注册 `KeyMismatchHook`。
- 影响面/风险：改 `server/portal.go`、`server/auth.go`、`auth/ratelimit.go`、`cmd/master/main.go`（若持久化 `user.totp_last_step` 需新增 1 条迁移）；不触及契约文件、无需新 Agent。
- 工作量：M

### MASTER-16 `handleUserAccessExportCSV` 存在 CSV 公式注入；Surge 订阅渲染未转义非名称字段
- 级别：P0 缺陷/安全
- 位置：`internal/master/server/user_access.go:530-547`；`internal/master/subscription/render_surge.go:39-40, 71-74` 及 `proto_*.go`
- 问题：
  1. `handleUserAccessExportCSV` 直接将用户可控的 `e.Destination`（目标域名/SNI）写入 CSV，若以 `=`、`+`、`-`、`@` 开头，管理员用 Excel/LibreOffice 打开导出文件时可能触发公式执行。
  2. Surge 渲染器仅对 `n.Name` 做了 `sanitizeSurgeName`，其余字段（`Server`/`Password`/`SNI`/`WSPath`/`WSHost`/`ObfsPassword`/`ShadowTLS.SNI` 等）直接拼接到逗号分隔行，含 `,` 或 `\r\n` 会破坏配置或注入新行。
- 建议：CSV 导出对以 `= + - @ \t \r` 开头的单元格前缀单引号 `'`；Surge 渲染器对所有字符串参数统一剥离 `\r\n` 并做安全转义。
- 影响面/风险：改 `server/user_access.go`、`subscription/render_surge.go`、`subscription/shadowtls.go`、`subscription/proto_*.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-17 多处业务边界缺陷：chunked 请求体被静默忽略、`agent_release_proxy` 明文入审计、路由环路检测绕过、`sub.security` 回滚未热生效、数据竞态
- 级别：P0 缺陷/安全
- 位置：
  - `internal/master/server/plans.go:667`、`config_history.go:260`、`diag.go:158`（`r.ContentLength > 0` 在 `Transfer-Encoding: chunked` 时为 `-1`，导致回滚 `target: "after"` 或续费 `days` 被静默忽略）
  - `internal/master/server/settings.go:449-450, 554`（`agent_release_proxy` 含 `user:pass@` 时明文写入 `audit_logs`）
  - `internal/master/server/routing.go:347-405, 1165-1190, 1435-1452`（更新路由方案/节点出站未重跑环路校验；改 WireGuard `node_id` 跳过校验；`handlePutGeoDataSettings` 吞掉 4 处 `SetSetting` 错误）
  - `internal/master/server/config_history_handlers.go:930-1036`（回滚 `sub.security` 未热重载 `s.subSec` 内存配置）
  - `internal/master/server/sub_leak.go:61-65, 94` & `sub_security.go:135-140, 212`（`lookupFn`/`now` 读写竞态）
  - `internal/master/server/forwards.go:236, 260`（中转分支未校验 `listen` IP 且未判 `len(dtos)==0`）
- 问题：均为真实可复现的正确性/安全问题（例如反代发 chunked 请求回滚 `after` 实际错误回滚到了 `before`；含认证代理密码泄露至审计表；`SetSetting` 失败返回 200）。
- 建议：新增 `decodeOptionalJSON` 替代 `r.ContentLength > 0`；审计记录改用 `pu.Redacted()`；补齐 `routing.go` 环路与 `SetSettingsBatch` 错误处理；`restoreSettingFromHistory` 识别 `sub.security` 热重载 `s.subSec`；加锁读取 `lookupFn`/`now`；补 `listen` 校验。
- 影响面/风险：上述 7 个 `internal/master/server/*.go` 文件；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-18 `config.Config` 受信任代理并发竞态 & `runBatchUpgrade` 未受控后台任务
- 级别：P0 缺陷/安全
- 位置：`internal/master/config/config.go:132-145, 164-173, 196-209`；`internal/master/server/upgrades.go:478-544`
- 问题：
  1. `config.Config.ensureTrustedState` 在并发调用下无锁初始化 `c.trustedState`，`UpdateTrustedProxies`/`AddTrustedProxies` 无写锁存在并发丢更新和 slice 数据竞态。
  2. `runBatchUpgrade` 派生 `context.Background()` 脱离生命周期管理（每节点轮询 90s），既无单节点并发防重入锁，也不响应 `Server.Run` 优雅关闭，重复触发会并发下发重复升级指令。
- 建议：`config.Default()` 预初始化 `trustedState` 并在 `trustedProxyState` 内加写锁串行化修改；为 `Server` 维护根上下文与 `upgradeInFlight` 集合，在 `Server.Run` 关闭时取消批升级。
- 影响面/风险：改 `internal/master/config/config.go`、`server/upgrades.go`、`server/server.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

---

## P1 — 性能、资源与数据问题（12 条）

### MASTER-19 多处无界内存 Map 泄漏与锁竞争（`RateLimiter`、`portalManager`、`alerts.Service`、`subSecurityManager`、`certs.tasks`、`diagCache`）
- 级别：P1 性能/数据
- 位置：
  - `internal/master/auth/ratelimit.go:38-47, 72-76`（超 4096 键后每次写入全表扫描 `gcLocked` 且无硬上限）
  - `internal/master/server/portal.go:53-56, 92-104, 363`（不存在的用户名也写入 `pm.fails`，`fails`/`pendingLogin`/`pendingTOTP` 无上限无清理）
  - `internal/master/alerts/service.go:139-148, 620-627` & `monitors.go:175-184, 296-360`（`lastSent`、`loginFailAttempts`、`probeFailCounts`、`seenOnline` 永不淘汰）
  - `internal/master/server/sub_security.go:82, 208-234`（`m.bans` 无上限，仅查询时惰性清理）
  - `internal/master/certs/service.go:135, 450-500`（`s.tasks` 永不清理已完成任务）
  - `internal/master/server/diag.go:34-74`（删除节点未清理 `diagCache.results`）
- 问题：上述 6 处内存结构均缺少上限或定期淘汰机制，长期运行或遭遇高频未认证扫描/登录爆破会导致 RSS 持续增长甚至 OOM，其中 `RateLimiter` 超过 4096 键还会引发 $O(N^2)$ 锁竞争。
- 建议：统一施加硬容量上限（如 4096–16384）与按 TTL/LRU 惰性或定时淘汰；`portal.go` 不为不存在的用户写入 `pm.fails`；`handleDeleteNode` 清理 `diagCache`。
- 影响面/风险：上述 6 个文件；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-20 列表与评估路径存在严重 N+1 / N×M SQLite 查询，且多处使用 `context.Background()`
- 级别：P1 性能/数据
- 位置：`internal/master/server/nodes.go:98-113, 202-215`；`inbounds.go:372-376, 405-409`；`routing.go:923-927, 954-957`；`plans/service.go:134-143, 184, 371, 412`；`configbuild/routing.go:136-140, 246-298`
- 问题：`GET /api/nodes` 对每个节点逐个查 WARP 账号、逐个查对应 Outbound、再逐个查月流量统计（共 $1 + 2N + N \cdot W$ 次查询）；`GET /api/inbounds` 逐个查证书；`GET /api/route-sets` 逐个查规则；`plans.Service` 和 `configbuild/routing.go` 在循环中逐条查库。此外 `toNodeDTO`、`toUserDetailDTO` 传递 `context.Background()` 而非请求 `ctx`。
- 建议：配合 `store` 层补齐批量查询（`ListAllWarpAccounts`、`ListAllRouteRules`、`ListUserPlansByUserIDs`、批量节点流量汇总、复用 `ListCertificatesByIDs`），并将 `r.Context()` 透传至 DTO 构造器。
- 影响面/风险：改上述 server/plans/configbuild 文件 + `internal/master/store` 批量读方法（属跨区协作）；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-21 `user_sessions` 过期记录从未清理；`runDailyCleanup` 启动后需等 24 小时才首次执行
- 级别：P1 性能/数据
- 位置：`internal/master/store/user_portal.go:209-212`；`internal/master/auth/auth.go:286-304`；`cmd/master/main.go:238-249, 412-488`
- 问题：`Store.DeleteExpiredUserSessions` 已实现但全库无任何调用方，门户会话表将无限增长；`main.go` 的 `runDailyCleanup` 使用 `time.NewTicker(24 * time.Hour)`，若主控每隔不足 24 小时重启或升级一次，所有流量/日志/事件/告警/历史/订阅 IP 清理任务都永远不会触发。
- 建议：在 `StartSessionCleanup` 或 `runDailyCleanup` 中调用 `DeleteExpiredUserSessions`；`main.go` 启动后延迟 1 分钟执行一次初始 `runDailyCleanup`，再进入 24 小时周期。
- 影响面/风险：改 `cmd/master/main.go`、`internal/master/auth/auth.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-22 `backup.RunAutoBackup` 持有 `opMu` 同步执行远程上传，阻塞手动备份与恢复
- 级别：P1 性能/数据
- 位置：`internal/master/backup/backup.go:485-551`
- 问题：`RunAutoBackup` 在持有 `s.opMu` 与 `s.running=true` 期间同步调用 `maybeAutoUpload`（最多重试 4 次、单次超时 10 分钟），而 `CreateManual`（475-480 行）已先释放 `opMu` 再上传。远程存储慢或不可达时会把所有手动备份/恢复以 `ErrBusy` 阻塞数十分钟。
- 建议：在本地备份与裁剪完成后立即释放 `s.running` 和 `s.opMu`，再调用 `maybeAutoUpload`（其内部已有独立的 `s.uploadMu`）；同时为 `CreateManual` 的解锁加上 `defer` 防 panic 死锁。
- 影响面/风险：仅改 `internal/master/backup/backup.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-23 阈值类告警反复轰炸且每分钟触发 SQLite 规则查询
- 级别：P1 性能/数据
- 位置：`internal/master/plans/service.go:289-317`；`internal/master/alerts/monitors.go:202-231, 259-283`；`internal/master/alerts/service.go:599-627`
- 问题：`EvaluateAll` 每分钟为所有超阈套餐调用 `alerts.Emit`，`Emit` 每次先查 SQLite `GetRule` 再查内存冷却；且 `EventUserTraffic`/`EventNodeQuota`/`EventCertExpiring` 默认冷却仅 30 分钟，导致用尽用户在 30 天周期内最多收到 ~1440 条重复告警。
- 建议：`alerts.Service` 内存缓存 `alert_rules`（更新时失效）消除高频读库；对周期性阈值事件按 `(周期, 阈值)` 去重，每周期仅发一次。
- 影响面/风险：改 `internal/master/alerts/service.go`、`rules.go`、`plans/service.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-24 订阅热路径 `/sub/{token}` 的节点域名 DNS 解析存在并发惊群与长耗时阻塞
- 级别：P1 性能/数据
- 位置：`internal/master/server/sub_leak.go:80-101, 146-158`（由 `subscriptions.go:280` 调用）
- 问题：每 5 分钟缓存过期时，`isNodeIP` 无 singleflight 保护，所有并发 `/sub/{token}` 请求会同时对全部域名型节点串行执行 2s 超时的 `LookupHost`，在多域名节点 + 慢 DNS 下拖慢公开订阅响应达数十秒。
- 建议：增加 `refreshMu`（或 singleflight）保证单次刷新，采用有界并发 DNS 解析（总预算 ≤3s），且在已有旧缓存时后台异步刷新。
- 影响面/风险：仅改 `internal/master/server/sub_leak.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-25 `RecordOnlineIPReport` 在策略未变化时仍对所有在线节点 $O(N^2)$ 广播且重复查库
- 级别：P1 性能/数据
- 位置：`internal/master/hub/v9b_online_ip.go:94-157, 258-268`
- 问题：每个节点上报 `online_ip.report` 时均查询 2 次 `LoadOnlineIPWindowSec`、调用 2 次 `pruneLocked`，并在 `policy` 与 `lastPolicy` 完全相同时仍向全部在线节点广播 `TypeOnlineIPPolicy`。
- 建议：复用已加载的 `windowSec`，仅在 `policy` 实际发生变化时向在线节点广播。
- 影响面/风险：仅改 `internal/master/hub/v9b_online_ip.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-26 `releasesync` 与 `ipgeo` 下载更新时将数百 MiB 数据全量缓存在内存中；`GeoService.Update` 无下载大小上限且先覆盖后校验
- 级别：P1 性能/数据
- 位置：`internal/master/releasesync/sync.go:316-325`；`internal/master/ipgeo/update.go:162-180, 353-367`；`internal/master/routing/geodata.go:70-94, 132-178`
- 问题：
  1. `releasesync` 用 `io.ReadAll` 将每个最高 128 MiB 的 Agent 二进制整包读入内存（切片扩容峰值 ~256 MiB）。
  2. `ipgeo.Update` 在内存同时持有 4 份未压缩数据集（最高 256 MiB）及 gzip `bytes.Buffer`。
  3. `routing.GeoService.Update` 对 `resp.Body` 无 `LimitReader`，未校验自定义源 URL scheme，且先 `os.Rename` 覆盖正式文件再校验 `.dat` 格式。
- 建议：`releasesync` 与 `ipgeo` 改为流式落盘到 `stageDir` 边写边算 SHA-256；`GeoService` 增加 `http/https` 校验、128 MiB 上限，并在 `os.Rename` 前先校验临时文件。
- 影响面/风险：改 `releasesync/sync.go`、`ipgeo/update.go`、`routing/geodata.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-27 `Hub.Close` / `Hub.KickAll` 串行关闭 WebSocket 可能阻塞停机；`releasesync`/`updatecheck` 克隆 Transport 未关闭空闲连接
- 级别：P1 性能/数据
- 位置：`internal/master/hub/hub.go:296-300, 693-695`；`internal/master/releasesync/sync.go:160-176`；`internal/master/updatecheck/updatecheck.go:282-298`
- 问题：`Hub.Close`/`KickAll` 串行调用 `conn.Close`（每个半开 TCP 连接可阻塞 5s，50 台断线节点可阻塞 250s 导致 systemd `SIGKILL`）；`releasesync`/`updatecheck` 每次调用克隆 `http.DefaultTransport` 后未 `defer tr.CloseIdleConnections()`，残留空闲 socket 与 goroutine。
- 建议：`Hub.Close`/`KickAll` 并发关闭所有 session（超时降级 `closeNow`）；`releasesync`/`updatecheck` 补充 `defer tr.CloseIdleConnections()` 或按 proxy 复用 Transport。
- 影响面/风险：改 `hub/hub.go`、`releasesync/sync.go`、`updatecheck/updatecheck.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-28 `access_stats`/`user_access`/`stats` 向 Agent 扇出 RPC 无并发上限；`handleNodeProbes` 缺时间跨度上限
- 级别：P1 性能/数据
- 位置：`internal/master/server/access_stats.go:274-346`；`user_access.go:220-242`；`stats.go:252-282`；`probes.go:666-690`；`forwards.go:371, 605, 696`
- 问题：`access_stats` 单次请求对每个节点起 3 个 goroutine（$3N$ 无上限），`user_access`/`handleListAllConns` 起 $N$ 个无上限 goroutine；`handleNodeProbes` 接受任意 `from`/`to` 跨度全表扫描；单条转发 GET/PUT/enable 反复调用全表聚合 `ForwardTrafficTotals`。
- 建议：为 Agent 扇出增加信号量上限（如 16）；`handleNodeProbes` 限制最大跨度（如 90–366 天）；单条转发接口改用按 `forward_id` 过滤的流量查询。
- 影响面/风险：改上述 5 个 server 文件（及 `store/forwards.go` 单 ID 流量方法）；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-29 `loadSettingsDTO` 单次请求触发 ~24 次顺序 SQLite 查询（`PUT /api/settings` ~48 次）
- 级别：P1 性能/数据
- 位置：`internal/master/server/settings.go:61-178, 238, 556`
- 问题：`loadSettingsDTO` 逐键调用 20 余次 `GetSetting`，`handlePutSettings` 保存前后各调用一次，单次设置更新产生近 50 次 SQLite 读事务。
- 建议：在 `store` 增加 `GetAllSettings(ctx) (map[string]string, error)` 一次读出全表，在内存中解析各配置项。
- 影响面/风险：改 `server/settings.go` 及 `store`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-30 `withPortalAuth` 将瞬时 DB 错误误判为 401 并删除用户会话；`updatecheck.truncateSummary` 按字节截断破坏中文 UTF-8
- 级别：P1 性能/数据
- 位置：`internal/master/server/portal.go:210-226, 558-872`；`internal/master/updatecheck/updatecheck.go:418-423`
- 问题：`withPortalAuth` 在 `GetUser` 返回非 `ErrNotFound` 的瞬时 DB 忙错误时直接调用 `DeleteUserSessionByHash` 强制踢出用户，且多处 500 响应未记日志；`updatecheck.truncateSummary` 直接 `s[:8192]` 截断字节，会劈开 3 字节中文字符导致前端显示乱码。
- 建议：`withPortalAuth` 区分 `store.ErrNotFound` 与内部错误（后者返回 500 并记 `slog.Error`）；`truncateSummary` 回退至合法 `utf8.RuneStart` 边界再截断。
- 影响面/风险：改 `server/portal.go`、`updatecheck/updatecheck.go`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

---

## P2 — 可维护性与一致性（6 条）

### MASTER-31 用户门户在 `server/portal.go` 中平行重写了认证/TOTP/锁定逻辑
- 级别：P2 可维护性/体验
- 位置：`internal/master/server/portal.go` vs `internal/master/auth/{auth.go,totp_service.go}`
- 问题：`portal.go`（932 行）重复实现了 token 生成/哈希、Cookie `Secure` 判定、TOTP challenge map、锁定状态机等逻辑，直接衍生出 MASTER-01/02/15/19/21 等多条安全缺陷。
- 建议：直接复用 `auth.RandomToken`、`auth.HashToken`、`auth.Service.IsSecureRequest`，并将通用 TOTP challenge/锁定辅助逻辑沉淀至 `internal/master/auth`。
- 影响面/风险：改 `server/portal.go`、`internal/master/auth/`；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-32 超大文件职责混杂，建议按领域拆分
- 级别：P2 可维护性/体验
- 位置：`internal/master/server/routing.go`（1634 行）、`internal/master/hub/hub.go`（1624 行）、`internal/master/server/config_history_handlers.go`（1058 行）、`internal/master/backup/backup.go`（935 行）、`internal/master/server/plans.go`（928 行）、`internal/master/certs/service.go`（791 行）
- 问题：单文件承载 3–5 个相对独立的子领域（如 `routing.go` 混放 Outbound/WARP/RouteSet/GeoData，`hub.go` 混放 Hub 调度/WS 传输循环/285 行 `handleMessage`），修改与代码评审成本高。
- 建议：按子领域拆分（如 `routing_{outbounds,warp,sets,geodata}.go`、`hub/{session,handlers}.go`、`plans.go` + `user_plans.go` + `events.go`、`backup/restore.go`、`certs/tasks.go`）。
- 影响面/风险：纯包内文件拆分，无行为与契约变更。
- 工作量：M

### MASTER-33 重复代码可合并（能力判断、错误映射、SS2022 渲染、代理 HTTP 客户端）
- 级别：P2 可维护性/体验
- 位置：`server/access_stats.go:68-82`（重复 `store.NodeHasCapability`）；`server/config_history_handlers.go:191-219, 384-405`（重复入站/转发错误映射）；`server/relays.go:209-251 vs 338-380`；`subscription/proto_ss2022.go:64-109` vs `proto_shadowsocks.go:41-86`；`releasesync/sync.go:142-176` vs `updatecheck/updatecheck.go:271-298`；`server/settings.go:193-236`（重复 `decodeJSON`）
- 问题：相同校验与错误映射分散多处，容易在后续迭代中出现行为漂移（例如 MASTER-17 中 `forwards.go` 漏校验 `listen` 而 `relays.go` 有校验）。
- 建议：统一复用 `store.NodeHasCapability`、`decodeJSON`、共享错误映射函数、Shadowsocks 渲染器与 `releasesync.NewProxyHTTPClient`。
- 影响面/风险：上述内部文件；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：M

### MASTER-34 死代码与无效配置项（`DisableLongLink`、`ErrOutboundNodeMismatch`、`redactSubPath`、`restartRequired`）
- 级别：P2 可维护性/体验
- 位置：`server/sub_security.go:27, 41, 423`（`disable_long_link` 持久化且暴露在 API，但 `subscriptions.go` 从未读取）；`configbuild/routing.go:25, 51-55`（`ErrOutboundNodeMismatch` 从未返回）；`subscription/model.go:204-221`（`redactSubPath` 仅在测试调用）；`server/settings.go:247`（`restartRequired` 恒为 `false`）；`auth/totp_service.go:528`（自定义 `trimSpace`）
- 问题：尤其是 `disable_long_link` 属于无效安全开关（短链接已在 V9F 移除），会误导管理员。
- 建议：清理上述死代码；`disable_long_link` 与前端确认后移除或显式标记废弃。
- 影响面/风险：后端上述文件（若移除 `disable_long_link` 需同步前端设置页）；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-35 多处直接使用 `time.Now()` 而非 `store.Now()`，影响确定性测试
- 级别：P2 可维护性/体验
- 位置：`server/nodes.go:200, 296, 361, 542`；`server/certificates.go:174, 434`；`server/inbound_cert_ref.go:124, 207`；`server/access_stats.go:122`；`server/portal.go:349, 417, 645, 663`
- 问题：不符合 `AGENTS.md`「时间用 `store.Now()`」约定，导致相关逻辑无法在单测中通过替换 `store.Now` 稳定覆盖跨天/过期边界。
- 建议：统一改为 `time.Unix(store.Now(), 0)`。
- 影响面/风险：上述 server 文件；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

### MASTER-36 若干次要边界缺陷（Telegram 多 chat 重复发送、冷却提前消耗、ShadowTLS 范围中转过滤、大流量整数溢出）
- 级别：P2 可维护性/体验
- 位置：`alerts/sender.go:186-211`；`alerts/service.go:614-636`；`configbuild/configbuild.go:529`；`plans/service.go:319`
- 问题：
  1. Telegram 配置多个 `chat_id` 时部分失败会触发整组重试，导致已成功 chat 收到重复消息。
  2. `alerts.Emit` 在选渠道前就写入 `lastSent`，无启用渠道或 DB 报错时仍消耗冷却。
  3. `expandRangeRelayForward` 硬编码 `shadowTLSEnabled = false`，ShadowTLS 范围入站下缺少 `ShadowTLSPass` 的用户仍会被下发中转端口。
  4. `plans/service.go:319` 的 `up.UsedBytes*100 >= effectiveQuota*80` 在 ~82 PiB 以上可能溢出 `int64`（上方 289 行已安全算出 `usedPct`）。
- 建议：Telegram 仅重试失败 `chat_id`；`lastSent` 移至选出有效渠道后写入；`expandRangeRelayForward` 读取真实 ShadowTLS 开关；`plans` 改用 `usedPct >= 80`。
- 影响面/风险：上述 4 个文件；不触及契约文件、无需新迁移、无需新 Agent。
- 工作量：S

---

## 跨区问题（需与其他区域协同）

1. **与 `db` 区协同**：
   - `MASTER-20`（N+1 消除）需要在 `internal/master/store/` 补充批量读方法（`ListAllWarpAccounts`、`ListAllRouteRules`、`ListUserPlansByUserIDs`、批量节点月流量统计）。
   - `MASTER-29`（设置页 24 次读库）需在 `store` 补充 `GetAllSettings`。
   - `MASTER-05`（WARP 账号密钥失配恢复）需在 `store/routing.go` 补充 `ListAllWarpAccounts`。
   - `MASTER-15`（门户 TOTP 防重放若持久化）需新增 1 条 SQLite 迁移增加 `users.totp_last_step` 列。
2. **与 `web` 区协同**：
   - `MASTER-34`（`disable_long_link` 无效安全开关）若决定下线，需同步移除前端设置页对应开关。
   - `MASTER-15`（门户修改密码若补充 TOTP 校验）需前端门户改密弹窗同步增加验证码输入框。

---

## 建议分批实施

以下分批按风险收益与文件冲突最小化划分，**组内同批可并行**：

- **第 1 批（高危安全与稳定性止血，建议优先实施，可按包分 3 条并行线）**：
  - 线 A（认证与门户安全）：`MASTER-01`、`MASTER-02`、`MASTER-06`、`MASTER-09`、`MASTER-15`、`MASTER-19`（`ratelimit`/`portal` 部分）、`MASTER-21`（`user_sessions` 清理）。
  - 线 B（Hub 与后台生命周期）：`MASTER-03`、`MASTER-04`、`MASTER-11`、`MASTER-12`、`MASTER-13`、`MASTER-27`（`Hub.Close`）。
  - 线 C（密钥缓存、告警安全与 IPGeo）：`MASTER-05`、`MASTER-07`、`MASTER-08`、`MASTER-10`、`MASTER-18`（`config` 竞态）。
- **第 2 批（业务正确性与输入边界，可分 2 条并行线）**：
  - 线 D（HTTP 处理器边界与注入修复）：`MASTER-14`、`MASTER-16`、`MASTER-17`、`MASTER-18`（`runBatchUpgrade`）、`MASTER-24`、`MASTER-28`。
  - 线 E（资源与内存优化）：`MASTER-19`（其余 4 处 map 上限）、`MASTER-22`、`MASTER-23`、`MASTER-25`、`MASTER-26`、`MASTER-30`。
- **第 3 批（跨区 DB 批查优化，需与 `db` 审后批次合并）**：
  - `MASTER-20`、`MASTER-29`、`MASTER-21`（启动延迟清理）。
- **第 4 批（可维护性重构，放在功能/安全稳定后单独执行）**：
  - `MASTER-31`、`MASTER-32`、`MASTER-33`、`MASTER-34`、`MASTER-35`、`MASTER-36`。
