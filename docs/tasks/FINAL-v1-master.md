# ZProxy v1.0.0 发布前终审报告（范围 B：`internal/master/**`、`cmd/master`、`migrations`）

- **审查基线**：`int19`（`e4be791`）
- **审查方式**：只读全文件逐行审阅（不修改产品代码、不提交 git），并在测试服务器执行 `go vet ./...` 与 `CGO_ENABLED=1 go test -race ./internal/master/... ./cmd/master/...`（全部 20 个包通过）。
- **审查范围**：`cmd/master`（3 文件）、`migrations/sqlite`（46 个迁移）、`internal/master/**` 全部 17 个包（排除 `hub/session_dispatch.go` 的流量部分与 `store/traffic.go`、`store/user_plans_usage.go` 的扣费/额度扣减部分）。
- **结论概览**：共确认 **26 项有效问题**（**0 阻断 / 3 高 / 14 中 / 9 低**），均已针对当前源码完成二次复核与反驳排除误报。**建议发版前优先修复 3 项高危（B-H01～B-H03）以及影响日常稳定性/性能/告警可靠性的中危项（特别是 B-M01、B-M02、B-M04、B-M05、B-M08～B-M14）。**

---

## 一、问题汇总表

| 编号 | 严重度 | 模块 | 位置 | 一句话概要 |
|---|---|---|---|---|
| **B-H01** | **高** | `safehttp` | `internal/master/safehttp/safehttp.go:62-120` | 带 IPv6 Zone ID 的地址（如 `fd00:ec2::254%eth0`、`64:ff9b::169.254.169.254%eth0`）绕过云元数据与 IPv6 过渡前缀 SSRF 校验 |
| **B-H02** | **高** | `plans` | `internal/master/plans/service.go:294-302` | 套餐周期滚动从 `exhausted` 恢复 `active` 时未清零 `DeactivatedAt`，导致新周期流量被 `planEffectiveAt` 判失效并错扣到备用套餐 |
| **B-H03** | **高** | `server` | `internal/master/server/config_history_handlers_system.go:220-377` | 系统设置历史回滚缺 `s.settingsMu` 加锁与状态页不变量校验，可将 `admin_path`/`portal_path` 回滚为 `/` 导致后台永久锁死 |
| **B-M01** | **中** | `ipgeo` | `internal/master/ipgeo/update.go:314,320` | `validateBundle` 调用 `newXDBSearcherFromReader` 参数错位（`fallbackTempDir` 误传给 `expectedHash`），只读容器下在线更新必失败 |
| **B-M02** | **中** | `ipgeo` | `internal/master/ipgeo/geo.go:488-510` | 懒加载路径 `swapDatasetIfUnloaded` 未初始化 LRU 缓存，正常启动后缓存全程失效且 `cache_size` 恒为 0 |
| **B-M03** | **中** | `iplist` | `internal/master/iplist/storage.go:177-185` | `FileStore.LoadCompiled` 未校验 SHA-256，磁盘损坏/截断文件会被静默解析为残缺名单并长期缓存 |
| **B-M04** | **中** | `subscription` | `internal/master/subscription/proto_vless.go:326-339` | VLESS XHTTP 上下行分离改写上行入口为 CDN 时未清除源站自签证书固定字段，导致 CDN TLS 握手必失败 |
| **B-M05** | **中** | `hub` | `internal/master/hub/config_sync.go:152-158` | `pushInitialConfig` 未调用 `recordNodeIssuedScope`，每次重连必冗余全量重建配置且破坏初始版本 H13 待确认窗口 |
| **B-M06** | **中** | `hub` | `internal/master/hub/v9b_online_ip.go:526-540` | `broadcastLatestOnlineIPPolicy` 对空闲/旧版 Agent 无重发节流且 `nodeSentRev` 只写不读，集群下 O(N×M) 帧放大 |
| **B-M07** | **中** | `errlog` | `internal/master/errlog/collector.go:488-501` | `recentHits` 与 `lastAlertDay` 无硬上限保护，失陷/异常 Agent 上报大量不同指纹错误可致内存无界增长与 O(N²) CPU 退化 |
| **B-M08** | **中** | `alerts` | `internal/master/alerts/service.go:210-216`, `monitors.go:35-65` | `Stop()` 等待顺序倒置（先 `wg` 后 `monWg`）存在 `WaitGroup.Add/Wait` 竞态，且单独调用 `Stop()` 可能永久阻塞 |
| **B-M09** | **中** | `certs` | `internal/master/certs/acme_tasks.go:267` | ACME 续期超时失败时用已过期 `ctx` 调用 `alerts.Emit`，导致 `cert_renew_failed` 告警静默丢失 |
| **B-M10** | **中** | `backup` | `internal/master/backup/remote_ops.go:219,248` | 远程备份上传超时失败时用已过期 `ctx` 调用 `alerts.Emit`，导致 `backup_upload_failed` 告警静默丢失 |
| **B-M11** | **中** | `store`/`server` | `internal/master/store/nodes.go:304-359`, `server/nodes.go:459` | `DeleteNode` 级联删除跨节点中转转发后未递增中转节点 `revision` 也未推送，中转 Agent 残留失效监听 |
| **B-M12** | **中** | `store` | `internal/master/store/user_plans_usage.go:150-169, 429-457` | `DeleteUserPlan` 与 `SetUserPlanDisabled` 缺单写事务、`RowsAffected` 校验与事务内 `revision` 递增 |
| **B-M13** | **中** | `server` | `internal/master/server/server.go:591-598` | 状态页模式下 `/healthz` 数据库不可用分支漏检 `ClientIP(r).IsLoopback()`，内置 Nginx 转发外网探测暴露 ZProxy 指纹 |
| **B-M14** | **中** | `server` | `internal/master/server/system_logs.go:629-659` | `handleSetLogLevel` 定时器回调缺代次校验，并发续开 Debug 窗口时旧回调可提前降回 Info 并遗留孤立定时器 |
| **B-L01** | **低** | `iplist` | `internal/master/iplist/cidr.go:597-598, 629-632` | `CompileFromPrefixes` / `ParseCompiledList` 处理 IPv4-in-IPv6 前缀未解映射即调用 `prefixToV4Range` 触发 panic |
| **B-L02** | **低** | `backup` | `internal/master/backup/remote_ops.go:309-318` | `RestoreFromRemote` 校验 `cfg.Validate(true)` 未代入 `passphraseOverride`，`secret.key` 失效时误拒显式口令恢复 |
| **B-L03** | **低** | `certs` | `internal/master/certs/acme_tasks.go:384-398` | `CheckRenewals` 未用 `defer` 释放 `busyCerts[c.ID]`，`safego.Run` 捕获 panic 后该证书永久 busy |
| **B-L04** | **低** | `auth` | `internal/master/auth/crypto.go:71-91` | `loadOrCreateSecretKey` 直接 `O_CREATE\|O_EXCL` 写入目标文件且未 `fsync`，首次并发启动或断电可能产生空/半写密钥 |
| **B-L05** | **低** | `store` | `internal/master/store/ip_blocks_settings.go:277-285` | `SaveIPBlockRevision` 并发写入缺单调递增保护（对比 `SaveIPListRevision` 已修），可能水位倒退 |
| **B-L06** | **低** | `store` | `internal/master/store/inbounds.go:136-147, 184-195` | `ListInboundsByNode` 与 `ListAllInbounds` 存在 `2N+1` 查询，多入站场景可合并为 3 次批量查询 |
| **B-L07** | **低** | `server` | `auth.go:155`、`ip_lists.go:573`、`backup.go:434` 等 12 处 | 多处 500 错误向 `serverError*` 传入 `nil` 错误、错变量或 `nil` `*http.Request`，丢失排障根因并写入重复 `error_logs` |
| **B-L08** | **低** | `server` | `internal/master/server/server.go:714-739`, `ip_block_manager.go:158-174` | 优雅停机未调用 `s.ipBlock.Stop()`，仅有永久封禁时挂起防抖定时器可能在关闭后触发 |
| **B-L09** | **低** | `server` | `internal/master/server/ip_blocks.go:220-222` | `handleCreateIPBlocks` 未对 `duration_min` 设上限，超大值导致 `int64` 乘法溢出回绕 |

---

## 二、高危问题详解

### [B-H01] `safehttp.IsBlockedIP` 未拒绝/剥离 IPv6 Zone ID，导致云元数据与 IPv6 过渡前缀 SSRF 绕过
- **位置**：`internal/master/safehttp/safehttp.go:62-120`
- **根因**：`isCloudMetadataIP` 与 `IsBlockedIP` 仅做 `ip = ip.Unmap()`，保留了 IPv6 Zone ID。Go `net/netip` 中：
  - `netip.Prefix.Contains(ip)` 在 `ip.Zone() != ""` 时恒返回 `false`；
  - `ip == m` 同时比较 Zone，故 `fd00:ec2::254%eth0 == fd00:ec2::254` 为 `false`；
  - `ip.IsGlobalUnicast()` 对带 Zone 的全局单播前缀仍返回 `true`。
- **复现**：
  - 严格模式（`allowPrivate=false, allowLoopback=false`）：`IsBlockedIP(netip.MustParseAddr("64:ff9b::169.254.169.254%eth0"), false, false)` 返回 `false`，绕过 NAT64/6to4/Teredo/`::/96` 拦截；
  - 允许内网模式（`allowPrivate=true`，如告警/代理客户端）：`IsBlockedIP(netip.MustParseAddr("fd00:ec2::254%eth0"), true, false)` 返回 `false`，绕过 AWS IPv6 IMDS 封禁。
  - 见附录测试 A.1。
- **修复建议**：在 `IsBlockedIP` 开头直接拒绝带 Zone ID 的地址（`if ip.Zone() != "" { return true }`），并在 `isCloudMetadataIP` 与 `ipgeo.IsPrivateIP` 中统一使用 `ip.Unmap().WithZone("")`。

### [B-H02] 套餐周期滚动从 `exhausted` 恢复 `active` 时未清零 `DeactivatedAt`，新周期流量错扣备用套餐
- **位置**：`internal/master/plans/service.go:294-302`
- **根因**：同函数其余三处恢复 `active` 的分支（L341、L461、L467）均清零了 `up.DeactivatedAt = 0`，唯独周期滚动分支（L299-301）遗漏。新周期 `UsedBytes == 0` 不会再进入 L459 的 `exhausted` 恢复分支，导致旧周期 `deactivated_at` 永久残留。`store.planEffectiveAt`（`user_plans_usage.go:942-944`）优先判断 `if deactivatedAt > 0 { return t < deactivatedAt }`，使新周期采样时刻 `t` 恒被判无效，流量全部错扣到低优先级备用套餐。
- **复现**：用户拥有主套餐 A（月重置、`priority=1`）与备用套餐 B（`priority=2`）；第 1 周期 A 用尽写入 `deactivated_at=T1`；推进时钟进入第 2 周期后执行 `EvaluateAll`（A 变 `active` 但 `deactivated_at` 仍为 `T1`）；`T2 > T1` 上报流量时被错扣到 B。见附录测试 A.2。
- **修复建议**：在 `plans/service.go:299-301` 补 `up.DeactivatedAt = 0`。

### [B-H03] 系统设置历史回滚缺 `s.settingsMu` 加锁与状态页不变量校验，可永久锁死管理后台
- **位置**：`internal/master/server/config_history_handlers_system.go:220-377`（重点 L235、L319-343）
- **根因**：`handlePutSettings` 持 `s.settingsMu` 并强制「`status_page_enabled=true` 时 `admin_path` 与 `portal_path` 均不能为 `/`」。`restoreSettingFromHistory` 既未加 `s.settingsMu`，也未检查 `nextStatusPageEnabled && (nextAdminPath == "/" || nextPortalPath == "/")`。
- **复现**：先改 `admin_path=/adm1`、`portal_path=/prt1`（历史 #1 的 `before` 含 `admin_path="/"`），再开 `status_page_enabled=true`，再回滚历史 #1 的 `before`：`status_page_enabled` 仍为 `true` 而 `admin_path` 变回 `"/"`，`withAdminPath` 中 `matchPathPrefix(p, "/")` 恒返回 `false`，所有后台路由与 API 全部返回假 404，管理员被彻底锁死。见附录测试 A.3。
- **修复建议**：入口加 `s.settingsMu.Lock(); defer s.settingsMu.Unlock()`，计算 `nextStatusPageEnabled` 并补充状态页开启时禁止 `admin_path == "/"` 或 `portal_path == "/"` 的 400 校验。

---

## 三、中危问题详解

### [B-M01] `ipgeo.validateBundle` 调用 `newXDBSearcherFromReader` 参数错位
- **位置**：`internal/master/ipgeo/update.go:314, 320`
- **根因**：函数签名为 `newXDBSearcherFromReader(r, wantIPv6, expectedHash, strictHash, fallbackTempDir...)`，`validateBundle` 将 `fallbackTempDir` 误传给第 3 参数 `expectedHash`，实际未传 `fallbackTempDir`。Docker `--read-only` 容器下 `/tmp` 不可写时，在线更新 IP 库直接报 `permission denied`。
- **修复建议**：改为 `newXDBSearcherFromReader(bytes.NewReader(raw), false/true, "", false, fallbackTempDir)`。

### [B-M02] `ipgeo` 懒加载路径未初始化 LRU 缓存
- **位置**：`internal/master/ipgeo/geo.go:488-510`
- **根因**：`loadDatasetFromDir` 返回的 `ds.cache` 为 `nil`；`swapDataset` 会初始化 `next.cache = newLRUCache(s.cacheCapacity)`，但正常启动首次懒加载走的 `swapDatasetIfUnloaded` 遗漏了初始化。在首次 `Update()`/`Rollback()` 前，所有 `LookupBatch` 全量穿透磁盘 `pread` 与 ASN 二分查找，`Info().CacheSize` 恒为 0。见附录测试 A.4。
- **修复建议**：在 `swapDatasetIfUnloaded` 调用 `next.initRef()` 前补 `if next.cache == nil { next.cache = newLRUCache(s.cacheCapacity) }`。

### [B-M03] `iplist.FileStore.LoadCompiled` 未校验文件 SHA-256
- **位置**：`internal/master/iplist/storage.go:177-185`
- **根因**：`LoadCompiled` 调用了未校验哈希的 `fs.Read(sha)` 而非 `fs.ReadVerified(sha)`。若 `<sha>.txt` 损坏或断电截断（且 `Write` 未 `Sync`），`ParseCompiledList` 会静默跳过损坏行并将残缺/空名单写入 `fs.cache[sha]` 长期缓存。
- **修复建议**：改用 `fs.ReadVerified(sha)`，在 `Write` 落盘前补 `tmp.Sync()`，并在 `LoadCompiled` 写入缓存前增加与 `Write` 一致的容量保护。

### [B-M04] VLESS XHTTP 上下行分离未清除源站自签证书固定字段
- **位置**：`internal/master/subscription/proto_vless.go:326-339`
- **根因**：源站使用自签证书时 `parseVLESSNode` 会写入 `Insecure`/`PinSHA256`/`PubKeySHA256`/`CertPEM`；随后 `applyXHTTPSplit` 将上行入口改为 CDN 域名但未清空这些字段，导致 URI 输出 `pcs=<源站SHA256>`、Clash 输出 `fingerprint: <源站SHA256>`，客户端连 CDN 时 TLS 固定校验必然失败。见附录测试 A.5。
- **修复建议**：在 `applyXHTTPSplit` 中清空 `n.Insecure = false`、`n.PinSHA256 = ""`、`n.PubKeySHA256 = ""`、`n.CertPEM = ""`。

### [B-M05] `hub.pushInitialConfig` 遗漏 `recordNodeIssuedScope`
- **位置**：`internal/master/hub/config_sync.go:152-158`
- **根因**：`pushConfigOnce`（L237）在下发配置后记录 `recordNodeIssuedScope`，但 `pushInitialConfig` 未调用。导致：① 每次 Agent 重连确认配置时 `confirmNodeAppliedScope` 必因 `pending[rev]` 未命中而触发一次冗余全量 `BuildForNodeDetailed`；② 若确认前管理员移除某用户，该用户在初始版本期间合法产生的流量/在线 IP 会被 H13 授权校验误丢弃。
- **修复建议**：在 `config_sync.go:157` `sess.sendMessage` 成功后补 `h.recordNodeIssuedScope(nodeID, res.Config)`。

### [B-M06] `broadcastLatestOnlineIPPolicy` 对空闲/旧版 Agent 无重发节流
- **位置**：`internal/master/hub/v9b_online_ip.go:526-540`
- **根因**：空闲节点不发 `online_ip.report`、旧版 Agent 上报 `PolicyRevision=0`，故 `nodeAckedRev[nid] < pol.Revision` 长期成立；任意活跃节点每次上报都会向全部空闲/旧版节点无节流重发相同策略帧（已记录的 `nodeSentRev` 从未读取），N 个活跃节点 × M 个空闲节点产生 O(N×M) 帧放大。
- **修复建议**：增加 `nodeSentAt map[int64]time.Time` 并启用 `nodeSentRev`，当 `!forceAll` 且 `nodeSentRev[nid] >= pol.Revision` 时按 30s–60s 退避重发。

### [B-M07] `errlog.Collector` 告警去重表无硬上限保护
- **位置**：`internal/master/errlog/collector.go:488-501`
- **根因**：`recentHits` 与 `lastAlertDay` 超过 2048 条时仅按 10 分钟 / 当日清理，窗口内大量不同指纹错误无法回收，导致内存无界增长并在持 `alertMu`/`flushMu` 时退化为 O(N²) 全表遍历。
- **修复建议**：按时间清理后仍超硬上限（如 4096）时执行截断/重置并配合 `lastPruneAt` 节流清理频率。

### [B-M08] `alerts.Service.Stop()` 等待顺序倒置导致 `WaitGroup` 竞态及潜在阻塞
- **位置**：`internal/master/alerts/service.go:210-216`、`internal/master/alerts/monitors.go:35-65`
- **根因**：`Stop()` 先 `s.wg.Wait()` 后 `s.monWg.Wait()`，但监控协程会调用 `s.Emit` -> `s.wg.Add(1)`，退出时可能触发 `WaitGroup` 竞态/panic；且监控循环未监听 `s.baseCtx.Done()`，若未先取消 `Start(ctx)` 的 `ctx` 直接调 `Stop()` 将永久阻塞。
- **修复建议**：监控循环同时监听 `ctx.Done()` 与 `s.baseCtx.Done()`；`Stop()` 改为先 `s.baseCancel()` → `s.monWg.Wait()` → `s.wg.Wait()`。

### [B-M09] `certs.renewCertSync` 超时失败时用已过期 `ctx` 发告警
- **位置**：`internal/master/certs/acme_tasks.go:267`
- **根因**：L260/L262 已改用 `context.Background()` 写库与审计，但 L267 仍传已超时的 `ctx` 给 `alerts.Emit`，导致 `ListAlertChannels(ctx)` 报 `DeadlineExceeded`、`cert_renew_failed` 告警静默丢失。
- **修复建议**：改用 `context.WithTimeout(context.Background(), 5*time.Second)` 触发告警。

### [B-M10] `backup.finishUploadResult` 超时失败时用已过期 `ctx` 发告警
- **位置**：`internal/master/backup/remote_ops.go:219, 248`
- **根因**：L268 已构造 `context.WithoutCancel(ctx)` 的 `metaCtx` 持久化元数据，但 L248（及 L219）仍用已过期 `ctx` 调用 `alerts.Emit`，导致上传超时时 `backup_upload_failed` 告警静默丢失。
- **修复建议**：将 `metaCtx` 提前并在 L219、L248 传入 `alerts.Emit(metaCtx, ...)`。

### [B-M11] `DeleteNode` 级联删除跨节点中转后未递增中转节点 `revision`
- **位置**：`internal/master/store/nodes.go:304-359`、`internal/master/server/nodes.go:459`
- **根因**：删除落地/中间节点时，SQLite 外键级联删除了其他节点指向该节点的 `forwards` 记录，但 `DeleteNode` 未像 `DeleteInboundWithRelays` 那样用 `WITH RECURSIVE` 收集受影响中转节点并在同事务递增其 `revision`，`handleDeleteNode` 亦未推送新配置，导致中转节点 Agent 残留失效转发监听。
- **修复建议**：在 `DeleteNode` 事务内删除前递归收集所有受影响的跨节点 `node_id`，删除后同事务 `bumpNodesRevisionTx` 并返回供 `handleDeleteNode` 触发推送。

### [B-M12] `DeleteUserPlan` 与 `SetUserPlanDisabled` 缺少单写事务、`RowsAffected` 校验与事务内 `revision` 递增
- **位置**：`internal/master/store/user_plans_usage.go:150-169, 429-457`
- **根因**：两函数未包在单写事务内、未校验 `RowsAffected() == 0` 返回 `ErrNotFound`，且未在事务内递增节点 `revision`（依赖上层 `server` 事后 `applyChange`），若中间崩溃或请求取消，重连 Agent 将继续放行已删/停用套餐用户。
- **修复建议**：改为 `BeginTx` 单写事务，校验 `RowsAffected`，同事务递增受影响节点 `revision`。

### [B-M13] 状态页模式下 `/healthz` 的数据库不可用分支漏检 `ClientIP(r).IsLoopback()`
- **位置**：`internal/master/server/server.go:591-598`
- **根因**：正常分支（L600）同时校验 `remoteAddr(r).IsLoopback() && ClientIP(r).IsLoopback()`，但 L592 `UnavailableError() != nil` 分支仅校验 `!remoteAddr(r).IsLoopback()`，单镜像内置 Nginx 经 `127.0.0.1` 转发外网 `/healthz` 时会返回 `503 database_unavailable` 暴露 ZProxy 指纹。
- **修复建议**：L592 改为 `if s.StatusPageEnabled() && !(remoteAddr(r).IsLoopback() && ClientIP(r).IsLoopback())`。

### [B-M14] `handleSetLogLevel` 定时器回调缺代次校验
- **位置**：`internal/master/server/system_logs.go:629-659`
- **根因**：旧 `debugResetTimer` 到期尚未拿锁时，若新请求抢先开启新一轮 Debug 窗口，`timer1.Stop()` 返回 `false` 后旧回调拿到锁直接将日志级别重置为 Info 并清零 `debugExpiresAt`，同时丢失新定时器引用。
- **修复建议**：增加 `debugTimerGen uint64`（受 `logLevelMu` 保护），回调中校验 `s.debugTimerGen == gen` 才执行重置。

---

## 四、低危问题详解

- **[B-L01]** `internal/master/iplist/cidr.go:597-598, 629-632`：`CompileFromPrefixes` 与 `ParseCompiledList` 用 `p.Addr().Unmap().Is4()` 判定 IPv4 后仍将未解映射的 `::ffff:1.2.3.0/120` 传入 `prefixToV4Range(p)` 触发 `As4()` panic。建议抽取 `normalizePrefix` 统一处理 `Is4In6()`（`bitsLen -= 96`）。
- **[B-L02]** `internal/master/backup/remote_ops.go:309-318`：`RestoreFromRemote` 校验 `cfg.Validate(true)` 未代入 `passphraseOverride`，当 `secret.key` 失效导致库中口令无法解密时，显式传恢复口令仍被误拒。建议对副本赋 `validateCfg.Passphrase = passphrase` 后再校验。
- **[B-L03]** `internal/master/certs/acme_tasks.go:384-398`：`CheckRenewals` 未用 `defer` 释放 `busyCerts[c.ID]`，若 `renewCertSync` 发生 panic 被 `safego.Run` 捕获，该证书将永久保持 busy。建议将单证书处理封装进匿名函数并用 `defer` 释放。
- **[B-L04]** `internal/master/auth/crypto.go:71-91`：`loadOrCreateSecretKey` 直接 `O_CREATE|O_EXCL` 写目标文件且未 `fsync`，首次并发启动或断电可能留下 0 字节/半写文件。建议写临时文件 + `Chmod(0o600)` + `Sync()` + `os.Link(tmp, path)` 原子排他创建。
- **[B-L05]** `internal/master/store/ip_blocks_settings.go:277-285`：`SaveIPBlockRevision` 直接无条件覆盖 `settings`，并发 `nextRevision` 乱序落库会导致重启后水位倒退（对比 `SaveIPListRevision` 已修复）。建议改为条件单调递增 `ON CONFLICT` 并调用 `onSettingWritten`。
- **[B-L06]** `internal/master/store/inbounds.go:136-147, 184-195`：`ListInboundsByNode` 与 `ListAllInbounds` 在循环内逐入站查 `inbound_users` 与 `user_ports`（`2N+1` 次查询），建议按 500 分块批量查询回填，降至 3 次查询。
- **[B-L07]** `internal/master/server/` 12 处 500 响应传入 `nil`/错变量/空 `r`：`auth.go:155`、`auth_totp.go:71`、`config_history.go:338`、`inbounds.go:211,410`、`forwards_ops.go:216,274`、`certificates.go:516`、`ip_lists.go:573`（应传 `rerr`）、`diag.go:218`（应传 `errors.New(parsed.Error)`）、`backup.go:434`（`writeRestoreError` 传 `r=nil`）、`relays.go:510`（`writeRelayError` 传 `r=nil`）。建议补传真实错误与 `*http.Request`，避免丢失根因及重复记录 `error_logs`。
- **[B-L08]** `internal/master/server/server.go:714-739`、`ip_block_manager.go:158-174`：优雅停机未调用 `s.ipBlock.Stop()`，当库中仅有永久封禁时 `runExpiryWatcher` 已退出，防抖推送定时器可能在关停后触发。建议在 `Server.Run` 补 `defer s.ipBlock.Stop()`。
- **[B-L09]** `internal/master/server/ip_blocks.go:220-222`：`handleCreateIPBlocks` 未对 `duration_min` 设上限，超大值会引起 `int64` 乘法溢出。建议对齐 `sub_security_handlers.go` 限制 `<= 525600`。

---

## 五、全范围覆盖矩阵（含无问题模块说明）

| 模块 / 分组 | 结论 | 审查要点 |
|---|---|---|
| `cmd/master` | **已审，无问题** | CLI 子命令、root/非 root SQLite 属主保护、启动与 `defer` 逆序关停、`bgWg.Wait()` 与 `st.Close()` 顺序、恢复回调与 watchdog |
| `migrations/sqlite`（00001–00052） | **已审，无问题** | 全量 46 个迁移 Up/Down 可逆性、外键/索引/列一致性、00047 旧库 `trusted_proxies_cloudflare` 升级兼容 |
| `internal/master/config` | **已审，无问题** | YAML/Env 优先级、`trustedProxyState` 原子快照、容器/宿主机网桥识别、IPv4-in-IPv6 掩码归一、Cloudflare 开关 |
| `internal/master/auth` | 1 低（B-L04） | 会话缓存 `sessionCacheGen`/`restoreGen`/`auth_epoch`/`credential_version` 并发一致性、TOTP 步长防重放、v2 HMAC/v1 恢复码兼容、限流/并发锁与内存上限 |
| `internal/master/safehttp` | 1 高（B-H01） | 默认 `Proxy=nil`、单次解析防 DNS Rebinding、重定向跳数与 HTTPS 强制、`RedactURL` 脱敏 |
| `internal/master/install` | **已审，无问题** | `ValidateMasterURL` 防注入、POSIX sh/BusyBox 兼容、Ed25519 清单验签、原子替换与 `.prev` 保护、`umask 077` |
| `internal/master/configbuild` | **已审，无问题** | 确定性证书错误跳过与非确定性错误中止、节点超额禁用、端口范围中转展开、PK1 过滤、XHTTP PROXY protocol、`CapRouting` 兼容、出站成环检测 |
| `internal/master/hub`（非流量部分） | 2 中（B-M05, B-M06） | 锁序一致无死锁、H08 令牌代次校验、M19 升级状态机单调推进、会话关闭/踢出与 `LogBroker` 清理 |
| `internal/master/errlog` | 1 中（B-M07） | 按需休眠定时器、Pause/Resume 串行化、写库失败回灌、slog 脱敏与防递归 |
| `internal/master/plans` | 1 高（B-H02） | 锁外回调派发、乐观并发控制、`pendingKills` 失败重试 |
| `internal/master/backup` | 1 中（B-M10）、1 低（B-L02） | 分块 AES-256-GCM+scrypt、2 GiB gzip 炸弹限制、H02/M31 恢复事务日志与崩溃回滚、SEC-05 掩码密钥与 SigV4 |
| `internal/master/certs` | 1 中（B-M09）、1 低（B-L03） | ACME HTTP/DNS-01 流程、私钥加密存储、并发任务去重与证书引用保护 |
| `internal/master/alerts` | 1 中（B-M08） | 去重冷却、`safehttp` 防 SSRF、Webhook/Telegram 脱敏与超时、分批清理 |
| `internal/master/routing` | **已审，无问题** | 出站凭据加解密与脱敏、GeoService `safehttp` + 128 MiB 上限 + protobuf 校验原子替换、WARP 并发去重 |
| `internal/master/releasesync` | **已审，无问题** | 非阻塞互斥与冷却、Ed25519 验签前置 fail-closed、128 MiB 限制与 SHA-256 校验、暂存原子提交 |
| `internal/master/updatecheck` | **已审，无问题** | 后台调度退出、手动冷却、4 MiB 限制、URL 白名单与告警去重 |
| `internal/master/iplist` | 1 中（B-M03）、1 低（B-L01） | `fetch.go` 无代理防 Rebinding、10 MiB 限制与 URL 脱敏；CIDR 合并与快照哈希 |
| `internal/master/ipgeo` | 2 中（B-M01, B-M02） | xdb 向量索引与段偏移校验、匿名文件 `ReadAt` 无锁并发、dataset 引用计数与热更新无 FD 泄漏、249 国家码 |
| `internal/master/subscription` | 1 中（B-M04） | Clash/Sing-box/Surge/URI/Shadowrocket/Stash/Hiddify 全渲染与注入清洗、全协议与能力矩阵一致 |
| `internal/master/store`（非扣费/流量） | 2 中（B-M11, B-M12）、2 低（B-L05, B-L06） | WAL/FK/分批让锁、恢复双 `restoreGen` 屏障、无 SQL 注入、无 `rows.Close`/`rows.Err` 泄漏、`config_history` 敏感脱敏 |
| `internal/master/server`（全部 83 文件） | 1 高（B-H03）、2 中（B-M13, B-M14）、3 低（B-L07～B-L09） | 鉴权/CSRF/Cookie/门户隔离/状态页脱敏/请求体上限/批量幂等/诊断包脱敏/全协议校验均完备 |

---

## 附录：关键问题的最小可复现失败测试

### A.1 B-H01（`internal/master/safehttp`）
```go
func TestBH01_IPv6ZoneBypass(t *testing.T) {
	if !IsBlockedIP(netip.MustParseAddr("64:ff9b::169.254.169.254%eth0"), false, false) {
		t.Fatal("NAT64 with zone bypassed strict SSRF block")
	}
	if !IsBlockedIP(netip.MustParseAddr("fd00:ec2::254%eth0"), true, false) {
		t.Fatal("AWS IPv6 IMDS with zone bypassed cloud metadata block")
	}
}
```

### A.2 B-H02（`internal/master/plans`）
```go
// 复现思路：分配 Plan A (priority=1, 月重置) 与 Plan B (priority=2) 给同一用户/入站；
// 第 1 周期 Plan A 用尽 → EvaluateAll 置 exhausted 且 deactivated_at = T1 > 0；
// 时钟拨至第 2 周期 → EvaluateAll 置 Plan A 为 active，断言 upA.DeactivatedAt == 0（当前仍为 T1，导致新周期流量误扣 Plan B）。
```

### A.3 B-H03（`internal/master/server`）
```go
// 复现思路：
// 1. PUT /api/settings 将 admin_path 改为 "/adm1"、portal_path 改为 "/prt1"（记录 historyID1，before 含 admin_path="/"）
// 2. PUT /api/settings 开启 status_page_enabled=true
// 3. POST /adm1/api/config-history/{historyID1}/rollback {"target":"before"}
// 断言返回 400（当前返回 200 且后续所有管理 API 与页面均返回假 404）。
```

### A.4 B-M02（`internal/master/ipgeo`）
```go
func TestBM02_LazyLoadInitializesLRUCache(t *testing.T) {
	svc := Open(bundledDir, t.TempDir(), slog.Default())
	defer svc.Close()
	_ = svc.LookupBatch([]string{"114.114.114.114"})
	if got := svc.Info().CacheSize; got != 1 {
		t.Fatalf("expected CacheSize=1 after lookup, got %d", got)
	}
}
```

### A.5 B-M04（`internal/master/subscription`）
```go
// 复现思路：构造绑定自签证书（Source="selfsigned"）的 VLESS XHTTP 入站 + XHTTPSplitDetail(CDNHost="cdn.example.com")；
// ExpandNodes + Render(TargetClash, nodes) / Render(TargetURI, nodes)；
// 断言输出不含源站证书指纹 fingerprint / pcs=（当前错误保留源站自签指纹导致连 CDN 必失败）。
```
