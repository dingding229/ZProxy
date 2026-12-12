# ZProxy v1.0.0 发布前最终审核报告（FA-B：主控 HTTP / API / 鉴权）

- **审查基线**：`int19`（`2b52c14`）
- **审查工作区**：`/Volumes/SSD/项目/ZProxy/.wt/w11`
- **审查方式**：只读逐文件细读（不修改源码、不提交 git、未占用测试服务器回归槽位）
- **审查范围**：`internal/master/auth`（5 文件）、`internal/master/config`（2 文件）、`internal/master/safehttp`（1 文件）、`internal/master/server`（83 文件），共计 **91 个非测试 Go 源文件**。
- **审查维度**：正确性与边界、并发与竞态、数据一致性、资源泄漏与 CPU/内存开销、安全（鉴权/隔离/SSRF/脱敏）、错误被吞、日志质量（关键上下文字段、错误上下文、日志级别）以及日志泄露令牌/密码/密钥。
- **总体结论**：共核实 **37 项问题**（**3 高 / 16 中 / 18 低**），其余 **48 个文件确认「已审，无问题」**。建议发版前优先修复 **3 项高危**（入站/节点删除漏推路由与屏蔽规则、套餐授权用户访问日志/统计漏节点）以及影响会话安全与隐藏路径保密的中危项（`FA-B-M01`、`FA-B-M02`、`FA-B-M03`、`FA-B-M12`、`FA-B-M15`）。

---

## 一、问题汇总表

| 编号 | 严重度 | 位置 | 类别 | 一句话概要 |
|---|---|---|---|---|
| **FA-B-H01** | **高** | `server/inbounds.go:477-498` | 数据一致性 | 删除入站后才查 `ListNodeIDsAffectedByInbound`，外键 `ON DELETE SET NULL` 已清空引用，受影响路由节点永不更新 |
| **FA-B-H02** | **高** | `server/nodes.go:461-479` | 数据一致性 | 删除节点未查 `ListNodeIDsAffectedByTargetNode` 且未触发 `ipBlock`/`ipList` 推送，路由与屏蔽配置漂移 |
| **FA-B-H03** | **高** | `server/user_access.go:161-180`、`access_stats.go:188-205` | 正确性 | 仅通过套餐（`plan_inbounds`）授权的用户查询访问日志/导出/统计时漏查对应节点（另见关联 `store.AffectedNodeIDsForUser`） |
| **FA-B-M01** | **中** | `auth/auth.go:511-546` | 并发/安全 | `Authenticate` 缓存命中触发 `ReadAuthEpoch` 期间并发注销或恢复库，未复核 `sessionCacheGen`/`restoreGen` 可放行旧会话并污染 `lastAuthEpoch` |
| **FA-B-M02** | **中** | `server/portal.go:397-416` | 数据一致性/吞错 | `withPortalAuth` 在 GET 路径绕过 `writeBarrier` 与 `db_instance_id` 直接 `DeleteUserSessionByHash` 且吞掉错误 |
| **FA-B-M03** | **中** | `server/portal_auth.go:295-339` | 安全/吞错/日志 | `verifyPortalTOTPOrRecovery` 吞掉解密与 DB 错误，并将内部故障当 401 计入登录失败/锁定，日志缺 `request_id`/`op` |
| **FA-B-M04** | **中** | `server/xhttp_split.go:84-99` | 正确性 | `validateSplitHost` 先拒 `:` 再解析 IP，导致合法 IPv6 分离主机全部被 400 拒绝，去括号代码成死代码 |
| **FA-B-M05** | **中** | `server/probes_targets.go:43-49,130-140,245-255` | 吞错/日志 | `resolveProbeTargetInput` 吞掉非 `ErrNotFound` DB 错误并由调用方返回无日志 500 |
| **FA-B-M06** | **中** | `server/forwards.go:267-270`、`probes.go:213-216`、`relays.go:480,510` | 日志不足 | 多处 500/502 向 `serverError*` 传入 `nil` 错误或丢弃调用方 `op`/`ref_id`/`node_id` |
| **FA-B-M07** | **中** | `server/users.go:368-413` | 数据一致性 | `handleUpdateUser` 修改用户状态已提交后若 `UpdateUserOnlineIPLimit` 失败，跳过 `applyChange` 与断连 |
| **FA-B-M08** | **中** | `server/plans_user.go:232-245` | 数据一致性 | `handleDeleteUserPlan` 删除用户有效套餐后未对失权节点发送 `TypeConnKill` 断开活跃长连接 |
| **FA-B-M09** | **中** | `server/sub_security.go:120-133` | 并发/一致性 | `subSecurityManager.Reload` 未递增 `banGen`，与 `ListActiveBans` 并发时旧库快照可回填覆盖新库 |
| **FA-B-M10** | **中** | `server/sub_security_handlers.go:69-72,105-109,145-152` | 错误处理/信息泄露 | 订阅安全管理接口将 SQLite 持久化错误映射为 400 并直接透传原始 `err.Error()` |
| **FA-B-M11** | **中** | `server/access_stats.go:121` | 正确性 | `handleAccessStats` 默认时区读取 OS `time.Local` 而非面板配置的 `LoadTimezone(ctx)` |
| **FA-B-M12** | **中** | `server/settings.go:635`、`config_history_handlers_system.go:391` | 安全/日志泄露 | `admin_path` 修改与回滚日志打印隐藏后台路径明文，落入 `master.log` 并随 `diagnostics.zip` 泄露 |
| **FA-B-M13** | **中** | `server/backup.go:63-85`、`backup_remote.go:145-162` | 并发/一致性 | 备份与异地备份设置写入未加 `s.settingsMu` 锁，与 `handlePutSettings`/历史回滚并发可丢更新或字段交错 |
| **FA-B-M14** | **中** | `server/config_history_handlers_routing.go:343-347,362-366` | 稳定性/泄漏 | 套餐回滚后台协程未判空 `s.hub`（潜在进程 panic）且未绑定 `s.baseCtx`/`s.bgWg` |
| **FA-B-M15** | **中** | `server/port_guard.go:420-426,530-561` | 并发/一致性 | 关闭端口防护时在获取 `nodeLock` 前检查 `nodeOnline` 存在 TOCTOU，刚重连节点可能漏收关闭指令 |
| **FA-B-M16** | **中** | `server/routing.go:262,277-284,339-346` | 正确性 | 创建/更新出站未归一化 `node_id=0` 且未校验节点存在性，触发外键冲突返回 500 |
| **FA-B-L01** | **低** | `server/admin_path.go:167-175` | 安全/隔离 | 自定义 `admin_path` 改写未排除 `/api/portal/*`，可经 `<admin_path>/api/portal/*` 绕过 `portal_path` 隔离 |
| **FA-B-L02** | **低** | `server/auth.go:369` | 正确性/日志 | `writeBarrierCategory` 匹配 `/api/portal/login`，与实际路由 `/api/portal/auth/login` 不符导致归类失准 |
| **FA-B-L03** | **低** | `server/portal_overview.go:75,85,150` | 吞错/日志 | 门户订阅预览吞掉 `BuildNodesForUser` 错误；概览错误日志缺 `request_id`/`op`/`ip` |
| **FA-B-L04** | **低** | `server/reqid.go:159` | 日志不足 | `withRecover` 位于 `withAPIGuard` 外层，panic 日志中 `admin` 字段恒为空 |
| **FA-B-L05** | **低** | `server/nodes.go:401-406` | 吞错/性能 | 节点配额触发中转更新时吞掉 `BumpNodeRevision` 错误且逐节点循环写库 |
| **FA-B-L06** | **低** | `server/relays.go:287,414`、`nodes.go:195-209` | 资源/性能 | 推荐中转端口 `node_ids` 无数量上限；`handleGetNode` 空转发出多余 `ForwardTrafficTotals` 与重复链解析 |
| **FA-B-L07** | **低** | `server/nodes_ops.go:217-230` | 安全 | 安装/卸载命令模板中 `base` URL 未加单引号，异常 Host/URL 含 shell 元字符存在命令拼接风险 |
| **FA-B-L08** | **低** | `server/upgrades.go:204-205,338`、`probes.go:209-210` 等 | 日志/规范 | 多处 502 双重记 Warn+Error 日志、透传原始 `err.Error()`、多处二次读错误静默吞掉及 `time.Now()` 混用 |
| **FA-B-L09** | **低** | `server/users.go:247-249,478-483` | 吞错/性能 | 重置凭据/新建用户吞掉受影响节点查询错误，且未合并去重导致重复 `applyChange` |
| **FA-B-L10** | **低** | `server/users_batch.go:790-822` | 正确性 | 批量续期 `dry_run` 预览未校验 2100-12-31 上限，与正式执行结果不一致 |
| **FA-B-L11** | **低** | `server/sub_security.go:384,450` | 并发 | `ManualBan`/`ListActiveBans` 未经 `currentTime()` 持锁读取 `m.now` |
| **FA-B-L12** | **低** | `server/stats.go:246-276` | 资源/日志 | `handleListAllConns` 无并发信号量上限，且静默吞掉非离线 Agent RPC/解码错误 |
| **FA-B-L13** | **低** | `server/user_access_export.go:100,104-113` | 安全/吞错 | CSV 防注入未转义前导 `\n`，且 `cw.Flush()` 未检查 `cw.Error()` |
| **FA-B-L14** | **低** | `server/v9c_access_rules.go:204,212,265,289,365` | 边界/吞错 | 访问规则 `name`/`remark` 缺长度校验；重排后 `ListAccessRules` 错误被吞 |
| **FA-B-L15** | **低** | `server/port_guard.go:247-255`、`ipgeo.go:86-87`、`routing_geodata.go:174,180`、`routing_warp.go:179-180` | 日志不足 | `port_guard.scan` 传 `nil` err；四处 502 双重记 Warn+Error 且 Error 缺 `node_id`/`kind` |
| **FA-B-L16** | **低** | `server/ip_list_manager.go:137-153,167-176`、`ip_block_manager.go:539-584,1002` | 一致性/生命周期 | `ipListManager.nextRevision` 写失败未推内存水位、`Start` 协程未入 `bgWg`；`ipBlockManager` 先写版本再判能力并吞发送/事件错误 |
| **FA-B-L17** | **低** | `server/ip_list_manager.go:811-814`、`port_guard_manager.go:196-199`、`ip_blocks.go:531-535` | 正确性/错误处理 | 错误文本按字节 `[:300]` 截断可破坏中文 UTF-8；`handlePutIPBlockSettings` 将 DB 错当 400 返回 |
| **FA-B-L18** | **低** | `server/logs.go:62-66`、`system_logs.go:559-563,644,685`、`config_history_handlers_routing.go:226`、`diag.go:207-218`、`backup_remote.go:248,253-254` | 吞错/日志/资源 | `logs.go` 传 `nil` err；`readTailLines` >512KiB 单行截断后续最新日志；`recordAudit` 与 `restoreRouteSetFromHistory` 吞错；`debugResetTimer` 停机未停；`diag`/`backup_remote` 双重日志且缺 ID |

---

## 二、高危问题详解

### [FA-B-H01] `handleDeleteInbound` 在删除入站后才查询受影响路由节点，导致路由节点永不收到配置更新
- **严重度**：高
- **位置**：`internal/master/server/inbounds.go:477-498`
- **触发条件**：管理员删除一个被其他节点分流规则集引用的 `node` 类型出站目标入站（`outbounds.target_inbound_id = id`）。
- **后果**：第 477 行 `DeleteInboundWithRelays(r.Context(), id)` 执行 `DELETE FROM inbounds WHERE id = ?`。由于 `migrations/sqlite/00014_routing_outbounds.sql:7` 定义了 `target_inbound_id INTEGER REFERENCES inbounds(id) ON DELETE SET NULL`，SQLite 在删除瞬间即将 `outbounds.target_inbound_id` 置空。第 496 行随后调用 `s.store.ListNodeIDsAffectedByInbound(r.Context(), id)` 必然返回空切片，受影响路由节点的 `revision` 不递增且不推送新配置，节点持续将流量路由到已删除的入站。
- **建议修法**：在 `DeleteInboundWithRelays` 之前先查询 `routingNodes, err := s.store.ListNodeIDsAffectedByInbound(r.Context(), id)`（或直接在 `DeleteInboundWithRelays` 事务内删除前收集并同事务递增其 `revision`），删除成功后调用 `s.applyChange(r.Context(), routingNodes...)`。

### [FA-B-H02] `handleDeleteNode` 漏推受影响路由节点以及 IP 屏蔽 / IP 名单变更
- **严重度**：高
- **位置**：`internal/master/server/nodes.go:461-479`
- **触发条件**：删除一个被其他节点 `node` 类型出站引用的落地节点，或删除被 IP 屏蔽/指定节点 IP 名单引用的节点（`DeleteNodeWithAffected` 会将范围变空的 `ip_lists` 自动停用）。
- **后果**：与 `handleUpdateNode`（L422-429）不同，`handleDeleteNode` 从未调用 `ListNodeIDsAffectedByTargetNode`（且必须在 `DeleteNodeWithAffected` 之前查，否则级联删除 `inbounds` 触发 `ON DELETE SET NULL` 导致查不到），也未调用 `s.ipBlock.SchedulePushAll()` / `s.ipList.SchedulePushAll()`，导致其余节点残留指向已删节点的出站与过期屏蔽规则。
- **建议修法**：在 `DeleteNodeWithAffected` 之前查询 `routingNodes, err := s.store.ListNodeIDsAffectedByTargetNode(r.Context(), id)`；删除成功后执行 `s.applyChange(r.Context(), routingNodes...)`，并在非空时触发 `s.ipBlock.SchedulePushAll()` 与 `s.ipList.SchedulePushAll()`。

### [FA-B-H03] 仅通过套餐（`plan_inbounds`）授权的用户查询访问日志、导出与访问统计时漏查对应节点
- **严重度**：高
- **位置**：`internal/master/server/user_access.go:161-180`、`internal/master/server/access_stats.go:188-205`
- **触发条件**：用户通过套餐（`user_plans` + `plan_inbounds`）获得某节点上非 `all_users` 入站的权限，但未加入 `inbound_users`；管理员调用 `GET /api/users/{id}/access`、`GET /api/users/{id}/access/export` 或 `GET /api/access-stats?user_id={id}` 且未显式传 `node_id`。
- **后果**：`userNodeSet` 与 `nodeSet` 仅遍历 `inb.AllUsers` 和 `inb.UserIDs`（来源于 `inbound_users`），完全忽略套餐绑定的入站，导致查询跳过对应节点，返回空访问日志、空 CSV 导出或全零访问统计。
- **关联提醒**：`users.go:29`（`affectedNodeIDsForUserAll`）与 `users.go:247,478` 调用的 `store.AffectedNodeIDsForUser`（`internal/master/store/users.go:248-276`）同样遗漏 `plan_inbounds`，停用/删除/重置凭据时可能遗漏仅按套餐授权节点的配置下发与断连。
- **建议修法**：在 `user_access.go` 与 `access_stats.go` 构造目标节点集合时，合并该用户所有 `user_plans JOIN plan_inbounds JOIN inbounds` 对应的 `node_id`（建议含历史状态套餐以覆盖历史日志查询）；同步检查补齐 `store.AffectedNodeIDsForUser`。

---

## 三、中危问题详解

### [FA-B-M01] `auth.Authenticate` 缓存命中触发 `ReadAuthEpoch` 期间并发失效/恢复可放行旧会话并污染 `lastAuthEpoch`
- **位置**：`internal/master/auth/auth.go:511-546`
- **触发条件**：请求 A 命中 `sessionCache` 且 `needEpochCheck == true`，释放 `RLock` 执行 `s.store.ReadAuthEpoch(ctx)`；期间协程 B 执行 `Logout` / `InvalidateSession*` / `InvalidateAdminSessions`（递增 `sessionCacheGen` 并删缓存，不改 `auth_epoch`），或数据库恢复触发 `InvalidateAllSessions()`（递增 `sessionCacheGen` 且置 `authEpochInit = false`）。
- **后果**：`ReadAuthEpoch` 返回后 `changed` 为 `false`，L525 未重新比对 `s.sessionCacheGen == gen` 与 `s.store.RestoreGeneration() == restoreGen`，导致请求 A 直接返回已被撤销或属于旧库代次的 `ce.admin`；若期间发生恢复，还会把恢复前旧库的 `epoch` 写回 `s.lastAuthEpoch` 并将 `s.authEpochInit` 置为 `true`。
- **建议修法**：在 L525 持写锁后先检查 `s.store.RestoreGeneration() != restoreGen`（直接置 `cacheValid = false` 且不回写 `lastAuthEpoch`/`authEpochInit`）以及 `s.sessionCacheGen != gen`（置 `cacheValid = false` 并刷新 `gen` 回退直查库）。

### [FA-B-M02] `withPortalAuth` 在 GET 路径绕过 `writeBarrier` 与 `db_instance_id` 直接删会话且吞错
- **位置**：`internal/master/server/portal.go:397-416`
- **触发条件**：门户 GET 请求携带过期/禁用用户的会话 Cookie，且恰逢数据库恢复切换。
- **后果**：紧随其后的 `TouchUserSessionForInstance`（L418-425）已按 N07 纳入 `writeBarrier` 并校验 `db_instance_id`，但 L398/405/413 的 `_ = s.store.DeleteUserSessionByHash(...)` 直接裸写库且吞掉错误；若旧库已过期/禁用的 `tokenHash` 在恢复库中有效，会在新库误删会话，且写失败无日志。
- **建议修法**：经 `s.writeBarrier.AcquireCategory("portal_cleanup")` 并校验 `db_instance_id` 后再删除，失败记录 `Debug`/`Warn` 日志（含 `request_id`、`err`）。

### [FA-B-M03] `verifyPortalTOTPOrRecovery` 吞掉解密与 DB 错误并将内部故障计入 401 锁定
- **位置**：`internal/master/server/portal_auth.go:295-339`
- **触发条件**：`secret.key` 不匹配/密文损坏导致 `auth.DecryptSecret` 失败（L299），或 `getTOTPKey` / `ConsumeUserTOTPStep` / `ConsumeUserRecoveryCode`（L303、320、325、335）发生错误。
- **后果**：`DecryptSecret` 与两处 `ConsumeUserRecoveryCode` 错误被完全吞掉无日志；函数仅返回 `ok bool`，调用方 `handlePortalLoginTOTP`（L220-231）将服务端故障当作 `401 invalid_totp` 并累加 `limiter.RecordFailure` 与 `recordFail` 锁定用户，违背 L10 约定；L304/320 日志亦缺少 `request_id`、`op`。
- **建议修法**：签名改为返回 `(usedRecovery bool, left int, ok bool, err error)`，将解密/DB 非预期错误向上返回，由调用方统一走 `s.serverError` 返回 500 且不计入登录失败。

### [FA-B-M04] `validateSplitHost` 先拒冒号导致合法 IPv6 分离主机被无条件拒绝
- **位置**：`internal/master/server/xhttp_split.go:84-99`
- **触发条件**：创建或更新 VLESS XHTTP 分离入站，`cdn_host` 或 `download_host` 填 IPv6 地址（如 `2001:db8::1` 或 `[2001:db8::1]`）。
- **后果**：L86 `strings.ContainsAny(s, " \t\r\n/\\:@'\"")` 在 L89 `netip.ParseAddr` 之前就拒绝了 `:`，导致合法 IPv6 必返 `400 bad_request`，去括号逻辑沦为死代码。
- **建议修法**：先校验空白/引号/路径符，当 `allowIP` 为真时先尝试剥离可选 `[...]` 并 `netip.ParseAddr`，仅对非 IP 域名分支拒绝 `:`。

### [FA-B-M05] `resolveProbeTargetInput` 吞掉 DB 错误导致 500 无日志
- **位置**：`internal/master/server/probes_targets.go:43-49, 130-140, 245-255`
- **触发条件**：创建/更新探测目标时 `s.store.GetNode` 返回非 `ErrNotFound` 数据库错误。
- **后果**：`resolveProbeTargetInput` 丢弃 `err` 仅返回状态码 500，调用方直接 `writeError` 响应 500，无任何服务端日志（缺 `op`、`request_id`、`node_id`、`err`）且绕过客户端断连 499 判定。
- **建议修法**：返回原始 `err`，调用方在 500 分支走 `s.serverError(w, r, op, err, "node_id", *nodeID)`。

### [FA-B-M06] 多处 `serverErrorWithCode` / `writeRelayError` 传入 `nil` 错误或丢弃调用方上下文字段
- **位置**：`server/forwards.go:267-270`、`server/probes.go:213-216`、`server/relays.go:480,510`
- **触发条件**：`handleCreateForward` 返回空结果、`handleProbeReality` 收到 Agent `TypeError`、`writeRelayError` 处理非预期错误。
- **后果**：`forwards.go:268` 与 `probes.go:215` 传入必为 `nil` 的 `err` 且缺 `node_id`；`relays.go:480` 接收的 `logMsg`/`refID` 参数完全未使用，日志固定记 `op="writeRelayError"`，无法定位具体操作与实体。
- **建议修法**：分别构造明确错误并传入 `"node_id"`；`writeRelayError` 改为 `s.serverError(w, r, logMsg, err, "ref_id", refID)`。

### [FA-B-M07] `handleUpdateUser` 部分写入失败后跳过节点配置下发与活跃连接断开
- **位置**：`internal/master/server/users.go:368-413`
- **触发条件**：同一次 `PUT /api/users/{id}` 请求既停用用户又修改在线 IP 限制，`UpdateUserWithSubEntries` 已提交但 `UpdateUserOnlineIPLimit`（L387）失败。
- **后果**：直接返回 500 并跳过 L401-413 的 `applyChange`、`killUserConnsOnNodes` 与审计日志，数据库中用户已停用但节点继续放行其流量与长连接。
- **建议修法**：将两步合并入同一 store 事务，或在 `UpdateUserOnlineIPLimit` 失败时仍对已提交的 `enabled/name` 变更触发下发与断连。

### [FA-B-M08] `handleDeleteUserPlan` 删除用户套餐后未断开失权节点的活跃连接
- **位置**：`internal/master/server/plans_user.go:232-245`
- **触发条件**：用户持有多个套餐（例如活跃套餐 A 覆盖节点 1、已过期/停用套餐 B 覆盖节点 2），管理员调用 `DELETE /api/user-plans/{id}` 删除套餐 A。
- **后果**：与 `handleSetUserPlanDisabled(true)`（L419-425）不同，删除接口只通知节点重载配置，未对失去权限的 `affectedNodes` 发送 `wire.TypeConnKill`，已建长连接继续存活。
- **建议修法**：对齐 `handleSetUserPlanDisabled(true)`，核对用户在 `affectedNodes` 是否仍有有效权限，对失权节点发送 `TypeConnKill`。

### [FA-B-M09] `subSecurityManager.Reload` 未递增 `banGen`，恢复期间可被并发旧快照覆盖
- **位置**：`internal/master/server/sub_security.go:120-133`
- **触发条件**：数据库恢复调用 `Reload()`，同时有并发 `ListActiveBans()`（L445-466）在 `Reload()` 前取得 `gen` 与旧库封禁快照。
- **后果**：`Reload()` 清空并重装新库数据后未递增 `m.banGen`，`ListActiveBans()` 误判 `m.banGen == gen` 用旧库封禁列表覆盖内存表。
- **建议修法**：在 `Reload()` 持锁区间补 `m.banGen++`。

### [FA-B-M10] 订阅安全管理接口将数据库错误映射为 400 并透传原始错误文本
- **位置**：`internal/master/server/sub_security_handlers.go:69-72, 105-109, 145-152`
- **触发条件**：`handlePutSubSecuritySettings`、`handleCreateSubIPBan`、`handleDeleteSubIPBanByIP` 底层 `store` 写入失败。
- **后果**：未区分参数校验错与存储错，统一返回 HTTP 400 并把 SQLite 原始错误透传给客户端，且不记 `serverError`。
- **建议修法**：用哨兵错误区分校验失败（400）与存储失败（`s.serverError` 返回 500）。

### [FA-B-M11] `handleAccessStats` 默认时区使用 OS `time.Local` 而非面板配置时区
- **位置**：`internal/master/server/access_stats.go:121`
- **触发条件**：调用 `GET /api/access-stats` 未传 `tz_offset`，且容器 OS 时区（UTC）与面板 `timezone` 设置不一致。
- **后果**：按天分桶边界与其他统计接口（均使用 `s.store.LoadTimezone(ctx)`）错位。
- **建议修法**：改为 `_, tzOffset := time.Unix(store.Now(), 0).In(s.store.LoadTimezone(ctx)).Zone()`。

### [FA-B-M12] `admin_path` 修改与回滚日志打印明文隐藏路径，经 `diagnostics.zip` 泄露
- **位置**：`internal/master/server/settings.go:635`、`internal/master/server/config_history_handlers_system.go:391`
- **触发条件**：管理员修改或回滚 `admin_path` 为自定义隐藏路径（如 `/secret-gate`），随后导出诊断包 `GET /api/system/diagnostics.zip`。
- **后果**：两处直接 `s.log.Info("admin_path updated/rolled back", "admin_path", nextAdminPath)`，而 `logx.IsSensitiveKey("admin_path")` 为 `false`，明文落入 `master.log` 并随诊断包原样打包导出，绕过 `diagnostics.go:66` 对 `admin_path` 必须脱敏的安全设计。
- **建议修法**：日志不打印 `nextAdminPath` 明文（改为 `"custom", nextAdminPath != "/"` 或 `"***"`），并在 `logx` 敏感键或 `diagnostics.go` 打包 `master.log` 时对非根 `admin_path`/`portal_path` 做防御性脱敏。

### [FA-B-M13] 备份与异地备份设置写入未加 `s.settingsMu` 锁
- **位置**：`internal/master/server/backup.go:63-85`、`internal/master/server/backup_remote.go:145-162`
- **触发条件**：`PUT /api/backups/settings` 与 `PUT /api/settings`/配置历史回滚并发执行，或并发 `PUT /api/backups/remote/settings`。
- **后果**：未与 `handlePutSettings`/`restoreSettingFromHistory` 共用 `s.settingsMu`，且底层逐条 `SetSetting` 写入，并发修改会导致丢失更新或不同请求的字段交错落库。
- **建议修法**：对 load-validate-save 全程加 `s.settingsMu.Lock()`（底层改批量事务写更佳）。

### [FA-B-M14] `restorePlanFromHistory` 后台协程未判空 `s.hub` 且未纳入 `s.baseCtx`/`s.bgWg`
- **位置**：`internal/master/server/config_history_handlers_routing.go:343-347, 362-366`
- **触发条件**：`s.hub == nil` 时回滚套餐，或在服务优雅停机期间触发套餐回滚。
- **后果**：独立 goroutine 中调用 `s.hub.ReconcileOnlineIPPolicies` 未判空可能触发进程级未捕获 panic；使用 `context.Background()` 且未计入 `s.bgWg`，停机时不取消也不等待。
- **建议修法**：加 `if s.hub != nil` 守卫，从 `s.baseCtx` 派生超时上下文并纳入 `s.bgWg`。

### [FA-B-M15] 关闭端口防护时 `nodeOnline` 检查在 `nodeLock` 之外，存在 TOCTOU 竞态
- **位置**：`internal/master/server/port_guard.go:420-426, 530-561`
- **触发条件**：`PUT /api/nodes/{id}/port-guard` 传 `enabled: false`，L420 读到 `nodeOnline = false` 后、L426 获 `nodeLock` 前，节点恰好重连并完成首次 `port_guard.report`（消费掉 `needReconnectSync`）。
- **后果**：handler 仍按过期 `nodeOnline = false` 跳过 `s.hub.Send` 并保存「节点离线，待重连后自动关闭」；后续周期上报因 `rep.Revision < rec.Revision && !isReconnect` 被丢弃，在线节点持续拦截而界面显示已关闭，直到下次断线重连。
- **建议修法**：将 `s.hub.Status(nodeID)` 移入 `mu.Lock()` 内，或在 `!cfg.Enabled` 时直接尝试 `s.hub.Send`，仅在返回离线错误时标记待重连关闭。

### [FA-B-M16] 创建/更新出站未归一化 `node_id=0` 且未校验节点存在性，外键冲突返 500
- **位置**：`internal/master/server/routing.go:262, 277-284, 339-346`
- **触发条件**：`POST /api/outbounds` 传 `"node_id": 0`（未像更新路径那样归一化为 `nil`），或创建/更新传负数或不存在的 `node_id`。
- **后果**：触发 `outbounds.node_id REFERENCES nodes(id)` 外键冲突，返回 500 并刷 Error 日志（应返回 400/404）。
- **建议修法**：创建/更新统一将 `*nodeID == 0` 归一化为 `nil`，拒绝 `< 0`，对 `> 0` 调用 `s.store.GetNode` 校验节点存在。

---

## 四、低危问题详解（FA-B-L01 ～ FA-B-L18）

- **[FA-B-L01]** `server/admin_path.go:167-175`：自定义 `admin_path` 改写 `<admin_path>/api/*` 时未排除 `/api/portal/*`，当 `admin_path != portal_path` 时可经管理路径访问门户 API（反方向已拒绝）。建议剥离 `ap` 后若命中 `/api/portal` 或 `/api/portal/` 直接返 404/假 404。
- **[FA-B-L02]** `server/auth.go:369`：`writeBarrierCategory` 匹配 `/api/portal/login` 与 `/api/portal/login/totp`，但实际路由为 `/api/portal/auth/login` 与 `/api/portal/auth/login/totp`，导致恢复排空诊断归类失准。建议同步为实际路径。
- **[FA-B-L03]** `server/portal_overview.go:75,85,150`：L150 订阅预览静默吞掉 `BuildNodesForUser` 错误；L75/85 `s.log.Error` 缺 `request_id`/`op`/`ip`。建议补齐日志字段并对 L150 记错。
- **[FA-B-L04]** `server/reqid.go:159`：`withRecover` 在 `withAPIGuard` 外层，panic 日志中的 `adminNameFromRequest(r)` 恒为空串。建议通过 context 可变槽位回填管理员名。
- **[FA-B-L05]** `server/nodes.go:401-406`：节点配额触发中转更新时 `_ = s.store.BumpNodeRevision(...)` 吞错且逐条写库。建议记录 `ListRangeRelayNodeIDsForLandingNodes` 失败日志并改用 `s.applyChange(r.Context(), relayNodes...)`。
- **[FA-B-L06]** `server/relays.go:287,414` & `server/nodes.go:195-209`：中转端口推荐 `node_ids` 未设上限（建议限 200）；`handleGetNode` 在无转发时仍全表查 `ForwardTrafficTotals` 且对 `hosted`/`inboundRelays` 调用两次 `ResolveForwardChainsBatch`。建议跳过空查询并复用链映射。
- **[FA-B-L07]** `server/nodes_ops.go:217-230`：`installCommand`/`installCommandInsecure`/`uninstallCommand` 中 `base` URL 未单引号包裹，异常 Host/URL 含 `&`/`;` 等元字符时粘贴执行有命令拼接风险。建议单引号包裹并拒收单引号/空白/控制字符。
- **[FA-B-L08]** `server/upgrades.go:204-205,338`、`probes.go:209-210`、`nodes.go:23,27,41,197`、`node_quota.go:111,141,149`、`forwards.go:132`、`relays.go:132`、`probes_targets.go:93`、`inbound_validate_{anytls,hysteria2,xray}.go`：502 路径双重记 Warn+Error 且 `upgrades.go` 透传原始 `err.Error()` 并缺 `node_id`；多处二次读错误静默吞掉；4 处使用 `time.Now()` 而非 `store.Now()`。
- **[FA-B-L09]** `server/users.go:247-249,478-483`：`handleCreateUser` / `handleResetUserCredentials` 吞掉受影响节点查询错误，且重置凭据分两次 `applyChange` 未去重。建议复用 `affectedNodeIDsForUserAll` 并记 Warn 日志。
- **[FA-B-L10]** `server/users_batch.go:790-822`：`executeBatchRenew` 的 `dry_run` 预览未校验 2100-12-31 到期上限，与正式执行行为不一致。建议预览即调用 `store.CalcExpiryFromBase` 校验。
- **[FA-B-L11]** `server/sub_security.go:384,450`：`ManualBan` 与 `ListActiveBans` 直接读 `m.now()` 未持锁，与 `SetClock` 存在潜在数据竞争。建议统一走 `m.currentTime()`。
- **[FA-B-L12]** `server/stats.go:246-276`：`handleListAllConns` 无并发上限且静默吞掉非离线 Agent RPC/解码错误。建议加 16 并发信号量并记录 Warn 日志（带 `node_id`、`user_id`、`err`）。
- **[FA-B-L13]** `server/user_access_export.go:100,104-113`：`sanitizeCSVCell` 未转义前导 `\n`，且 `cw.Flush()` 后未检查 `cw.Error()`。建议补 `'\n'` 与错误日志。
- **[FA-B-L14]** `server/v9c_access_rules.go:204,212,265,289,365`：访问规则 `name`/`remark` 缺长度上限；`handleReorderAccessRules` L365 吞掉 `ListAccessRules` 错误。建议补长度校验并在 L365 走 `s.serverError`。
- **[FA-B-L15]** `server/port_guard.go:247-255`、`ipgeo.go:86-87`、`routing_geodata.go:174,180`、`routing_warp.go:179-180`：`handleScanNodePortGuard` 对 Agent `TypeError` 向 `serverErrorWithCode` 传 `nil` err；其余四处 502 前置冗余 `s.log.Warn` 且 `serverErrorWithCode` 缺 `node_id`/`kind`。
- **[FA-B-L16]** `server/ip_list_manager.go:137-153,167-176` & `server/ip_block_manager.go:539-584,1002`：`ipListManager.nextRevision` 持久化失败未推内存 `lastRev`（同毫秒重发版本号重复）、`Start` 三个后台协程未入 `s.bgWg`；`ipBlockManager.pushSingleNode` 先写版本再判禁用/能力且吞掉 `hub.Send` 与 `CreateEvent` 错误。
- **[FA-B-L17]** `server/ip_list_manager.go:811-814`、`port_guard_manager.go:196-199`、`ip_blocks.go:531-535`：两处错误文本按字节 `[:300]` 截断可能破坏中文 UTF-8；`handlePutIPBlockSettings` 未分离校验与存储错误，把 DB 错当 400 返回。
- **[FA-B-L18]** `server/logs.go:62-66`、`system_logs.go:559-563,644,685`、`config_history_handlers_routing.go:226`、`diag.go:207-218`、`backup_remote.go:248,253-254`：`logs.go:64` 传必为 `nil` 的 `err`；`readTailLines` 遇 >512 KiB 单行时静默截断其后全部最新日志；`recordAudit` 与 `restoreRouteSetFromHistory` 吞错；`debugResetTimer` 停机未停；`diag.go` 与 `backup_remote.go` 双重日志且缺 `node_id`/`request_id`。

---

## 五、日志、吞错与敏感信息泄露专项结论

1. **令牌/密码/密钥泄露核查**：
   - 未发现管理员密码、JWT/Session Token、TOTP 密钥、订阅 Token、节点令牌、TLS 私钥、DNS 凭证、备份口令在日志或 API 响应中明文泄露。
   - **唯一高关注脱敏缺口**：`settings.go:635` 与 `config_history_handlers_system.go:391` 将自定义隐藏 `admin_path` 明文写入 `master.log` 并可随 `diagnostics.zip` 导出（见 `FA-B-M12`）。
2. **吞错与排障上下文**：
   - 集中表现为三类模式：① 500/502 路径向 `serverErrorWithCode` 传入 `nil` 错误或遗漏 `node_id`/`ref_id`（`FA-B-M06`、`FA-B-L15`、`FA-B-L18`）；② 502 前置冗余 `s.log.Warn` 导致双重记日志（`FA-B-L08`、`FA-B-L15`、`FA-B-L18`）；③ 校验与存储错误混为一谈返回 400 并透传原始 DB 错误（`FA-B-M10`、`FA-B-L17`）。

---

## 六、全范围覆盖矩阵（91 个源文件）

| 包 / 模块 | 文件数 | 结论 | 备注 |
|---|---:|---|---|
| `internal/master/auth` | 5 | 1 中（`auth.go`） | `crypto.go`、`ratelimit.go`、`totp.go`、`totp_service.go` **已审，无问题** |
| `internal/master/config` | 2 | **已审，无问题** | `config.go`、`trusted_proxies.go`（含可信代理与 Cloudflare 开关）均无问题 |
| `internal/master/safehttp` | 1 | **已审，无问题** | `safehttp.go`（含 IPv6 Zone ID 剥离、DNS 重绑与重定向防护）无问题 |
| `internal/master/server`（核心/鉴权/门户） | 10 | 2 中、4 低 | `server.go`、`auth_totp.go`、`reqlog.go`、`login_audit_throttle.go` **已审，无问题** |
| `internal/master/server`（节点/入站/转发/升级/探测） | 26 | 2 高、3 中、4 低 | `inbounds_helpers.go`、`inbound_cert_ref.go`、`inbound_name.go`、`inbound_redact_xray.go`、`inbound_tag.go`、`inbound_validate_*.go`（7 个）、`forwards_ops.go`、`forward_validate.go`、`install.go`、`vless_enc.go` **已审，无问题** |
| `internal/master/server`（用户/套餐/订阅/统计） | 16 | 1 高、5 中、6 低 | `users_helpers.go`、`plans.go`、`subscriptions.go`、`sub_leak.go`、`v9b_online_ip.go`、`traffic_dimensions.go` **已审，无问题** |
| `internal/master/server`（屏蔽/端口防护/路由/证书/告警） | 17 | 2 中、3 低 | `ip_lists.go`、`ip_lookup.go`、`routing_route_sets.go`、`certificates.go`、`dns_credentials.go`、`alerts.go`、`limits.go`、`meta.go` **已审，无问题** |
| `internal/master/server`（设置/历史/备份/状态页/日志/诊断） | 15 | 3 中、1 低 | `config_history.go`、`config_history_handlers.go`、`status_page.go`、`status_page_html.go`、`audit.go`、`diagnostics.go`、`update.go` **已审，无问题** |
