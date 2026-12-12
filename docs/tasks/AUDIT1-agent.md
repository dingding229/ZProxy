# AUDIT1-agent：Agent 与 Core 代码审查结论（基于 `.wt/w1`）

审查范围：`internal/agent/**`、`cmd/agent`、`internal/core/**`（重点覆盖 REFAC1 之后新增的 IP 屏蔽、IP 名单、端口防护以及与升级切换/Snell/协议核心的交互）。以下条目均已对照源码与调用链逐一核实。

---

## 一、逻辑问题

### 1. `Manager.Apply` 持锁调用 `snellMgr.Apply` 触发 `clearRuntimeWarn` 回调导致同协程自锁死锁
- **文件:行**：`internal/agent/manager/manager.go:297,345,238-247`、`internal/agent/snell/apply.go:67-70`、`internal/agent/snell/manager.go:263-276`、`internal/agent/client/session.go:66-72`
- **触发条件**：任意 Snell 用户存在运行期告警（如连续失败或审计降级写入 `runtimeWarns`），随后主控下发 `ConfigApply` 修改或删除该用户。`Manager.Apply` 持 `m.mu` 调用 `snellMgr.Apply` → `clearRuntimeWarn(ps.key, true)` 同步触发 `onRuntimeWarnChange` → `session.go:67` 调用 `c.mgr.CurrentConfigResult()` 再次尝试 `m.mu.Lock()`。
- **后果**：同协程自锁死锁，永久卡死 `Manager.mu` 与 WebSocket 读循环，Agent 彻底假死。
- **严重程度**：高
- **修法**：`snell/apply.go:70` 改为静默清理（`clearRuntimeWarn(ps.key, false)`，因 `Apply` 本身会返回最新 `ConfigResult`）；同时在 `client/session.go:66-72` 将 `onRuntimeWarnChange` 改为非阻塞信号唤醒异步发送。

### 2. `snell.AuditController.Sync` 与 `SetAccessRules` 锁顺序反转（ABBA 死锁）
- **文件:行**：`internal/agent/snell/audit_controller.go:79,106,134`、`internal/agent/snell/v9c_access_rules.go:46-56`
- **触发条件**：节点上线/重连时主控并发下发 `ConfigApply`（经 `Sync` 按 `c.mu → c.nftMu` 加锁）与 `AccessRulesApply`（经 `SetAccessRules` 按 `c.nftMu → c.mu` 加锁）。
- **后果**：ABBA 死锁，同时卡死配置下发与策略队列 worker，Agent 停止响应。
- **严重程度**：高
- **修法**：统一锁顺序为 `c.nftMu → c.mu`（在 `Sync` 中先在 `c.mu` 下构建 `nftRules` 快照并释放 `c.mu`，再持 `c.nftMu` 执行 `syncAuditNFT`/`cleanupAuditNFT`）。

### 3. `xout` WebSocket 链式节点出站 `ProtocolName` 错写为 `"ws"`，导致全部 WS 链式出站启动失败
- **文件:行**：`internal/core/outbound/xout/builder.go:269-287`（对比 `internal/core/xray/config.go:140-141`）
- **触发条件**：配置任意 `transport.type == "ws"` 的节点链式出站（VLESS/Trojan/VMess over WS），`buildClientStreamConfig` 将 `sc.ProtocolName` 设为 `"ws"`，而 `TransportSettings[0].ProtocolName` 为 `"websocket"`，Xray `internet.ToMemoryStreamConfig` 无法匹配 `"ws"` 传输层。
- **后果**：所有 WS 链式节点出站初始化必然失败。
- **严重程度**：高
- **修法**：在 `xout/builder.go:280` 的 `case "ws":` 中设置 `sc.ProtocolName = "websocket"`，同步修正 `builder_test.go:56` 并补 `AddNode` WS 测试。

### 4. PortGuard 自定义端口含重叠 CIDR 时匿名集合导致 nft 事务失败并触发 fail-open
- **文件:行**：`internal/agent/nft/portguard.go:393-411`（调用 `internal/agent/nft/ipblock.go:514-527` 的 `joinPrefixes`）
- **触发条件**：同一自定义端口配置了重叠 CIDR（如 `10.0.0.0/8` 与 `10.1.0.0/16`），`joinPrefixes` 仅做字符串去重未剔除子前缀，`nft -f -` 报 `conflicting intervals specified`。
- **后果**：`SyncPortGuardNFTWithExtra` 判定 nft 失败并执行 fail-open 删表，整台节点端口防护瘫痪。
- **严重程度**：高
- **修法**：在生成匿名集合前剔除被更宽前缀覆盖的子前缀（类似 `ipblock.go` 的 `disjointActivePrefixes`）。

### 5. PortGuard / IPBlock / IPList 租约续租使用墙钟 Unix 秒，时钟回拨导致内核租约过期静默失效
- **文件:行**：`internal/agent/manager/portguard.go:914-932`、`internal/agent/manager/ipblock.go:205,271-279`、`internal/agent/manager/iplist.go:539,612-629`
- **触发条件**：NTP 或宿主机时间向后回拨（如 10–20 分钟），`now.Sub(time.Unix(last, 0))` 为负导致维护循环长期不续租；Linux 内核 nftables `timeout 900s` 按内核单调时钟到期，到期后整表放行，而 Agent 仍上报 `active`。此外 `portguard.go:929` 的 `pgLastLeaseUnix.Store` 位于 `pgSyncMu` 锁外存在竞态。
- **后果**：时钟回拨期间端口防护 / IP 屏蔽 / IP 名单静默失效 10+ 分钟。
- **严重程度**：高
- **修法**：改用保留 Go 单调时钟的 `time.Time`（受对应同步锁保护）并用 `time.Since(last)` 判断续租周期。

### 6. `Manager.Close()` 与 `Manager.Apply()` 异步 nft 同步协程竞态，关机后可能残留内核表
- **文件:行**：`internal/agent/manager/manager.go:288-295,417-423,608-660`、`internal/agent/nft/portguard.go:162-178`、`internal/agent/nft/ipblock.go:346-366`、`internal/agent/nft/iplist.go:180-196`
- **触发条件**：`Manager.Apply()` 派生未跟踪的 `go func()` 同步三张 nft 表；若此时 Agent 退出调用 `Manager.Close()`，三张表 `Close()` 删表后将状态置为 `tableStateClean`（非终态），晚到的异步协程会重新建表。同时 `pgExtra` 的设置/清理在 `m.mu` 锁外执行，并发 `Apply` 时前一次的 `defer clearPortGuardExtraPorts()` 会清掉后一次的预放行端口。
- **后果**：Agent 正常退出/卸载后内核表残留（直到 15 分钟租约过期）；并发 `Apply` 时短暂误拦新端口。
- **严重程度**：高
- **修法**：`Close()` 后标记 `closed`（并使 nft manager 拒绝后续 `Sync`）且用 `WaitGroup` 等待在途同步结束；`pgExtra` 的设置/清理收进 `m.mu` 保护并在清理后再触发异步同步。

### 7. 平滑升级排空期未停后台循环、降级删表未 `Detach`、切换窗口未提前 `Detach`，新旧进程竞争磁盘与 nft 表
- **文件:行**：`internal/agent/manager/switchover.go:39-108,175-224`、`internal/agent/upgrade/upgrader.go:227-231,398-401`
- **触发条件**：
  - 正常升级排空期（最长 10 分钟）：`StopAccepting()` 未停止 `portGuardLoop`/`ipListWorker`/`ipBlockMaintenanceLoop`，旧进程会提前消费并删掉运维写入的 `portguard.off` 急救标记或覆写 `portguard.json`/`iplists/`；
  - 降级切换窗口：`CleanupIPBlockNFTForDowngrade()` 删表后未 `Detach()`，仍在运行的后台循环会在 60s 内重新建表并遗留给旧版 Agent；
  - `PrepareSwitchover()` 删除部分入站后、`StopAccepting()` 调用 `Detach()` 前，旧进程维护循环可能用残缺端口集覆写新进程已建好的 nft 表。
- **后果**：升级期间 `-portguard-off` 急救失效、磁盘状态被旧进程覆盖、降级遗留孤儿 nft 表。
- **严重程度**：高
- **修法**：`PrepareSwitchover()` 即 `Detach()`（失败时 `RecoverSwitchover()` 已 `Reattach()`）；`CleanupIPBlockNFTForDowngrade()` 删表后 `Detach()`；`StopAccepting()` 立即停止三个后台循环。

### 8. Snell + ShadowTLS 未参与 `PrepareSwitchover`，含该配置的节点平滑升级必然端口冲突失败
- **文件:行**：`internal/agent/manager/switchover.go:39-64`、`internal/agent/snell/shadowtls.go:84-190`、`internal/agent/snell/manager.go:423,459-471`
- **触发条件**：节点配置了 Snell + ShadowTLS。`PrepareSwitchover()` 未停止 `snellMgr.stlsServers`，新进程启动后绑定同端口报 `address already in use`，永不发 `READY`，60s 超时回滚。
- **后果**：启用 Snell + ShadowTLS 的节点无法完成平滑升级。
- **严重程度**：高
- **修法**：为 `snell.Manager` 新增 `PrepareSwitchover()`，对其 `stlsServers` 调用 `StopAccepting()` 并清空 map，由 `Manager.PrepareSwitchover()` 调用（失败时 `RecoverSwitchover` 自动重建）。

### 9. 平滑升级旧进程断连触发 `clearOnlineIPPolicyFailOpen()`，误删新进程的 `inet zproxy_ip_limit` 表
- **文件:行**：`internal/agent/client/session.go:146-156,568-575`、`internal/agent/snell/v9b_online_ip.go:13,48-57`
- **触发条件**：开启 Snell 在线 IP 限制的节点平滑升级时，主控踢断旧进程 WS，旧进程退出 `runOnce` 后无条件执行 `clearOnlineIPPolicyFailOpen()` → 删除 `inet zproxy_ip_limit`，误删新进程刚建好的表。
- **后果**：平滑升级后 Snell 在线 IP 限制策略被误清空。
- **严重程度**：高
- **修法**：`session.go:150,155` 在 `c.switching.Load() || c.draining.Load()` 时跳过 `clearOnlineIPPolicyFailOpen()`；将 `snellIPLimitNFTActive` 改为 `snell.Manager` 实例字段并在 `Detach()` 后禁用清理。

### 10. Hysteria2 缺失 `KillByIP` 与收包层 IPBlock 过滤，动态封禁后存量 QUIC 会话无法立即断开
- **文件:行**：`internal/core/hysteria2/hysteria2.go:222-261,376-393,512-523`、`internal/agent/manager/ipblock.go:54,133`
- **触发条件**：Hysteria2 客户端已建立 QUIC 长会话后其 IP 被加入 `ipblock`/`iplist`。`hysteria2.Inbound` 未实现 `KillByIP`，`tracker.KillByIP` 仅关子流管道，外层 QUIC 会话继续存活；且 `rawConn` 未在收包层校验 `ipBlocker`。
- **后果**：动态封禁无法立即踢断 Hysteria2 存量外层会话；无 nftables 时被封 IP 仍可消耗 QUIC/TLS 握手 CPU。
- **严重程度**：高
- **修法**：用轻量 `ipBlockPacketConn` 包装 `rawConn` 在 `ReadFrom` 过滤被封 IP；在 `activeRegistry` 记录来源 IP 并实现 `KillByIP`。

### 11. `IPListManager` / `IPBlockManager` 瞬态 `Sync` 失败误将 `available` 置 `false` 而保留 `state=Active`
- **文件:行**：`internal/agent/nft/iplist.go:121-128,294-299,363-368,660-662`、`internal/agent/nft/ipblock.go:192-201,231-233`、`internal/agent/manager/iplist.go:511`
- **触发条件**：内核表已生效时，后续 `Sync()` 因瞬态错误失败，将 `available` 置 `false` 但 `state` 仍为 `tableStateActive`。
- **后果**：`Active()` 变 `false` 导致 `observe` 名单在内核和用户态双计、`ReadHits` 直接返回 `nil` 丢失内核计数，且下次重试仍尝试增量同步并因残留 `preloadSets` 报错。
- **严重程度**：高
- **修法**：当 `state == tableStateActive` 时，非权限/不可用的瞬态错误不将 `available` 置 `false`；增量预装失败且全量回退也失败时将 `state` 降回 `tableStateUnknown`。

### 12. `SyncIPListNFT` 采样 `hasPendingDL` 与回写状态存在 TOCTOU，旧版本 `"ok"` 覆盖新版本 `"error"`
- **文件:行**：`internal/agent/manager/iplist.go:497-501,548-562`
- **触发条件**：`SyncIPListNFT` 执行耗时 nft 事务期间，新 revision 下载失败写入 `ipListPendingApply` 和 `ipListState="error"`；随后 `SyncIPListNFT` 凭旧局部变量覆盖为 `"ok"`（旧 revision）。
- **后果**：主控误以为新名单已正常生效，掩盖下载/校验失败。
- **严重程度**：中
- **修法**：回写前在 `ipListStateMu` 内检查 `m.ipListPendingApply != nil || m.ipListAppliedRev != appliedRev`，不匹配则直接跳过覆盖。

### 13. `ApplyIPLists` 过期 revision 校验未计入 `ipListPendingApply.Revision`
- **文件:行**：`internal/agent/manager/iplist.go:272-288`
- **触发条件**：rev 5 下载失败进入 `ipListPendingApply` 后收到乱序 rev 4，`maxRev` 未计入 `ipListPendingApply.Revision`，允许 rev 4 覆盖并清空待重试的 rev 5。
- **后果**：最新待重试名单版本被旧版本静默丢弃。
- **严重程度**：中
- **修法**：在 `maxRev` 计算中纳入 `m.ipListPendingApply.Revision`。

### 14. `applyIPListsJob` 在 `manifest.json` 写盘失败时仍执行 `gcIPListFiles`
- **文件:行**：`internal/agent/manager/iplist.go:395-402`
- **触发条件**：磁盘满/只读导致 `manifest.json` 写失败，随后仍删除旧 `manifest.json` 引用的 `.txt` 文件。
- **后果**：重启后离线恢复失败。
- **严重程度**：中
- **修法**：仅在 `manifest.json` 写入成功时才执行 `gcIPListFiles`。

### 15. `PortGuardManager.ReadDrops` 单次失败清空 `prevDrops` 导致丢弃计数重复累加
- **文件:行**：`internal/agent/nft/portguard.go:271-334`
- **触发条件**：`drops_v4` 或 `drops_v6` 任一次 `nft -j list set` 超时/解析失败，但仍按空 `seen` 清理 `prevDrops`。
- **后果**：下次采集时把 1 小时内历史计数再次作为增量上报。
- **严重程度**：中
- **修法**：仅在对应 IP 族采集成功时才清理该族的旧 `prevDrops` 键。

### 16. `ApplyPortGuard` 同 revision 重放重置倒计时、或复活已 `reverted` 版本
- **文件:行**：`internal/agent/manager/portguard.go:303-361,449-478`
- **触发条件**：`state=="pending"` 时重放同 revision `Confirmed=false` 会重置 deadline；`state=="reverted"` 时收到同 revision `Confirmed=false` 会重新进入 `pending`；`Revision <= 0` 绕过旧版本检查。
- **后果**：重放消息可无限推迟自动回滚或复活已回滚的危险配置。
- **严重程度**：中
- **修法**：对 `reverted` 去掉 `apply.Confirmed` 限制；对同 revision `pending` 幂等返回；`m.pgDisk.Revision > 0 && apply.Revision <= 0` 视为旧版本忽略。

### 17. `LoadPortGuard` 在 `pending` 过期回滚到已启用配置时早于 `LoadApplied` 建表，启动瞬间误杀业务端口
- **文件:行**：`internal/agent/manager/portguard.go:245-256`、`cmd/agent/main.go:200-209`
- **触发条件**：重启时 `pending` 已过期且 `ConfirmedConfig.Enabled == true`，`LoadPortGuard` 在 `LoadApplied` 之前直接 `SyncPortGuardNFT`，此时 ZProxy 入站/转发端口集合为空。
- **后果**：重启加载业务入站期间（数秒）所有代理新连接被端口防护拦截。
- **严重程度**：中
- **修法**：`LoadPortGuard` 仅在回滚为禁用时立即删表，启用态建表统一留给 `main.go:209` 在 `LoadApplied` 之后执行。

### 18. `runCheckRollback` 三个删表共享同一个 3 秒上下文
- **文件:行**：`cmd/agent/main.go:118-128`
- **触发条件**：`zproxy_iplist` 含大名单删表超过 3 秒时，轮到 `DeletePortGuardTable` 时 `delCtx` 已超时。
- **后果**：崩溃回滚到旧版时残留 `zproxy_portguard`。
- **严重程度**：中
- **修法**：优先删 `PortGuardTable`，且每个删表调用使用独立 3 秒超时上下文；同时 `runPortGuardOff` 对 `ErrNoPermission` 输出明确警告。

### 19. `Manager.DiagSnapshot` 在 `sort.Slice` 比较器内误粘贴状态采集代码
- **文件:行**：`internal/agent/manager/diag.go:56-64`
- **触发条件**：`len(snap.Inbounds) >= 2` 时每次诊断排序都会在比较器内重复加锁采集 `ipBlocker` 和 `ipBlockNFT` 状态 O(N log N) 次。
- **后果**：无意义重复加锁与覆盖。
- **严重程度**：中
- **修法**：删除 `diag.go:57-62`。

### 20. `Upgrader.Switchover` 失败路径未等待被杀子进程退出即恢复监听，且 `ctx` 取消时仍传入已取消 `ctx`
- **文件:行**：`internal/agent/upgrade/upgrader.go:352-364`
- **触发条件**：新进程超时未 READY 被 `Kill()` 后立即 `RecoverSwitchover`（子进程可能尚未释放端口导致 `EADDRINUSE`）；或 Agent 退出取消 `ctx` 时仍执行无效恢复。
- **后果**：升级超时回滚可能无法恢复部分入站监听。
- **严重程度**：中
- **修法**：`Kill()` 后带 3s 超时等待 `<-exitCh`；`ctx.Err() != nil` 时跳过 `RecoverSwitchover`。

### 21. 升级失败/回滚上报存在唤醒竞态与发送失败丢失
- **文件:行**：`internal/agent/client/handlers.go:433-439`、`internal/agent/client/session.go:304-320`
- **触发条件**：`handlers.go:437` 先 `wakeSwitch()` 唤醒重连再 `reportFail`；`session.go:304,316` 在 `writeMsg` 成功前就消费磁盘回滚标记/清空 `pendingUpRes`。
- **后果**：主控界面长期卡在「升级中」或丢失回滚告警。
- **严重程度**：中
- **修法**：先 `reportFail`/暂存再 `wakeSwitch()`；`writeMsg` 成功后再确认消费。

### 22. `router/udp.go` 的 `seenAccessHit` map 无容量上限
- **文件:行**：`internal/core/router/udp.go:271,378-385`
- **触发条件**：长生命周期多目标 UDP 会话（SOCKS5/SS2022/Hy2/AnyTLS/Xray）持续向不同 `dst` 发包且命中访问控制规则。
- **后果**：`seenAccessHit` 在会话存活期间无限增长。
- **严重程度**：中
- **修法**：设定上限（如 1024），达到上限后 `clear(seenAccessHit)`。

### 23. `socks5` 入站未对 `meta.Source` 执行 `.Unmap()`
- **文件:行**：`internal/core/proto/socks5/socks5.go:280,292,415`
- **触发条件**：双栈 `"::"` 监听下 IPv4 客户端连接 SOCKS5 入站，`Metadata.Source` 保持 `[::ffff:x.x.x.x]:port`。
- **后果**：Tracker 展示与访问日志中的源地址格式与其他协议不一致。
- **严重程度**：中
- **修法**：在 `socks5.go:280` 构造 `netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())`。

### 24. `xray/log.go` 在 `logSink == nil` 时提前返回跳过认证失败上报
- **文件:行**：`internal/core/xray/log.go:33-59`
- **触发条件**：`env.Logger == nil` 时 `slogBridge.Handle` 在第 34 行直接返回，跳过第 51-59 行的 `logIPBlocker.RecordAuthFail`。
- **后果**：无 logger 场景下 Xray 认证失败计数静默丢失。
- **严重程度**：中
- **修法**：将 `logSink.Load()` 判空下移至 `GeneralMessage` 分支内。

### 25. `ss2022` chacha20 模式在 `StopAccepting()` 后收到 `UpdateUsers()` 会重新开启监听
- **文件:行**：`internal/core/proto/ss2022/ss2022.go:324-350`、`internal/core/proto/ss2022/chacha20.go:226-296`
- **触发条件**：升级排空期旧进程已 `StopAccepting()`，若并发调用 `UpdateUsers`，`updateChacha20Users` 仍见 `i.runCtx != nil` 而拉起新监听。
- **后果**：旧进程重新抢占端口与新进程冲突。
- **严重程度**：中
- **修法**：在 `ss2022.Inbound` 增加受 `i.mu` 保护的 `acceptStopped bool`，`StopAccepting()` 置位后 `updateChacha20Users` 直接返回。

### 26. `portguard/scan.go` 扫描全部 `TCP_ESTABLISHED` 连接的 `/proc/<pid>/fd/*`，且 `ApplyPortGuard` 持 `pgMu` 执行 `/proc` 扫描
- **文件:行**：`internal/agent/portguard/scan.go:349-350,407-461`、`internal/agent/manager/portguard.go:369,395,490`
- **触发条件**：高并发节点有数千活跃出站连接，每 60s SSH 重扫或 `ApplyPortGuard` 会把所有 `state=="01"` socket inode 加入 `want` 并遍历所有进程 fd。
- **后果**：大量无效 `/proc` readlink syscall 与 `pgMu` 持锁阻塞。
- **严重程度**：中
- **修法**：先计算 `listenTCP`，仅将 `0A`/`07` 以及 `01 && listenTCP[localPort]` 加入 `want`。

---

## 二、主要结构问题（供后续迭代参考）

1. **`nft` 包 4 个文件高度重复**：`Delete*Table`、表生命周期状态机（`Detach`/`Reattach`/`Close`/`ForceDelete`/`RenewLease`）与计数器增量差分在 `nft/ipblock.go`、`nft/iplist.go`、`nft/portguard.go`、`nft/nft.go` 中重复实现 3–4 遍。
2. **协议端口提取逻辑 3 处重复**：`manager/ipblock.go:309-349`、`manager/portguard.go:750-797`、`manager/portguard.go:1014-1052` 重复编写 `switch spec.Protocol`。
3. **超大函数（>120 行）**：`accesslog/query.go:QueryDir`（302 行）、`nft/iplist.go:syncIncrementalLocked`（267 行）、`cmd/agent/main.go:run`（197 行）、`upgrade/upgrader.go:Switchover`（188 行）、`manager/portguard.go:ApplyPortGuard`（187 行）、`diag/checks_audit_cert.go:extractInboundCertPEM`（173 行）、`client/handlers.go:handleMessage`（163 行）、`manager/manager.go:Apply`（140 行）、`snell/audit_conntrack_parse.go:HandleEvent`（131 行）、`client/session.go:runOnce`（131 行）、`portguard/scan.go:Scan`（126 行）。
4. **误导性命名与小死代码**：`manager/iplist.go:565` `scheduleIPListNFTRetryLocked`（内部自行加锁）、`manager/portguard.go:554` `SyncPortGuardNFTWithExtra` 未使用的 `extraTCP`/`extraUDP` 参数、`switchover.go:239-241` 重复调用 `ipBlockNFT.Detach()`、`nft/nft.go` 中 `Available`/`EnsurePortCounters`/`DeletePortCounters` 无生产调用。
