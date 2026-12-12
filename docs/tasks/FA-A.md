# FA-A：v1.0.0 发布前最终审核报告（主控 Hub 与 Agent 控制面）

- **审核基线**：`/Volumes/SSD/项目/ZProxy/.wt/w12`，HEAD `527ce90`（`int19` `2b52c14` + `e2e-m8.sh` 修正）
- **审核方式**：只读静态逐文件审查 + 调用链反向求证（未修改任何源码、未提交 git）
- **审核范围**：`internal/master/hub`（除流量入账）、`internal/agent/client`、`internal/agent/manager`、`cmd/master`、`cmd/agent`（启动/关闭/信号/配置加载）

## 问题总览

| 严重度 | 数量 | 编号范围 |
|---|---:|---|
| 高 | 5 | `FA-A-H01` ~ `FA-A-H05` |
| 中 | 12 | `FA-A-M01` ~ `FA-A-M12` |
| 低 | 9 | `FA-A-L01` ~ `FA-A-L09` |
| 合计 | 26 | — |

---

## 一、高严重度（5 条）

### FA-A-H01：`ServeWS` 先暴露会话再入队 `welcome`，并发下发消息可抢在 `welcome` 之前导致 Agent 握手失败断连
- **位置**：`internal/master/hub/hub.go:596-636`（对端校验：`internal/agent/client/session.go:436-439`）
- **触发条件**：`ServeWS` 在第 596 行调用 `h.registerSession(sess)` 将会话暴露到 `h.sessions[node.ID]`，随后在第 603 行执行同步 SQLite 审计写库 `h.recordAudit("agent.connect", ...)`，第 609 行启动 `sess.writeLoop()`，直到第 633 行才入队 `wire.TypeWelcome`。在 596~633 行窗口内，任意并发调用 `NotifyConfigChanged(node.ID)`、`Hub.Send(node.ID, ...)`、`Hub.Request(...)` 或 `broadcastLatestOnlineIPPolicy` 都会将其他消息先于 `welcome` 写入 `sess.sendCh`。
- **后果**：Agent 握手严格要求第一帧为 `wire.TypeWelcome`（`session.go:436`），收到非 `welcome` 帧会立即 `CloseNow()` 并进入重连退避；主控高频配置推送或策略广播时会导致节点连续握手失败、上线抖动。
- **修法**：在 `newSession` 之后、`h.registerSession(sess)` 之前先执行 `sess.sendMessage(wire.TypeWelcome, "", welcome)`（此时 `sess.sendCh` 有 64 缓冲且尚无其他协程持有 `sess`），确保 `welcome` 恒为队列首帧。

### FA-A-H02：平滑切换后 `FlushTraffic` 失败导致旧 Agent 永久死锁（OpenRC 节点失联）且误报升级失败
- **位置**：`internal/agent/client/handlers.go:575-607`、`internal/agent/client/client.go:257-292, 402-425`（联动 `internal/agent/upgrade/upgrader.go:433-448, 473-494`）
- **触发条件**：
  1. 升级执行 `SwitchoverWithID`，安装事务提交后触发 `onSwitched()`，置 `c.draining.Store(true)` 并唤醒 `Run(ctx)`；
  2. `Run(ctx)` 见 `c.draining.Load() == true` 返回，按 LIFO 首先执行 `defer c.trafficCollectWG.Wait()`（`client.go:261`），而 `startProcessTrafficCollector`（`client.go:407-424`）仅在 `<-ctx.Done()` 时退出；
  3. 排空结束后 `FlushTraffic()` 返回错误（如磁盘满/IO 失败），`runUpgrade` 进入 `if err != nil` 分支（`handlers.go:595-602`）直接 `return`，跳过 `c.onUpgradeExit()`（即 `cancelRun()`）。
- **后果**：
  - `ctx` 永不取消，`Run(ctx)` 永久死锁在 `c.trafficCollectWG.Wait()`；
  - **OpenRC 下节点彻底失联**：`StopAccepting()` 已关停全部监听，`supervise-daemon` 等待旧进程退出以拉起新二进制，但旧进程永不退出；
  - `handlers.go:597` 还会对已完成切换的升级误报 `UpgradePhaseFailed`。
- **修法**：
  1. `Run(ctx)` 为流量采集器派生独立 `collectCtx, stopCollector := context.WithCancel(ctx)`，并将 `defer stopCollector()` 注册在 `defer c.trafficCollectWG.Wait()` 之后（LIFO 先取消再等待），杜绝死锁；
  2. `handlers.go:595-602` 判断若 `c.draining.Load()` 已为 `true`，即使 `FlushTraffic` 失败也不调用 `reportFail`，记录 Error 日志后继续调用 `c.onUpgradeExit()` 正常退出。

### FA-A-H03：零停机升级排空期间收到 `SIGTERM` 或 `FlushTraffic` 失败时，旧进程误调 `mgr.Close()` 删除新进程的 `inet zproxy` 表
- **位置**：`cmd/agent/main.go:337-344, 458, 489-492`
- **触发条件**：systemd 零停机升级中，新子进程已 `READY=1` 接管节点，旧进程执行 `StopAccepting()` 进入排空窗口（默认最长 10 分钟）。此时 `exitedViaUpgrade` 仍为 `false`（直到排空与 `FlushTraffic` 全部完成后才在 `WithOnUpgradeExit` 中置位）。若排空期间收到 `SIGTERM`/`SIGINT` 或 `FlushTraffic` 失败提前退出，主协程退出并触发 `defer`。
- **后果**：`cmd/agent/main.go:339` 判定 `exitedViaUpgrade.Load() == false`，调用 `mgr.Close()` 而非 `mgr.CloseAfterUpgrade()`。因 `nft.Manager`（`inet zproxy`）无 `Detach` 机制（`internal/agent/nft/nft.go:396-411`），`mgr.Close()` 会执行 `delete table inet zproxy`，直接清掉新 Agent 正在使用的 Hysteria2 端口跳跃与 Snell nftables 规则。
- **修法**：
  1. 在 `cmd/agent/main.go:458` 包装 `StopAccepting` 钩子，进入不可逆交接点时立即置位 `exitedViaUpgrade.Store(true)` 再调用 `mgr.StopAccepting()`；
  2. 纵深防御：为 `nft.Manager` 增加 `Detach()` 并在 `Manager.StopAccepting()` 中调用。

### FA-A-H04：平滑升级期间未停止 `portHopLoop`，旧进程排空期会清空新进程的 Hysteria2 端口跳跃链；`CloseAfterUpgrade` 漏关多项资源
- **位置**：`internal/agent/manager/switchover.go:70-80, 238-251, 263-301`
- **触发条件**：旧 Agent 存在待对账的 `nft:port_hops` 任务（`m.portHopLoop` 运行中），执行平滑升级进入 `PrepareSwitchover` → `StopAccepting` → 排空期 → `CloseAfterUpgrade`。
- **后果**：
  1. 三处切换/收尾路径均停止了 `portGuardLoop`、`ipListWorker`、`ipBlockMaintenanceLoop` 并 `Detach()` 对应 nft 管理器，但均漏停 `m.portHopLoop`。排空期间 `portHopLoop` 触发 `RetryPendingPortHops` → `SyncPortHops(ctx, nil)`（`internal/agent/nft/nft.go:162, 276-299`），会检测到新进程已建好的 `inet zproxy prerouting` 链并执行空期望 `flush`，静默抹掉新进程的 Hysteria2 端口跳跃规则；
  2. `CloseAfterUpgrade()` 相比 `Close()`（`manager.go:769-807`）还遗漏了在 `m.nftSyncMu` 下置 `m.closed.Store(true)`、`m.nftSyncWG.Wait()` 以及 `m.outbounds.Close()`，导致在途异步 nft 同步与自定义出站连接池未收敛。
- **修法**：
  1. 在 `PrepareSwitchover()`、`StopAccepting()`、`CloseAfterUpgrade()` 中均调用 `m.portHopLoop.Stop()`（切换失败时 `RecoverSwitchover` → `LoadApplied` → `Apply` 会按需重建）；
  2. 在 `CloseAfterUpgrade()` 中补齐 `m.nftSyncMu` 保护下的 `m.closed.Store(true)`、`m.nftSyncWG.Wait()` 及 `if om != nil { om.Close() }`。

### FA-A-H05：`shadowTLSPerUserInbound.UpdateShadowTLSUsers` 部分失败时误拆现存用户内部通道或启动悬空外层监听
- **位置**：`internal/agent/manager/shadowtls_inbound.go:232-244, 265-268`
- **触发条件**：
  - 场景 A：按用户端口的 SS2022 chacha20 + ShadowTLS 入站热更新时，已有用户修改 `ShadowTLSPass` 且 `cur.srv.UpdateUsers(singleSTLSUser(want))` 失败（第 233-237 行）；
  - 场景 B：新增/变更用户时，第 266 行 `w.inner.UpdateUsers(innerUsers)` 失败（如内部回环端口绑定失败）。
- **后果**：
  - 场景 A：第 237 行 `continue` 跳过了将该已有用户加入 `innerUsers`，随后第 266 行 `w.inner.UpdateUsers(innerUsers)` 会关闭删除该用户的内部 SS2022 回环监听，而外层 `cur.srv` 仍保留在 `w.entries` 中并转发到已关闭端口，导致存量用户流量全挂；
  - 场景 B：`w.inner.UpdateUsers` 失败后未中止且未清理 `newlyCreated`，继续执行第 272-303 行启动指向未就绪回环端口的外层 ShadowTLS 监听并在 `w.entries` 留下损坏条目。
- **修法**：
  - 场景 A：`cur.srv.UpdateUsers` 失败时仍将该用户按旧凭据与现有 `cur.internalPort` 保留在 `innerUsers` 中，不误拆存量内部监听；
  - 场景 B：`w.inner.UpdateUsers(innerUsers)` 失败时清理 `newlyCreated` 条目并直接返回错误，不启动对应外层监听。

---

## 二、中严重度（12 条）

### FA-A-M01：`nodeConfigSync.recordSuccess` 每次发包均清零 `failCount`，导致 Agent 临时配置错误指数退避（M20）完全失效
- **位置**：`internal/master/hub/config_sync.go:41-60, 271-279, 346-352`
- **触发条件**：节点发生临时配置错误（如端口占用 `bind: address already in use`），`handleConfigResult` 调用 `ns.recordApplyFailure(now, rev, false)` 设置 `failCount=1`、`nextRetry=now+5s`。下一次自愈巡检（默认 60s）触发 `pushConfigOnce`，只要 `sess.sendMessage` 入队成功即调用 `ns.recordSuccess(h.now())` 将 `failCount` 归零。
- **后果**：`failCount` 永远在 `0 ↔ 1` 之间震荡，退避永远停在 5s（短于 60s 巡检周期），`5s → 10s → 20s → ... → 5m` 指数退避完全失效，每 60s 持续全量重建、下发并反复触发 `EventConfigApplyFailed` 告警。
- **修法**：将发送失败退避（`sendFailCount`/`sendNextRetry`）与 Agent 应用失败退避（`applyFailCount`/`applyNextRetry`）拆分；`recordSuccess` 仅清零发送失败计数，仅 `recordApplyOK` 或目标 `revision` 推进时清零应用失败计数。

### FA-A-M02：会话被新连接顶替时未调用 `LogBroker.NodeDisconnected`，导致实时日志 SSE 永久卡死且新订阅无法触发 `logs.tail`
- **位置**：`internal/master/hub/hub.go:727-774`、`internal/master/hub/logs.go:77-109`
- **触发条件**：节点存在活跃实时日志 SSE 订阅期间，Agent 重启或闪断重连并先于旧会话超时到达主控。`registerSession` 将 `h.sessions[nodeID]` 替换为新 `sess` 并踢掉 `old`；旧会话退出执行 `unregisterSession(old)` 时因 `h.sessions[nodeID] != old` 跳过 `h.logBroker.NodeDisconnected(nodeID)`。
- **后果**：旧 SSE 订阅者永远阻塞无输出（新 Agent 未收到 `logs.tail{Follow: true}`）；后续新打开的日志页调用 `SubscribeEvents` 时命中 `exists == true`（`isFirst == false`），同样不会发送 `logs.tail`，实时日志彻底假死，直到所有旧 SSE 全部手动断开。
- **修法**：在 `registerSession` 释放 `h.mu` 后，若 `old != nil`，调用 `if h.logBroker != nil { h.logBroker.NodeDisconnected(sess.nodeID) }`。

### FA-A-M03：`LogBroker` 存在两处并发竞态：首订阅 `sendTail` 失败残留无主订阅者、`Follow:false` 与 `Follow:true` 乱序
- **位置**：`internal/master/hub/logs.go:82-122, 128-146`
- **触发条件**：
  - 竞态 A：G1 首次订阅创建 `st` 并解锁 `b.mu` 调用 `sendTail(Follow: true)`；返回前 G2 并发订阅同一 key（`isFirst=false`）加入 `st.subs`；随后 G1 的 `sendTail` 失败，仅删除 G1 自己，因 `len(st.subs)==1` 未删 `b.streams[key]` 且未关闭 G2 的 channel。
  - 竞态 B：最后订阅者 G1 取消订阅删掉 `b.streams[key]` 并解锁，尚未发送 `Follow: false` 时，G2 新订阅先发出 `Follow: true`，随后 G1 的 `Follow: false` 抵达 Agent。
- **后果**：竞态 A 使 G2 及后续订阅者永久挂起；竞态 B 使 Agent 先开后关，G2 永久收不到日志。
- **修法**：竞态 A 在 `isFirst && sendTail` 失败且 `b.streams[key] == st` 时关闭 `st.subs` 全部 channel 并删除 `st`；竞态 B 引入按 key（或独立 `sendMu`）串行化 `sendTail` 与 stream 启停状态切换。

### FA-A-M04：`pprof_dev.go` 的 `init()` 绕过 `pprofutil` 的仅回环安全校验并与之端口冲突
- **位置**：`internal/agent/client/pprof_dev.go:13-23`（对比 `cmd/agent/main.go:300`、`internal/pprofutil/pprof_enabled.go:17-63`）
- **触发条件**：使用 `-tags pprof` 构建并设置 `ZPROXY_PPROF_ADDR`（如 `:6060`、`0.0.0.0:6060` 或 `127.0.0.1:6060`）。
- **后果**：
  - **安全绕过**：`init()` 直接 `http.ListenAndServe(addr, nil)`（使用全局 `DefaultServeMux`、无 `ReadHeaderTimeout`、无优雅关闭），完全绕过 `pprofutil.Start` 的仅回环地址强校验，误配非回环地址时会直接将 `/debug/pprof/` 暴露公网；
  - **端口冲突**：即便配为 `127.0.0.1:6060`，`init()` 也会先于 `main()` 抢占端口导致 `pprofutil.Start` 失败，且 `-version`/`-check-rollback` 等短命 CLI 子命令也会无故拉起监听。
- **修法**：删除重复废弃的 `internal/agent/client/pprof_dev.go`，统一由 `internal/pprofutil.Start(ctx, log)` 管理。

### FA-A-M05：`enqueuePolicy` 在策略通道满时阻塞 WS 读循环，导致 Pong 饥饿与断连风暴
- **位置**：`internal/agent/client/handlers.go:237-245`、`internal/agent/client/session.go:704-725`
- **触发条件**：`policyCh` 由单个串行 worker 消费且缓冲为 64。当 `ApplyIPBlocks` / `ApplyPortGuard` / `ApplyAccessRules` 同步执行 `nft` 较慢（单次超时 5~10s）期间，主控连续下发超过 64 条策略或 `online_ip.kick` 消息。
- **后果**：`enqueuePolicy` 在 `case policyCh <- fn:` 阻塞 `handleMessage` 与 `runOnce` 的 `conn.Read` 循环；`coder/websocket` 仅在活跃 `Read` 中处理 Pong 帧，阻塞超过 `pongTimeout`（10s）后 `startPingWorker` 误判心跳超时并主动断连，引发重连风暴。
- **修法**：对幂等的全量策略消息（`AccessRulesApply`、`OnlineIPPolicy`、`IPBlockApply`、`IPListApply`、`PortGuardApply`）改用按类型 latest-wins 合并的非阻塞通道；对 `OnlineIPKick` 在队列满时记 Warn 并降级丢弃，保证 WS 读循环永不阻塞。

### FA-A-M06：`state_notify_worker` 发送 `ip_list.report` 失败时未放回增量，永久丢失已消费命中计数
- **位置**：`internal/agent/client/session.go:120-127`（对比 `internal/agent/manager/iplist.go:706-755`、`logreport_worker.go:100-108, 133-141`）
- **触发条件**：`ipListNotifyCh` 触发即时上报时，WS 正发生写失败或刚好断开。
- **后果**：`CollectIPListReport(true)` 已消费清空 `m.ipBlocker.DrainListHits()` 并推进 `ipListLastSentState/Rev/Err`；`session.go:123-125` 写失败时未调用 `c.mgr.RequeueIPListReport(rep)`，导致已消费的命中计数永久丢失且状态变更不会在下次重连前补报。
- **修法**：`writeMsg` 返回非 nil 错误时无条件调用 `c.mgr.RequeueIPListReport(rep)`（与 `startAuxReportWorker` 一致）。

### FA-A-M07：`ReportUpgradeConfirmed` 静默吞掉 `EnqueueOutbox` 落盘错误，导致升级确认丢失
- **位置**：`internal/agent/client/session.go:602-612`
- **触发条件**：`c.cfg.DataDir != ""` 且磁盘满/权限异常导致 `upgrade.EnqueueOutbox` 返回错误。
- **后果**：错误被 `_ = upgrade.EnqueueOutbox(...)` 静默忽略；随后 `c.FlushUpgradeOutbox()` 从磁盘读不到记录即直接 `return`，跳过下方内存直发与 `stashPendingUpgradeResult` 兜底，主控永远收不到 `confirmed` 回执。
- **修法**：检查 `EnqueueOutbox` 返回错误，失败时记录 `Warn`（含 `upgrade_id`、`err`）并继续走下方内存直发 + `stashPendingUpgradeResult` 兜底路径。

### FA-A-M08：`reconcileInboundsLocked` 逐个先关后启导致换端口/挪端口冲突失败，且在 SOCKS5 UDP 冲突校验前销毁旧入站
- **位置**：`internal/agent/manager/manager.go:589-664`
- **触发条件**：
  - 场景 A：单次 `ConfigApply` 中两个入站互换端口（A: 443→8443、B: 8443→443）或链式迁移端口，且 A 排在 B 之前；
  - 场景 B：修改已运行 SOCKS5 入站，使其 UDP 中继端口与同节点其他入站冲突。
- **后果**：
  - 场景 A：处理 A 时立即绑定 8443，此时 B 尚未关闭仍占 8443，重试 5 次后 `address already in use` 失败，A 已从 `m.inbounds` 删除而离线；
  - 场景 B：第 631-638 行先关闭删除旧 SOCKS5 入站，第 641-647 行才做 `validateSocks5UDPPortConflicts` 校验并失败，原可用入站被白白摧毁。
- **修法**：拆为两阶段——先校验（含 `validateSocks5UDPPortConflicts`，失败不删旧入站）并统一关闭所有待重建旧入站释放端口，再统一启动新增及待重建入站。

### FA-A-M09：`pgExtra` 预放行端口在锁外维护且与异步 `SyncPortGuardNFT` 存在竞态
- **位置**：`internal/agent/manager/manager.go:358-365, 515-532`
- **触发条件**：
  - 场景 A：`Apply` 在第 520 行启动异步 `SyncPortGuardNFT`，而 `defer m.clearPortGuardExtraPorts()` 注册在第 361 行（晚于 `defer m.mu.Unlock()` 执行）；
  - 场景 B：两次 `Apply` 并发进入（如 `RecoverSwitchover → LoadApplied → Apply` 与下发并发），在抢 `m.mu` 前竞争设置/清理 `pgExtra`。
- **后果**：异步同步可能读到本应清理的失败/移除入站预放行端口；或先结束的 `Apply` 提前清空仍在启动监听的另一个 `Apply` 的 `pgExtra`，导致新端口短暂被 PortGuard 误拦。
- **修法**：在 `Apply` 释放 `m.mu` 后、派生异步 nft 同步协程前显式清理 `pgExtra`，并用专用互斥锁或按代次引用计数保护 `pgExtra` 生命周期。

### FA-A-M10：`ApplyOnlineIPPolicy` 与 `ClearOnlineIPPolicy` 在锁外执行下层生效存在并发竞态，且清空 Snell 策略吞错
- **位置**：`internal/agent/manager/v9b_online_ip.go:18-50, 70-82`
- **触发条件**：并发调用 `ApplyOnlineIPPolicy` 与 `ClearOnlineIPPolicy`；或断连触发 `ClearOnlineIPPolicy` 时 `m.snellMgr.ClearOnlineIPPolicy(ctx)` 超时/失败。
- **后果**：第 26 行释放 `onlineIPPolicyMu` 后才执行 `tracker.IPPolicy().Apply` 和 `snellMgr.ApplyOnlineIPPolicy`，并发场景下可能晚于 `ClearOnlineIPPolicy` 生效导致断连后残留旧拦截策略（破坏 fail-open）；第 80 行 `_ = m.snellMgr.ClearOnlineIPPolicy(ctx)` 吞错无日志，fail-open 失败不可诊断。
- **修法**：用串行互斥锁覆盖下层 Apply/Clear（`PolicyRevision` 改用 `atomic.Int64` 读取）；第 80 行失败时记 `Warn` 日志。

### FA-A-M11：`SyncPortGuardNFTWithExtra` 在 fail-open 删表失败置位 `pgNeedDeleteRetry` 后未启动重试循环
- **位置**：`internal/agent/manager/portguard.go:745-778, 818-829`
- **触发条件**：`pgLoop` 未运行期间（如启动阶段 `cmd/agent/main.go:372`、`Apply` 异步同步或 `RecoverSwitchover`，且 `pgDisk.State` 为 `"off"`/`"error"`），触发 `sshEmpty` 总闸或 `portGuardNFT.Sync` 失败，且随后的 fail-open `ForceDelete` 遭遇瞬时失败。
- **后果**：第 769 / 820 行置 `m.pgNeedDeleteRetry.Store(true)`，但函数内未调用 `m.ensurePortGuardLoop()`（对比 `ipblock.go:150`、`iplist.go:550` 均在入口 `defer ensure...Loop()`），1 秒删表重试循环不会启动，残留表只能等到 15 分钟 lease 过期或下次事件。
- **修法**：在 `SyncPortGuardNFTWithExtra` 入口、`m.pgSyncMu.Lock()` 之前增加 `defer m.ensurePortGuardLoop()`。

### FA-A-M12：PortGuard 预放行与放行列表上报未适配 SOCKS5 自定义 `udp_port` 和 `udp_fallback_port` 范围
- **位置**：`internal/agent/manager/portguard.go:961-1009, 1352-1359`
- **触发条件**：PortGuard 启用状态下，节点存在 SOCKS5 入站并配置自定义 `udp_port`、`udp_fallback_port_start/end` 或关闭 `udp`。
- **后果**：`collectDesiredZProxyPorts`（`Apply`“先放行再监听”）与 `buildPortGuardAllowedList` 均未像 `ipblock.go:462-474` 那样调用 `socks5.ResolveUDPRelayPorts`，导致配置变更到异步同步完成前的窗口内自定义 UDP/回退端口会被拦截，且上报主控的 `Allowed` 列表漏报自定义端口与回退范围、`udp: false` 时误报 `spec.Port/udp`。
- **修法**：两处均增加 `case wire.ProtoSocks5:` 分支，统一调用 `socks5.ResolveUDPRelayPorts(spec.Port, spec.Settings)`。

---

## 三、低严重度（9 条）

### FA-A-L01：`ServeWS` 握手阶段升级版本比较未归一化且吞掉 DB 更新错误
- **位置**：`internal/master/hub/hub.go:552-566`
- **触发条件**：`latest.TargetVersion` 与 `hello.AgentVersion` 存在前导 `v`/空白差异或均为 `""`；或 `UpdateAgentUpgradeState` 写库失败。
- **后果**：升级任务未推进至 `connected`，且若 `hello.Revision == 0` 可能误报 `EventKernelCrash`；写库失败无日志。
- **修法**：复用 `normalizeUpgradeVersion` 并判非空，对 `UpdateAgentUpgradeState` 失败记录带 `node_id`/`upgrade_id`/`err` 的 `Warn` 日志。

### FA-A-L02：`handleReportedPublicIPs` 写库前提前更新会话缓存，瞬时 DB 错误导致本会话永久跳过落库与自动填地址
- **位置**：`internal/master/hub/session.go:395-449`
- **触发条件**：首次上报或公网 IP 变更时，第 397-401 行先更新了 `s.lastReportedV4/V6` 和 `s.reportedIPChecked=true`，随后第 409/430/435 行 SQLite 瞬时忙报错返回。
- **后果**：本会话后续相同 IP 心跳全部在 405 行短路返回，不再重试落库与自动填入节点地址。
- **修法**：仅在 `UpdateNodeReportedIP` 成功后更新 `lastReportedV4/V6`，仅在 `GetNode`/`AutoFillNodeAddress` 路径完成后置 `reportedIPChecked=true`。

### FA-A-L03：`setHeartbeat` 未对 `hb.Time` 做时间窗口钳位，节点时钟偏移会污染小时峰值表与指标序列
- **位置**：`internal/master/hub/hub_state.go:340-355, 410-423`
- **触发条件**：节点宿主机时钟明显偏快或偏慢（>60 分钟）。
- **后果**：`RecordNodePeakHourly` 写入错误小时桶；时钟落后超 60 分钟时 `Metrics(nodeID, 60)` 返回空序列。
- **修法**：实时心跳不涉及补报，直接使用主控 `now.Unix()`（或用 `clampReportTime` 钳位）。

### FA-A-L04：主控 Hub 若干关键路径错误被静默忽略，影响故障可诊断性
- **位置**：`internal/master/hub/session_dispatch.go:226-231, 633-638`、`internal/master/hub/v9b_online_ip.go:548-555, 575-582, 617-619`
- **触发条件**：
  - `session_dispatch.go:226-231`：`ListRangeRelayNodeIDsForLandingNodes` 或 `BumpNodeRevision` 失败（静默吞错导致中继节点 revision 未递增、自愈不会补发）；
  - `session_dispatch.go:633-638`：`GetLatestAgentUpgrade` 返回非 `store.ErrNotFound` 错误时仍盲目调用 `CreateAgentUpgrade` 并吞错；
  - `v9b_online_ip.go:548-555, 575-582, 617-619`：`h.Send` 推送在线 IP 策略/踢人失败（如 `ErrMessageTooLarge`）无日志。
- **后果**：中继刷新失败、升级记录异常或策略包超限均静默失效，排障困难。
- **修法**：上述位置补充带 `node_id`/`err` 的 `Warn` 日志；`session_dispatch.go:634` 仅在 `errors.Is(err, store.ErrNotFound)` 时新建记录。

### FA-A-L05：Agent 日志与错误未脱敏 URL 凭据，且升级日志缺少 `upgrade_id` 上下文、部分写错被吞
- **位置**：`internal/agent/client/session.go:373, 513`、`internal/agent/client/handlers.go:305, 476, 486, 547, 555, 558, 564, 584, 596`
- **触发条件**：`master_url` 含 Basic Auth/query 参数建连失败，或升级 `req.URL` 含签名/令牌；升级流程记日志或回报 `TypeUpgradeResult` 写失败。
- **后果**：URL 凭据/签名可能明文落盘并经 `logreport` 回传；升级日志缺少 `upgrade_id` 难以关联；部分 `TypeUpgradeResult` 写失败被 `_ =` 吞掉。
- **修法**：日志/错误中的 URL 统一做 `u.Redacted()` 并剥离 `RawQuery`；升级路径日志统一加 `"upgrade_id"`；被吞的 `writeMsg` 错误至少记 `Warn`。

### FA-A-L06：`c.reporter == nil` 时误判合并在线 IP 上报导致 `online_ip.report` 失效
- **位置**：`internal/agent/client/session.go:176-180, 802-804`
- **触发条件**：非标准/测试构造 `Client` 时传入 `WithManager(mgr)` 但未传 `WithTrafficReporter`（`cmd/agent` 总是构造非 nil reporter）。
- **后果**：`onlineIPMerged=true` 跳过独立 `startOnlineIPWorker`，而 `startTrafficSender` 因 `c.reporter == nil` 直接返回，在线 IP 上报完全不执行。
- **修法**：第 176 行改为 `c.reporter != nil && shouldMergeOnlineIP(...)`。

### FA-A-L07：`switchover.go` 停听/关闭错误被吞或日志缺少 `inbound` 标签
- **位置**：`internal/agent/manager/switchover.go:88-93, 253-258`
- **触发条件**：平滑升级期间 `PrepareSwitchover`/`Close`/`StopAccepting` 返回错误。
- **后果**：第 89、91、257 行错误被吞；第 254 行 `inbound stop accepting failed` 缺少 `"inbound", inb.Tag()` 字段，多入站节点难以定位。
- **修法**：补充带 `"inbound", inb.Tag(), "err", err` 的 `Warn` 日志。

### FA-A-L08：GeoData 后台下载完成热重载成功后，未清除 `lastApplyRes` 中的“正在下载”告警
- **位置**：`internal/agent/manager/routing.go:47-54`
- **触发条件**：`Apply` 时 `geosite`/`geoip` 尚未缓存写入临时下载告警，随后后台下载完成触发 `onReady` 热重载成功。
- **后果**：`m.lastApplyRes.Errors` 中保留陈旧告警且未通知主控，面板在下次 `ConfigApply` 前一直展示“规则暂未生效”。
- **修法**：`onReady` 热重载成功后从 `m.lastApplyRes.Errors` 移除对应下载中 warning 并在释放 `m.mu` 后调用 `m.notifyRuntimeWarnChange()`。

### FA-A-L09：PortGuard 进入 `error` fail-open 态后若存在旧 `ConfirmedConfig`，1 秒轮询循环永不停止
- **位置**：`internal/agent/manager/portguard.go:1037-1038`
- **触发条件**：曾 `active` 的 PortGuard 因写盘失败/`ssh_unknown`/`nft_error` 切到 `State="error"` 且已成功删表。
- **后果**：`portGuardNeedsLoop()` 在 `case "reverted", "error":` 仍返回 `true`，1 秒定时器持续空转读 `portguard.off`。
- **修法**：将第 1037 行改为 `case "reverted":`（需删表重试或表仍活跃的情况已由第 1026-1031 行覆盖）。

---

## 四、已核查无真实缺陷的重点项
- **锁序与死锁**：`Hub`（`ns.mu → h.mu / ns.coalesceMu`、`onlineIP.broadcastMu → onlineIP.mu / h.mu → s.mu`）与 `Manager`（`m.mu`、`pgMu`、`pgSyncMu`、`ipBlockSyncMu`、`ipListSyncMu`、`nftSyncMu`）均未发现锁序反转。
- **主控启停与 CLI 权限**：`cmd/master/main.go:639` 调用 `stop()`（Go 标准库 `signal.NotifyContext` 的 `stop()` 会取消 `ctx`），LIFO defer 依次 `bgWg.Wait()` → `ipgeoSvc.Close()` → `alertSvc.Stop()` → `h.Close()` → `wd.Stop()` → `errCol.Close()` → `st.Close()`；`uid_check_unix.go` 正确阻止 root 运行 CLI 污染非 root SQLite WAL/SHM 属主。
- **凭据与敏感信息**：`ServeWS` 使用 `ConstantTimeCompare` 与 `(authEpoch, authRevokeSeq, nodeAuthGen)` 防止令牌撤销竞态；`Manager` 与 `Hub`、`cmd/master`、`cmd/agent` 日志均未发现密码/UUID/PSK/私钥/节点 Token 明文泄露（仅 `FA-A-L05` 涉及含凭据 URL 脱敏加固）。

## 五、已审查文件清单
- `cmd/master/main.go`、`cmd/master/uid_check_unix.go`、`cmd/master/uid_check_other.go`、`internal/master/config/config.go`
- `cmd/agent/main.go`、`internal/agent/config/config.go`
- `internal/master/hub/hub.go`、`hub_state.go`、`hub_logreport.go`、`config_sync.go`、`logs.go`、`session.go`、`session_dispatch.go`、`v9b_online_ip.go`
- `internal/agent/client/client.go`、`session.go`、`handlers.go`、`logreport_worker.go`、`publicip.go`、`pprof_dev.go`
- `internal/agent/manager/manager.go`、`switchover.go`、`shadowtls_inbound.go`、`snell_ops.go`、`spec_helpers.go`、`decoy_helper.go`、`diag.go`、`routing.go`、`v9b_online_ip.go`、`v9c_access_rules.go`、`ipblock.go`、`iplist.go`、`portguard.go`
