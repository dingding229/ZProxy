# ZProxy v1.0.0 发布前终审报告（Agent 侧：`internal/agent/**`、`cmd/agent`、`deploy/agent`）

- **审查基线**：`int19` @ `e4be791`（只读审查，未修改任何产品代码）
- **审查范围**：`cmd/agent`、`deploy/agent`、`internal/agent/**`（不含 `internal/agent/traffic/**`），共逐文件细读 20 个目录全部非测试源码文件。
- **测试服务器实测**：
  - `scripts/dev/go.sh vet ./cmd/agent/... ./internal/agent/...`：**通过（0 错误）**
  - `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./cmd/agent/... ./internal/agent/...`：**全部 21 个包 PASS（1m17s）**

---

## 一、总体结论

本次独立终审共发现 **13 项问题**（**阻断 0 / 高 3 / 中 7 / 低 3**）：

- **建议 v1.0.0 发布前优先修复的高危项（3 项）**：
  1. **A01**：`snell/audit_dns.go` `DNSCache.Lookup` 在释放 `RLock` 后读取可被 `Set` 原地覆写的指针字段，`-race` 直接报 DATA RACE，生产有撕裂读风险。
  2. **A02**：`snell/manager.go` `CollectTraffic` 未串行化且重加锁后未校验 `closed`/`portOwners`，与 `Apply`/`Close` 并发时会将全生命周期累计流量重复计入 `stats` 并泄漏 `prevCounter`。
  3. **A03**：`logtail/logtail.go` `readLastLines` 按 4 MiB `Seek` 却按 2 MiB `LimitReader` 读取并返回完整 `size`，导致 >2 MiB 日志回放错位并永久跳过末尾 2 MiB。
- **其余中/低危项**：`accesslog` 游标整数溢出 panic（A04）、`client` 四个独立上报协程写失败未重连（A05）、`snell.Detach` 先 `runCancel` 再设 `detached` 误杀重启过的子进程（A06）、Linux conntrack UPDATE 消息类型不匹配导致审计时长虚高 ~120s（A07）、`zproxy_audit` 规则阻断本地审计 DNS（A08）、`StartUserDNSProxy` 快速关闭竞态泄漏 `:53` 套接字（A09）、审计用户目录符号链接 TOCTOU（A10），以及 3 项低危边界（A11–A13）。
- **CPU / 内存与空载表现**：`ondemand.Loop`、`client` 合并 10s 辅助上报协程、`manager` 空载不唤醒、网卡空载跳写盘均已落地，未发现新的高频空载轮询或明显内存热点（`ipListWorkerLoop` 空载阻塞在 channel 无定时器）。

---

## 二、问题清单

### 高严重度（High）

#### A01 [高] `snell/audit_dns.go`：`DNSCache.Lookup` 释放 `RLock` 后无锁读取 `*dnsCacheEntry` 字段触发 DATA RACE
- **位置**：`internal/agent/snell/audit_dns.go:112-118`（对比 `Set` 第 84–88 行）
- **触发条件**：`UserDNSProxy.serveDNS` 并发调用 `DNSCache.Set(slot, ip, ...)` 更新已有条目时，`conntrackMonitor` -> `handleCompletedFlow` 并发调用 `DNSCache.Lookup(slot, ip)` 命中同一 `(slot, ip)`。
- **后果**：`Lookup` 在 114 行 `c.mu.RUnlock()` 后，于 115/118 行无锁读取 `ent.expiresAt`（24B `time.Time`）与 `ent.domain`（16B `string` 头），而 `Set` 在 85–87 行对同一 `*dnsCacheEntry` 原地覆写这两个字段。`-race` 必报 DATA RACE，生产环境存在撕裂读导致域名损坏或崩溃风险。
- **复现方式**：见附录 A（`TestFinal_A01_DNSCacheLookupSetDataRace`）。
- **修复建议**：改为 `defer c.mu.RUnlock()`，在持锁状态下完成 `now.After(ent.expiresAt)` 判断并返回 `ent.domain`。

#### A02 [高] `snell/manager.go`：`CollectTraffic` 并发/与 `Apply`、`Close` 交错导致累计流量重复计费与 `prevCounter` 泄漏
- **位置**：`internal/agent/snell/manager.go:344-383`（调用方：`agent/manager/snell_ops.go:32`、`snell/apply.go:35`、`snell/manager.go:405`）
- **触发条件**：
  1. 定时 `CollectTraffic`（调用 A）与 `Apply()`/`drainForShutdown()` 内的 `CollectTraffic`（调用 B）并发执行，两者在锁外调用 `nm.ReadPortCounters(ctx)`；若 B（较新读数）先回写 `m.prevCounter[p]`，随后 A（较旧读数）拿锁，出现 `cur < prev`；
  2. `CollectTraffic` 锁外读计数器期间，`Apply()` 移除某端口（删除 `portOwners`/`prevCounter`）或 `Close()` 清空表；364 行重新加锁后既未检查 `m.closed`，也未校验 `m.portOwners[p] == owner`，导致 `hasPrev == false`。
- **后果**：`computeCounterDelta` 将端口**全生命周期累计字节数** `cur.UpBytes`/`cur.DownBytes` 作为增量重复累加到 `m.stats`（用户流量/计费严重虚高），且场景 2 将已下线端口重新写回 `m.prevCounter` 造成泄漏。
- **复现方式**：见附录 B（`TestFinal_A02_SnellCollectTrafficDoubleCountOnConcurrentRemove`）。
- **修复建议**：增加 `collectMu sync.Mutex` 串行化 `CollectTraffic` 全流程；364 行重新加锁后检查 `if m.closed { return }`，且仅在 `curOwner, ok := m.portOwners[p]; ok && curOwner == owner` 时更新 `m.prevCounter[p]` 并写入 `m.stats`。

#### A03 [高] `logtail/logtail.go`：`readLastLines` 的 4 MiB Seek 与 2 MiB LimitReader 不一致，>2 MiB 日志回放错位且永久丢末尾 2 MiB
- **位置**：`internal/agent/logtail/logtail.go:298-336`
- **触发条件**：通过 `logs.tail` 查看体积超过 2 MiB 的 `agent.log` 或 `access-YYYYMMDD.log`。
- **后果**：
  - 298–305 行按 `maxTailRead = 4 << 20`（4 MiB）定位 `start = size - maxTailRead`，但 306–307 行却用 `io.LimitReader(f, 2 << 20)` 仅读 2 MiB，336 行又直接返回完整 `size` 作为 `endOff`；
  - `2 MiB < size <= 4 MiB` 时回放的是 `[0, 2 MiB)`（文件开头而非末尾），且 `[2 MiB, size)` 被永久跳过；
  - `size > 4 MiB` 时回放的是 `[size-4 MiB, size-2 MiB)`，最新 2 MiB 既不在回放中也不会被后续 `readNewLines` 读到。
- **复现方式**：见附录 C（`TestFinal_A03_LogtailReadLastLinesLargeFile`）。
- **修复建议**：统一 `maxTailRead` 与 `LimitReader` 上限（如均为 `2 << 20` 或 `4 << 20`），并在丢弃残缺首行前记录 `endOff := start + int64(len(data))` 返回，而非返回 `st.Size()`。

---

### 中严重度（Medium）

#### A04 [中] `accesslog/query.go`：`cursorSkip` 无上限导致整型溢出触发 `makeslice` panic
- **位置**：`internal/agent/accesslog/query.go:271, 280-285, 388-389`
- **触发条件**：`group_by == "none"` 查询传入超大 `skip` 的游标（如 `cursor="1700000000:9223372036854775807"`）。
- **后果**：280 行 `need := (limit - len(entries)) + cursorSkip + 1` 发生有符号整型溢出变为负数，绕过 281 行 `if need > maxTopKCap`，285 行 `make(entryMinHeap, 0, min(need, 256))` 直接 panic（`runtime error: makeslice: cap out of range`）。
- **复现方式**：见附录 D（`TestFinal_A04_AccessLogCursorSkipOverflow`）。
- **修复建议**：在 280 行前校验 `if cursorSkip >= maxTopKCap`（或 `parseEntryCursor` 钳位上限），直接置 `need = maxTopKCap; truncated = true`。

#### A05 [中] `client/session.go`：四个独立上报协程写失败静默退出且不触发重连 / 不放回增量
- **位置**：`internal/agent/client/session.go:886-891`（`startOnlineIPWorker`）、`932-937`（`startIPBlockReportWorker`）、`959-964, 977-982`（`startIPListReportWorker`）、`1004-1009, 1021-1026`（`startPortGuardReportWorker`）
- **触发条件**：`startPortGuardReportWorker` 始终独立运行；`startOnlineIPWorker` 在主控配置 `TrafficIntervalSec != 30` 或设置 `ZPROXY_ONLINE_IP_REPORT_SEC` 时独立运行；其余两路在环境变量覆写周期时独立运行。任一路 `writeMsg` 遇临时写超时/错误时即直接 `return`。
- **后果**：与此前 X01/X02 已修复的合并协程不一致：写失败仅记 Debug 日志后永久退出协程，既不调用 `sessCancel()+closeAbort()` 触发重连，也不调用 `RequeueIPBlockReport`/`RequeueIPListReport`，导致节点看似在线而端口防护丢包/在线 IP/屏蔽上报在该会话剩余生命周期内永久静默停止。
- **修复建议**：统一复用 `startAuxReportWorker` 的处理模式：写失败先 requeue（若适用），在 `sessCtx.Err() == nil` 时记 Warn 并调用 `sessCancel()` + `closeAbort()`。

#### A06 [中] `snell/manager.go`：`Detach()` 先 `runCancel()` 再设 `detached=true`，平滑升级可能误杀曾重启过的 Snell 子进程
- **位置**：`internal/agent/snell/manager.go:421-423, 479-487`（关联 `conns.go:323`、`supervise.go:310-316`）
- **触发条件**：某 Snell 用户进程此前经 `KillUser`/`KillConnections`/`KillByIP`/`KillUserIP` 触发 `restartOneProc`（绑定到 `m.runCtx`），随后平滑升级调用 `Manager.Detach()`。
- **后果**：`Detach()` 调用 `drainForShutdown()` 在 422 行先触发 `m.runCancel()`，到 485 行才设 `p.detached.Store(true)`；`runOnce` 的 `<-ctx.Done()` 竞态抢先执行时看到 `detached == false`，会向运行中的 `snell-server` 发 `SIGTERM`/`SIGKILL` 并删 `.pid` 文件，破坏零中断交接。
- **修复建议**：给 `drainForShutdown(detach bool)` 传参，在调用 `m.runCancel()` 之前先对所有 `procs` 置 `p.detached.Store(true)`。

#### A07 [中] `snell/audit_conntrack_parse.go`：Linux `NFNLGRP_CONNTRACK_UPDATE` 消息类型为 `IPCTNL_MSG_CT_NEW (0)`，导致 TCP 审计时长虚高
- **位置**：`internal/agent/snell/audit_conntrack_parse.go:300-338`（关联 `audit_conntrack_linux.go:173-177`）
- **触发条件**：Linux 下任意开启 `access_log` 的 Snell TCP 出站连接。
- **后果**：内核 `ctnetlink_conntrack_event` 发往 `NFNLGRP_CONNTRACK_UPDATE` 的消息类型是 `IPCTNL_MSG_CT_NEW (0)`（而非 `IPCTNL_MSG_CT_GET (1)`）。330 行 `case ipctnlMsgCTGet:` 在 Linux 生产中为死代码，TCP 进入 `FIN_WAIT`/`TIME_WAIT`/`CLOSE` 时命中 300 行 `case ipctnlMsgCTNew:` 因 `exists == true` 被忽略，`f.endTime` 始终为零值，最终 `DESTROY` 计算出的 `DurationMs` 包含完整内核 `TIME_WAIT` 超时（普遍虚增 ~120s）。
- **修复建议**：在 `case ipctnlMsgCTNew:` 中当 `f, exists := ft.active[ev.ID]; exists` 时，若 `ev.Proto == 6 && isTCPClosingState(ev.TCPState) && f.endTime.IsZero()`，记录 `f.endTime = now`（保留 `ipctnlMsgCTGet` 分支兼容单测）。

#### A08 [中] `snell/audit_nft_linux.go`：`zproxy_audit` 未放行用户自身本地审计 DNS，阻断 `127.0.0.0/8` 或 `53` 端口规则会打断全部域名解析
- **位置**：`internal/agent/snell/audit_nft_linux.go:48-73`
- **触发条件**：Snell 入站开启 `access_log`，且 V9C 访问控制规则阻断 `127.0.0.0/8`（常见防 SSRF）或 `53` 端口（常见禁直连 DNS）。
- **后果**：`chain output` 中 `meta skuid <UID>` 的 `drop` 规则直接拦截发往 `127.18.x.y:53`（或回退高端口 `127.0.0.1:<FallbackPort>`）的本地审计 DNS 查询，导致该用户所有域名解析超时。
- **修复建议**：在每用户的 `BlockCIDRsV4`/`BlockPorts` 规则前，先放行其自身审计 DNS 目标（`FallbackPort == 0` 放行 `ip daddr <DNSIP> tcp/udp dport 53 accept`；否则放行 `ip daddr 127.0.0.1 tcp/udp dport <FallbackPort> accept`）。

#### A09 [中] `snell/audit_dns.go`：`StartUserDNSProxy` 异步启动与 `Close` 竞态可泄漏 goroutine 与 `:53` 监听套接字
- **位置**：`internal/agent/snell/audit_dns.go:258-262, 279-284, 294-304`
- **触发条件**：`StartUserDNSProxy` 异步起 goroutine 调用 `ActivateAndServe()` 后立即返回；若在 `miekg/dns` 内部置 `started=true` 之前发生连续 `Apply`/`Close`，`Shutdown()` 返回 `"dns: server not started"` 且不关闭底层 `pc`/`ln`。
- **后果**：`Close()` 忽略错误且未兜底关闭 `pc`/`ln`，导致 goroutine 与 UDP/TCP `:53` 套接字永久泄漏，后续同槽位绑定 `:53` 失败被迫降级为高端口 DNAT。
- **修复建议**：通过 `dns.Server.NotifyStartedFunc` 等待启动就绪后再返回，并在 `Close()` 中若 `Shutdown()` 失败则兜底关闭底层 `pc`/`ln`。

#### A10 [中] `snell/supervise.go` & `adopt.go`：审计用户目录 `userDir` 归 `auditUID` 可写，root 路径式 `chown`/写 PID 存在符号链接 TOCTOU
- **位置**：`internal/agent/snell/supervise.go:386-393, 424-428`、`internal/agent/snell/adopt.go:37-44`
- **触发条件**：`auditUID` 下的 `snell-server` 进程被攻破后，利用其对 `userDir`（`0700 auditUID:auditGID`）的写权限在目录内替换符号链接，同时 root Agent 触发重写配置或 `.pid`。
- **后果**：`writeConfigFileForSpec` 在 `Rename` 后按路径调用 `chownAuditPath(dp.configPath, ...)` 跟随符号链接；`writePIDRecord` 以可预测临时文件名 `os.WriteFile`（无 `O_EXCL`/`O_NOFOLLOW`），与 `supervise.go:219` 刻意隔离日志目录的安全模型不一致。
- **修复建议**：`userDir` 改为 `root:auditGID 0750`（仅允许 `auditUID` 穿越/读，禁止建链/写）；配置文件在 `os.CreateTemp` 打开的 `*os.File` fd 上 `Chmod(0o640)` + `Chown(0, auditGID)` 后再 `Rename`；`.pid` 改用 `O_EXCL` 或统一存放在 root 属主的 `dataDir/snell/` 下。

---

### 低严重度（Low）

#### A11 [低] `logtail/logtail.go`：`readNewLines` 未对 `partial` 与单行长度施加 `maxLineBytes` 上限
- **位置**：`internal/agent/logtail/logtail.go:377-386`
- **触发条件**：追踪的日志文件持续写入无 `\n` 的异常超长内容。
- **后果**：`readLastLines` 截断为 `maxLineBytes`（64 KiB），但 `readNewLines` 未限制 `rem`/`partial` 长度，每 100ms 可增长 2 MiB，存在内存无界增长与超大单行帧风险。
- **修复建议**：对 `readNewLines` 输出的每行与保留的 `rem` 均按 `maxLineBytes` 截断。

#### A12 [低] `shadowtls/server.go`：`Start()` 释放 `s.mu` 后才调用 `s.wg.Add(1)`，与并发 `Close()` 存在 WaitGroup 竞态
- **位置**：`internal/agent/shadowtls/server.go:150-158`（对比 `Close()` 第 213–242 行）
- **触发条件**：在 `Start()` 释放 `s.mu` 与 `s.wg.Add(1)` 之间并发调用 `Close()`（当前生产均为串行调用，不触发）。
- **后果**：`s.wg.Add(1)` 与 `Close()` 中的 `s.wg.Wait()` 并发触发 WaitGroup 竞态或 `Close()` 提前返回。
- **修复建议**：将 `s.wg.Add(1)` 移入 `s.mu.Lock()` 保护块内（第 152 行 `s.mu.Unlock()` 之前）。

#### A13 [低] `snell/supervise.go` & `audit_proc_linux.go`：认领进程退出未复核 PID 及 ShadowTLS 多余能力授予
- **位置**：`internal/agent/snell/supervise.go:49-56`、`internal/agent/snell/audit_proc_linux.go:24-26`
- **触发条件与后果**：
  1. `superviseAdopted` 在 `ctx.Done()` 时未先调用 `verifyProcess` 即向 `-pid` 发信号，在 3s 轮询窗口内若旧进程已退出且 PID 被复用存在极小概率误杀；
  2. ShadowTLS + 外部端口 `< 1024`（如 443）时，`configureAuditProcess` 误按外部 `spec.port` 判断而为 `snell-server` 授予了 `CAP_NET_BIND_SERVICE`，实际 `snell-server` 仅监听高位回环端口 `internalPort`。
- **修复建议**：`superviseAdopted` 停止前复核 `verifyProcess`；`configureAuditProcess` 在启用 ShadowTLS 时改用 `spec.internalPort` 判断 `< 1024`。

---

## 三、全范围模块覆盖确认（含无问题模块）

| 目录 / 模块 | 结论 | 审查要点 |
|---|---|---|
| `cmd/agent` | 已审，无问题 | 检查了 `-portguard-off`、`-check-rollback`（systemd vs OpenRC 双路径防误回滚）、`openTrafficReporter` 坏文件隔离与临时 I/O 降级、`Upgrade` 钩子（`SealPreSwitchover`/`SealDrainHandoff`/`ExportLegacyForDowngrade`/`exitedViaUpgrade`）、信号退出与 `CloseAfterUpgrade` 顺序。 |
| `deploy/agent` | 已审，无问题 | 检查了 `zproxy-agent.service`（`Type=notify`、`NotifyAccess=all`、`ExecStartPre=-...-check-rollback`、`KillMode=process` 保护 Snell 与排空子进程、`LimitNOFILE=1048576`）与 `zproxy-agent.openrc`（`ZPROXY_OPENRC=1`、`supervise-daemon`、`respawn_max=0`、`start_pre`）。 |
| `internal/agent/client` | 见 **A05** | 已审 `client.go`/`session.go`/`handlers.go`/`logreport_worker.go`/`publicip.go`/`pprof_dev.go`：检查了 WS 握手/鉴权/401 退避、Ping/Pong 断连、配置串行最新覆盖与 panic 恢复、流量采集与 WS 解耦、平滑切换 `switchWakeCh`/`draining` 协调、公网 IP 探测私网过滤；除 A05 独立上报协程写失败处理外无问题。 |
| `internal/agent/config` | 已审，无问题 | 检查了 `Load`/`normalize` 校验、`WSURL` 协议转换、默认值及无敏感凭据日志输出。 |
| `internal/agent/accesslog` | 见 **A04** | 已审 `accesslog.go`/`query.go`：检查了按天轮转、异步写盘与清理、读取字节/时间上限与 Top-K 堆防 OOM；仅发现 A04 `cursorSkip` 整型溢出。 |
| `internal/agent/decoy` | 已审，无问题 | 检查了 `Sync`/`Close` 并发与优雅退出、TLS 票据轮换协程退出、`os.OpenRoot` 防路径穿越与符号链接逃逸、反向代理头清理与超时配置。 |
| `internal/agent/diag` | 已审，无问题 | 检查了整体/单项超时与 panic 隔离、无 SSRF/无外联、命令参数硬编码无注入、仅读公钥 PEM 无私钥泄露、`/proc` 与 `statfs` 边界及除零保护。 |
| `internal/agent/forward` | 已审，无问题 | 检查了 `Manager` 规则热更新/停收排空/FD 继承、`Balancer` 并发与权重、`DNSCache` singleflight 与有界缓存、`HealthChecker` 锁序、`tcp.go` 分块 splice 拷贝与 ctx 取消关闭、`udp.go` 拨号去重/并发上限/按需 reaper。 |
| `internal/agent/geodata` | 已审，无问题 | 检查了 `kind`/`sha256` 校验防路径穿越、下载与重定向同源校验防 SSRF、64 MiB 体积上限、临时文件 SHA-256 校验后原子 rename、并发下载去重。 |
| `internal/agent/logreport` | 已审，无问题 | 检查了 200 条/2 KiB detail 内存上限、128 KiB 批量编码预算、`logx.RedactString`/`ReplaceAttr` 脱敏、`WithAttrs`/`WithGroup` 切片隔离与空闲零分配。 |
| `internal/agent/logtail` | 见 **A03, A11** | 已审 `logtail.go`：检查了会话级 `StopAll`、路径解析、轮转检测与截断；发现 A03（4 MiB vs 2 MiB 错位丢日志）与 A11（`readNewLines` 单行无上限）。 |
| `internal/agent/manager` | 已审，无问题 | 检查了 `manager.go`/`switchover.go`/`ipblock.go`/`iplist.go`/`portguard.go`/`routing.go`/`shadowtls_inbound.go`/`decoy_helper.go`/`v9b_online_ip.go`/`v9c_access_rules.go`/`diag.go`/`snell_ops.go`/`spec_helpers.go`：检查了 `Apply` 差异计算/热更新、M20 失败不推进 revision、M27 `portguard.safe-off` 双落盘 fail-open、M35 `iplist` 严格同源防 Bearer 泄露、按需维护循环空载零唤醒与 `Close`/`CloseAfterUpgrade` 生命周期。 |
| `internal/agent/nft` | 已审，无问题 | 检查了 `nft.go`/`ipblock.go`/`iplist.go`/`portguard.go`：独立表隔离、单批原子 `nft -f -`、端口/CIDR/SHA 过滤无注入、重叠前缀去重防 interval 冲突、`iplist` 增量 diff 与回退全量重建、lease 续租与 `Detach`/`Reattach`/`ForceDelete`。 |
| `internal/agent/ondemand` | 已审，无问题 | 检查了 `Start`/`Stop`/自动退出同锁状态机无竞态、定时器释放与零空载唤醒。 |
| `internal/agent/portguard` | 已审，无问题 | 检查了 `/proc/net/*` 解析、按需 inode→proc 过滤、`sshd_config` Include 深度限制（≤5）、systemd socket drop-in 解析、`nft list tables` 无注入与 3s 超时。 |
| `internal/agent/probe` | 已审，无问题 | 检查了 `RunReality` 并发/目标数/超时/4 KiB 响应体上限与连接关闭、`DialTCP` 自定义 DNS 与 IPv6 禁用、`Scheduler` 增量更新与停止等待。 |
| `internal/agent/shadowtls` | 见 **A12** | 已审 `server.go`：握手/回落/PROXY protocol v2 透传、`atomic.Pointer` 热更新用户表、`unwrapRawConn` 防读写关闭竞态、双向转发有界半关闭排空、`sync.Pool` 复用与按 IP 断开；仅发现 A12 低危。 |
| `internal/agent/snell` | 见 **A01, A02, A06–A10, A13** | 逐文件审查全部 35 个非测试文件（含 `bundled/`）；`apply.go`/`audit_binary.go`/`audit_uid.go`/`sockdiag_linux.go`/`v9b_*`/`v9c_*` 整体健壮，发现上述 8 项问题。 |
| `internal/agent/sysinfo` | 已审，无问题 | 检查了 `/proc/{meminfo,stat,net/dev,cpuinfo}` 与 `/etc/os-release` 解析、FD 关闭、无符号减法下溢/除零防护、单调时钟采样间隔保护。 |
| `internal/agent/upgrade` | 已审，无问题 | 检查了 `upgrader.go`/`transaction.go`/`selfheal.go`/`fdpass.go`/`sdnotify.go`：同源校验（含重定向防令牌泄露）、Ed25519 签名（非 dev 强制 fail-closed）、SHA-256 与 256 MiB 上限、`-version` 自检、`opMu` 互斥 `Switchover` 与 `SelfHealBinary`、`.prev.pre-upgrade` 失败回滚、OpenRC 与 systemd 崩溃回滚、FD 认领与 `CloseUnused`。 |

---

## 四、附录：关键缺陷可复现失败测试（仅供参考，未提交）

### 附录 A：复现 A01（`DNSCache.Lookup` 与 `Set` 并发 DATA RACE，`-race` 必失败）

```go
// 放在 internal/agent/snell/audit_dns_test.go 中以 -race 运行即失败：
func TestFinal_A01_DNSCacheLookupSetDataRace(t *testing.T) {
	c := NewDNSCache(128)
	c.Set(1, "93.184.216.34", "example.com", time.Minute)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				c.Set(1, "93.184.216.34", "updated.example.com", time.Minute)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5000; i++ {
			_ = c.Lookup(1, "93.184.216.34")
		}
		close(stop)
	}()
	wg.Wait()
}
```

### 附录 B：复现 A02（`CollectTraffic` 锁外读取期间端口被移除导致重复计费与 `prevCounter` 泄漏）

```go
// 放在 internal/agent/snell/manager_test.go 中运行即失败：
// 1. 端口 10001 已有 prevCounter={UpBytes:1000, DownBytes:2000}；
// 2. CollectTraffic 读完 counters[10001]={UpBytes:1000, DownBytes:2000}（无新增）后、364 行重新加锁前，
//    并发 Apply/Close 删除了 m.portOwners[10001] 与 m.prevCounter[10001]；
// 3. CollectTraffic 重新加锁后 hasPrev=false，将 1000/2000 全量重复加进 m.stats 且把 10001 写回 m.prevCounter。
```

### 附录 C：复现 A03（`logtail.readLastLines` >2 MiB 文件丢失末尾 2 MiB）

```go
// 放在 internal/agent/logtail/logtail_test.go 中运行即失败：
func TestFinal_A03_LogtailReadLastLinesLargeFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.log")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	// 写入约 3 MiB 旧日志 + 末尾标记行
	chunk := strings.Repeat("old-log-line-padding-0123456789\n", 1024) // ~32 KiB
	for i := 0; i < 96; i++ {
		if _, err := f.WriteString(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.WriteString("TAIL_SENTINEL_LINE\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	lines, _, err := readLastLines(p, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 || lines[len(lines)-1] != "TAIL_SENTINEL_LINE" {
		t.Fatalf("A03 reproduced: expected last line TAIL_SENTINEL_LINE, got %q", lines)
	}
}
```

### 附录 D：复现 A04（`accesslog.QueryDir` 超大 `cursorSkip` 溢出导致 `makeslice` panic）

```go
// 放在 internal/agent/accesslog/accesslog_test.go 中运行即 panic：
func TestFinal_A04_AccessLogCursorSkipOverflow(t *testing.T) {
	dir := t.TempDir()
	// 写入 1 条有效日志文件使 files 非空
	day := time.Now().UTC().Format("20060102")
	line := `{"t":1700000000,"u":1,"in":"vless-1","d":"example.com","p":443,"up":1,"dn":1}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "access-"+day+".log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	// 传入 math.MaxInt 的 skip 触发 need 溢出为负 -> make(entryMinHeap, 0, min(need, 256)) panic
	_ = QueryDir(context.Background(), dir, wire.AccessLogQuery{
		Limit:  50,
		Cursor: fmt.Sprintf("1700000000:%d", math.MaxInt),
	})
}
```
