# Agent & Core 回归审查报告（`main..int19`）

- 审查基准：`git diff main..int19 -- internal/core internal/agent cmd/agent`（`main` = `c86c29c`，`int19` = `d7bc0be`，共 114 个文件变动）
- 审查方式：只读代码走查（未修改源码、未提交 git）
- 重点维度：新增并发竞态（`AfterFunc`/`closeBoth`、`SyscallConn`、缓冲池、按需 ticker 启停）、语义回退（AUDIT2 空闲看门狗/半关闭/有界 Kill、流量计数）、`SelfHealBinary` 边界、资源泄漏（协程/FD/nft 表/临时文件）

---

## 一、问题总览

| 编号 | 严重度 | 类别 | 文件:行号 | 摘要 |
|---|---|---|---|---|
| R-01 | **高** | 并发 / 空指针 panic | `internal/core/outbound/httpproxy/httpproxy.go:106,132-135`；`internal/core/outbound/socks5/socks5.go:64,120-123` | `AfterFunc` 监听 `dctx`，超时后 `!stopCancel()` 返回 `ctx.Err()`（为 `nil`），导致返回 `(nil, nil)` 并引发调用方 panic |
| R-02 | **高** | 按需 ticker 竞态 | `internal/agent/manager/portguard.go:895-919` | `portGuardNeedsLoop()` 判定与 `defer` 清空 `pgLoopStop` 存在窗口，新启用 PortGuard 时 1s 看门狗彻底丢失 |
| R-03 | **高** | 按需 ticker 竞态 | `internal/agent/manager/ipblock.go:255-295` | `ipBlockNeedsLoop()` 判定与 `defer` 清空 `ipBlockLoopStop` 存在窗口，新下发规则后 nft 租约不再续期 |
| R-04 | **中** | 按需 ticker 竞态 | `internal/agent/forward/udp.go:341-371` | `reapUDPLoop` 在 `empty` 分支置 `udpReapRunning=false` 后，`defer` 再次无条件置 `false`，可覆写新启动的 reaper 状态导致并发双 reaper |
| R-05 | **中** | 缓冲池泄漏 | `internal/core/router/udp.go:412-431` | M17 域名解析后命中 `ip_cidr` 阻断规则时 `continue` 漏掉 `udpBufPool.Put(bp)`，每包丢失一个 64 KiB 池化缓冲 |
| R-06 | **中** | 并发 / singleflight | `internal/agent/forward/dns.go:189-245` | `DNSCache.ResolveHost` 的 singleflight 领航者用自身 `ctx` 查 DNS，单个调用方取消或短超时会连带打断所有并发等待者 |
| R-07 | **中** | 升级自愈并发边界 | `internal/agent/upgrade/selfheal.go:224-313`；`cmd/agent/main.go:262-280` | `SelfHealBinary` 与 `Upgrader.Switchover` 之间无互斥锁，5 分钟确认定时器与管理员发起升级并发时可能把新二进制覆盖回旧版本 |
| R-08 | **中** | 升级自愈符号链接边界 | `internal/agent/upgrade/selfheal.go:245-294` | `SelfHealBinary` 未对 `target` 执行 `EvalSymlinks`，正式路径为符号链接时会将其替换为普通文件 |
| R-09 | **中** | 升级自愈版本探测边界 | `internal/agent/upgrade/selfheal.go:279-284` | `probeBinaryVersion` 超时或临时失败返回 `""`，被当作「磁盘版本不更新」，高负载下可能覆盖人工安装的更新版本 |
| R-10 | **低** | 升级自愈容器与异常清理 | `internal/agent/upgrade/selfheal.go:60-68,286-294` | 容器只读挂载 `/run/systemd/system` 时误判存在服务管理器；`.prev` 备份成功后替换 `target` 失败会残留 `.prev` 文件 |
| R-11 | **低** | 取消响应延迟 | `internal/core/router/tcp.go:323-350` | `context.AfterFunc(connCtx, closeBoth)` 注册在 `prefix` 写入之后，若写 `prefix` 阻塞于卡死远端，取消 `ctx` 需等满 5 分钟写超时 |
| R-12 | **低** | 时钟跳变边界 | `internal/core/router/tcp.go:278,291`；`internal/core/router/udp.go:97,156` | 空闲看门狗 `lastActive` 使用墙钟 `UnixNano`，NTP 向前大跳变会提前掐断活跃连接，向后跳变会延长空闲回收 |
| R-13 | **低** | 会话级流配额公平性 | `internal/core/proto/anytls/session.go:101-119` | `MaxSessionRecvBuf`（16 MiB）被若干慢流占满时，30s 超时会关闭正在等待配额的无辜新流而非真正积压的慢流 |

---

## 二、详细问题清单

### 高严重度

#### R-01：HTTP / SOCKS5 出站握手超时返回 `(nil, nil)` 导致空指针 panic
- **文件:行号**：
  - `internal/core/outbound/httpproxy/httpproxy.go:106,132-135`
  - `internal/core/outbound/socks5/socks5.go:64,120-123`
- **触发条件**：`httpproxy.DialTCP` 和 `socks5.handshake` 均创建了子超时上下文 `dctx, cancel := context.WithTimeout(ctx, dialTimeout)`，并用 `stopCancel := context.AfterFunc(dctx, func() { _ = conn.Close() })` 绑定 `dctx`。当服务端在 `dialTimeout` 临界点返回 200 OK / 认证成功，紧接着 `dctx` 到期触发 `AfterFunc` 回调，此时父 `ctx` 并未取消，代码执行到：
  ```go
  if !stopCancel() {
      _ = conn.Close()
      return nil, ctx.Err()
  }
  ```
- **后果**：`!stopCancel()` 为 `true`，但 `ctx.Err()` 为 `nil`，函数返回 `(nil, nil)`。调用方判断 `err != nil` 为假后立即对 `conn`（`nil`）调用 `Write` / `SetDeadline`（如 `socks5.go:211`、`socks5.go:239`、`router/tcp.go`），直接触发 `nil pointer dereference` panic。
- **严重度**：高
- **修法**：两处均改为返回 `dctx.Err()`（且兜底保证永不返回 `nil` 错误，例如 `if err := dctx.Err(); err != nil { return nil, err }; return nil, context.DeadlineExceeded`）。

#### R-02：`PortGuard` 按需 1s 轮询协程退出与新启用竞态
- **文件:行号**：`internal/agent/manager/portguard.go:895-919`
- **触发条件**：
  1. PortGuard 由启用变为关闭，1s 轮询协程在 `portGuardTick` 后执行到第 913 行 `if !m.portGuardNeedsLoop() { return }`，判定为 `false` 准备退出（此时尚未进入第 895 行的 `defer`，`m.pgLoopStop` 仍非 `nil`）。
  2. 同一窗口内，主控下发新的 `ApplyPortGuard`（进入 `pending` 或 `active` 状态）并调用 `startPortGuardLoop()`。
  3. `startPortGuardLoop()` 加 `m.pgLoopMu` 看到 `m.pgLoopStop != nil` 认为循环仍在运行，直接 `return`。
  4. 旧协程随即执行 `defer`，将 `m.pgLoopStop = nil; m.pgLoopDone = nil` 并退出。
- **后果**：PortGuard 处于 `pending` 或 `active` 状态，但没有任何 1s 轮询协程在运行：
  - `pending` 确认倒计时永远不会自动回滚（若失联将被锁死直到 15 分钟 nft 租约到期）；
  - 紧急逃生文件 `portguard.off` 不会被轮询检测；
  - `active` 状态下 15 分钟 nft 租约不会续期，到期后规则静默失效。
- **严重度**：高
- **修法**：在循环尾部先持有 `m.pgLoopMu` 再检查 `!m.portGuardNeedsLoop()`，若无需继续则在同一把锁内清空 `m.pgLoopStop = nil; m.pgLoopDone = nil` 后再退出（锁顺序固定为 `pgLoopMu` → `pgMu`，与 `startPortGuardLoop` / `stopPortGuardLoop` 一致，无死锁风险）。

#### R-03：`IPBlock` / `IPList` 按需维护协程退出与新下发竞态
- **文件:行号**：`internal/agent/manager/ipblock.go:255-295`
- **触发条件**：与 R-02 完全同构。第 290 行 `if !m.ipBlockNeedsLoop() { return }` 在锁外判定并 `return`，在进入第 273 行 `defer` 获取 `m.ipBlockLoopMu` 之前，若 `ApplyIPBlocks` / `ApplyIPLists` 并发调用 `startIPBlockLoop()`，后者看到 `m.ipBlockLoopStop != nil` 直接返回，旧协程随后把 `ipBlockLoopStop` 清空并退出。
- **后果**：新下发的 IP 屏蔽规则或 IP 名单失去后台周期维护（`maybeSyncIPBlockNFT` / `maybeRenewIPListLease` 不再执行），15 分钟 nft 租约到期后内核拦截静默失效。
- **严重度**：高
- **修法**：在循环尾部先加 `m.ipBlockLoopMu`，在锁内判定 `!m.ipBlockNeedsLoop()` 并原子清空 `m.ipBlockLoopStop = nil; m.ipBlockLoopDone = nil` 后退出。

---

### 中严重度

#### R-04：转发 UDP `reapUDPLoop` `defer` 覆写新启动 reaper 的运行标志
- **文件:行号**：`internal/agent/forward/udp.go:341-371`
- **触发条件**：
  1. `reapUDPLoop`（协程 A）在第 360–365 行加 `r.udpMu`，见 `len(r.udpSessions) == 0`，设 `r.udpReapRunning = false` 后解锁，并在第 367 行 `return`。
  2. 在解锁与第 343 行 `defer` 再次获取 `r.udpMu` 之间，收到新 UDP 包：`getOrCreateUDPSession` 加 `r.udpMu`，见 `!r.udpReapRunning`，将其置 `true` 并启动新的 `reapUDPLoop`（协程 B）。
  3. 协程 A 的 `defer` 获取 `r.udpMu`，无条件执行 `r.udpReapRunning = false`。
  4. 下一个新 UDP 包到来时见 `!r.udpReapRunning`，又启动协程 C。
- **后果**：同一 `ruleRunner` 上出现多个并发 `reapUDPLoop` 协程与多余的 `time.Ticker`，持续存在直到所有会话再次归零。
- **严重度**：中
- **修法**：给 `ruleRunner` 增加单调递增代次 `udpReapGen uint64`，启动时递增并传给 `reapUDPLoop(ctx, gen)`；`defer` 中仅当 `r.udpReapGen == gen` 时才置 `r.udpReapRunning = false`（并删除第 362–364 行重复赋值，统一在 `empty` 判断与 `defer` 之间用同一次加锁完成退出）。

#### R-05：`router/udp.go` M17 解析后阻断路径漏归还 64 KiB 缓冲
- **文件:行号**：`internal/core/router/udp.go:412-431`
- **触发条件**：用户配置了 `ip_cidr` 类型访问规则阻断某网段，客户端通过 UDP 发送域名目标报文，域名解析结果落入该阻断网段。第 418–428 行命中 `ipRule.Action == wire.AccessRuleActionBlock` 后直接 `continue`，未调用 `udpBufPool.Put(bp)`（对比上方第 382–385 行域名阻断分支正确调用了 `udpBufPool.Put(bp)`）。
- **后果**：每个被该路径拦截的 UDP 包泄漏一个 64 KiB 池化缓冲到 GC，高频发包时显著抬高分配率与 GC 压力。
- **严重度**：中
- **修法**：在第 428 行 `continue` 前补上 `udpBufPool.Put(bp)`。

#### R-06：`DNSCache.ResolveHost` singleflight 共用领航者 `ctx` 导致级联取消
- **文件:行号**：`internal/agent/forward/dns.go:189-245`
- **触发条件**：转发规则目标为域名，TTL 过期瞬间有 N 条连接并发调用 `ResolveHost`。第 1 条连接作为领航者注册 `c.inflight[key] = call`，并直接用自己的 `ctx` 执行 `resolver.LookupNetIP(ctx, network, host)`（第 241 行）。若第 1 条连接在 DNS 返回前断开或带有极短超时导致 `ctx` 取消：
  - `LookupNetIP` 立即返回 `context.Canceled` / `DeadlineExceeded`；
  - `defer` 把该错误写入 `call.err` 并广播给其余 N-1 条健康的等待连接；
  - 若 `allowStale && hasCached`，第 246–253 行还会将缓存错误延长 `staleRetryBackoff`（15 秒）。
- **后果**：单条客户端连接提前断开会连带打断同域名的所有并发转发拨号，并在 15 秒内阻止缓存刷新。
- **严重度**：中
- **修法**：领航者使用独立超时的查询上下文（如 `lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)`）执行 `LookupNetIP`，领航者自身若需及时响应取消可在后台 goroutine 执行查询并 `select { case <-call.done: ... case <-ctx.Done(): ... }`。

#### R-07：`SelfHealBinary` 与在线升级 `Switchover` 缺乏互斥保护
- **文件:行号**：`internal/agent/upgrade/selfheal.go:224-313`；`cmd/agent/main.go:262-280`
- **触发条件**：Agent 刚启动后在 5 分钟内处于确认观察期（或重连确认触发 `SelfHealBinary`），若管理员恰好在同一时刻从主控触发新一轮 Agent 升级：
  1. `SelfHealBinary` 在第 231–233 行读取 `state.json` 尚未进入 `PhaseUnconfirmed`，在第 279 行探测 `target` 版本尚未被替换。
  2. 并发的 `Upgrader.Switchover` 将新版本二进制写入 `target` 并更新 `state.json`。
  3. `SelfHealBinary` 继续执行第 286–294 行，把旧的当前运行进程二进制复制覆盖回 `target`，把新升级版本静默回滚成旧版本并破坏 `.prev`。
- **后果**：并发窗口下升级被自愈反向覆盖，且 `state.json` 与磁盘二进制版本不一致。
- **严重度**：中
- **修法**：在 `Upgrader`（或 `cmd/agent/main.go` 共享锁）中提供互斥机制（如 `upgradeInProgress` 原子标志或 `sync.Mutex` 的 `TryLock`），`SelfHealBinary` 执行前先检查并持锁；若正在升级则直接跳过自愈。

#### R-08：`SelfHealBinary` 未解析 `target` 符号链接，会用普通文件覆盖符号链接
- **文件:行号**：`internal/agent/upgrade/selfheal.go:245-294`（对比 `ResolveBinPath` 第 190 行）
- **触发条件**：运维部署将 `/usr/local/bin/zproxy-agent` 配置为指向实际版本文件的符号链接（例如 `/opt/zproxy/zproxy-agent-v0.0.16`），而进程启动时因某些原因运行于临时路径触发自愈。
- **后果**：`os.Stat(target)` 跟随符号链接读取目标，但第 290 行 `atomicReplaceFile(srcPath, target, false)` 通过 `os.Rename(tmp, target)` 直接替换掉符号链接本身，使其变成普通文件，破坏原有符号链接布局（且与 `ResolveBinPath` 对齐目标的 `EvalSymlinks` 语义不一致）。
- **严重度**：中
- **修法**：在 `SelfHealBinary` 校验 `target` 前先用 `filepath.EvalSymlinks(target)` 解析真实目标路径（仅当 `target` 已存在且为符号链接时），并校验解析后的路径不是升级临时路径，再对真实路径执行哈希比对与原子替换。

#### R-09：`SelfHealBinary` 在 `probeBinaryVersion` 超时时误判为「非更新版本」
- **文件:行号**：`internal/agent/upgrade/selfheal.go:279-284`
- **触发条件**：节点高负载或磁盘 IO 抖动导致 `<target> -version` 超过 3 秒超时（或临时返回 `EAGAIN`/`ENOMEM`），`probeBinaryVersion` 返回空字符串 `""`。第 280 行 `if diskVer != "" && release.IsNewer(diskVer, curVer)` 因 `diskVer == ""` 为假而跳过保护。
- **后果**：若管理员已手工将更高版本二进制覆盖到 `target`、仅因高负载导致 `-version` 探测超时，自愈会把人工安装的更新版本静默降级回当前旧进程版本。
- **严重度**：中
- **修法**：`probeBinaryVersion` 返回 `(string, error)`；当 `target` 存在且探测失败/超时时，宁可保守跳过本次自愈并打 Warn 日志，也不盲目覆盖。

---

### 低严重度

#### R-10：`SelfHealBinary` 容器检测与部分失败清理细节
- **文件:行号**：`internal/agent/upgrade/selfheal.go:60-68,286-294`
- **触发条件**：
  1. 容器环境若只读挂载了宿主 `/run/systemd/system`（某些监控/特权容器常见），但未设置 `NOTIFY_SOCKET` 或 `ZPROXY_OPENRC`，`defaultHasServiceManager()` 仍返回 `true`（未检查 `/.dockerenv` / `/run/.containerenv`）。
  2. 第 286–294 行先备份 `target` 到 `target.prev`，随后 `atomicReplaceFile(srcPath, target, false)` 若因磁盘满（ENOSPC）失败，未清理刚刚写出的 `target.prev`。
- **后果**：容器内误触发自愈（若路径不可写会打 Warn）；ENOSPC 场景下残留无用的 `.prev` 副本进一步占满磁盘。
- **严重度**：低
- **修法**：`defaultHasServiceManager()` 优先检查容器标记文件（或确认 PID 1 为 systemd/openrc）；替换 `target` 失败时尝试删除本次新创建的 `.prev`。

#### R-11：`router/tcp.go` `prefix` 写入阶段未受 `connCtx` 取消打断
- **文件:行号**：`internal/core/router/tcp.go:323-350`
- **触发条件**：开启协议嗅探后 `prefix` 非空，拨号成功但远端处于零窗口/黑洞状态导致 `writeFull(remote, prefix, ...)` 阻塞；此时上层 `ctx` 取消（如用户被禁用、节点配置重载、`tracker.Kill`）。
- **后果**：`stopCancel := context.AfterFunc(connCtx, closeBoth)` 在第 349 行（`prefix` 写入之后）才注册，导致本次取消无法立即唤醒阻塞在 `writeFull` 的协程，必须等到 5 分钟 `tcpTimeout`（`SetWriteDeadline`）才退出。
- **严重度**：低
- **修法**：将 `stopCancel := context.AfterFunc(connCtx, closeBoth)` 与 `defer stopCancel()` 提前到第 328 行 `if len(prefix) > 0` 之前。

#### R-12：TCP / UDP 空闲看门狗 `lastActive` 使用墙钟 `UnixNano`
- **文件:行号**：`internal/core/router/tcp.go:278,291`；`internal/core/router/udp.go:97,156`
- **触发条件**：系统运行中 NTP/chrony 发生墙钟大幅跳变。
- **后果**：`time.Now().UnixNano()` 与 `time.Unix(0, last)` 会剥离单调时钟：墙钟向前跳变超过 `tcpTimeout`/`udpTimeout` 时，正在传输的活跃连接会在下一次看门狗回调被提前掐断；墙钟向后跳变则会相应延长空闲连接回收时间。
- **严重度**：低
- **修法**：定义包级启动基准 `var monoEpoch = time.Now()`，以 `int64(time.Since(monoEpoch))` 存取单调纳秒偏移，完全免疫系统墙钟跳变。

#### R-13：AnyTLS 会话级缓冲配额超限时可能关闭无辜新流
- **文件:行号**：`internal/core/proto/anytls/session.go:101-119`
- **触发条件**：同一 AnyTLS 会话内有 32 条慢流各占满 `MaxStreamRecvBuf`（512 KiB），合计占满 `MaxSessionRecvBuf`（16 MiB）。此时同会话新建一条健康流 `st`，收到首个数据包调用 `acquireSessionRecvBuf(st, chunk)`，等待 `streamDeliverTimeout`（30 秒）仍无空间。
- **后果**：第 116 行关闭的是当前等待的 `st`（无辜流），而真正积压 16 MiB 的 32 条慢流继续存活并占满配额，后续每条新流都会等 30 秒后被关。
- **严重度**：低（同一客户端会话自伤，不影响其他用户/会话）
- **修法**：超时时可遍历 `s.streams` 优先关闭 `buf.Len()` 最大的积压流以释放会话配额，或在所有流均无消费时关闭当前流。

---

## 三、专项核查结论（已复查确认无回归）

1. **`SyscallConn` 读路径（`router/tcp_read_unix.go`、`forward/udp_wait_unix.go`）**：
   - `EAGAIN` 时先 `bufPool.Put(bp); bp = nil` 再返回 `false` 进入 netpoller；下次可读回调时 `if bp == nil` 重新借用，无 use-after-put 或 double-put。
   - `Close` / `Kill` / `SetReadDeadline` 通过 `poll.FD.RawRead` 正常唤醒并返回，退出时 `defer` 归还持有中的 `bp`。
   - 限速 `b.WaitN(ctx, nr)` 在持有有效数据期间等待，取消 `ctx` 即时返回并归还 `bp`。
2. **AUDIT2 语义保持（`router/tcp.go`、`router/udp.go`、`tracker/tracker.go`）**：
   - 双向空闲看门狗（`time.AfterFunc` 懒重排）、TCP 半关闭（`CloseWrite` + 仅一方 EOF 不立即杀另一方）、`Kill` 并发关闭与有界总等待（`killMaxWait`）、拨号前登记 `Register`、以及 H05/H06（`udp.go` `runDownlink` 退出清理 `st.sessions`、`sessCtx.Done` 调 `closeAll`、`xray/dispatcher.go` `AfterFunc` 取消关闭）均保持正确。
   - 流量计数：`copyFromTCPConn` 与 `copyAdaptive` 均在 `writeFull` 后按实际写入字节 `nw` 记账，无少记/多记；`traffic/reporter.go` 落盘失败保留内存 `pending`/`buffered` 且固定 `Seq`，避免已清零快照丢失或重复计费。
3. **Snell / nftables / conntrack 锁顺序与资源清理**：
   - `AuditController` 统一 `nftMu → mu` 锁顺序，并在锁外关闭 `UserDNSProxy` 与 `conntrackMonitor`，避免与 `handleCompletedFlow` 死锁。
   - `conntrackMonitor` 设置 500ms `SO_RCVTIMEO` 且将 `syscall.Close(m.fd)` 移至 `loop` 的 `defer`，消除了并发 close FD 复用竞态。
   - `nft/ipblock.go`、`nft/iplist.go` `Close` 置 `tableStateDetached` 终态，防止晚到异步 `Sync` 重建表；`nft/portguard.go` 与 `snell/v9c_access_rules.go` 对重叠 CIDR/端口段合并去重，避免 nft `conflicting intervals`。
4. **LOG1 Agent 日志上报（`agent/logreport/collector.go`、`client/logreport_worker.go`）**：
   - `Collector.Record` 与 `logreport_worker.go` 发送失败回放路径均不写 slog，无日志递归风暴风险；内存上限 200 条、单条 detail 截断 2 KiB、单批编码 ≤128 KiB。
5. **待验证项**：无（以上所有发现均通过源码直接确认，可通过对应包单测复现；若需验证 R-01/R-02/R-03/R-04/R-06，可在对应包补充 `-race` 竞态单测直接复现）。
