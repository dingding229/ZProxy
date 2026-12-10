# AUDIT1：Agent / Core / Release 区域代码审查报告

审查范围：`cmd/agent`、`internal/agent/**`、`internal/core/**`、`internal/release`（共 105 个非测试 Go 文件，约 28.9k 行）。
审查原则：仅记录有源码证据支撑的真实缺陷、性能瓶颈与可维护性问题；不含纯格式/风格建议。

汇总：**共 36 条**（**P0 21 条** / **P1 11 条** / **P2 4 条**）。

---

## P0 缺陷 / 安全

### AGT-01 SS2022 多用户 UDP `paddingLen` 未校验边界导致远程 Panic 与缓冲池泄漏
- 级别：P0 缺陷/安全
- 位置：`internal/core/proto/ss2022/multi_service.go:462-466`、`internal/core/proto/ss2022/multi_service.go:385-471`
- 问题：
  `multiService.newPacket` 读取客户端 UDP 包中的 `paddingLen` 后未校验 `int(paddingLen) > buffer.Len()`（也未校验 `paddingLen > shadowaead_2022.MaxPaddingLength`），直接执行 `buffer.Advance(int(paddingLen))`（对比 TCP 路径第 253 行有 `if reader.Cached() < int(paddingLen)` 校验）。任意已认证用户发送 `paddingLen > buffer.Len()` 的 UDP 包会使 `buffer.Start > buffer.End`，紧接着 `ReadAddrPort(buffer)` 触发 `slice bounds out of range` panic 导致整个 Agent 进程崩溃。
  此外，`ss2022.go:410` 假定 `svc.NewPacket` 报错时会释放 `buffer`，但 `newPacket` 的 13 处错误返回路径均未调用 `buffer.Release()`，每个非法/垃圾 UDP 包都会绕过 `buf.NewPacket()` 内存池。
- 建议：
  1. 在 `buffer.Advance(int(paddingLen))` 前增加校验：`if int(paddingLen) > buffer.Len() || paddingLen > shadowaead_2022.MaxPaddingLength { return rollback(shadowaead_2022.ErrBadPadding) }`。
  2. 在 `NewPacket`（或 `newPacket` 的 `rollback`）中出错时统一调用 `buffer.Release()`。
- 影响面/风险：`internal/core/proto/ss2022/multi_service.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-02 Snell V9C 端口规则未校验直接拼入 `nft -f -`（root nftables 注入）
- 级别：P0 缺陷/安全
- 位置：`internal/agent/snell/v9c_access_rules.go:156-163`、`internal/agent/snell/audit_nft_linux.go:57-61`
- 问题：
  `AccessRuleMatchIPCIDR`（第 140–155 行）会用 `netip.ParsePrefix`/`netip.ParseAddr` 严格解析，但 `AccessRuleMatchPort` 仅按逗号拆分 `r.Pattern` 后原样追加，随后 `syncAuditNFT` 将其直接拼入以 root 执行的 `nft -f -` 脚本：
  ```go
  fmt.Fprintf(&b, "    meta skuid %d tcp dport { %s } drop\n", r.UID, pset)
  ```
  若 `r.Pattern` 包含换行或花括号（如 `80 } drop\nflush ruleset\n#`），可在宿主机注入任意 nftables 指令。
- 建议：在 `buildAuditNFTRulesLocked` 中严格解析每个端口片段为单端口 `1..65535` 或区间 `start-end`（`1 <= start <= end <= 65535`），非法项丢弃；在 `syncAuditNFT` 输出前做二次防御校验。
- 影响面/风险：`internal/agent/snell/v9c_access_rules.go`、`internal/agent/snell/audit_nft_linux.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-03 V9C 访问规则（`ip_cidr`/`domain*`）与访问日志 SNI 嗅探对字面 IP 目标完全失效
- 级别：P0 缺陷/安全
- 位置：`internal/core/router/router.go:394-464`、`internal/core/router/router.go:733`
- 问题：
  按 `internal/core/core.go:36-41` 约定，目标为 IP 时 `Destination.Addr` 有值而 `Destination.Host` 为空。但 `HandleTCP` 仅解析 `meta.Destination.Host`：
  ```go
  origHost := meta.Destination.Host
  origHostIP, origIsIP := parseAddrIP(origHost) // 目标为 IP 时返回 ("", false)
  ```
  当客户端通过 IP 直连（SOCKS5 ATYP=IPv4/IPv6、VLESS/SS2022/AnyTLS IP 目标）时：`origHostIP == ""` 且 `origIsIP == false`，导致：
  1. `ar.Match` 收到 `ipStr == ""`，所有 `ip_cidr` 访问控制规则被绕过；
  2. 即使嗅探到 `sniffedDomain`，因 `origIsIP == false` 不会覆盖 `matchDom`，所有 `domain*` 访问规则可通过 IP+SNI/Host 绕过；
  3. 访问日志的 IP 目标 SNI 补全（`origIsIP && r.isAccessLogEnabled(...)`）永远不会触发，`entry.DestIP` 也为空。
- 建议：新增辅助函数 `destIP(dst core.Destination) (string, bool)`，优先检查 `!dst.IsDomain() && dst.Addr.IsValid()` 返回 `dst.Addr.Unmap().String(), true`，否则回退 `parseAddrIP(dst.Host)`；在 `HandleTCP` 与 `HandlePacket` 统一使用。
- 影响面/风险：`internal/core/router/router.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-04 V9C 访问控制规则在 UDP 路径（`HandlePacket`）完全未执行
- 级别：P0 缺陷/安全
- 位置：`internal/core/router/router.go:870-973`
- 问题：
  `HandleTCP`（第 401–464 行）加载并执行 `r.accessRules`，但 `HandlePacket` 从未读取或评估 `r.accessRules`。所有 UDP 流量（QUIC/HTTP3 访问被封域名、BitTorrent uTP/DHT、被禁端口或被禁 IP/CIDR）均完全绕过 V9C 访问控制，也不产生命中上报或拦截日志。
- 建议：在 `HandlePacket` 上行循环中加载 `ar := r.accessRules.Load()`，按需触发 `SniffUDPPayload`，调用 `ar.Match` 并在命中 `block` 时丢包并限频上报命中与写拦截日志。
- 影响面/风险：`internal/core/router/router.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-05 Snell 子进程日志以 root 在审计 UID 属主目录中无 `O_NOFOLLOW` 打开且无轮转清理
- 级别：P0 缺陷/安全
- 位置：`internal/agent/snell/manager.go:1063-1068`、`internal/agent/snell/manager.go:562-563, 1274`
- 问题：
  审计模式下 `writeConfigFileForSpec` 将 `<auditWorkDir>/<tag>/u-<uid>` 目录 chown 给 `auditUID:auditGID`（第 1274 行），而 `runOnce()` 中 root 进程直接以 `os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)` 打开该目录内的 `user-<uid>.log`（无 `O_NOFOLLOW`/`Lstat`）。由于目录属主为 `auditUID`（非粘滞位目录），Linux `fs.protected_symlinks` 无法阻止被攻陷的 `snell-server` 将日志替换为指向宿主机任意文件的符号链接，导致 root 重启进程时追加写入任意文件。此外该日志文件无大小上限/轮转，且删除用户时（第 562–563 行仅删 `.pid`/`.conf`）不会清理，存在磁盘打满风险。
- 建议：将子进程日志移至 root 属主 `0700` 目录（如 `<dataDir>/snell/<tag>/user-<uid>.log`），使用 `syscall.O_NOFOLLOW` 打开，重启时按上限截断并在删除用户时一并清理。
- 影响面/风险：`internal/agent/snell/manager.go`、`internal/agent/snell/adopt.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-06 HTTP CONNECT 出站未校验 `dst.Host` 存在 CRLF 请求头注入
- 级别：P0 缺陷/安全
- 位置：`internal/core/outbound/httpproxy/httpproxy.go:87-94`
- 问题：
  `reqLine := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)` 直接拼接来自客户端代理请求的 `dst.Host`。若客户端构造含 `\r\n` 或空白字符的域名，可向上游 HTTP 代理注入任意请求头甚至走私第二条 HTTP 请求。
- 建议：构造 `CONNECT` 前拒绝包含任意控制字符（`<= 0x20` 或 `0x7f`）、`\r`、`\n` 或空白的 `dst.Host`。
- 影响面/风险：`internal/core/outbound/httpproxy/httpproxy.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-07 SS2022 开启 ShadowTLS 时无条件信任非回环来源的 PROXY Protocol 头
- 级别：P0 缺陷/安全
- 位置：`internal/core/proto/ss2022/ss2022.go:365-370`、`internal/core/proto/ss2022/chacha20.go:157-162`
- 问题：
  与 `xray/proxyproto.go:133-141`（仅对回环来源启用 `proxyproto.USE`、拒绝外部伪造头）不同，SS2022 在 `ShadowTLS.Enabled` 时对所有入站连接无条件包装 `proxyproto.WithPolicy(proxyproto.USE)`。若内部监听地址为非回环或被外部触达，攻击者可伪造 PROXY v1/v2 头冒充任意来源 IP，绕过在线 IP 限制与访问审计来源记录。
- 建议：仅当 `conn.RemoteAddr()` 为回环地址时才启用 `proxyproto.USE`（复用 `xray/proxyproto.go` 的回环限定模式）。
- 影响面/风险：`internal/core/proto/ss2022/ss2022.go`、`internal/core/proto/ss2022/chacha20.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-08 GeoData 缓存：`SHA256` 路径穿越、缺同源/大小限制及空 URL 永久锁死
- 级别：P0 缺陷/安全
- 位置：`internal/agent/geodata/cache.go:57, 65-75, 98-100, 128-158`
- 问题：
  1. `filePath()` 未校验 `gf.SHA256` 是否为 64 位十六进制字符，`download()` 在验哈希前即创建 `target + ".tmp"`，畸形 `SHA256`（含 `../`）可在缓存目录外创建/截断文件。
  2. `download()` 未校验 `gf.URL` 与 `c.masterURL` 同源（也未限制重定向目标），且 `io.Copy` 无字节上限，存在 SSRF 与磁盘写满风险。
  3. 第 70 行在判断 `c.masterURL != "" && gf.URL != ""` 之前就置 `c.downloading[key] = true`，若条件不满足则永不启动 goroutine 也不会删除该 key，后续永久无法再下载该文件。
- 建议：严格校验 `SHA256` 为 64 位 hex；参照 `upgrader.go` 增加同源与重定向校验并用 `io.LimitReader` 限制下载体积（如 64 MiB）；仅在确定启动下载 goroutine 时设置 `c.downloading[key] = true`。
- 影响面/风险：`internal/agent/geodata/cache.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-09 含 ShadowTLS 入站的节点平滑升级必败
- 级别：P0 缺陷/安全
- 位置：`internal/agent/manager/shadowtls_inbound.go:85, 108-116, 290-312`、`internal/agent/manager/manager.go:260-271, 311-315`
- 问题：
  `PrepareSwitchover()` 仅关闭既非 `fdpass.Exporter` 也非 `fdpass.AcceptStopper` 的入站。`shadowTLSSingleInbound` 与 `shadowTLSPerUserInbound` 实现了 `AcceptStopper`，因此升级前不会被关闭；但二者均未实现 `fdpass.Exporter`（`shadowtls_inbound.go:85` 丢弃了 `fdStore`），且 `shadowtls.Server.Start` 使用普通 `net.Listen`（无 `SO_REUSEPORT`）。结果新进程启动必然报 `address already in use`，`Apply()` 返回 `OK=false`，60 秒后升级超时回滚。
- 建议：短期可在 `PrepareSwitchover()` 改为关闭所有未实现 `fdpass.Exporter` 的入站（升级失败由 `RecoverSwitchover` 恢复）；长期可在 `shadowtls.Server` 与包装层实现 `fdpass.Exporter` + `FDStore.TakeTCP` 实现零中断继承。
- 影响面/风险：`internal/agent/manager/manager.go`（短期）或 `shadowtls_inbound.go` + `internal/agent/shadowtls/server.go`（长期）；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S（短期）/ M（长期）

### AGT-10 流量上报合并未确认批次时签发新 `Seq` 导致重复计费
- 级别：P0 缺陷/安全
- 位置：`internal/agent/traffic/reporter.go:198-271`
- 问题：
  `mergeAndSaveLocked()` 在 `r.pending` 尚有未确认增量 `D1`（`Seq=S1`）时，会将新增量 `D2` 合并为 `D1+D2` 并分配**新序列号** `S2 > S1` 覆写 `r.pending`。若主控已入库 `S1`（扣减用户套餐流量）而 `TrafficAck{S1}` 在网络延迟/断连/重启前未抵达 Agent，`Ack(S1)` 因 `r.pending.Seq != S1` 被丢弃，Agent 随后发送 `Seq=S2, Items=D1+D2`，主控因 `S2 > S1` 再次入库 `D1+D2`，造成 `D1` 重复统计与重复扣费。
- 建议：拆分持久化状态为不可变的 `inFlight`（保留原 `Seq` 直至收到对应 `Ack`）与可合并的 `buffered`；重连/重试只重发 `inFlight`（原 `Seq`），收到 `Ack(inFlight.Seq)` 后再将 `buffered` 提升为新的 `inFlight` 并分配新 `Seq`。
- 影响面/风险：`internal/agent/traffic/reporter.go` 及单测；不触及契约文件；无需迁移；需发新版 Agent（详见「跨区问题」）。
- 工作量：M

### AGT-11 `conntrackMonitor.Close()` 阻塞在 `syscall.Recvfrom` 导致空闲节点关停/升级死锁
- 级别：P0 缺陷/安全
- 位置：`internal/agent/snell/audit_conntrack_linux.go:83, 123-130, 139`
- 问题：
  `startConntrackMonitor` 创建阻塞模式 raw netlink socket，`loop()` 阻塞在 `syscall.Recvfrom(m.fd, buf, 0)`。`Close()` 调用 `syscall.Close(m.fd)` 后等待 `<-m.done`。在 Linux 上跨线程 `close(fd)` 不会唤醒阻塞在 `recvfrom` 的线程；空闲节点或 `cleanupAuditNFT` 后无新事件时，`<-m.done` 将在持有 `AuditController.mu` 的情况下永久阻塞，卡死配置下发、Agent 退出与升级。
- 建议：给 netlink socket 设置 `SO_RCVTIMEO`（如 500ms），收到 `EAGAIN`/`EWOULDBLOCK` 时检查 `ctx.Err()` 退出，或改用 `SOCK_NONBLOCK` + `unix.Poll`。
- 影响面/风险：`internal/agent/snell/audit_conntrack_linux.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-12 `shadowtls.Server.Close()` 未关闭后端 `targetConn` 导致 `wg.Wait()` 永久挂起
- 级别：P0 缺陷/安全
- 位置：`internal/agent/shadowtls/server.go:191-220, 293, 325-345`
- 问题：
  `Server.Close()` 仅关闭客户端侧 `activeConn` 后阻塞等待 `s.wg.Wait()`，但 `NewConnectionEx` 拨出的 `targetConn` 未受 `ctx.Done()` 关闭。客户端关闭仅触发 `closeWrite(targetConn)`，若后端不立即回 FIN/RST，另一方向 `targetConn.Read()` 永久阻塞，拖死 `snell.Manager.Apply`/`Close`/`Detach`。
- 建议：在 `NewConnectionEx` 中参照 `forward/tcp.go:126-130` 注册 `context.AfterFunc(ctx, func() { _ = conn.Close(); _ = targetConn.Close() })`。
- 影响面/风险：`internal/agent/shadowtls/server.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-13 AnyTLS `UpdateUsers` 吊销无写超时可卡死同步循环，且 `serveStream` 未纳入 `wg`
- 级别：P0 缺陷/安全
- 位置：`internal/core/proto/anytls/anytls.go:181-184, 305-321`、`internal/core/proto/anytls/session.go:201, 273-277`
- 问题：
  1. `UpdateUsers` 对每个被吊销会话同步调用 `s.writeFrame(CmdAlert)`，未设置写超时；若客户端 TCP 零窗口或已失联，`writeFrame` 将永久阻塞，拖死整个 Agent 的配置更新与用户吊销。
  2. `handleFrame(CmdSYN)` 启动 `go s.serveStream(st)` 未计入 `inb.wg` 或会话 `wg`，`inb.Close()` 提前返回时流处理 goroutine 仍在运行。
- 建议：吊销时为 `CmdAlert` 设置 1–2s 短写超时或异步发送后强制关闭；在 `session` 增加 `wg` 追踪所有 `serveStream` 并在 `s.run()` 退出前等待。
- 影响面/风险：`internal/core/proto/anytls/anytls.go`、`session.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-14 AnyTLS 多路复用会话三处严重缺陷：帧中超时破帧、写超时污染共享连接、单流阻塞整会话死锁
- 级别：P0 缺陷/安全
- 位置：`internal/core/proto/anytls/session.go:75-87, 204-212, 337-357, 476-478`
- 问题：
  1. **帧中超时破帧**（75–87 行）：`ReadFrame` 内部调用两次 `io.ReadFull`，若 5 分钟 `sessionIdleTimeout` 在已读出部分字节后触发且 `len(streams) > 0`，`continue` 会从半帧中间继续读，永久错位破坏所有复用流。
  2. **写超时污染共享连接**（476–478 行）：`anytlsStream.SetWriteDeadline` 直接修改底层共享 `st.session.conn` 的写超时，单流取消/超时会打断同会话所有兄弟流并永久毒化 `*tls.Conn`。
  3. **单流阻塞死锁整会话**（204–212, 337–357 行）：单读循环 `s.run()` 同步调用 `st.deliver()`，缓冲满（`MaxStreamRecvBuf`）时无限 `st.cond.Wait()`，导致同会话其他流、心跳回复及该流自身 `CmdFIN` 全部饿死。
- 建议：仅在 0 字节超时时允许 `sessionIdleTimeout` 续读（读到首字节后切帧超时，超时直接断会话）；改为每流独立写超时而不修改底层 `session.conn`；`deliver()` 加等待超时，超时则关闭该停滞流而非无限阻塞 `s.run()`。
- 影响面/风险：`internal/core/proto/anytls/session.go`、`frame.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-15 多处核心结构体无锁并发读写导致数据竞态
- 级别：P0 缺陷/安全
- 位置：`internal/core/outbound/direct/direct.go:122-139, 324`、`internal/core/router/router.go:523-537, 732-735`、`internal/core/tracker/tracker.go:186-199`、`internal/agent/snell/manager.go:950-967`、`internal/agent/snell/audit_controller.go:116-124`、`internal/agent/snell/audit_dns.go:233-235, 253-257`
- 问题：
  1. `direct.Outbound.UpdateConfig` 在 `o.mu.Lock()` 下覆写 `o.dialer`，而 `DialTCP`（324 行）无锁读取 `o.dialer`（含 `LocalAddr` 接口）。
  2. `Router.HandleTCP`/`HandlePacket` 在 `tracker.Register` 之后无锁修改 `entry.DestIP`/`RuleID`/`Action`/`Destination`，与 `Tracker.List()`（持 `t.mu.RLock` 读取）竞态。
  3. `snell` `supervise()` 中的 `fallbackToNonAudit` 无锁改写 `up.spec` 的 `string`/`bool` 字段，与 `Apply`/`Close`/`restartOneProc`/`DiagSnapshot` 并发读取竞态。
  4. `StartUserDNSProxy` 先启动 UDP/TCP 服务 goroutine，随后 `AuditController.Sync` 才无锁写入 `p.domainCheck`/`onBlock`/`onLogHit`，与 `serveDNS()` 并发读竞态。
- 建议：分别在 `DialTCP` 持 `RLock` 拷贝 dialer；将扩展字段在 `Register` 时传入或通过加锁方法更新；用 `up.mu` 保护 `up.spec`；将 DNS 钩子作为参数在启动服务前传入 `StartUserDNSProxy`。
- 影响面/风险：上述 6 个文件；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-16 并发与生命周期竞态：WaitGroup 复用 panic、ChaCha20 监听泄漏、Hysteria2 吊销 TOCTOU
- 级别：P0 缺陷/安全
- 位置：`internal/agent/client/client.go:206, 936, 1006`、`internal/core/xray/dispatcher.go:77-124`、`internal/core/xray/inbound.go:306-332`、`internal/core/proto/ss2022/chacha20.go:202-262`、`internal/core/hysteria2/hysteria2.go:398-470, 521-528`
- 问题：
  1. `Client.Run` defer `drainWG.Wait()`，而 `runUpgrade` 在异步 goroutine 中执行 `drainWG.Add(1)`，取消时可能与 `Wait()` 并发触发 WaitGroup panic。
  2. Xray `Dispatcher.Dispatch` 在 `Inbound.Close()` 调 `disp.Wait()` 期间仍可能执行 `d.wg.Add(1)`；且 VLESS 使用的 `DispatchLink` 从未 `d.wg.Add(1)`，导致关闭提前返回。
  3. `updateChacha20Users` 释放 `i.mu` 启动新监听后无条件覆写 `i.userListeners[uid]`，并发更新时可能遗留已删用户监听或覆盖未关闭的旧监听导致 FD 泄漏。
  4. Hysteria2 `TCP`/`UDP` 在 `lookupAuthTag` 与 `active.add` 之间存在 TOCTOU 窗口，`TraceStream` 更是未检查 `lookupAuthTag`，被吊销用户新建的流可能逃逸 `closeUser`。
- 建议：`drainWG.Add(1)` 移至 `go c.runUpgrade` 之前；Xray `Dispatcher` 加互斥锁 + `closed` 标志同时纳入 `DispatchLink`；`updateChacha20Users` 加串行锁并入表前复验期望状态；Hysteria2 在 `active.add` 后复查 `lookupAuthTag`，失效则立即关闭。
- 影响面/风险：上述 5 个文件；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-17 升级 `Switchover` 早期失败未恢复入站、替换二进制吞错、`drainConnections` 忽略取消
- 级别：P0 缺陷/安全
- 位置：`internal/agent/upgrade/upgrader.go:222-293, 358-371, 426-446`
- 问题：
  1. `PrepareSwitchover()` 关闭不可继承入站后，若 `os.Pipe`/`EncodeFDs`/`cmd.Start` 失败直接返回，未调用 `RecoverSwitchover(ctx)`，导致 Hysteria2 等入站永久停服。
  2. 第 358–360 行 `atomicReplaceFile` 失败仅打日志后继续写入 `MarkUnconfirmed`，磁盘仍是旧二进制，下次重启静默回退。
  3. `drainConnections()` 循环未监听 `ctx.Done()`，排空期间收到 SIGTERM 会挂起至被 systemd SIGKILL，跳过 `FlushTraffic()`。
- 建议：在 `PrepareSwitchover` 到子进程就绪之间的所有错误分支补调 `RecoverSwitchover`；`atomicReplaceFile` 失败时不上报成功/不写错误 `MarkUnconfirmed`；将 `ctx` 传入 `drainConnections` 响应取消。
- 影响面/风险：`internal/agent/upgrade/upgrader.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-18 访问规则命中回调泄漏旧会话并阻塞代理热路径；策略异步 goroutine 竞态破坏 V9B fail-open
- 级别：P0 缺陷/安全
- 位置：`internal/agent/client/client.go:631-637, 813-838`
- 问题：
  1. `TypeAccessRulesApply` 设置的 `SetOnAccessRuleHit` 回调在断连时未清理（泄漏已关闭会话闭包），且在代理连接热路径同步获取 `writeMu` 逐条写 WS（最坏阻塞 10 秒）。
  2. `ApplyAccessRules`/`ApplyOnlineIPPolicy`/`KickUserIP` 启动未受 `wg` 追踪的 goroutine，连续下发可能乱序生效，断连时 `ClearOnlineIPPolicy`（635 行）与在途 `ApplyOnlineIPPolicy` 竞态，可能断连后重新施加封禁，破坏 V9B fail-open 约定。
- 建议：在 `runOnce` 统一注册 `SetOnAccessRuleHit` 并 `defer SetOnAccessRuleHit(nil)`，通过有界非阻塞 channel 批量异步上报；策略/规则更新经受 `wg` 追踪的单串行 worker 处理，并在 `wg.Wait()` 之后执行 `ClearOnlineIPPolicy`。
- 影响面/风险：`internal/agent/client/client.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-19 Snell 审计三处运维正确性缺陷：断开重连破审计、重复 CIDR/端口致 nft 整表失败、删除入站留孤儿进程
- 级别：P0 缺陷/安全
- 位置：`internal/agent/snell/conns.go:319`、`internal/agent/snell/v9c_access_rules.go:42-57, 134-164`、`internal/agent/snell/manager.go:641-644, 1182-1216`
- 问题：
  1. `restartOneProc` 调用 `writeConfigFile` 而非 `writeConfigFileForSpec`，将审计配置文件覆盖为 `root:root 0600`，重启后 `snell-server` 读配置报 `EACCES` 并静默降级为非审计模式。
  2. `buildAuditNFTRulesLocked` 未对 CIDR/端口去重，重复元素导致 `nft -f -` 报 `Element already exists` 使整张 `zproxy_audit` 表同步失败；且 `SetAccessRules` 释放 `c.mu` 后调 `syncAuditNFT`，与 `AuditController.Sync` 并发执行会乱序覆盖或复活已删表。
  3. `Apply()` 仅对 `activeTags` 调用 `cleanupOrphanPIDsInTag`，整个 Snell 入站被删除后其目录内遗留的 `.pid` 与存活进程永不清理。
- 建议：`restartOneProc` 改用 `writeConfigFileForSpec`；CIDR/端口去重排序并用专用 `nftMu` 串行化全部 `syncAuditNFT`/`cleanupAuditNFT`；孤儿清理扫描 `<dataDir>/snell` 与 `<auditWorkDir>` 下全部子目录。
- 影响面/风险：`internal/agent/snell/{conns,v9c_access_rules,audit_controller,audit_nft_linux,manager}.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-20 `xout` 出站健康检查永远返回健康、UDP 包 >2048B 静默截断及 `outbound/manager` 竞态
- 级别：P0 缺陷/安全
- 位置：`internal/core/outbound/xout/xout.go:518-541, 740-793, 858-877`、`internal/core/outbound/manager/manager.go:300-377, 512-528`
- 问题：
  1. `xout.Outbound.DialTCP` 异步启动 `Dispatch` 并立即返回 `nil` 错误，导致 `Manager.checkOneHealth` 对所有 `node`/`wireguard` 出站恒报 `OK: true, LatencyMs: 0`，即使上游宕机或凭据错误。
  2. `xoutPacketConn.WriteTo` 固定用 `buf.New()`（2048 B），超过 2048 字节的 UDP 包静默截断且丢弃错误；同时 `Close()` 与 `ensureStarted` 存在竞态，可能遗留未关闭的 `pc.link` 泄漏 goroutine。
  3. `Manager.HealthSnapshot` 释放 `m.mu` 后才在新 goroutine 里 `ent.acquire()`，与 `Apply` 的 `retire()` 竞态导致拨号已关闭出站；`Close()` 读 `m.pool` 与 `poolOnce.Do` 存在数据竞态。
- 建议：对 `xout` 出站做真实字节往返探测（如 HTTP HEAD / TLS 握手）；`xoutPacketConn` 按 `len(p)` 分配 buffer 并用锁串行化 `Close`/`ensureStarted`；`HealthSnapshot` 在 `m.mu` 内 `acquire()`，并用 `m.mu` 同步 `m.pool` 访问。
- 影响面/风险：`internal/core/outbound/xout/xout.go`、`internal/core/outbound/manager/manager.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-21 三处隐性静默失效：`LogRecord` 跨天回写震荡、`diag` 漏检 AnyTLS 证书、损坏流量文件永久停落盘
- 级别：P0 缺陷/安全
- 位置：`internal/agent/accesslog/accesslog.go:186-208`、`internal/agent/diag/checks.go:535-571`、`cmd/agent/main.go:160-164`
- 问题：
  1. `accesslog.LogRecord` 按记录的 `rec.Time`（Snell 为连接开始时间）切换 `l.file`/`l.curDate`，跨天长连接关闭时会反复关闭/重开昨天与今天的文件并清缓存，甚至复活已超 `keepDays` 的过期日志文件。
  2. `diag.extractInboundCertPEM` 将 `security` 定义为 struct，而 `wire.AnyTLSSettings.Security` 是 string（`"tls"`/`"reality"`），导致 `json.Unmarshal` 报错返回空串，节点自检静默跳过全部 AnyTLS 证书。
  3. `cmd/agent/main.go:163` 在 `traffic-pending.json` 解析失败时回退到 `NewReporter("")`，使本进程及后续每次重启均永久失去磁盘持久化能力。
- 建议：1) `LogRecord` 统一写入当天文件，或对历史日期仅在保留期内用临时 FD 追加且不切换 `l.file`；2) `extractInboundCertPEM` 将 `security` 按 `json.RawMessage` 解析并补顶层 `reality.self_cert_pem`；3) 损坏 `traffic-pending.json` 重命名备份后仍以原路径新建 `Reporter`。
- 影响面/风险：`internal/agent/accesslog/accesslog.go`、`internal/agent/diag/checks.go`、`cmd/agent/main.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

---

## P1 性能 / 数据

### AGT-22 Snell 审计 `DNSCache` O(N²) 淘汰与 `FlowTracker` 满容后每次 O(N) 扫描
- 级别：P1 性能/数据
- 位置：`internal/agent/snell/audit_dns.go:112-137`、`internal/agent/snell/audit_conntrack_parse.go:292-294, 389-404`
- 问题：
  1. `DNSCache` 上限 50,000，`evictLocked` 持写锁循环 5,000 次全表扫描（约 2.5 亿次迭代）每次删 1 条，触发时冻结全部 Snell DNS 解析与 conntrack 域名反查数秒。
  2. `FlowTracker.active` 达 200,000 上限后，每来 1 条 `NEW` 事件都全表扫描 20 万条仅删 1 条，拖垮单线程 netlink 读取循环引发级联 `ENOBUFS` 丢事件。
- 建议：两处均改用 `container/list` 维护插入/访问顺序，实现 O(1) 淘汰与删除。
- 影响面/风险：`internal/agent/snell/audit_dns.go`、`internal/agent/snell/audit_conntrack_parse.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-23 `Router.statsMu` 数据面热路径全局锁竞争与统计 Map 无界增长
- 级别：P1 性能/数据
- 位置：`internal/core/router/router.go:295-312, 570, 581, 858, 957`、`internal/core/stats/stats.go:35-50, 88-139`
- 问题：
  `Router.addOutboundTraffic` 在**每次 32 KiB TCP 读写和每个 UDP 包**上抢同一把 `r.statsMu` 全局互斥锁，高并发下锁竞争严重；且 `r.outTraffic`、`r.ruleHits` 与 `stats.Stats.counters` 从不清理已删除用户/入站/规则的条目。
- 建议：在 TCP 连接与 `udpOutSession` 建立时一次性取出 `*outboundCounter` 直接做原子累加；定期回收已归零且不在当前配置中的历史条目。
- 影响面/风险：`internal/core/router/router.go`、`internal/core/stats/stats.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-24 `accesslog.QueryDir` 内存无界膨胀（`groupBy=none` 缓冲全天、`groupBy=domain` 无上限）
- 级别：P1 性能/数据
- 位置：`internal/agent/accesslog/query.go:172-215, 268-306`
- 问题：
  `groupBy == "none"` 将单日最多 200 MB 日志的所有匹配行全量装入 `dayMatches`（可达数百 MB 堆内存）再排序取 `limit`（默认 200）；`groupBy == "domain"` 的 `agg` map 未设上限（对比 `groupBy == "day"` 已设 `maxUniqueDomainsPerDay = 100000`），高基数域名扫描易触发 OOM。
- 建议：`groupBy == "none"` 改为容量 `limit + cursorSkip` 的有界 Top-K 堆；`groupBy == "domain"` 增加域名数上限（如 100,000，超限置 `Truncated = true`）。
- 影响面/风险：`internal/agent/accesslog/query.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-25 `forward` UDP 每会话 64 KiB 堆缓冲（单规则 256 MiB）且读循环同步 DNS 阻塞 5 秒
- 级别：P1 性能/数据
- 位置：`internal/agent/forward/udp.go:78, 117-122, 197`
- 问题：
  每个 UDP 转发会话 goroutine 常驻 64 KiB 堆切片，单条规则 4096 会话即占 256 MiB；且单线程 `readUDPLoop` 新建会话时同步调用 `r.dns.ResolveAddrPort()`（最长 5 秒），DNS 抖动期间阻塞该规则下全部已有 UDP 客户端转发。
- 建议：改用更贴近 MTU 的缓冲（或全局会话上限 + 池化）；新建会话的 DNS 解析改为异步或使用 stale-while-revalidate 缓存，不阻塞读包主循环。
- 影响面/风险：`internal/agent/forward/udp.go`、`dns.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-26 `socks5PacketConn` 每 UDP 包分配 65.8 KiB 堆内存
- 级别：P1 性能/数据
- 位置：`internal/core/outbound/socks5/socks5.go:288-298`
- 问题：
  `router.HandlePacket` 传入 64 KiB 切片，`socks5PacketConn.ReadFrom` 每次调用 `make([]byte, len(p)+262)`（65,798 B），`WriteTo` 每次 `make([]byte, len(hdr)+len(p))`，10k PPS 即产生 >650 MB/s GC 压力。
- 建议：使用 `sync.Pool` 复用 UDP 读写封装缓冲。
- 影响面/风险：`internal/core/outbound/socks5/socks5.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-27 `Manager.mu` 跨阻塞 I/O/子进程持有，阻塞代理拦截日志与心跳
- 级别：P1 性能/数据
- 位置：`internal/agent/manager/manager.go:138-146, 415-605`、`internal/agent/manager/v9c_access_rules.go:23-30`
- 问题：
  `Manager.Apply()` 持 `m.mu` 跨越 `decoyMgr.Close()`（最长 2s）、`startInboundWithRetry()`（sleep）、`snellMgr.Apply()`（子进程与 `nft`）及 GeoData 哈希校验；而每条被拦截连接的日志回调（`v9c_access_rules.go:24`）与心跳 `AccessLogStats()` 均需抢同一把 `m.mu`。
- 建议：将 `accessLog` 与 `geoCache` 改为 `atomic.Pointer`（或独立轻量锁），使热路径回调与心跳无需等待 `Apply()`。
- 影响面/风险：`internal/agent/manager/{manager,v9c_access_rules,diag}.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-28 TCP 异常错误退出未中止对端导致资源挂起 5 分钟；`httpproxy.bufferedConn` 丢弃 `CloseWrite`
- 级别：P1 性能/数据
- 位置：`internal/core/router/router.go:561-634`、`internal/core/outbound/httpproxy/httpproxy.go:122-133`
- 问题：
  `HandleTCP` 一侧 `copyDirection` 因非 EOF 错误（写失败/超时/限速取消）退出时仅调 `closeWrite`，另一侧继续阻塞在 `Read()` 最长 5 分钟，持续占用 2 个 FD、2 个 goroutine、tracker 条目与并发连接配额；且 `httpproxy.bufferedConn` 嵌入 `net.Conn` 未透传 `CloseWrite()`。
- 建议：`copyDirection` 区分正常 `io.EOF` 与错误退出，非 EOF 错误或不支持 `CloseWrite` 时立即关闭双向连接（或设 5s 短排空超时）；为 `httpproxy.bufferedConn` 实现 `CloseWrite()` 透传。
- 影响面/风险：`internal/core/router/router.go`、`internal/core/outbound/httpproxy/httpproxy.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-29 代理 UDP 出站每包无缓存本地 DNS 解析 + 域名访问规则误触 150ms TCP 嗅探
- 级别：P1 性能/数据
- 位置：`internal/core/router/router.go:401-409, 938-945`、`internal/core/router/sniffer.go:64-78`
- 问题：
  1. `HandlePacket` 经代理出站转发域名 UDP 时，每个包都同步调用无缓存的 `net.DefaultResolver.LookupNetIP`，阻塞转发循环、忽略自定义 DNS 且本地泄露 DNS。
  2. `HandleTCP` 只要存在域名类访问规则就对**所有** TCP 连接执行 150ms `PeekAndSniffTCP`（即使目标已是域名且无 `protocol` 规则），拖慢 SSH/SMTP/MySQL 等服务端先发协议；且 `PeekAndSniffTCP` 吞掉 `io.EOF`，对已断客户端仍继续拨号远端。
- 建议：为代理 UDP 出站增加 DNS 缓存或可选 `DomainPacketConn` 接口直传域名；`ar.NeedsSniff(isDomain)` 区分是否已有域名；`PeekAndSniffTCP` 返回错误以便 `HandleTCP` 在 `io.EOF` 时立即中止。
- 影响面/风险：`internal/core/router/{router,access_rules,sniffer}.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-30 `logtail.readNewLines` 无上限 `io.ReadAll` 与 `readLastLines` 行重复；SS2022 `writeResponse` `uint16` 截断
- 级别：P1 性能/数据
- 位置：`internal/agent/logtail/logtail.go:253-343`、`internal/core/proto/ss2022/multi_service.go:285-318`
- 问题：
  1. `logtail.readNewLines` 对新增内容执行无上限 `io.ReadAll`，日志突发或午夜切日时可能分配 3 倍文件大小的内存并超 1 MiB WS 帧上限；`readLastLines` 返回读前 `Stat` 大小导致并发追加行重复推送。
  2. `multiServerConn.writeResponse` 首次 `Write(p)` 长度 > 65535 时 `uint16(len(payload))` 截断溢出，且 `Flush()` 前清空 `c.requestSalt` 在写失败重试时破坏协议头。
- 建议：`readNewLines` 用 `io.LimitReader`（如 512 KiB）分块读取并限制 `partial` 长度，`readLastLines` 返回 `start + int64(len(data))`；`writeResponse` 限制首包分片 `<= MaxPacketSize` 并在写失败时标记连接失效。
- 影响面/风险：`internal/agent/logtail/logtail.go`、`internal/core/proto/ss2022/multi_service.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-31 协议层健壮性：Xray `UpdateUsers` 校验前删旧用户、AnyTLS 定时器泄漏、外部 PROXY 无超时、Hysteria2 UDP 队列阻塞
- 级别：P1 性能/数据
- 位置：`internal/core/xray/inbound.go:277-301`、`internal/core/proto/anytls/session.go:454-474`、`internal/core/xray/proxyproto.go:171-194`、`internal/core/hysteria2/bridge.go:124-169`
- 问题：
  1. Xray `UpdateUsers` 先删除变更/移除用户再校验新用户 `toMemoryUser`，任一用户异常即中止，导致已删用户被锁死。
  2. `anytlsStream.SetReadDeadline` 丢弃 `time.AfterFunc` 返回的 `*time.Timer`，每条流结束后定时器仍驻留堆 15 秒。
  3. `externalRejectProxyProtoConn.checkPrefixLocked` 读前缀无超时，慢速发送 1–5 字节可无限占用连接（Slowloris）。
  4. Hysteria2 UDP bridge 的 `WriteTo`/`WritePacket` 阻塞写 channel（cap 128），单会话拥塞会卡死同一 QUIC 连接的全部 UDP 会话。
- 建议：Xray 先预构造校验全部新增用户再原子应用；`anytlsStream` 保存并停止 `deadlineTimer`；`checkPrefixLocked` 补 5s 读超时；Hysteria2 UDP bridge 满队列时非阻塞丢包。
- 影响面/风险：上述 4 个文件；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-32 `shadowTLSPerUserInbound` 失败泄漏内部监听；`decoy.serveStatic` 协议相对开放重定向
- 级别：P1 性能/数据
- 位置：`internal/agent/manager/shadowtls_inbound.go:252-286`、`internal/agent/decoy/decoy.go:450-456`
- 问题：
  1. `UpdateShadowTLSUsers` 先调用 `w.inner.UpdateUsers` 打开内部回环端口，若后续启动外部 `shadowtls.Server` 失败仅从 `w.entries` 删除，未回滚关闭内部回环监听。
  2. `decoy.serveStatic` 对目录重定向返回 `Location: rawPath + "/"`，请求 `GET //docs` 会产生 `Location: //docs/` 开放重定向。
- 建议：Step 4 有失败时重建 `innerUsers` 调一次 `w.inner.UpdateUsers` 回收孤儿回环端口；`serveStatic` 改为 `cleaned + "/"`。
- 影响面/风险：`internal/agent/manager/shadowtls_inbound.go`、`internal/agent/decoy/decoy.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

---

## P2 可维护性 / 体验

### AGT-33 三个超大核心文件拆分（`snell/manager.go`、`client/client.go`、`router/router.go`）
- 级别：P2 可维护性/体验
- 位置：`internal/agent/snell/manager.go`（1,320 行，`Apply` 400 行）、`internal/agent/client/client.go`（1,035 行）、`internal/core/router/router.go`（988 行）
- 问题：
  三个文件均超过/接近千行，职责高度耦合，修改单功能（如升级、访问规则、Snell 进程管理）时极易引入跨职责竞态（如 AGT-15/16/18/19）。
- 建议：
  - `snell/manager.go` 拆为 `manager.go`、`supervisor.go`、`config_io.go`、`traffic.go`；
  - `client/client.go` 拆为 `client.go`、`session.go`、`handlers.go`、`upgrade.go`；
  - `router/router.go` 拆为 `router.go`、`tcp.go`、`udp.go` 并提取公共前置检查。
- 影响面/风险：仅包内文件拆分；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：M

### AGT-34 死代码与潜伏 Bug：`nft.DeletePortCounters` 与 `snell.RedactPSK`
- 级别：P2 可维护性/体验
- 位置：`internal/agent/nft/nft.go:217-236`、`internal/agent/snell/config.go:67-72`
- 问题：
  `nft.DeletePortCounters` 在生产代码中未被调用，且内部用零值 `PortRule{Port: p}` 重建剩余端口，若日后被调用会清空其余端口的限速与最大连接数规则；`snell.RedactPSK` 仅在单测调用，未接入子进程日志。
- 建议：删除或修复 `DeletePortCounters`（保留原有 `PortRule`）；删除或真正接入 `RedactPSK`。
- 影响面/风险：`internal/agent/nft/nft.go`、`internal/agent/snell/config.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-35 重复解析逻辑合并（端口范围、自定义 DNS、`/proc/meminfo`）
- 级别：P2 可维护性/体验
- 位置：`internal/core/router/access_rules.go:102-128` vs `matcher.go:191-221`、`internal/core/outbound/direct/direct.go:146-173` vs `matcher.go:619-652`、`internal/agent/diag/sys_linux.go:27-67` vs `internal/agent/sysinfo/parse.go:33-66`
- 问题：
  三处存在几乎完全相同的重复实现，且 `direct.go:152` 遗漏了 `matcher.go` 已有的 IPv6 方括号清理与空串过滤。
- 建议：统一提取共享端口区间解析与 DNS resolver 构造辅助函数；`diag.defaultReadMem` 直接委托 `sysinfo.ParseMemInfo(f)`。
- 影响面/风险：上述 6 个文件；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

### AGT-36 `outbound/manager.Apply` 持锁构建与漏 `DisableIPv6` 键、`routing.go` 吞掉 GeoData 编译错误
- 级别：P2 可维护性/体验
- 位置：`internal/core/outbound/manager/manager.go:160-200`、`internal/agent/manager/routing.go:48-52`
- 问题：
  1. `outbound/manager.Apply` 持 `m.mu` 调用 `buildOutbound`（可能初始化 Xray Pool / WireGuard），阻塞全部非直连出站 `Acquire()`；自定义 `direct` 的 `specKey` 未含 `DisableIPv6`，切换 IPv6 开关时不重建；循环遍历未去重的 `items` 可能重复构造同 tag 出站。
  2. `routing.go:48-52` GeoData 下载完成后的 `onReady` 回调丢弃了 `compileAndSwapRoutingLocked` 的所有警告与错误返回值。
- 建议：锁外构造出站再持锁替换、`specKey` 纳入 `DisableIPv6`、遍历 `desired`；`onReady` 回调记录编译警告/错误日志。
- 影响面/风险：`internal/core/outbound/manager/manager.go`、`internal/agent/manager/routing.go`；不触及契约文件；无需迁移；需发新版 Agent。
- 工作量：S

---

## 跨区问题

1. **流量上报幂等去重（涉及 `agent` + `master`）**：`AGT-10` 在 Agent 侧固定 `inFlight.Seq` 后，建议与 `master` 审查线确认 `IngestTrafficReport` 对重复 `Seq == last_traffic_seq` 的响应是否稳定返回 `TrafficAck{Seq}`（若主控直接丢弃不回 ACK，Agent 断连重连后仍会停留在 `inFlight`）。
2. **V9C 端口规则校验（涉及 `agent` + `master`）**：`AGT-02` 在 Agent 侧做防御校验的同时，建议 `master` 审查线确认 `POST/PUT /api/access-rules` 对 `match_type=port` 的后端校验是否同样严格限定 `1..65535` 与 `start-end`，防止非法规则入库。
3. **Snell 审计 `LogRecord` 跨天写入与查询（涉及 `agent` + `master`）**：`AGT-21` 若改为始终写入当天日志文件，跨午夜结束的长连接在按 `from/to` 查询时仍会被 `listLogFilesDesc`（已放宽 ±24 小时边界）覆盖，与主控查询逻辑兼容，无需改 wire 契约。

---

## 建议分批

所有条目均**不触及契约文件**、**无需数据库迁移**，统一随下一版 Agent 发布生效。建议分 4 个可并行批次实施：

- **批次 A（高危安全与崩溃，优先立即修）** — 可拆 2 条线并行：
  - 线 A1（核心协议与路由安全）：`AGT-01`、`AGT-03`、`AGT-04`、`AGT-06`、`AGT-07`
  - 线 A2（Snell/GeoData/升级安全）：`AGT-02`、`AGT-05`、`AGT-08`、`AGT-09`、`AGT-17`
- **批次 B（并发竞态、死锁与计费准确）** — 可拆 3 条线并行（与批次 A 文件基本正交）：
  - 线 B1（Agent 会话与计费）：`AGT-10`、`AGT-18`、`AGT-21`
  - 线 B2（Snell/ShadowTLS 生命周期）：`AGT-11`、`AGT-12`、`AGT-19`（与 `AGT-15` 中 Snell 部分**必须一起改**）
  - 线 B3（Core 协议与出站并发）：`AGT-13`、`AGT-14`、`AGT-15`（router/direct/tracker 部分）、`AGT-16`、`AGT-20`
- **批次 C（热路径性能与内存上限）** — 在批次 B 合并后并行：
  - `AGT-22`（Snell 审计数据结构）
  - `AGT-23` + `AGT-28` + `AGT-29`（Router/Stats/HTTPProxy，**必须一起改**）
  - `AGT-24`（AccessLog 查询堆）、`AGT-25`（Forward UDP）、`AGT-26`（SOCKS5 UDP 池化）、`AGT-27`（Manager 锁粒度）、`AGT-30`、`AGT-31`、`AGT-32`
- **批次 D（结构拆分与清理）** — 放在最后，避免与功能修复冲突：
  - `AGT-33`、`AGT-34`、`AGT-35`、`AGT-36`
