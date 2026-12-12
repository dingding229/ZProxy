# FA-C：v1.0.0 发布前最终审核报告（SOCKS5 / AnyTLS / SS2022 / Snell / 全仓热路径）

- **审核基准**：`int19`（`2b52c14`），工作区 `/Volumes/SSD/项目/ZProxy/.wt/w14`（只读审核，未修改任何产品代码）
- **审核范围**：
  - `internal/core/proto/socks5`（`socks5.go`）
  - `internal/core/proto/anytls`（`anytls.go`、`frame.go`、`padding.go`、`session.go`、`uot.go`）
  - `internal/core/proto/ss2022`（`ss2022.go`、`chacha20.go`、`multi_service.go`）
  - `internal/agent/snell`（`manager.go`、`apply.go`、`supervise.go`、`config.go`、`shadowtls.go`、`adopt*.go`、`conns.go`、`sockdiag_linux.go`、`audit_*.go`、`v9b_*.go`、`v9c_access_rules.go`、`bundled/bundled.go`）
  - 全仓热路径分配与 goroutine 占用（`internal/core/router`、`internal/core/tracker`、`internal/core/xray/conn.go`、`internal/core/hysteria2/bridge.go`、`internal/agent/forward/{tcp,udp}.go`、`internal/agent/shadowtls/server.go`）及全仓日志脱敏核查

---

## 一、总览汇总

| 严重度 | 数量 | 编号 |
|---|---:|---|
| 高 | 2 | FA-C-01, FA-C-02 |
| 中 | 7（含 1 项待验证） | FA-C-03 ~ FA-C-09 |
| 低 | 9 | FA-C-10 ~ FA-C-18 |

### 日志密钥安全核查结论
- 对 `internal/` 下所有 `.Debug/.Info/.Warn/.Error` 调用进行了关键词与字段名扫描（`password`/`psk`/`secret`/`token`/`private_key`/`server_key`/`api_key`/`cookie`）。
- **未发现**在生产日志中打印令牌、密码、PSK 或私钥的情况（唯一命中均在 `logx_test.go`、`collector_test.go` 等脱敏单测用例中）；SOCKS5 认证失败日志仅记录 `username` 与 `remote`，未记录密码；SS2022 `NewError` 显式屏蔽底层可能含敏感信息的错误；Snell 配置文件通过 `0600`/`0640` 权限落盘且不通过命令行参数传递 PSK。

---

## 二、高严重度发现

### FA-C-01（高）SS2022 ChaCha20 TCP 连接处理缺少 panic 恢复
- **文件:行**：`internal/core/proto/ss2022/chacha20.go:175-216`
- **触发条件**：使用 `2022-blake3-chacha20-poly1305`（按用户独立端口）入站时，第三方库 `sing-shadowsocks` 或 `go-proxyproto` 在解析畸形握手报文/异常连接时发生 panic。
- **后果**：与同包 AES 多用户路径（`ss2022.go:411-416` 已通过 `defer recover()` + `rawConn.Close()` + `safego.LogPanic` 兜底）不同，`userListener.handleTCPConn` 无任何 panic 恢复，单条异常外部连接即可导致整个 Agent 进程崩溃。
- **建议修法**：在 `userListener.handleTCPConn` 入口补齐与 `ss2022.go:411-416` 相同的 `defer recover()`，关闭 `rawConn` 并调用 `safego.LogPanic(ul.inb.env.Logger, "ss2022.chacha20_tcp_conn", r, "inbound", ul.inb.tag, "user_id", ul.userID)`。

### FA-C-02（高）SS2022 `ExportListeners()` 静默吞掉 `File()` 错误导致平滑升级丢失监听 FD
- **文件:行**：`internal/core/proto/ss2022/ss2022.go:282-323`（具体在 `291`、`298`、`309`、`316` 行）
- **触发条件**：平滑升级调用 `ExportListeners()` 时，`tcpLn.File()` 或 `udpConn.File()` 失败（例如达到进程 fd 上限触发 `EMFILE` 或监听已被并发关闭）。
- **后果**：代码对 4 处 `File()` 调用均写为 `if f, err := ...; err == nil`，静默忽略错误并返回不完整的 FD 列表与 `nil` 错误（对比 `socks5.go:341-360` 会关闭已导出的 FD 并向上报错）。平滑升级流程误判导出成功，新进程缺少对应 FD 并尝试重新绑定时遭遇 `EADDRINUSE`，导致部分用户或 UDP 端口失效。
- **建议修法**：任意 `File()` 返回错误时，遍历关闭 `out` 中已复制的全部 `File`，并返回带 `inbound`、`network`、`port` 上下文的错误。

---

## 三、中严重度发现

### FA-C-03（中）AnyTLS 每帧读路径固定执行 2 次 `SetReadDeadline` 与 3 次 `Read`
- **文件:行**：`internal/core/proto/anytls/session.go:238-259`
- **触发条件**：AnyTLS 会话处于高吞吐或高 PPS 小帧传输（每秒数千至上万帧）。
- **后果**：`readFrameWithIdlePooled` 对每一帧均先读 1 字节（`conn.Read(hdr[:1])`），再设定 `frameTimeout`（`SetReadDeadline`），再 `io.ReadFull(conn, hdr[1:])`（6 字节），再 `io.ReadFull(conn, data)`。活跃期每帧触发 2 次 `SetReadDeadline`（含 `time.Now()` 与 runtime timer 更新）与 3 次 `Read` 调用，增加热点 CPU 占用。
- **建议修法**：首读直接 `n, err := conn.Read(hdr[:])`：若 `n == 0` 才按空闲超时处理；仅当 `0 < n < FrameHeaderSize` 或 `dlen > 0` 时再设定 `frameTimeout` 补齐剩余字节；高吞吐下可将每帧 `Read` 次数由 3 次降至 2 次（空帧 1 次），并可在活跃期内按时间窗复用 deadline 以减少 timer 抖动。

### FA-C-04（中）4 种协议的 UDP `PacketConn` 未实现 `WaitReadable()`，空闲 UDP 会话常驻 64~128 KiB 缓冲
- **文件:行**：
  - `internal/core/proto/anytls/uot.go:136-169`（`uotPacketConn`）
  - `internal/core/proto/ss2022/ss2022.go:633-646`（`singPacketConnAdapter`）
  - `internal/core/xray/conn.go:272-335`（`linkPacketConn`）
  - `internal/core/hysteria2/bridge.go:179-194`（`udpRouterConn`）
- **触发条件**：上述任意协议存在大量空闲 UDP 会话（如 QUIC/DNS/游戏长空闲会话）。
- **后果**：`router/udp.go:350-369` 的 `runUplink` 在阻塞前会检查 `SyscallConn()` 或 `WaitReadable() error`，未实现则先从 `udpBufPool` 借出 64 KiB 缓冲再阻塞于 `ReadPacket`。目前仅 `socks5MuxPacketConn` 实现了 `WaitReadable()`：
  - AnyTLS UoT、Xray UDP、Hysteria2 UDP 每条空闲会话常驻 **64 KiB**；
  - SS2022 `singPacketConnAdapter.ReadPacket`（`ss2022.go:638`）在阻塞前又额外申请 1 个 `buf.NewPacket()`，每条空闲会话双倍占用约 **128 KiB**（500 条空闲会话约 64 MiB）。
- **建议修法**：为 `udpRouterConn`（Hysteria2，底层即 `chan udpPacket`）、`uotPacketConn`（AnyTLS）、`linkPacketConn`（Xray）补充 `WaitReadable() error`（参考 `socks5MuxPacketConn` 用单槽 peek 等待首个包到来）；为 `singPacketConnAdapter` 排查能否延迟分配 `buf.NewPacket()` 或提供前置等待接口。

### FA-C-05（中）`router/udp.go` 热路径每包执行 2 次 `recvfrom` 及 `*net.UDPAddr` 堆分配
- **文件:行**：`internal/core/router/udp.go:288-305, 457-458`
- **触发条件**：高 PPS UDP 流量经直连 `*net.UDPConn` 出站转发。
- **后果**：
  1. `runDownlink`（`udp.go:288-295`）每收一包都先调用 `waitReadablePacket(raw)` 执行 `syscall.Recvfrom(..., MSG_PEEK|MSG_DONTWAIT)`，再调用 `s.pc.ReadFrom(buf)` 执行第二次 `recvfrom`，活跃期系统调用翻倍；
  2. `runUplink`（`udp.go:457-458`）每发一包都调用 `net.UDPAddrFromAddrPort(...)` 在堆上分配 `*net.UDPAddr` 与 `net.IP` 切片；`runDownlink` 的 `ReadFrom` 同样每包分配 `*net.UDPAddr`。
- **建议修法**：当 `s.pc` 为 `*net.UDPConn` 时优先使用 `ReadFromUDPAddrPort` / `WriteToUDPAddrPort` 消除每包 `*net.UDPAddr` 分配；读路径参考 `tcp_read_unix.go` 改为活跃态复用缓冲直读、仅在 `EAGAIN` 时归还缓冲再进入等待，避免每包 `MSG_PEEK`。

### FA-C-06（中）ShadowTLS 中继每条静默连接常驻 64 KiB 缓冲，且连接协程缺少 panic 恢复
- **文件:行**：`internal/agent/shadowtls/server.go:497-522`、`283-300`
- **触发条件**：SS2022+ShadowTLS 或 Snell+ShadowTLS 承载大量静默长连接；或 `sing-shadowtls` 在握手阶段遇到畸形输入触发 panic。
- **后果**：
  1. `copyWithHook`（`server.go:498`）在阻塞于 `src.Read` 之前即借出 32 KiB 缓冲，单条连接双向固定占 64 KiB（500 条静默连接占 32 MiB），抵消了 PERF2 的静默零缓冲优化；
  2. `acceptLoop` 启动的单连接协程（`server.go:283`）无 `defer safego.Recover`，第三方库 panic 会导致 Agent 退出。
- **建议修法**：在连接协程增加 `defer safego.Recover(s.log, "shadowtls.conn")`；`targetConn`（固定为回环 `*net.TCPConn`）改用 `SyscallConn().Read` 在 `EAGAIN` 时归还缓冲，`clientConn` 改为 4 KiB 起步按需升档。

### FA-C-07（中）端口转发 UDP 上游读缓冲 16 KiB 存在截断风险、活跃期双 `recvfrom` 且超时依赖墙钟
- **文件:行**：`internal/agent/forward/udp.go:31, 182, 306-313, 322, 349`
- **触发条件**：
  1. 上游返回长度 >16 KiB 的 UDP 报文（入口监听 `udpReadBufSize` 为 64 KiB，而上游读缓冲 `udpSessionReadBufSize` 仅 16 KiB）；
  2. 高 PPS UDP 转发；
  3. 宿主机发生 NTP 墙钟跳变。
- **后果**：>16 KiB 的 UDP 回包会被 `sess.upConn.Read(buf)` 静默截断；`readUDPUpstream` 每包先 `waitReadableUDP`（`MSG_PEEK`）再 `Read` 产生双倍系统调用；`lastActive` 使用 `time.Now().UnixNano()`，NTP 前跳会误删活跃会话、回拨会延迟过期。
- **建议修法**：空闲超时改用单调时钟（同 `router/tcp.go` R-12）；读路径活跃态复用缓冲、`EAGAIN` 归还；池缓冲保持 64 KiB（空闲零常驻，不增加静默内存）消除截断风险。

### FA-C-08（中）Snell `Apply` 启动/认领子进程绑定了调用方 `ctx` 而非 `m.runCtx`
- **文件:行**：`internal/agent/snell/apply.go:393, 419`
- **触发条件**：未来或测试中以带超时的请求级 `ctx` 调用 `snell.Manager.Apply(ctx, specs)`。
- **后果**：`startOrAdoptProcs` 将 `Apply` 的 `ctx` 传入 `adoptProc` 和 `startProc`，与同包 `conns.go:323`（`restartOneProc`）和 `shadowtls.go:164` 使用 `m.runCtx` 不一致。一旦调用方传入短生命周期 `ctx`，`snell-server` 子进程会在 `Apply` 结束或超时时被意外终止。（当前生产唯一入口 `internal/agent/client/handlers.go:258` 传入的是长生命周期 `runCtx`，暂未触发，但契约脆弱。）
- **建议修法**：`adoptProc` 与 `startProc` 统一使用 `m.runCtx` 作为父上下文。

### FA-C-09（中，待验证）SS2022 `multiServerConn.Close()` 与并发 `Read()` 的潜在竞态
- **文件:行**：`internal/core/proto/ss2022/multi_service.go:361-370`、`internal/core/proto/ss2022/ss2022.go:594-605`
- **触发条件**：上行协程正在执行 `multiServerConn.Read`（调用 `c.reader.Read`）时，另一协程（空闲超时或 `KillUser`）调用 `safeServerConn.Close()` -> `multiServerConn.Close()` -> `common.Close(c.Conn, common.PtrOrNil(c.reader), common.PtrOrNil(w))`。
- **后果**：`safeServerConn.writeMu` 仅串行化 `Write` 与 `Close`，未与 `Read` 互斥。若 `sing-shadowsocks` 的 `shadowaead.Reader` 实现了释放内部 `buf.Buffer` 的 `Close()`，并发 `Read` + `Close` 将导致数据竞态或缓冲二次归还。
- **验证方式（待验证）**：核查当前依赖版本 `github.com/sagernet/sing-shadowsocks/shadowaead.Reader` 是否实现 `Close()`，并补充在持续 `Read` 期间并发调用 `safeServerConn.Close()` 的 `-race` 单元测试。
- **建议修法**：若 `shadowaead.Reader.Close()` 非并发安全，则在 `multiServerConn.Close()` 中仅关闭底层 `c.Conn` 唤醒 `Read` 退出，由 `Read` 侧或持读锁后释放 `c.reader`。

---

## 四、低严重度发现

### FA-C-10（低）AnyTLS `writeFrameWait` 每帧 2 次 `SetWriteDeadline` 且非超时写错未关闭会话
- **文件:行**：`internal/core/proto/anytls/session.go:508-530`
- **触发条件**：AnyTLS 高吞吐写帧；或底层 TLS 连接发生 broken pipe 等非超时写错误。
- **后果**：每帧均执行 `SetWriteDeadline(now+timeout)` 与 `SetWriteDeadline(zero)` 增加热路径开销；非超时写错时未调用 `s.closeAll()`，同会话其他流需各自等到下次 I/O 或空闲超时才释放。
- **建议修法**：写帧失败（无论是否超时）统一调用 `s.closeAll()`；无显式流级 `writeDeadline` 时改为会话级写超时检测以减少每帧 `SetWriteDeadline`。

### FA-C-11（低）AnyTLS `enqueueFIN` 在 `finCh` 满时静默丢弃 `CmdFIN`
- **文件:行**：`internal/core/proto/anytls/session.go:563-567`
- **触发条件**：单会话瞬时关闭超过 256 条流且写循环被慢客户端阻塞。
- **后果**：`default` 分支无日志丢弃 `CmdFIN`，客户端侧对应流需等到空闲超时才会释放。
- **建议修法**：丢弃时输出速率受限的 `Debug` 日志（含 `user_id`、`stream_id`、`remote`），便于排障。

### FA-C-12（低）AnyTLS 每会话多占 1 个 ctx 监听协程
- **文件:行**：`internal/core/proto/anytls/session.go:195-198`
- **触发条件**：大量并发/静默 AnyTLS 会话。
- **后果**：每条会话额外常驻 1 个 `go func() { <-s.ctx.Done(); s.closeAll() }()` 协程（≥2 KiB 栈），而同仓 SOCKS5/SS2022/Router 已统一改用 `context.AfterFunc`。
- **建议修法**：改为 `stopClose := context.AfterFunc(s.ctx, s.closeAll); defer stopClose()`。

### FA-C-13（低）SOCKS5 `authenticate` 未判空 `i.env.Logger`
- **文件:行**：`internal/core/proto/socks5/socks5.go:637`
- **触发条件**：调用方以 `env.Logger == nil` 初始化 SOCKS5 入站且触发认证失败。
- **后果**：与同文件 `252`、`280`、`690` 行判空习惯不一致，会触发 nil 指针 panic（生产环境已注入非空 Logger，仅影响测试/独立复用）。
- **建议修法**：补齐 `if i.env.Logger != nil` 或在 `New` 中将 nil Logger 兜底为 `slog.Default()`。

### FA-C-14（低）Snell 审计 `chown` 与 ShadowTLS `UpdateUsers` 错误被静默吞掉
- **文件:行**：`internal/agent/snell/supervise.go:391-393, 426-428`、`internal/agent/snell/shadowtls.go:109`
- **触发条件**：审计配置目录/文件 `chown` 失败（如受限容器/特殊挂载），或 ShadowTLS 热更新用户表返回错误。
- **后果**：`chown` 失败被吞后 `snell-server` 以 `auditUID` 启动因无法读取 `0640 root:root` 配置文件而连续快速退出 2 次才降级，日志无法直接指出根因；`UpdateUsers` 失败被吞会导致密码变更静默未生效。
- **建议修法**：记录含 `inbound`、`user_id`、`path`、`err` 的 `Warn` 日志（或返回错误由上层上报 warning）。

### FA-C-15（低）Snell 审计 DNS 代理 `serveDNS` 空指针风险与每查询分配 `dns.Client`
- **文件:行**：`internal/agent/snell/audit_dns.go:336-341, 389-390`
- **触发条件**：`r == nil` 时调用 `serveDNS`；以及 Snell 审计开启后高频 DNS 解析。
- **后果**：`r == nil` 时 `m.SetRcode(nil, dns.RcodeFormatError)` 会在 `miekg/dns` 内解引用 `r.Id` 触发 panic；`forward` 每次请求新建 2 个 `&dns.Client` 增加堆分配。
- **建议修法**：`if r == nil { return }` 单独早退；在 `UserDNSProxy` 上复用 `udpClient`/`tcpClient` 字段。

### FA-C-16（低）Xray 与 Hysteria2 转发热路径小对象每包分配
- **文件:行**：`internal/core/xray/conn.go:124-137, 355-358`、`internal/core/hysteria2/bridge.go:204`
- **触发条件**：Xray（VLESS/Trojan/VMess）TCP/UDP 或 Hysteria2 UDP 高吞吐/高 PPS 场景。
- **后果**：`linkConn.Write` 每次分配 `MultiBuffer` 切片；`linkPacketConn.WritePacket` 每包逃逸 `&xdst` 与 `MultiBuffer{pkt}`；`udpRouterConn.WritePacket` 每包调用 `src.String()` 分配字符串。
- **建议修法**：Hysteria2 `udpPacket` 改存 `core.Destination` 推迟格式化；Xray 写路径可按需复用单元素切片/结构体减少小对象 GC。

### FA-C-17（低）日志可观测性不足（排障缺字段或缺少错误原因）
- **文件:行**：
  - `internal/core/proto/ss2022/chacha20.go:209-213`：`ss2022 chacha20 tcp handshake failed` 漏记 `"err", err`（无法区分时间戳偏差、重放攻击、密钥不匹配或提前 EOF）。
  - `internal/core/proto/ss2022/ss2022.go:522-525`、`chacha20.go:253-257`：`ss2022 udp packet rejected` 漏记 `"err", err`。
  - `internal/core/proto/anytls/session.go:217`：`anytls session ended with protocol error` 漏记 `"remote", s.src.String()`；`session.go:424-434` 目标地址/UoT 头解析失败无任何日志即关闭流。
  - `internal/core/proto/socks5/socks5.go:683-700`：UDP ASSOCIATE 因 `maxPendingPerIP` 超限或 `register` 失败回 `0x01` 时无任何日志；`691` 行 `socks5 udp fallback listen failed` 漏记 `user_id` 与 `remote`。
  - `internal/agent/forward/tcp.go:95`、`udp.go:134`：`safego.Recover(nil, ...)` 传 `nil` logger，panic 时丢失转发规则 `tag`/`forward_id` 上下文。
- **后果**：线上出现握手失败、UDP 建连被拒或 panic 时，无法直接从日志定位原因或关联用户/来源 IP。
- **建议修法**：补全上述 `err`、`remote`、`user_id` 及 logger 上下文字段（认证/报文错误维持 `Debug` 级别并注意防刷屏）。

### FA-C-18（低）SOCKS5 共享 UDP 与 Hysteria2 UDP 桥接关闭时未排空队列归还池缓冲
- **文件:行**：`internal/core/proto/socks5/socks5.go:1416-1429`、`internal/core/hysteria2/bridge.go:125-130`
- **触发条件**：UDP 会话在接收 channel（容量 32 / 128）中尚有未消费报文时关闭。
- **后果**：滞留在 `rxCh`/`txCh`/`peek` 中的 `*[]byte` 未归还 `smallPktPool`/`hy2UDPPool`（会被 GC 正常回收，无内存泄漏，但高频短会话下会降低池复用率）。
- **建议修法**：在消费端退出时非阻塞排空残余项并归还池缓冲。

---

## 五、全仓热路径分配与 Goroutine 占用盘点

| 模块 / 路径 | 空载/每连接常驻缓冲 | 每连接 Goroutine 数 | 关键观察 |
|---|---|---|---|
| `router/tcp.go` + `tcp_read_unix.go` | `*net.TCPConn` 静默 0 B；非 TCPConn 4 KiB 起步 | 2（上行 + 下行）+ 0 独立看门狗协程（已用 `AfterFunc`） | 整体良好，单调时钟看门狗与 `GetCounter` 句柄已到位 |
| `router/udp.go` | `socks5MuxPacketConn` 0 B；其余 4 协议 64~128 KiB（见 FA-C-04） | 1（uplink）+ 每出站 1（downlink） | 下行每包双 `recvfrom` + `*net.UDPAddr` 分配（FA-C-05） |
| `proto/socks5` | 共享端口单读循环 64 KiB；小包走 `smallPktPool` + 栈编码 | TCP 1；UDP 关联 1（`ctrlDone` 读 TCP 控制连接） | 热路径已高度优化，仅关闭时未 drain 池缓冲（FA-C-18） |
| `proto/anytls` | 流接收缓冲按需增长（上限 512 KiB/流、4 MiB/会话）；发送分级池 | 每会话 3（读循环 + 写循环 + `ctx.Done` 监听协程）+ 每流路由协程 | 建议消掉 `ctx.Done` 协程（FA-C-12）与每帧多 `Read`/deadline（FA-C-03、10） |
| `proto/ss2022` | TCP 依赖 `shadowaead` 读写缓冲；UDP 每空闲会话 ~128 KiB（FA-C-04） | 每 TCP 连接由 `router` 管理；UDP 共享单 `udpLoop` | `singPacketConnAdapter.WritePacket` 每包 `buf.NewSize(2560+n)` |
| `agent/shadowtls` | **每连接 2×32 KiB = 64 KiB 常驻**（FA-C-06） | 每连接 2（双向 copy） | 未接入零缓冲读路径，大量静默连接内存显著 |
| `agent/forward` | TCP 走 `splice(2)` 零拷贝 0 B；UDP 读循环 64 KiB、每上游会话空闲 0 B | TCP 2；UDP 每会话 1（reaper 按需启停） | UDP 上游 16 KiB 缓冲截断风险 + 墙钟 + 双 `recvfrom`（FA-C-07） |
| `agent/snell` | 每用户 1 个外部 `snell-server` 进程；审计开启时 1 个全局 `conntrackMonitor`（256 KiB 读缓冲，500ms 唤醒） | 每用户 1 监管协程 + 1 `cmd.Wait` 协程（仅存在 Snell 入站时运行） | 空载（无 Snell 入站）零协程、零唤醒 |
| `core/tracker` | 地址惰性格式化，ID 用 `strconv`，`recentIPs` 有界 | 0 常驻协程（`Kill` 并发关闭有 2s 上限） | 热路径表现良好 |
