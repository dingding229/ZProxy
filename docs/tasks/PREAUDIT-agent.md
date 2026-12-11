# Agent / Core / Wire / 部署脚本预审报告（PREAUDIT-agent）

- **审查对象**：`/Volumes/SSD/项目/ZProxy/.wt/w12`（最新 `int19`，AUDIT1/2/3 合并后）
- **审查范围**：`internal/agent/**`、`internal/core/**`、`internal/wire/**`、`cmd/agent/**`、`deploy/agent/**`、`internal/master/install/**` 全部 **138 个非测试文件**（仓内无 `cmd/zproxyctl`）
- **审查方式**：只读逐文件通读 + 跨模块调用链反证（排除已修复项与站不住的猜测）
- **并行改动标注**：
  - `internal/core/router/tcp.go`、`internal/core/router/udp.go`、`internal/core/tracker/tracker.go` 相关条目已标注 `[注：w14(C) 正在改缓冲]`
  - `internal/agent/logtail/*`、`internal/agent/accesslog/*` 相关条目已标注 `[注：w9(E) 正在改日志上报]`

---

## 统计总览

| 严重度 | 数量 | 核心分布 |
|---|---:|---|
| 高 | 10 | 升级链路 1、流量统计/磁盘满 1、Snell 死锁/降级/端口同步 3、路由 CIDR panic 1、UDP 出站释放 1、协议关闭阻塞/超时 3 |
| 中 | 29 | 时钟跳变 2、安装脚本 1、并发/panic/竞态 6、升级回滚/热更新 3、Snell/nftables 4、路由/访问控制/出站 5、协议边界/OOM/重放 6、日志 2 |
| 低 | 11 | PortGuard 磁盘满 1、升级汇报/连接/卸载脚本 3、出站/限速/协议/UDP 洪泛 7 |
| **合计** | **50** | 外加 20 项空闲 CPU / 内存与每连接开销优化点（见第四节） |

> **nftables 防锁死核查摘要**：`inet zproxy_portguard`（policy accept、优先放行回环/容器桥/`established,related`/ICMP/DHCP/SSH 并集/ZProxy 端口、仅拦新连、SSH 为空总闸 fail-open）、`inet zproxy_ipblock` 与 `inet zproxy_iplist`（强制放行回环与 `masterPeer`、仅匹配 ZProxy 端口）主体防锁死逻辑成立；但存在 **墙钟回拨导致租约静默过期（AGT-M01）**、**Snell+ShadowTLS 改端口漏放新端口（AGT-H09）**、**Snell 审计表重叠规则整表失败（AGT-M14）**、**Snell `zproxy_ip_limit` 崩溃残留（AGT-M10）** 与 **PortGuard 磁盘满未即时删表（AGT-L01）** 五处边界缺陷，详见正文。

---

## 一、高严重度缺陷（10 条）

### AGT-H01：连续第二次 systemd 平滑升级覆盖自身启动路径且永不更新正式二进制
- **位置**：`internal/agent/upgrade/upgrader.go:99-107, 297, 372-384`；`cmd/agent/main.go:289-297`
- **严重度**：高
- **触发条件**：
  1. 节点通过 systemd 以 `/usr/local/bin/zproxy-agent` 启动（`cmd/agent/main.go:289` 未显式传 `upgrade.Config.BinPath`）；
  2. 第一次零停机升级下载新版本到 `<data_dir>/upgrade/zproxy-agent.new`，`Switchover` 通过 `exec.Command(newBinPath, ...)`（line 297）拉起新进程，再将其原子替换到 `/usr/local/bin/zproxy-agent`；
  3. 此时存活的新进程是从 `<data_dir>/upgrade/zproxy-agent.new` 启动的，其 `NewUpgrader` 缓存的 `u.cfg.BinPath = os.Executable()` 为 `<data_dir>/upgrade/zproxy-agent.new`（甚至因已 rename 带 `(deleted)` 后缀）；
  4. 随后对该节点执行第二次在线升级（中间未重启 systemd 服务）。
- **后果**：第二次升级的 `atomicReplaceFile(newBinPath, binPath, true)` 把 `.new` 重命名到自己身上（或 `(deleted)` 路径），`/usr/local/bin/zproxy-agent` 永远停留在第一次升级的版本，`binPath + ".prev"` 备份与回滚状态全部错乱；之后重启服务节点会退回旧版本。
- **修法**：`Switchover` 通过环境变量（如 `ZPROXY_AGENT_BIN_PATH`）将父进程的 `u.cfg.BinPath` 传给子进程，或在 `NewUpgrader` 中优先读取该环境变量 / `state.json` 的 `BinPath`（并拒绝以 `.new` 或 ` (deleted)` 结尾的路径作为 `BinPath`）。

### AGT-H02：磁盘满 / I/O 错误时 `CollectAndSaveAll` 回滚内存状态导致已清空的流量快照永久丢失
- **位置**：`internal/agent/traffic/reporter.go:299-302, 319-324`；`internal/agent/client/session.go:672-677`
- **严重度**：高
- **触发条件**：节点数据盘写满（`ENOSPC`）或只读时，30 秒定时上报周期触发 `CollectAndSaveAll`：先调用 `mgr.Stats().Snapshot()`、`fm.SnapshotTraffic()` 等方法将内存中的增量计数器清零并取出，随后调用 `mergeAndSaveLocked` 落盘 `persistLocked()` 失败。
- **后果**：`mergeAndSaveLocked` 在 `persistLocked()` 失败后将 `r.buffered` / `r.pending` 回滚为 `oldBuf` / `oldPending`，而刚从 `Stats().Snapshot()` 抽出的流量、连接事件、出站流量和规则命中数已从源头清零且未保留在内存中，该周期数据永久丢失（后续磁盘恢复也无法补报）。
- **修法**：`persistLocked()` 失败时不要回滚内存中的 `r.buffered`（或 `r.pending`），保留已合并的内存数据并记录告警（仍返回错误供调用方知悉落盘失败），等磁盘恢复或下次成功上报/持久化时一并补报与落盘。

### AGT-H03：`snell.AuditController` 的 `Sync` / `Detach` / `Close` 持 `c.mu` 同步等待 `ctMon.Close()` 导致永久死锁
- **位置**：`internal/agent/snell/audit_controller.go:83, 107, 171-175, 229, 236, 249, 256`；`internal/agent/snell/audit_conntrack_linux.go:125-132, 173`
- **严重度**：高
- **触发条件**：任意 Snell 审计流触发 conntrack `DESTROY` 事件，`conntrackMonitor.loop()` 正在执行 `m.tracker.HandleEvent(ev)` → `c.handleCompletedFlow(f)` 准备获取 `c.mu.Lock()`（line 172）；同一时刻主流程调用 `Sync(ctx, nil)`（关闭所有审计入站）、`Detach()`（平滑升级）或 `Close()`（退出），先拿到 `c.mu.Lock()` 后在锁内调用 `c.ctMon.Close()` 阻塞等待 `<-m.done`。
- **后果**：典型的持锁等 goroutine 退出死锁。`ctMon.loop()` 永久卡在 `c.mu.Lock()` 无法 `close(m.done)`，调用方永久卡在 `<-m.done`，导致配置应用、平滑升级交接或 Agent 退出彻底挂死。
- **修法**：在 `Sync` / `Detach` / `Close` 中，持 `c.mu` 仅摘出待关闭的 `ctMon` 与已移除的 `dnsProxies` 到局部变量并置空字段，先 `c.mu.Unlock()`，再在锁外（仍在 `c.nftMu` 保护下）调用 `p.Close()` 与 `ctMon.Close()`。

### AGT-H04：IPv4-mapped IPv6 CIDR 在 `NewCIDRMatcher` 触发负位移 runtime panic，导致 Agent 崩溃
- **位置**：`internal/core/router/matcher_primitives.go:49-59`
- **严重度**：高
- **触发条件**：路由规则或访问规则中配置包含 IPv4-mapped IPv6 CIDR（例如 `::ffff:10.0.0.0/104` 或 `::ffff:192.168.1.1/128`）。`NewCIDRMatcher` 先执行 `a := p.Addr().Unmap()` 将地址转为 IPv4（`a.Is4() == true`），但 `bits := p.Bits()` 仍保留原 IPv6 前缀长度（`104` / `128`），进入 `if a.Is4()` 分支计算 `^uint32(0) << (32 - bits)`。
- **后果**：`32 - bits` 为负数，直接触发 Go runtime `panic: runtime error: negative shift amount`，击溃路由编译或访问规则应用。
- **修法**：当 `p.Addr().Is4In6()` 时，将 `bits` 换算为 `bits - 96`（若 `< 0` 钳位为 `0`）后再按 IPv4 处理；或者对 `Is4In6()` 前缀保留为 IPv6 128 位匹配而不 `Unmap()`。

### AGT-H05：`router/udp.go` `runDownlink` 提前退出释放出站引用但未移除 `st.sessions[s.tag]` `[注：w14(C) 正在改缓冲]`
- **位置**：`internal/core/router/udp.go:244-253, 337-371`
- **严重度**：高
- **触发条件**：某条 UDP 出站会话的 `s.pc.ReadFrom(buf)` 因底层 socket 出错或代理断连提前返回，`runDownlink` 退出并执行 `defer s.releaseCounter()` 与 `defer s.release()`，但**没有**从 `st.sessions` map 中删除 `s.tag` 对应的条目。
- **后果**：(1) 后续发往同一 `outTag` 的上行包通过 `getOrCreateSession` 仍拿到已 `release()` 的 `sess`，对已退役出站发生 use-after-release；(2) `sess.outCounter` 已被释放，出站流量统计丢失；(3) `sess.pc.WriteTo` 失败返回 `net.ErrClosed` 时，line 361 直接 `return` 退出整个 `runUplink`，连带杀掉该客户端所有其他健康的 UDP 目的地会话。
- **修法**：在 `runDownlink` 的 defer 中加 `st.mu` 仅当 `st.sessions[s.tag] == s` 时删除该键并关闭 `s.pc`；`runUplink` 遇单个出站 `WriteTo` 返回 `net.ErrClosed`（且 `st.sessCtx.Err() == nil`）时仅丢弃该失效出站并重建，不终止整个 `runUplink`。

### AGT-H06：Xray `Dispatcher.DispatchLink`（VLESS raw UDP）在 `baseCtx` 取消时未关闭 `pc`，导致 `Inbound.Close()` 永久阻塞
- **位置**：`internal/core/xray/dispatcher.go:132-145`；`internal/core/router/udp.go:147-151`
- **严重度**：高
- **触发条件**：节点存在活跃的 VLESS raw UDP 会话（走 `DispatchLink` 而非 `Dispatch`），此时触发入站重载、删除或 Agent 停机，调用 `xray.Inbound.Close()` → 取消 `d.baseCtx` 并执行 `d.wg.Wait()`。
  - `DispatchLink` 仅将取消信号传给 `hCtx`，未像 `Dispatch` 那样在 `hCtx.Done()` 时关闭 `pc`；
  - `router/udp.go:150-151` 的 watchdog 在 `<-st.sessCtx.Done()` 时直接 `return`，未调用 `st.closeAll()`。
- **后果**：`st.runUplink` 持续阻塞在 `pc.ReadPacket`（等待 `link.Reader.ReadMultiBuffer()`），若客户端静默不发包，`d.wg.Wait()` 永久卡死，阻塞配置热更新或优雅停机。
- **修法**：双端加固：(1) `router/udp.go:150` 在 `case <-st.sessCtx.Done():` 分支调用 `_ = st.closeAll()`；(2) `xray/dispatcher.go` 的 `DispatchLink` 与 `Dispatch` 对齐，在 `hCtx` 取消时关闭 `pc`/`conn`（或 `link`）。

### AGT-H07：SOCKS5 `handleUDPAssociate` 在 `ctx` 取消时未关闭 `pc`/`tcpConn`，导致 `socks5.Inbound.Close()` 永久阻塞
- **位置**：`internal/core/proto/socks5/socks5.go:400-429`
- **严重度**：高
- **触发条件**：客户端建立 SOCKS5 UDP Associate 会话并保持控制 TCP 连接不断开，此时触发入站删除、重载或 Agent 停机调用 `socks5.Inbound.Close()`（取消 `ctx` 并 `i.wg.Wait()`）。
- **后果**：`handleUDPAssociate` 仅在控制 `tcpConn.Read` 报错时关闭 `pc`，未监听 `ctx.Done()`；且 `router/udp.go:150` 也不关 `pc`。只要客户端不断开控制 TCP 连接，`HandlePacket` 与 `<-ctrlDone` 均永久阻塞，导致 `socks5.Inbound.Close()` 挂死。
- **修法**：在 `handleUDPAssociate` 中注册 `stop := context.AfterFunc(ctx, func() { _ = pc.Close(); _ = tcpConn.Close() })` 并 `defer stop()`。

### AGT-H08：SS2022（含 chacha20）在 ShadowTLS 模式下 `proxyproto` 清除读超时，导致握手无超时且永久卡死 `Close()`
- **位置**：`internal/core/proto/ss2022/ss2022.go:415-435`；`internal/core/proto/ss2022/chacha20.go:176-188`
- **严重度**：高
- **触发条件**：SS2022（多用户或 chacha20 每用户端口）开启 ShadowTLS，新连接进入 `handleTCPConn`：
  1. line 422 / 182 先调用 `conn.SetReadDeadline(time.Now().Add(handshakeTimeout))`；
  2. line 433 / 187 再调用 `conn.RemoteAddr()`，触发 `go-proxyproto` 读取 PROXY v2 头；
  3. `proxyproto.NewConn` 读完头后内部自动调用 `c.Conn.SetReadDeadline(time.Time{})` 将底层连接的读超时清零；
  4. 随后 `svc.NewConnection` 在**无任何读超时**的情况下等待客户端发送 SS2022 握手盐值/首包。
- **后果**：恶意客户端（或通过 ShadowTLS 转发的静默连接）只需建立连接不发 SS2022 首包即可无限占用 goroutine 与 FD，并在热更新/关闭时永久阻塞 `Inbound.Close()`（`wg.Wait()`）。
- **修法**：先触发 `remote := conn.RemoteAddr()` 完成 PROXY 头解析，**之后**再调用 `conn.SetReadDeadline(time.Now().Add(handshakeTimeout))`（且将 `ctx` 取消与连接关闭绑定，避免 `Close()` 等待握手超时）。

### AGT-H09：Snell + ShadowTLS 变更外部端口/监听/ShadowTLS 配置时未更新 `userProc.spec`，导致 PortGuard 漏放新端口
- **位置**：`internal/agent/snell/apply.go:241-269, 319-326`；`internal/agent/snell/manager.go:304-317`
- **严重度**：高
- **触发条件**：对运行中的 Snell + ShadowTLS 用户修改外部端口 `u.Port`（或 `spec.Listen` / `ss.ShadowTLS`）并下发配置。由于 `cfgText` 只写回环端口 `127.0.0.1:<internalPort>`，`want.hash` 不变；`diffProcsLocked` 走 `else` 分支只原地更新了 `rateUpBps`/`rateDownBps`/`maxConns`，未更新 `s.port` 与 `s.shadowTLS*` 字段；随后 `syncShadowTLSServers` 正确监听了新端口，但 `m.procs[key].spec.port` 仍为旧端口。
- **后果**：`Manager.ListeningPorts()` 持续返回已关闭的旧端口，导致开启 PortGuard 的节点**新端口流量被 nftables 全部丢弃**，`zproxy_ipblock` 保护错误端口，诊断信息显示旧端口，直到该子进程被强制重启。
- **修法**：在 `apply.go:321-325` 的 `cur.updateSpec` 闭包中同步更新 `s.port`、`s.shadowTLS`、`s.shadowTLSListen`、`s.shadowTLSUser`、`s.shadowTLSPass`。

### AGT-H10：Snell 审计降级为非审计模式后，后续每次 `Apply()` 都会在 `cleanupOrphanPIDsAll` 中误杀存活进程
- **位置**：`internal/agent/snell/apply.go:520-555`；`internal/agent/snell/supervise.go:97-116`
- **严重度**：高
- **触发条件**：开启 `AccessLog` 的 Snell 用户因权限或启动快退触发 `fallbackToNonAudit`，`up.spec.configPath` 切换为非审计路径 `<dataDir>/snell/<tag>/user-<id>.conf` 并写出对应 `.pid` 文件；此后任意无关配置变更触发 `Apply()`。`cleanupOrphanPIDsAll` 仅将 `desired[k].configPath`（仍为审计路径）加入 `desiredCfg` 白名单，未包含 `m.procs` 实际运行的 `configPath`。
- **后果**：每次 `Apply()` 都会把正在服务的降级 `snell-server` 当成孤儿进程 `stopPIDGracefully` 强杀断流，随后由 supervisor 退避重启，形成周期性断流。
- **修法**：`cleanupOrphanPIDsAll` 在构建 `desiredCfg` 时，加 `m.mu` 快照并将所有受管 `m.procs` 当前实际的 `filepath.Clean(p.getSpec().configPath)` 一并加入白名单。

---

## 二、中严重度缺陷（29 条）

### AGT-M01：系统墙钟回拨（NTP 跳变）导致 PortGuard / IPBlock / IPList 的 nftables 租约静默过期失效
- **位置**：`internal/agent/manager/portguard.go:653, 945-963`；`internal/agent/manager/ipblock.go:205, 271-279`；`internal/agent/manager/iplist.go:550, 624-641`
- **严重度**：中
- **触发条件**：三处均将上次续租时刻以墙钟 Unix 秒存入 `atomic.Int64`，判断续租周期用 `now.Sub(time.Unix(last, 0)) >= renewDur`（不含单调时钟）。若节点 NTP 同步导致系统墙钟向后回拨超过 10–15 分钟，内核 nftables `timeout 900s` 按单调 jiffies 计时，而 Agent 侧差值恒小于 5 分钟。
- **后果**：内核 `zproxy_portguard`、`zproxy_iplist` 的 lease 与 `zproxy_ipblock` 屏蔽元素在 15 分钟后静默过期失效（全部放行），但 Agent 状态仍报告 `active` / `ok` 且不触发重建，直到墙钟追上 `last + 5m`。
- **修法**：改用相对进程启动基准的单调时间（`int64(time.Since(monoEpoch))`）记录上次续租时刻，或在 `now.Unix() < last` 时立即触发续租。

### AGT-M02：`traffic.Reporter` 未在删除 pending 后持久化 `lastSeq`，墙钟回拨 + 重启后新批次被主控静默丢弃
- **位置**：`internal/agent/traffic/reporter.go:68-103, 263-272, 349-356`
- **严重度**：中
- **触发条件**：正常上报完成后 `Ack()` 删除了 `traffic-pending.json`，内存中 `r.lastSeq` 未单独持久化。随后系统墙钟回拨且 Agent 重启，新进程 `lastSeq` 从 0 开始，用 `uint64(now.UnixNano())` 生成的 `seq <= master.nodes.last_traffic_seq`。
- **后果**：主控按幂等去重逻辑将后续上报视为重复批次直接返回 Ack 并丢弃，墙钟追上之前的全部用户流量、连接事件与路由统计静默丢失。
- **修法**：单独持久化极小的 `last_seq` 状态（或保留含 `last_seq` 的空 `traffic-pending.json`），或在主控 `auth.ok` 下发当前 `last_traffic_seq` 供 Agent 初始化 `r.lastSeq` 下界。

### AGT-M03：在 5 分钟未确认升级窗口内重跑 `install-agent.sh` 会触发 systemd 立即回滚新装二进制
- **位置**：`internal/master/install/install-agent.sh.tmpl:285-292, 350`
- **严重度**：中
- **触发条件**：节点刚做完在线升级（`upgrade/state.json` 处于 `unconfirmed` 状态，5 分钟内尚未确认），运维或自动化脚本此时运行 `install-agent.sh` 覆盖安装了新版本并执行 `systemctl restart zproxy-agent`。
- **后果**：systemd 单元的 `ExecStartPre=/usr/local/bin/zproxy-agent -check-rollback` 读取到残留的 `unconfirmed` 状态，立即用 `.prev` 覆盖刚刚安装好的新二进制，导致重装静默回退到旧版。
- **修法**：`install-agent.sh.tmpl` 在替换二进制并重启服务前清理 `<data_dir>/upgrade/state.json`（及 `.prev` 残留）。

### AGT-M04：`client` 侧多处后台/请求 goroutine 缺少 `safego.Recover` 与 `wg` 追踪，且 `access_log.query` 无并发上限
- **位置**：`internal/agent/client/handlers.go:47, 110, 146, 304, 334, 376`；`internal/agent/client/session.go:561-573`
- **严重度**：中
- **触发条件**：(1) `startPolicyWorker`、`runUpgrade`、`handleAccessLogQuery` 等 6 处 goroutine 无 `safego.Recover`；(2) `handleAccessLogQuery` 等请求处理 goroutine 未纳入 `wg` 追踪，Agent 关闭时可能与 `mgr.Close()` / `al.Close()` 并发竞态；(3) 主控连续发来多个 `access_log.query` 时无并发限制。
- **后果**：任一请求处理 panic 直接崩溃整个 Agent 进程；并发多个 200 MB 扫描的访问日志查询可瞬间打爆低配节点内存（OOM）。
- **修法**：所有派生 goroutine 统一接入 `safego.Recover` 与 session `wg`；为 `access_log.query` 增加有界信号量（如最多 2 个并发查询，超限直接返回忙错误）。

### AGT-M05：上次失败升级遗留的 `switchWakeCh` 信号导致下次升级时旧进程在中途重连踢掉新进程 WS
- **位置**：`internal/agent/client/client.go:242-253`；`internal/agent/client/handlers.go:435-446`
- **严重度**：中
- **触发条件**：一次升级切换失败时 `runUpgrade` 向 `switchWakeCh` 塞入唤醒信号，若此时主循环恰好已不在 `select` 等待该通道（例如刚退出会话准备重连），该信号留在容量为 1 的 channel 中未被消费；下一次发起正常升级进入 `WaitSwitchover` 时，主循环立即读出陈旧信号并尝试重连主控。
- **后果**：旧进程在新进程正在交接 WS 会话期间提前重连主控，把新进程的 WS 踢下线，导致升级确认超时失败或假回滚。
- **修法**：在进入 `runUpgrade` 置 `switching = true` 时先非阻塞排空 `switchWakeCh`（`select { case <-c.switchWakeCh: default: }`）。

### AGT-M06：`Client` 优雅退出时 `flushPendingTraffic` 漏采 `CollectSnellTraffic`，丢失最后一周期 Snell 流量
- **位置**：`internal/agent/client/client.go:301-309`
- **严重度**：中
- **触发条件**：节点运行 Snell 入站，收到 `SIGTERM` 或执行 `systemctl restart zproxy-agent` 优雅停机。对比 `cmd/agent/main.go:306`（升级前有调用 `CollectSnellTraffic`），`client.go:301-309` 的停机 flush 未调用 `CollectSnellTraffic`。
- **后果**：停机前最后 0–30 秒内的 Snell 端口流量计数器增量在 `nft` 清理或进程退出时丢失。
- **修法**：在 `client.go:301` 的 `flushPendingTraffic`（或传入的 `FlushTraffic` 回调）中，在采集 `Stats().Snapshot()` 之前先以 2 秒超时调用 `mgr.CollectSnellTraffic(ctx)`。

### AGT-M07：`Manager.Apply()` 与 `Manager.Close()` 之间存在 `nftSyncWG` 的 `Add`/`Wait` 并发竞态
- **位置**：`internal/agent/manager/manager.go:420-431, 609-615`
- **严重度**：中
- **触发条件**：`Apply()`（持有 `m.mu`）在第 420 行检查 `!m.closed.Load()` 为真；此时 `Close()` 在第 610 行置 `m.closed.Store(true)` 并在未持 `m.mu` 时于第 614 行调用 `m.nftSyncWG.Wait()`（此时计数为 0）；随后 `Apply()` 在第 421 行并发调用 `m.nftSyncWG.Add(1)`。
- **后果**：违反 Go `sync.WaitGroup` 并发契约，触发 `-race` 报错或 `panic: sync: WaitGroup is reused before previous Wait has returned`。
- **修法**：新增轻量锁 `nftSyncMu` 保护 `closed` 检查与 `nftSyncWG.Add(1)`：`Apply` 在 `nftSyncMu` 下检查并 `Add(1)`，`Close` 在 `nftSyncMu` 下置 `closed = true` 后解锁再 `Wait()`。

### AGT-M08：`PrepareSwitchover()` 删除 `switchoverPreparer` 入站（ShadowTLS / Hysteria2）未留引用，升级失败回滚永久泄漏资源
- **位置**：`internal/agent/manager/switchover.go:46-54, 72-78, 129-145`；`internal/agent/manager/shadowtls_inbound.go:111-113, 321-323`
- **严重度**：中
- **触发条件**：节点启用 ShadowTLS 或 Hysteria2，零停机升级调用 `PrepareSwitchover()` 将其从 `m.inbounds` 删除（仅 `StopAccepting` 保留存量连接），随后新进程启动失败触发 `RecoverSwitchover()` 重建同名新入站。
- **后果**：旧入站实例脱离 `m.inbounds` 管理，其 `cancel` / `inner` 永远不会被 `Close()`，存量连接成为孤儿，后续 `KillByIP()` 和进程退出 `Manager.Close()` 均无法关闭它们。
- **修法**：在 `Manager` 中增加 `drainingInbounds []core.Inbound` 保存被 `PrepareSwitchover` 摘除的入站，在 `Close()` / `CloseAfterUpgrade()` / `KillByIP()` 中统一管理与回收。

### AGT-M09：`prepareDecoyInbounds()` 单个 Reality「偷自己」入站配置出错时连带摧毁所有健康的「偷自己」入站
- **位置**：`internal/agent/manager/decoy_helper.go:53-71`；`internal/agent/manager/manager.go:441-450`
- **严重度**：中
- **触发条件**：节点已有健康的 Reality「偷自己」入站 A，管理员新增或修改另一个「偷自己」入站 B 时填错证书 PEM、`static_dir` 或 `upstream`。`decoyMgr.Sync(sites)` 整体报错返回后，`prepareDecoyInbounds` 把 `entries` 中**全部**「偷自己」入站（含 A）加入 `failedIdx` 剔除，`reconcileInboundsLocked` 随即关闭入站 A 并踢断 A 全部在线用户。
- **后果**：单个新入站的表单/证书错误导致同一节点上所有已在线的 Reality「偷自己」入站中断服务。
- **修法**：在调用 `decoyMgr.Sync` 前逐站点预校验（或让 `decoyMgr.Sync` 返回逐站点错误、跳过非法站点继续同步合法站点），仅剔除出错入站。

### AGT-M10：Snell 在线 IP 限制对 ShadowTLS 用户完全绕过；崩溃重启后 `zproxy_ip_limit` 表残留无法清理
- **位置**：`internal/agent/snell/v9b_online_ip.go:13, 22-57`；`internal/agent/snell/apply.go:430`
- **严重度**：中
- **触发条件**：(1) `ApplyOnlineIPPolicy` 遍历 `m.portOwners`，而 `apply.go:430` 为避免重复计费排除了 `shadowTLS != nil` 用户，且 `shadowtls.go` 无在线 IP 限制；(2) 包级 `snellIPLimitNFTActive` 在 Agent 崩溃重启后重置为 `false`，重启后下发空策略或主控断连调 `ClearOnlineIPPolicy` 会直接跳过 `cleanupOnlineIPFilterNFT`。
- **后果**：Snell + ShadowTLS 用户在线 IP 限制与踢人完全失效；崩溃重启后内核残留 `table inet zproxy_ip_limit` 持续拦截对应端口新连接。
- **修法**：(1) 改为遍历 `m.procs`（取外部 `ps.port` 与 `userID`）并加每 Manager 锁串行；(2) `snellIPLimitNFTActive` 改为 Manager 字段，启动后首次空策略或 `ClearOnlineIPPolicy` 强制执行一次幂等删表。

### AGT-M11：`apply.go:70` 调用 `clearRuntimeWarn(ps.key, false)` 导致 Snell 审计降级告警永远无法清除
- **位置**：`internal/agent/snell/apply.go:70`；`internal/agent/snell/manager.go:121, 263-276`
- **严重度**：中
- **触发条件**：Snell 用户触发审计降级（`runtimeWarn.fallback == true`）后，管理员关闭 `AccessLog`、修复环境或直接删除该用户/入站。全仓无任何地方以 `includeFallback = true` 调用 `clearRuntimeWarn`。
- **后果**：已修复或已删除用户的降级告警永久残留在 `m.runtimeWarns` 中，每次心跳持续上报幽灵告警，直到重启 Agent。
- **修法**：将 `apply.go:70` 改为 `m.clearRuntimeWarn(ps.key, true)`。

### AGT-M12：`conntrackMonitor.Close()` 并发关闭原始 `m.fd` 存在 FD 复用竞态，且高负载下不检查 `ctx.Err()`
- **位置**：`internal/agent/snell/audit_conntrack_linux.go:125-148`
- **严重度**：中
- **触发条件**：`Close()` 在 `loop()` 运行期间直接调用 `syscall.Close(m.fd)`；若另一 goroutine 在 `Close` 与下一次 `Recvfrom(m.fd)` 之间复用了同一 FD 号，`Recvfrom` 将操作错误对象甚至永久阻塞。且 `loop()` 仅在 `err != nil` 时检查 `ctx.Err()`，事件持续不断时不会响应 `cancel()`。
- **后果**：关闭时可能误操作/卡死其他模块复用的 FD，或高负载下 `Close()` 延迟退出。
- **修法**：在 `loop()` 循环顶部检查 `ctx.Err() != nil`，将 `defer syscall.Close(m.fd)` 移至 `loop()` 退出时执行；`Close()` 仅 `m.cancel()` 并等 `<-m.done`（已有 500ms `SO_RCVTIMEO` 兜底唤醒）。

### AGT-M13：平滑升级时 Snell + ShadowTLS 重新随机分配 `internalPort`，导致存量连接瞬间中断
- **位置**：`internal/agent/snell/apply.go:48-54, 241-256, 376-399`
- **严重度**：中
- **触发条件**：Snell + ShadowTLS 有活跃连接时执行 Agent 零停机升级。新进程启动时 `m.procs` 为空，`buildUserDesiredProc` 调用 `AllocLoopbackPort()` 分配新随机端口，导致配置 hash 与磁盘旧 `.pid` 不一致，`startOrAdoptProcs` 直接 `stopPIDGracefully` 杀掉旧 `snell-server`。
- **后果**：旧 Agent 正在排空的 ShadowTLS 后端被立刻强杀，升级期间 Snell + ShadowTLS 存量连接全部断开。
- **修法**：`stlsCfg != nil && existingInternalPorts[key] == 0` 时，先检查磁盘已有 `.pid`/`.conf`（确认进程存活），解析并复用原 `listen = 127.0.0.1:<port>`，使 hash 匹配走认领路径。

### AGT-M14：`zproxy_audit` 使用匿名集合且未合并重叠 CIDR/端口区间，配置重叠规则导致整表同步失败
- **位置**：`internal/agent/snell/audit_nft_linux.go:51-70`；`internal/agent/snell/v9c_access_rules.go:188-210`
- **严重度**：中
- **触发条件**：同一 Snell 审计用户同时命中两条重叠阻断规则（如 `10.0.0.0/8` 与 `10.1.0.0/16`，或端口 `80` 与 `80-90`）。`dedupSortedStrings` 仅去重不合并区间，生成冲突的匿名集合。
- **后果**：`nft -f -` 报 `conflicting intervals specified` 并回滚整个事务，导致全部 Snell 审计用户的 `ct mark` 打标、DNS DNAT 与访问规则同步失败。
- **修法**：在 Go 侧先合并重叠 IP 前缀与端口区间（复用 `disjointPrefixes` 思路），或改用 `flags interval; auto-merge;` 具名集合。

### AGT-M15：`router.recordRuleHit` 与 `SnapshotRoutingStats` 并发竞态导致规则命中数静默丢失
- **位置**：`internal/core/router/router.go:407-416, 440-450`
- **严重度**：中
- **触发条件**：数据面在 `recordRuleHit` 读锁下取出 `*atomic.Uint64` 后解锁并执行 `c.Add(1)`；与此同时 30 秒上报协程在 `SnapshotRoutingStats` 写锁下读取 `c.Swap(0)` 并 `delete(r.ruleHits, rid)`。
- **后果**：落在这两步之间的 `c.Add(1)` 加在了已从 map 删除的孤立计数器上，命中数静默丢失。
- **修法**：保留 `r.ruleHits` 中的 key（仅 `Swap(0)` 清零，或仅在 `Reload` 切换规则集时清理不再存在的 `ruleID`），避免热路径删除仍被引用的计数器指针。

### AGT-M16：目标为字面 IP 且 `Sniffing.Override == false` 时，`matcher.go` 丢弃 `SniffedDomain` 导致域名路由失效
- **位置**：`internal/core/router/matcher.go:305-318`
- **严重度**：中
- **触发条件**：客户端直连 IP（`Destination.Host == ""`），入站开启嗅探但 `Override == false`（仅用于路由/日志，不改写连接目标）。代码先判断 `domain == "" && in.SniffedDomain != ""` 赋值 `domain`，紧接着又在 `if !in.SniffingOverride` 分支中清除了 `domain`（或按原 `Destination.Host` 覆盖）。
- **后果**：嗅探到的 TLS SNI / HTTP Host 被白白丢弃，基于域名/geosite 的路由规则对「仅嗅探不覆写」的流量全部失效。
- **修法**：`Override == false` 仅应控制不修改发往出站的 `dst.Host`，路由匹配应始终保留 `SniffedDomain` 参与域名规则匹配。

### AGT-M17：V9C 访问控制规则在两类路径上存在绕过 `[注：w14(C) 正在改缓冲]`
- **位置**：`internal/core/router/tcp.go:52, 183-207`；`internal/core/router/udp.go:313, 375-410`
- **严重度**：中
- **触发条件**：(1) 客户端以域名作为目标（如访问解析到被禁 IP 段 `10.0.0.0/8` 或指定公网 IP 的域名），访问规则仅在拨号前匹配，解析后的目标 IP 从未再过一次 `ip_cidr` 规则；(2) `Sniffing.Override == false` 且 `origIsIP == false` 时，域名访问规则忽略 `sniffedDomain`（客户端可在代理协议头伪造假域名而在 TLS SNI 中填真实域名）。
- **后果**：管理员配置的 `ip_cidr` 阻断规则可通过域名解析绕过；域名阻断规则在非覆写嗅探模式下可被假目标头绕过。
- **修法**：在 DNS 解析得到实际目标 IP 后追加一次 `ip_cidr` 规则校验；有 `sniffedDomain` 且与协议头域名不一致时，对两者均做访问规则检查。

### AGT-M18：非直连出站 UDP 域名解析 `resolveUDPDomain` 无单次超时且忽略自定义 DNS / `DisableIPv6` `[注：w14(C) 正在改缓冲]`
- **位置**：`internal/core/router/udp.go:438-455`
- **严重度**：中
- **触发条件**：UDP 流量路由到非直连出站（如 SOCKS5 / 链式出站）且目标为域名，`resolveUDPDomain` 使用 `st.sessCtx`（无独立短超时）直接调用默认 `net.DefaultResolver.LookupIPAddr`。
- **后果**：上游 DNS 丢包时单次查询可卡死整条 UDP 会话的上行循环达 60 秒；且无视节点配置的自定义 DNS 服务器和 `DisableIPv6` 选项（可能返回 IPv6 导致纯 v4 节点拨号失败）。
- **修法**：为 `resolveUDPDomain` 派生 5 秒子超时 ctx，复用路由器/出站配置的自定义 resolver，并按 `DisableIPv6` 过滤 AAAA 记录。

### AGT-M19：HTTP 代理与 SOCKS5 出站握手读写忽略 `ctx` 取消
- **位置**：`internal/core/outbound/httpproxy/httpproxy.go:80-129`；`internal/core/outbound/socks5/socks5.go:52-62, 192-233`
- **严重度**：中
- **触发条件**：上游代理服务器连接建立后响应缓慢，握手期间触发 `KillUser`、配置重载或 Agent 停机取消 `ctx`。代码仅设置了固定 10 秒 `SetDeadline`，未监听 `ctx.Done()` 关闭底层连接。
- **后果**：取消操作无法立即中断握手，拖慢踢人/停机最多 10 秒。
- **修法**：握手前注册 `stop := context.AfterFunc(ctx, func() { _ = conn.Close() })` 并在握手完成后 `defer stop()`。

### AGT-M20：SS2022（含 chacha20）在 ShadowTLS 模式下未对 PROXY protocol 解析出的真实客户端 IP 校验 `ipBlocker`
- **位置**：`internal/core/proto/ss2022/ss2022.go:371, 415-435`；`internal/core/proto/ss2022/chacha20.go:163, 176-188`
- **严重度**：中
- **触发条件**：SS2022 开启 ShadowTLS，`acceptLoop` 因 `isLoopbackRemote(conn.RemoteAddr()) == true` 跳过 `ipBlocker.CheckAddr`；进入 `handleTCPConn` 解析出 PROXY protocol 携带的真实客户端 IP 后未再调用 `ipBlocker.CheckAddr`。
- **后果**：若外层 ShadowTLS 的 `ipBlocker` 未命中或仅在应用层生效，被屏蔽 IP 经回环 PROXY 头进入 SS2022 时缺少内层二次拦截（尤其对每用户端口或未来复用回环入口）。
- **修法**：在 `handleTCPConn` 调用 `conn.RemoteAddr()` 获取真实 IP 后，立即检查 `b.CheckAddr(remote)`，命中则关闭连接返回。

### AGT-M21：SS2022 chacha20 `updateChacha20Users` 第二阶段重获锁未检查 `i.acceptStopped`
- **位置**：`internal/core/proto/ss2022/chacha20.go:286-315`
- **严重度**：中
- **触发条件**：零停机升级调用 `StopAccepting()` 置 `i.acceptStopped = true` 并关闭监听，与此同时并发的 `UpdateUsers` 刚完成第一阶段建监听器，在第二阶段重新获取 `i.mu` 时未复检 `i.acceptStopped`。
- **后果**：已停止接收的旧进程重新把新监听端口挂入 `userListeners` 并启动 accept 循环，可能抢占新进程端口或导致端口泄漏。
- **修法**：在第二阶段重获 `i.mu` 后检查 `if i.acceptStopped || i.closed`，为真则立即关闭刚创建的临时监听器并返回。

### AGT-M22：AnyTLS TLS 握手仅设 `SetReadDeadline` 无写超时，零窗口客户端可卡住握手与 `Close()`
- **位置**：`internal/core/proto/anytls/anytls.go:388, 414`
- **严重度**：中
- **触发条件**：恶意客户端在 AnyTLS TLS 握手阶段通告 TCP 零接收窗口（zero window），服务端发送 ServerHello + 证书链阻塞在写缓冲，而连接仅设置了 `SetReadDeadline` 未设置 `SetWriteDeadline`（或 `SetDeadline`）。
- **后果**：握手 goroutine 最长可阻塞至内核 TCP 重传超时（~15 分钟），并在入站重载/停机时阻塞 `Inbound.Close()`。
- **修法**：改用 `conn.SetDeadline(time.Now().Add(handshakeTimeout))` 或通过 `tlsConn.HandshakeContext(handshakeCtx)` 同时约束读写与 `ctx` 取消。

### AGT-M23：AnyTLS 缺少会话级接收缓冲上限，单 TCP 连接可占约 512 MiB 内存
- **位置**：`internal/core/proto/anytls/session.go:28-30, 525-560`
- **严重度**：中
- **触发条件**：认证用户（或被泄露凭证）在单条 AnyTLS TCP 连接上并发打开 1024 个流，每个流向远端慢目标发送数据并填满单流 512 KiB 接收缓冲。
- **后果**：单条连接内存可达 `1024 × 512 KiB = 512 MiB`，几条连接即可导致低配节点（512 MiB / 1 GiB RAM）OOM。
- **修法**：为 `Session` 增加总缓冲字节上限（例如 16–32 MiB）和背压/断流保护，或收紧默认单流缓冲与并发流数上限。

### AGT-M24：SS2022 `multi_service` 的 `udpSessions` 缓存无容量上限，随机 sessionID 洪泛可致 OOM
- **位置**：`internal/core/proto/ss2022/multi_service.go:106-109`
- **严重度**：中
- **触发条件**：持有有效 PSK 的异常/恶意客户端持续发送携带随机 8 字节 `sessionID` 的 SS2022 UDP 包。`udpSessions` 使用 `freelru` 仅设置了 60 秒 TTL，未配置 `WithCapacity` 上限。
- **后果**：60 秒内缓存条目无界增长，造成内存暴涨甚至 OOM。
- **修法**：为 `udpSessions` 增加显式容量上限（如 16384 或与全局 UDP 会话上限对齐），超限时按 LRU 淘汰并关闭最旧会话。

### AGT-M25：Xray REALITY 配置漏设 `MaxTimeDiff`，禁用了时间戳重放校验
- **位置**：`internal/core/xray/config.go:236-242`
- **严重度**：中
- **触发条件**：使用 Xray 引擎（VLESS / VMess + REALITY）时，生成给 Xray 的 REALITY 配置未设置 `MaxTimeDiff`（默认 0 表示关闭时间差校验，对比 `internal/core/realitysrv/realitysrv.go:63` 明确设置了 1 分钟）。
- **后果**：截获的历史 REALITY ClientHello 认证报文可被无限期重放探测。
- **修法**：在 `xray/config.go:236-242` 中将 `MaxTimeDiff` 设为 `60000`（60 秒，毫秒单位），与 `realitysrv` 保持一致。

### AGT-M26：`forward.DNSCache` 自定义多上游 DNS 在 UDP 超时/拒连时永不切换备用服务器
- **位置**：`internal/agent/forward/dns.go:244-271`
- **严重度**：中
- **触发条件**：端口转发 `OutboundSpec.DNS` 配置多个上游（如 `["1.1.1.1", "8.8.8.8"]`），第一个服务器宕机或丢包。`buildForwardResolver` 的 `Dial` 每次从 `addrs[0]` 遍历；对 UDP 而言 `connect(2)` 同步成功返回，读超时重试时又再次命中 `addrs[0]`。
- **后果**：备用 DNS 服务器在 UDP 模式下永不被尝试，转发域名解析持续失败。
- **修法**：用 `atomic.Uint64` 轮询下标，每次 `Dial` 按 `(idx + i) % len(addrs)` 旋转起始上游。

### AGT-M27：`forward.DNSCache.ResolveHost` 无并发合并且 stale 兜底不续期，DNS 故障时每连接阻塞 5 秒
- **位置**：`internal/agent/forward/dns.go:173-201`
- **严重度**：中
- **触发条件**：域名缓存 60s TTL 到期后上游 DNS 不可达或极慢，转发规则持续有新 TCP/UDP 连接。`ResolveHost` 同步 `LookupNetIP` 阻塞至 5 秒超时，失败返回旧缓存时未延长 `ent.expiresAt`，且并发请求无去重。
- **后果**：DNS 故障期间每条新连接均阻塞 5 秒并引发上游 DNS 查询风暴。
- **修法**：按 `dnsKey` 增加 singleflight 合并并发查询，并在触发 stale 兜底时将 `ent.expiresAt` 延长短暂退避窗口（如 10–15s）。

### AGT-M28：`logtail.readNewLines` 无界 `io.ReadAll` 与 `readLastLines` 64 KiB 截断 `[注：w9(E) 正在改日志上报]`
- **位置**：`internal/agent/logtail/logtail.go:290-294, 324-337`
- **严重度**：中
- **触发条件**：(1) 日志突发暴涨或轮转偏移错位时，`readNewLines` 直接对剩余文件执行无界 `io.ReadAll`；(2) 日志中出现单行超过 64 KiB 时，`readLastLines` 使用默认 `bufio.Scanner` 报 `ErrTooLong` 并中止扫描。
- **后果**：大日志突发时产生 3× 文件体积的堆分配（OOM 风险）；出现单条超长日志后其后的最新日志被静默丢弃。
- **修法**：`readNewLines` 用 `io.LimitReader` 限制单次最大读取量（如 1–2 MiB）；`readLastLines` 增大 scanner buffer 或改用 `bufio.Reader` 按行截断读取。

### AGT-M29：`accesslog.Query` `group_by=none` 游标分页未按 `cursorTs` 跳过当日已扫文件 `[注：w9(E) 正在改日志上报]`
- **位置**：`internal/agent/accesslog/query.go:96, 265-288`
- **严重度**：中
- **触发条件**：当日访问日志文件超过 200 MB（`MaxScanBytes`），用户翻页查看更早时间（`cursorTs` 已早于当日文件起始日期）的明细记录。代码仅按时间范围过滤文件列表，未按 `cursorTs` 裁剪更晚日期的文件。
- **后果**：每次翻页仍先从当日大文件开始扫描并迅速耗尽 200 MB 配额，导致更早日期的访问明细永远无法翻到。
- **修法**：当 `cursorTs > 0` 时，将文件筛选上界收紧至 `min(to, cursorTs)` 所在日期，跳过所有晚于 `cursorTs` 的整日文件。

---

## 三、低严重度缺陷（11 条）

### AGT-L01：磁盘满导致 `ApplyPortGuard` 进入 `pending` 落盘失败时未立即删除内核旧表
- **位置**：`internal/agent/manager/portguard.go:475-485`
- **严重度**：低
- **触发条件**：PortGuard 处于 `active` 状态时磁盘满（`ENOSPC`），主控下发需进入 `pending` 的配置；`savePortGuardLocked()` 失败后状态置为 `error` 并直接返回，未调用 `forceDeletePortGuardWithRetry()`。
- **后果**：虽日志宣称 fail-open，但旧 `inet zproxy_portguard` 表仍在内核中拦截最多 15 分钟（直至租约过期）。
- **修法**：在 line 482 `m.pgMu.Unlock()` 后补调用 `m.forceDeletePortGuardWithRetry()`。

### AGT-L02：`runUpgrade` 失败上报闭包捕获旧 `sessCtx`/`writeMsg`，WS 重连后无法回报失败
- **位置**：`internal/agent/client/handlers.go:409-418`
- **严重度**：低
- **触发条件**：下载升级包耗时较长期间 WS 发生一次断线重连，随后校验或切换失败，调用 `reportFail` 仍使用已失效的旧会话 `sessCtx` 与 `writeMsg`。
- **后果**：主控收不到 `upgrade.result` 失败原因，只能等待超时。
- **修法**：通过 `Client` 暴露的「当前活跃会话发送方法」上报结果，或重连成功后补报挂起的升级结果。

### AGT-L03：`httpClientWithPeerCapture` 克隆 `http.Transport` 未禁用 keep-alive 或关闭空闲连接
- **位置**：`internal/agent/client/session.go:322, 418-454`
- **严重度**：低
- **触发条件**：WS 重连循环多次调用 `httpClientWithPeerCapture` 创建临时 `http.Client`，每次克隆 `http.Transport` 后未设置 `DisableKeepAlives: true` 且未在握手结束后调用 `CloseIdleConnections()`。
- **后果**：频繁重连时短时间残留多个空闲连接池与后台读协程。
- **修法**：在克隆的 `Transport` 上设置 `DisableKeepAlives: true` 并在拨号结束后调用 `CloseIdleConnections()`。

### AGT-L04：`install-agent.sh uninstall` 漏删 `inet zproxy` 与 `inet zproxy_audit` 两张 nftables 表
- **位置**：`internal/master/install/install-agent.sh.tmpl:198-202`
- **严重度**：低
- **触发条件**：卸载节点 Agent 时，仅清理了 `zproxy_portguard` / `zproxy_ipblock` / `zproxy_iplist`（及 `zproxy_ip_limit`），未清理 `inet zproxy`（Hysteria2 端口跳跃 / Snell 计数）与 `inet zproxy_audit`。
- **后果**：异常停机后卸载 Agent 会在宿主机残留端口跳跃重定向与审计打标规则。
- **修法**：在卸载清理列表中补上 `zproxy` 与 `zproxy_audit`。

### AGT-L05：`direct.IsPrivateIP` 漏拦 NAT64 前缀 `64:ff9b::/96` 与 `64:ff9b:1::/48`
- **位置**：`internal/core/outbound/direct/direct.go:30-59`
- **严重度**：低
- **触发条件**：开启防内网探测/私网拦截时，客户端请求发往 `64:ff9b::127.0.0.1` 或 `64:ff9b::10.0.0.1` 等 NAT64 映射地址。
- **后果**：在启用 NAT64 网关的 IPv6 宿主机上可能绕过私网拦截访问内网 IPv4。
- **修法**：在 `IsPrivateIP` 中补充检查 RFC 6052 `64:ff9b::/96` 与 RFC 8215 `64:ff9b:1::/48`。

### AGT-L06：`outbound/manager` `probeHealthBatch` 的 defer 可能误删下一批次新设置的 `probing` 标志
- **位置**：`internal/core/outbound/manager/manager.go:371-394`
- **严重度**：低
- **触发条件**：`Reload` 替换出站集合的同时旧批次 `probeHealthBatch` 退出，defer 直接 `delete(m.probing, tag)` 未比对批次号/实例指针。
- **后果**：新批次的防重入标志被旧批次清除，短时间可能触发重复健康探测。
- **修法**：`m.probing` 存储递增批次 ID（`uint64`），defer 仅当 `m.probing[tag] == batchID` 时删除。

### AGT-L07：`router/limiter.go` `SetRate` 降速时也无条件唤醒等待者
- **位置**：`internal/core/router/limiter.go:53-64`
- **严重度**：低
- **触发条件**：动态调低用户限速（`newRate < oldRate`）时，`SetRate` 仍 `close(b.notify)` 唤醒所有休眠等待令牌的 goroutine。
- **后果**：降速时产生无意义的惊群唤醒与重算睡眠时间。
- **修法**：仅在提速或取消限速（`newRate == 0 || newRate > oldRate`）时触发唤醒。

### AGT-L08：`xout/conn.go` `SetReadDeadline` 无法唤醒阻塞读且 `SetWriteDeadline` 为空实现
- **位置**：`internal/core/outbound/xout/conn.go:1-120`
- **严重度**：低
- **触发条件**：链式出站上的 HTTP/SOCKS5 代理或上层协议调用 `SetReadDeadline` 试图打断正在阻塞的 `Read`，或依赖 `SetWriteDeadline` 避免写阻塞。
- **后果**：已进入阻塞的 `Read` 不会因后续 `SetReadDeadline(past)` 立即返回；慢写场景缺少写超时保护。
- **修法**：使用可取消的 timer/channel 包装读等待以响应 deadline 变更，并在写侧接入 deadline 校验。

### AGT-L09：`ss2022.go` `packetHeadroom`（1024）小于 `FrontHeadroom()`（1194）存在潜在越界风险
- **位置**：`internal/core/proto/ss2022/ss2022.go:35, 618`
- **严重度**：低
- **触发条件**：若后续调整缓冲区构造方式使 sing-shadowsocks 实际使用完整 `FrontHeadroom()`（含最大 padding），当前 1024 字节预留不足。
- **后果**：可能触发 `buf.Buffer` 头部越界 panic。
- **修法**：将 `packetHeadroom` 提升至 `>= 1280`（或动态取自 `svc.FrontHeadroom()`）。

### AGT-L10：SOCKS5 未拦截 `dlen == 0` 空域名且认证成功未调用 `RecordAuthOK`
- **位置**：`internal/core/proto/socks5/socks5.go:180-240, 480-520`
- **严重度**：低
- **触发条件**：(1) 客户端发送 ATYP=Domain 且 `dlen == 0` 的请求；(2) 合法用户通过 SOCKS5 认证成功，但未调用 `ipBlocker.RecordAuthOK`，若同 IP 偶发客户端配置错误触发几次认证失败，无法享受主控对已认证 IP 的误封保护。
- **后果**：无效空域名进入路由层产生无意义解析；合法 SOCKS5 用户缺少 `lastOK` 误封保护。
- **修法**：校验 `dlen == 0` 直接返回 `repAddrNotSupported`；认证通过后调用 `b.RecordAuthOKAddr(conn.RemoteAddr())`。

### AGT-L11：`forward` UDP 满表洪泛或首包突发时持续派生无谓 goroutine / 堆分配与重复 `DialUDP`
- **位置**：`internal/agent/forward/udp.go:102-122, 144-160, 188-197`
- **严重度**：低
- **触发条件**：UDP 会话表达上限（4096）遭遇随机源端口洪泛，或 QUIC/WireGuard 新客户端首包未完成拨号前连发多包突发。`lookupUDPSession` 未返回满表标志，导致仍分配缓冲并派生最多 64 个 goroutine 抢锁丢弃；同一客户端突发包重复触发 DNS 解析与 `DialUDP`。
- **后果**：洪泛或突发场景下 CPU、堆分配和 UDP socket 抖动增加，并占满 `dialSem(64)` 影响正常新会话。
- **修法**：`lookupUDPSession` 在同一把 `r.udpMu` 下返回 `full bool`，满表直接计数丢弃；对正在拨号的 `clientAddr` 做简单 in-flight 去重。

---

## 四、空闲 CPU / 内存与每连接开销优化点（共 20 项）

### A. 空闲 CPU 与后台唤醒（无流量/无变更时应趋近 0 唤醒）

1. **`internal/agent/manager/portguard.go:857, 881-964`**（收益高）：即使 PortGuard 关闭（`off`），`startPortGuardLoop` 仍每 **1 秒** 唤醒加锁并 `os.ReadFile(".../portguard.off")`。改为关闭态阻塞等待事件通道；仅 `pending` 或 `pgNeedDeleteRetry` 时用 1s ticker，`active` 态预拼路径并拉长间隔。
2. **`internal/agent/portguard/scan.go:192-240, 307-369, 407-461`**（收益高）：每 60 秒 `DetectSSHPorts()` 读取全部 `/proc/net/udp{,6}`（随后丢弃）并对所有 `TCP_ESTABLISHED`（含数千条代理连接）执行 `Readlink`。改为仅读 `tcp`/`tcp6`，只收 `0A` 与命中监听端口的 `01`，并跳过 `SelfPID`，可降 >95% `/proc` syscall。
3. **`internal/agent/snell/supervise.go:35, 49-50` + `adopt_linux.go:17-82`**（收益高）：每个认领的 Snell 子进程每 **500ms** 扫描一次 `/proc/<pid>/cmdline` + `EvalSymlinks` + `Readlink`（50 用户空闲即 100 次/秒）。改为缓存 `resolvedBin` 并将周期放宽至 3–5s（或 Linux 用 `pidfd_open`）。
4. **`internal/agent/client/session.go`**（收益中）：单会话常驻 7 个独立 ticker goroutine（心跳/流量/系统信息/在线 IP/IPBlock/IPList/PortGuard），且无在线用户时每 30 秒仍发送空 `online_ip.report`。可合并为统一调度或空数据时跳过上报。
5. **`internal/agent/manager/ipblock.go:228-241`**（收益中）：无屏蔽条目/名单/重试时仍每 10 秒唤醒加锁。改为 wake channel + 动态 `time.Timer`（指向最近 `nextExpiry`/`nextRenew`/`nextRetry`），空闲 0 唤醒。
6. **`internal/core/stats/stats.go:111-124`**（收益中）：无流量时仍 1 Hz 定时采样速率。改为有字节写入时按需激活或拉长空闲周期。
7. **`internal/agent/forward/udp.go:268-284`**（收益中）：每条 UDP/TCP+UDP 转发规则空闲时各常驻一个 5s reaper goroutine。改为 `forward.Manager` 共享单个 reaper 或仅在 `len(udpSessions) > 0` 时启动。
8. **`internal/agent/logtail/logtail.go`** `[注：w9(E) 正在改日志上报]`（收益中）：100ms 轮询打开/关闭日志文件检查新增内容。可拉长空闲轮询间隔或在 Linux 接入 `inotify` / 保持只读 FD 检查 `stat`。
9. **`internal/agent/sysinfo/sysinfo_linux.go` + `parse.go`**（收益低-中）：每 15 秒心跳采样 `/proc/stat`、`/proc/meminfo`、`/proc/net/dev` 产生多次 `strings.Fields` 临时切片分配，可复用读缓冲与手工扫描。
10. **`internal/agent/geodata/cache.go:69`**（收益低-中）：每次 `config.apply` 都对完整 GeoIP/GeoSite 大文件（数十 MB）重算全量 SHA-256。可先比对文件 `size + mtime` 缓存摘要，未变则跳过重算。

### B. 每连接内存与热路径分配

11. **`internal/core/router/tcp.go:296-346`** `[注：w14(C) 正在改缓冲]`（收益高）：每条空闲 TCP 连接持 2×32 KiB = 64 KiB 缓冲 + 3 个 goroutine（双向 copy + 控制）。通过 `sync.Pool` 按读就绪借用缓冲或缩小空闲缓冲可显著降低千连接内存。
12. **`internal/core/router/udp.go:145-167, 248, 289`** `[注：w14(C) 正在改缓冲]`（收益高）：每条空闲 UDP 会话固定持有 2×64 KiB = 128 KiB 缓冲 + 独立 idle watchdog goroutine。改为共享时间轮/单 reaper 清理空闲会话并池化/按需分配缓冲。
13. **`internal/agent/forward/udp.go:23, 248`**（收益高）：每条活跃 UDP 转发会话独占 16 KiB 堆缓冲，满表 4096 会话单规则即占 64 MiB。改为 `sync.Pool` 复用或按常规 MTU 缩减。
14. **`internal/core/proto/anytls/session.go:503, 589-591` + `frame.go:68` + `uot.go:181, 188`**（收益高）：`bytes.Buffer.Reset()` 保留 512 KiB 峰值容量不收缩；每帧/每 UoT UDP 包各做 1–2 次 `make([]byte)`。大 buffer 读空后释放回池，帧/UoT 缓冲改用 `sync.Pool`。
15. **`internal/core/proto/socks5/socks5.go:441-445, 596-611` & `outbound/socks5/socks5.go:272-279`**（收益中）：每条空闲 SOCKS5 UDP 会话长期持有 64–65.8 KiB `readBuf` 且写路径每包分配。改用池化缓冲。
16. **`internal/core/hysteria2/bridge.go:134, 173`**（收益中）：每个 UDP 包分配 `make([]byte)`，改用 `sync.Pool`。
17. **`internal/agent/snell/audit_conntrack_linux.go:92-94` + `audit_conntrack_parse.go:94-187`**（收益高，开启 Snell 审计时）：订阅全机 `NEW|UPDATE|DESTROY` 且完整解析所有非审计连接后才按 `ct mark` 丢弃。先单层扫描 `ctaMark` 或挂载 cBPF `SO_ATTACH_FILTER` 直接过滤非审计流。
18. **`internal/agent/manager/ipblock.go:317-320` + `portguard.go:789-793` + `nft/iplist.go:311, 562`**（收益中）：Hysteria2 端口跳跃（最多 10000 端口）先展开为 10001 个 `int` 再 `map` 去重排序最后折叠回区间，改为直接按区间 `[][2]int` 合并；`nft/iplist.go` 十万 CIDR 脚本生成预先 `b.Grow(...)` 避免多次倍增拷贝。
19. **`internal/core/ipblock/ipblock.go:548-584` & `core/router/sniffer.go:76` & `agent/forward/balance.go:154-183`**（收益中）：无屏蔽名单时 `CheckAndHit` 仍执行 `ExtractAddr`/`time.Now()`，入口直接快退；`sniffer` 每 TCP 连接分配 2 KiB 改 `sync.Pool`；`iphash` 锁内 `sha256.New()` 改栈缓冲 `sha256.Sum256`。
20. **`internal/core/tracker/tracker.go:98-121`** `[注：w14(C) 正在改缓冲]` & **`internal/agent/accesslog/accesslog.go`** `[注：w9(E) 正在改日志上报]` & **`internal/agent/snell/audit_dns.go:359-362`**（收益中）：`tracker` 批量踢人无界派生 goroutine 且断网期间 `recentIPs` 持续增长（加定期清理与限并发）；`accesslog` 持锁同步 `json.Marshal` + 无缓冲 `write(2)` 改缓冲批量刷盘；`UserDNSProxy` 复用 `dns.Client` 而非每查询新建 2 个。

---

## 五、完整已审文件清单（共 138 个非测试文件）

### `cmd/agent/`（1）与 `deploy/agent/`（2）与 `internal/master/install/`（2）与 `internal/wire/`（1）
1. `cmd/agent/main.go`
2. `deploy/agent/zproxy-agent.openrc`
3. `deploy/agent/zproxy-agent.service`
4. `internal/master/install/install-agent.sh.tmpl`
5. `internal/master/install/install.go`
6. `internal/wire/wire.go`

### `internal/agent/accesslog/`（2）、`client/`（4）、`config/`（1）、`decoy/`（1）、`diag/`（5）、`geodata/`（1）、`logtail/`（1）、`portguard/`（1）、`probe/`（3）、`shadowtls/`（1）、`sysinfo/`（4）、`traffic/`（1）、`upgrade/`（4）
7. `internal/agent/accesslog/accesslog.go`
8. `internal/agent/accesslog/query.go`
9. `internal/agent/client/client.go`
10. `internal/agent/client/handlers.go`
11. `internal/agent/client/publicip.go`
12. `internal/agent/client/session.go`
13. `internal/agent/config/config.go`
14. `internal/agent/decoy/decoy.go`
15. `internal/agent/diag/checks.go`
16. `internal/agent/diag/checks_audit_cert.go`
17. `internal/agent/diag/diag.go`
18. `internal/agent/diag/sys_linux.go`
19. `internal/agent/diag/sys_other.go`
20. `internal/agent/geodata/cache.go`
21. `internal/agent/logtail/logtail.go`
22. `internal/agent/portguard/scan.go`
23. `internal/agent/probe/errors.go`
24. `internal/agent/probe/reality.go`
25. `internal/agent/probe/scheduler.go`
26. `internal/agent/shadowtls/server.go`
27. `internal/agent/sysinfo/parse.go`
28. `internal/agent/sysinfo/sampler.go`
29. `internal/agent/sysinfo/sysinfo_linux.go`
30. `internal/agent/sysinfo/sysinfo_other.go`
31. `internal/agent/traffic/reporter.go`
32. `internal/agent/upgrade/fdpass.go`
33. `internal/agent/upgrade/sdnotify.go`
34. `internal/agent/upgrade/transaction.go`
35. `internal/agent/upgrade/upgrader.go`

### `internal/agent/forward/`（6）、`manager/`（13）、`nft/`（4）
36. `internal/agent/forward/balance.go`
37. `internal/agent/forward/dns.go`
38. `internal/agent/forward/health.go`
39. `internal/agent/forward/manager.go`
40. `internal/agent/forward/tcp.go`
41. `internal/agent/forward/udp.go`
42. `internal/agent/manager/decoy_helper.go`
43. `internal/agent/manager/diag.go`
44. `internal/agent/manager/ipblock.go`
45. `internal/agent/manager/iplist.go`
46. `internal/agent/manager/manager.go`
47. `internal/agent/manager/portguard.go`
48. `internal/agent/manager/routing.go`
49. `internal/agent/manager/shadowtls_inbound.go`
50. `internal/agent/manager/snell_ops.go`
51. `internal/agent/manager/spec_helpers.go`
52. `internal/agent/manager/switchover.go`
53. `internal/agent/manager/v9b_online_ip.go`
54. `internal/agent/manager/v9c_access_rules.go`
55. `internal/agent/nft/ipblock.go`
56. `internal/agent/nft/iplist.go`
57. `internal/agent/nft/nft.go`
58. `internal/agent/nft/portguard.go`

### `internal/agent/snell/**`（33）
59. `internal/agent/snell/adopt.go`
60. `internal/agent/snell/adopt_linux.go`
61. `internal/agent/snell/adopt_other.go`
62. `internal/agent/snell/apply.go`
63. `internal/agent/snell/audit_binary.go`
64. `internal/agent/snell/audit_conntrack_linux.go`
65. `internal/agent/snell/audit_conntrack_other.go`
66. `internal/agent/snell/audit_conntrack_parse.go`
67. `internal/agent/snell/audit_controller.go`
68. `internal/agent/snell/audit_dns.go`
69. `internal/agent/snell/audit_nft_linux.go`
70. `internal/agent/snell/audit_nft_other.go`
71. `internal/agent/snell/audit_proc_linux.go`
72. `internal/agent/snell/audit_proc_other.go`
73. `internal/agent/snell/audit_uid.go`
74. `internal/agent/snell/bundled/bundled.go`
75. `internal/agent/snell/bundled/embed_linux_amd64.go`
76. `internal/agent/snell/bundled/embed_linux_arm64.go`
77. `internal/agent/snell/bundled/embed_none.go`
78. `internal/agent/snell/config.go`
79. `internal/agent/snell/conns.go`
80. `internal/agent/snell/diag.go`
81. `internal/agent/snell/manager.go`
82. `internal/agent/snell/proc_unix.go`
83. `internal/agent/snell/procnet.go`
84. `internal/agent/snell/shadowtls.go`
85. `internal/agent/snell/sockdiag_linux.go`
86. `internal/agent/snell/sockdiag_other.go`
87. `internal/agent/snell/supervise.go`
88. `internal/agent/snell/v9b_ip_filter_linux.go`
89. `internal/agent/snell/v9b_ip_filter_other.go`
90. `internal/agent/snell/v9b_online_ip.go`
91. `internal/agent/snell/v9c_access_rules.go`

### `internal/core/**`（47）
92. `internal/core/acceptbackoff/backoff.go`
93. `internal/core/core.go`
94. `internal/core/fdpass/fdpass.go`
95. `internal/core/hysteria2/bridge.go`
96. `internal/core/hysteria2/hysteria2.go`
97. `internal/core/ipblock/auth_tracker.go`
98. `internal/core/ipblock/ipblock.go`
99. `internal/core/ipblock/iplist.go`
100. `internal/core/outbound/direct/direct.go`
101. `internal/core/outbound/httpproxy/httpproxy.go`
102. `internal/core/outbound/manager/manager.go`
103. `internal/core/outbound/socks5/socks5.go`
104. `internal/core/outbound/xout/builder.go`
105. `internal/core/outbound/xout/conn.go`
106. `internal/core/outbound/xout/xout.go`
107. `internal/core/proto/all/all.go`
108. `internal/core/proto/anytls/anytls.go`
109. `internal/core/proto/anytls/frame.go`
110. `internal/core/proto/anytls/padding.go`
111. `internal/core/proto/anytls/session.go`
112. `internal/core/proto/anytls/uot.go`
113. `internal/core/proto/socks5/socks5.go`
114. `internal/core/proto/ss2022/chacha20.go`
115. `internal/core/proto/ss2022/multi_service.go`
116. `internal/core/proto/ss2022/ss2022.go`
117. `internal/core/realitysrv/realitysrv.go`
118. `internal/core/registry.go`
119. `internal/core/router/access_rules.go`
120. `internal/core/router/geodata.go`
121. `internal/core/router/limiter.go`
122. `internal/core/router/matcher.go`
123. `internal/core/router/matcher_primitives.go`
124. `internal/core/router/router.go`
125. `internal/core/router/sniffer.go`
126. `internal/core/router/tcp.go`
127. `internal/core/router/udp.go`
128. `internal/core/stats/stats.go`
129. `internal/core/tracker/ip_policy.go`
130. `internal/core/tracker/tracker.go`
131. `internal/core/xray/config.go`
132. `internal/core/xray/conn.go`
133. `internal/core/xray/dispatcher.go`
134. `internal/core/xray/inbound.go`
135. `internal/core/xray/log.go`
136. `internal/core/xray/proxyproto.go`
137. `internal/core/xray/reuseport_linux.go`
138. `internal/core/xray/xhttp_enc.go`
