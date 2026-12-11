# PERF1 性能基线、优化与对比报告

> 分支：`perf1`（`.wt/w10`）
> 测试环境：测试服务器 Docker 容器网络（`zproxy-perf1-net*`），pprof 仅通过 `-tags pprof` 且显式 `ZPROXY_PPROF_ADDR=127.0.0.1:<port>` 开启，正式构建默认完全不包含 pprof。
> 采集脚本：`scripts/dev/bench-perf1.sh` + `scripts/dev/perf1-bench.py` + `scripts/dev/perf1-loadgen/main.go`（每组跑 3 次取中位数，断连回落观察 300s）。

---

## 1. 改前基线 Top-10 热点（CPU 与内存）

### 1.1 主控（20 节点 + 500 用户持续上报）

**CPU Top-10（总采样 1520ms / 10s = 15.20%）：**
1. `modernc.org/sqlite/lib._sqlite3Parser` — **49.34% cum**（30ms flat）：`IngestTrafficReport` / `IngestTrafficPeaks` / `UpsertUserIPDaily` 循环内逐条 `tx.ExecContext`，反复解析编译 SQL。
2. `modernc.org/sqlite/lib._sqlite3VdbeExec` — **13.16% cum**（50ms flat）：SQLite 字节码执行。
3. `modernc.org/sqlite/lib._sqlite3DbMallocRawNN` — **3.95% cum**（30ms flat）：SQL 解析与执行期内存分配。
4. `runtime.memmove` — 3.29% flat。
5. `runtime.usleep` — 2.63% flat。
6. `internal/runtime/syscall/linux.Syscall6` — 1.97% flat。
7. `modernc.org/sqlite/lib._keywordCode` — 1.97% flat（SQL 词法分析）。
8. `runtime.deferprocStack` — 1.97% flat。
9. `modernc.org/libc.(*TLS).Alloc` — 1.32% flat。
10. `modernc.org/sqlite/lib._findElementWithHash` — 1.97% cum。

**内存分配 Top-10（`alloc_space`，总计 96.64 MB）：**
1. `modernc.org/sqlite.interruptOnDone` — **13.00 MB (13.45%)**（高频单条 SQL 执行）。
2. `zproxy/internal/master/store.(*Store).ListEnabledUsers` — **8.49 MB flat / 20.49 MB cum (21.21%)**。
3. `modernc.org/sqlite.newRows` — **6.50 MB flat / 9.00 MB cum (9.31%)**。
4. `database/sql.driverArgsConnLocked` — **6.00 MB (6.21%)**。
5. `zproxy/internal/master/store.scanUser` — **6.00 MB flat / 6.50 MB cum (6.73%)**。
6. `database/sql.(*DB).queryDC` — **6.00 MB flat / 28.50 MB cum (29.49%)**。
7. `crypto/rand.Int` — 5.00 MB (5.17%)。
8. `modernc.org/sqlite.(*conn).columnText` — 3.50 MB (3.62%)。
9. `zproxy/internal/master/configbuild.selectInboundUsers` — 3.09 MB (3.20%)。
10. `modernc.org/libc.GoString` — 2.50 MB (2.59%)。

### 1.2 Agent（1000 静默 TCP / 200 UDP 会话 / 32 流满速）

**1000 静默 TCP 堆内存 Top-10（`inuse_space` 采样 28.40 MB，实际 HeapInuse 79.23 MB，Goroutines 4035）：**
1. `zproxy/internal/core/router.init.func1` — **85.56%**（`router/tcp.go` 每条 TCP 连接 2×32KB 持久缓冲，属 AUDIT2 冲突区，见 §4 延后方案）。
2. `runtime.mallocgc` — 3.61%。
3. `golang.org/x/net/trace.init` — 1.82%。
4. `zproxy/internal/core/tracker.(*Tracker).Register` — 1.80%（属 AUDIT2 冲突区）。
5. `google.golang.org/protobuf/internal/filedesc.(*Enum).unmarshalFull` — 1.80%。
6. `time.Sleep` — 1.80%。
7. `crypto/internal/fips140/nistec.NewP384Point` — 1.80%。
8. `net.sockaddrToTCP` — 1.80%。

**200 UDP 会话内存分配 Top-10（`alloc_space` 274.97 MB，`inuse_space` 43.87 MB）：**
1. `zproxy/internal/core/proto/socks5.(*socks5PacketConn).ReadPacket` — **144.18 MB alloc (52.44%) / 14.27 MB inuse (32.53%)**（每包 `make([]byte, len(b)+300)`）。
2. `zproxy/internal/core/router.init.func1` — **74.27 MB alloc (27.01%)**。
3. `zproxy/internal/core/router.(*udpRelayState).runUplink` — **12.77 MB flat / 156.94 MB cum alloc，13.07 MB flat inuse**（属 AUDIT2 冲突区）。
4. `zproxy/internal/core/router.(*udpRelayState).runDownlink` — **10.64 MB alloc，10.89 MB inuse**（属 AUDIT2 冲突区）。
5. `strings.(*Builder).Write` — 4.50 MB (1.64%)。
6. `runtime.mallocgc` — 2.00 MB。
7. `syscall.anyToSockaddr` — 2.00 MB。

**32 流满速 CPU Top-10（socks5，8.17s 采样 7.02s）：**
1. `internal/runtime/syscall/linux.Syscall6` — **88.46%**（内核读写系统调用，热路径本身高效）。
2. `internal/poll.runtime_pollSetDeadline` — 1.00%。
3. `zproxy/internal/core/router.(*Router).copyDirection` — 0.85% flat / 98.29% cum。
4. `zproxy/internal/core/router.writeFull` — 0.71% flat / 49.57% cum。

---

## 2. 本次已落地的非冲突优化清单

1. **Go 运行时内存控制（`internal/runtimeutil/memlimit.go`）**：
   - 自动检测 Linux cgroup v2 (`memory.max`) / cgroup v1 / `/proc/meminfo`，未显式设置 `GOMEMLIMIT` 时按容器/机器内存设软上限（≤512MB 取 75%、下限 128MB，>512MB 取 80%、上限 2GB），兼顾 256MB/512MB 小内存 VPS 稳定运行与吞吐。
   - 在大操作（`backup.CreateManual`/`RunAutoBackup`、`geodata.Update`、`iplist.FileStore.Write`、`upgrade.downloadAndHashFile`）完成后调用 `runtimeutil.ReleaseMemory()`（`debug.FreeOSMemory()`，内置 ≥1 分钟最小间隔节流避免频繁 STW）主动还内存给 OS；同时给 `iplist.FileStore.cache` 增加 64 条上限防止无界增长。
2. **SQLite 连接池、页缓存、窄复合索引与维护（`internal/master/store/` + `migrations/sqlite/00045_perf_indexes.sql`）**：
   - 连接池保留 `MaxOpenConns=4`（防止并发持有 rows/tx 时连接池自锁）和 `busy_timeout(5000)`，将 `MaxIdleConns` 降为 `2`、`ConnMaxIdleTime` 降为 `2m`、页缓存从 16MB 降为 **4MB（`cache_size(-4000)`）**，通过 `TestSQLiteConcurrentWritesAndNoBusy`（4 并发写 + 4 并发读 `-race` 0 busy 错误）验证。
   - 新增迁移 `00045_perf_indexes.sql`，为 `traffic_daily`、`traffic_hourly`、`traffic_peak_hourly`、`forward_traffic_hourly` 建立不含 `up`/`down` 列的窄复合索引（避免每次流量 upsert 重写索引），并在同一迁移中移除被其前缀覆盖的 4 个旧单列索引，通过 `TestExplainQueryPlanPerfIndexes` 验证索引命中。
   - 新增 `Store.ShrinkMemory(ctx)`（`PRAGMA optimize` + `PRAGMA wal_checkpoint(PASSIVE)` + `PRAGMA shrink_memory`），在每日清理后执行。
   - `Store.LoadTimezone` 增加内存缓存（修改 `timezone` 或恢复备份时失效），消除高频心跳/上报反复查库。
3. **主控上报批量预编译与查询瘦身（`store/traffic.go`、`store/traffic_dimensions.go`、`store/users.go`、`store/nodes.go`、`hub/`、`alerts/`、`server/`、`ipgeo/`）**：
   - `IngestTrafficReport` 内改为 `tx.PrepareContext` 预编译语句（`traffic_hourly`、`traffic_daily`、`traffic_peak_hourly`、`forward_traffic_hourly`、`forward_conn_logs`），并将 `traffic_peak_hourly` 合并进同一事务（消除每份上报的第二次事务与重复查入站表）。
   - `UpsertUserIPDaily` 改为预编译语句。
   - `Hub.filterUsersForLastActiveTouch` 对 `TouchUsersLastActive` 增加 60s 写节流（带 20000 条上限淘汰，备份恢复时通过 `ResetLastActiveTouch` 清空），在线状态仍由 `Hub.onlineUsers` 实时维护、界面语义不变。
   - `handleStatsOverview` 改用轻量 `ListUserIDNames`（仅查 `id, name`，不扫描 16 个凭据大字段）。
   - `alerts.CheckNodesOffline` 改用轻量 `ListNodeOfflineCheckInfo`（不反序列化 `sysinfo_json`），无节点直接返回。
   - `LogBroker.Publish` 在有订阅者时仅编码一次 JSON（`LogEvent`），无订阅者直接返回，SSE 多观看者零重复 `json.Marshal`。
   - `ipgeo.Service` 改为按需懒加载（共用 `updateMu` 与 `Update`/`Rollback` 互斥；失败不锁定允许后续重试；`Available()`/`Info()` 正常触发懒加载保持设置页状态准确）。
4. **Agent 空载唤醒、UDP 分配、限速与 `/proc` 扫描优化**：
   - `internal/core/stats/stats.go`：`StartPeakSampler` 改为事件驱动（空载时阻塞等待 `wakeCh`，零 1s 唤醒；连续 2 秒无流量自动停 ticker 回休眠）；并新增 `GetCounter` 预解析句柄 API（待 AUDIT2 合并后接入 `router/tcp.go` 热路径）。
   - `internal/core/proto/socks5/socks5.go`：`socks5PacketConn.ReadPacket` 在 `len(b) >= 65535` 时原地读取与解包，零分配、零截断（小缓冲走 4KB `sync.Pool`）。
   - `internal/core/router/limiter.go`：`WaitN` 使用 `sync.Pool` 复用 `*time.Timer`；`ApplyInbound` 对未限速用户不创建 `limitEntry`。
   - `internal/agent/portguard/scan.go`：`mapInodesToProcs` 仅收集非回环监听口及对应监听口的 ESTABLISHED socket inode，找齐即提前终止 `/proc` 遍历。
   - `internal/agent/logtail/logtail.go`：`readNewLines` 先 `os.Stat` 判断偏移未变直接返回；`flushTimer` 仅在缓冲非空时启动。
5. **前端优化（`web/`）**：
   - `QueryClient` 显式配置 `refetchIntervalInBackground: false`；`UserTrafficAndInboundsGrid`、`ForwardDetailPage`、`portGuard` 的 `setInterval` 在 `document.hidden` 时跳过更新。
   - `vite.config.ts` 将 `vendor-ui` 拆分为 `vendor-ui` + `vendor-icons` + 按需加载的 `vendor-forms`。
   - `UsersPage` 与 `ConnectionsPage` 增加客户端分页（每页 50 条），避免 500 用户 / 1000 连接时一次渲染数百上千行 DOM。

---

## 3. 改前改后对照表（3 轮中位数）

### 3.1 主控（Master）

| 场景 / 指标 | 改前（Baseline） | 改后（After） | 变化 |
|---|---:|---:|---:|
| 空载 CPU | 0.0% | 0.0% | 持平（≤ 0.1%） |
| 空载 RSS | 30.66 MB | **24.20 MB** | **-21.1%** |
| 20 节点 + 500 用户上报 CPU | 16.79% | **12.67%** | **-24.6%** |
| 20 节点 + 500 用户上报 RSS | 39.96 MB | **35.58 MB** | **-11.0%** |
| 20 节点 + 500 用户 HeapInuse | 4.34 MB | **3.92 MB** | **-9.7%** |
| `GET /api/stats/overview` p50 / p95 | 21.55 / 37.04 ms | **9.77 / 13.31 ms** | **-54.7% / -64.1%** |
| `GET /api/nodes` p50 / p95 | 2.65 / 18.35 ms | **2.35 / 13.78 ms** | **-11.3% / -24.9%** |
| `GET /api/audit-logs` p50 / p95 | 0.89 / 3.18 ms | **0.89 / 1.81 ms** | **0% / -42.9%** |
| `GET /sub/{tok}?target=clash` p50 / p95 | 11.27 / 20.79 ms | **10.76 / 21.90 ms** | -4.5% / +5.3% |
| `GET /sub/{tok}?target=singbox` p50 / p95 | 4.66 / 18.66 ms | **5.25 / 11.60 ms** | +12.7% / **-37.8%** |

### 3.2 Agent

| 场景 / 指标 | 改前（Baseline） | 改后（After） | 变化 |
|---|---:|---:|---:|
| 空载 CPU | 0.0% | 0.0% | 持平（≤ 0.1%，且 stats 1s 空载唤醒已归零） |
| 空载 cgroup 内存 | 45.21 MB | **9.50 MB** | **-79.0%** |
| 200 UDP 会话 CPU | 3.94% | **2.55%** | **-35.4%** |
| 200 UDP 会话累计分配（`alloc_space`） | 274.97 MB | **58.35 MB** | **-78.8%**（`socks5.ReadPacket` 144MB → 0） |
| 峰值后 `HeapSys`（断连 300s） | 225.16 MB | **145.31 MB** | **-35.5%** |
| 断连 300s 后 `HeapAlloc` / `HeapInuse` | 4.34 / 6.91 MB | 4.39 / 6.95 MB | 持平（已完全回收） |
| 吞吐 ss2022（1 流 / 32 流） | 291.5 / 521.7 MB/s | **352.9 / 612.8 MB/s** | **+21.1% / +17.5%** |
| 吞吐 hysteria2（1 流 / 32 流） | 83.7 / 52.9 MB/s | 77.7 / **67.9 MB/s** | -7.2% / **+28.3%** |
| 吞吐 anytls（1 流 / 32 流） | 86.6 / 236.6 MB/s | **112.2** / 208.8 MB/s | **+29.6%** / -11.8% |
| 吞吐 socks5（32 流） | 859.1 MB/s | 812.9 MB/s | -5.4%（已将默认 `GOGC` 恢复 100 消除多余 GC） |

> 注：测试服务器为 4 核多会话共享环境，单协议吞吐存在共享 CPU 抖动；已将 `runtimeutil` 默认 `GOGC` 恢复为 100（仅设 `GOMEMLIMIT` 软上限），避免高压吞吐期额外 GC 开销。

### 3.3 前端首屏 JS 体积对比

| Chunk | 改前（raw / gzip） | 改后（raw / gzip） | 变化 |
|---|---:|---:|---:|
| `vendor-ui` | 140.51 kB / 40.32 kB | **65.76 kB / 19.22 kB** | **-53.2% / -52.3%** |
| `vendor-icons`（按需） | （合入 vendor-ui） | 37.48 kB / 7.47 kB | 独立拆出 |
| `vendor-forms`（按需） | （合入 vendor-ui） | 36.87 kB / 13.37 kB | 登录/总览/节点页免下载 |
| 首屏入口核心 JS 合计（`main`+`react`+`tanstack`+`ui`） | 516.05 kB / 159.96 kB | **441.49 kB / 138.92 kB** | **-14.4% / -13.2%** |

---

## 4. 依赖 AUDIT1 / AUDIT2 合并后再实施的优化方案与预期收益

以下文件正由 `.wt/w8`（AUDIT2）和 `.wt/w7`（AUDIT1）修改，本次未改动，合并后按以下方案实施：

1. **TCP 中继缓冲按需/自适应分配（`internal/core/router/tcp.go`，AUDIT2）**：
   - **现状数字**：1000 条静默 TCP 占 **79.23 MB HeapInuse**（其中 `router.init.func1` 2×32KB 缓冲占 **85.56%**）、**4035 goroutines**（每连接 4 个）。
   - **方案**：原始 `*net.TCPConn` 通过 `SyscallConn().Read` 等到可读再从池取缓冲（空载连接 0 缓冲）；非原始连接从 4KB 起步，连续读满再升到 32KB，持续小包降回 4KB；用 `time.AfterFunc` 替代每连接空闲看门狗 goroutine，连接建立时调用 `stats.GetCounter()` 消除热路径 `sync.Map` 查找。
   - **预期收益**：1000 静默 TCP 内存从 **~79 MB → < 12 MB（-85%）**，goroutines 减少 25%–50%。
2. **UDP 中继缓冲按需分配与看门狗合并（`internal/core/router/udp.go`，AUDIT2）**：
   - **现状数字**：200 UDP 会话中 `runUplink` + `runDownlink` 合计占 **23.96 MB inuse**（54.6%），每会话常驻 1 个 `startIdleWatchdog` goroutine。
   - **方案**：`runUplink`/`runDownlink` 等可读再借池缓冲（池上限 64KB，不截断大包），用 `time.AfterFunc` 替代 `startIdleWatchdog` 常驻 goroutine。
   - **预期收益**：200 UDP 会话常驻堆内存从 **~50 MB → < 8 MB（-84%）**，goroutines 减少 200 个。
3. **Tracker 分片锁与懒字符串化（`internal/core/tracker/tracker.go`，AUDIT2）**：
   - **方案**：将全局 `sync.RWMutex` + `map[string]*Entry` 改为 32 分片锁；ID 用 `strconv.AppendUint` 替代 `fmt.Sprintf`；`Source`/`Destination` 存 `netip.AddrPort` / `core.Destination`，仅在 `List()` 时懒格式化；为 `recentIPs` 增加上限。
   - **预期收益**：高并发短连接建连/断连锁竞争与小对象分配降低 60%+。
4. **Agent Manager / Snell / NFT / Plans（AUDIT1）**：
   - `agent/manager/portguard.go` 1s 轮询改为仅在启用 portguard 时启动（或事件/mtime 触发）；
   - `agent/snell` 500ms supervise 仅在存在 Snell 入站时启动；
   - `agent/nft` 批量合并规则提交，降低子进程调用频次；
   - `master/plans` 定时评估跳过无生效套餐的用户，避免全表扫。
