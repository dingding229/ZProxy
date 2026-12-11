# ZProxy 空载与常态 CPU / 内存实测剖析报告

- **测试基线**：`int19`（commit `7f019ec`，含 AUDIT1/AUDIT2/AUDIT3/AUDIT4，**尚未合入 F(PERF1) 与 C(PERF2)**）
- **构建方式**：`-tags pprof`（保留符号与行号，Agent 同时启用 `snell_bundled`）；在隔离的远程构建副本内挂载 `/debug/memstats` 与 SQLite 语句计数器 `/debug/sqlstats`，未修改仓库源码。
- **拓扑与环境**：测试服务器 4 核 / 7.8 GiB RAM，全部容器运行在独立 `zproxy-perf` bridge 网络（绝不使用 `--network host`）：
  - 1 个主控（`zproxy-perf-master`）+ 2 个被控 Agent（`zproxy-perf-agent1`、`zproxy-perf-agent2`）
  - 20 个用户（`perf-user-01` ~ `perf-user-20`，`all_users=true`）
  - 6 种协议入站（每个 Agent 均启用全 6 种，共 12 个入站）：`socks5`、`ss2022`（`2022-blake3-aes-128-gcm`）、`vless`（TCP+TLS）、`trojan`（TCP+TLS）、`vmess`（TCP）、`anytls`（TLS）
  - 负载客户端：`metacubex/mihomo:v1.19.34` + 本地 `zproxy-perf-target` TCP echo 服务端

---

## 1. 三阶段核心指标总表

| 阶段 | 进程 | 时长 | RSS (MB) | HeapInuse (MB) | HeapSys (MB) | HeapAlloc (MB) | Goroutines | 唤醒/秒 (`schedstat` / `ctxt_sw`) | CPU% | GC 次数 |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **空载** | Master | 602s | 33.36 | 3.45 | 10.75 | 1.45 | 28 | **17.06/s** | 0.081% | 11 |
| **空载** | Agent 1 | 602s | 38.87 | 6.21 | 11.22 | 4.19 | 30 | **12.09/s** | 0.040% | 8 |
| **空载** | Agent 2 | 602s | 38.19 | 4.87 | 11.31 | 3.00 | 30 | **13.95/s** | 0.042% | 9 |
| **常态负载**（30 长连 @ 2.89 MB/s） | Master | 601s | 37.53 | 6.18 | 10.16 | 4.24 | 28 | **20.48/s** | 0.103% | 21 |
| **常态负载**（15 长连，6 协议） | Agent 1 | 601s | 37.06 | 7.55 | 14.75 | 5.52 | 109 | **805.41/s** | 3.096% | 61 |
| **常态负载**（15 长连，6 协议） | Agent 2 | 601s | 37.72 | 7.25 | 18.75 | 5.25 | 111 | **882.38/s** | 3.390% | 77 |
| **网页轮询**（仪表盘+连接页 + 30 长连） | Master | 302s | 32.95 | 3.88 | 10.75 | 1.76 | 28 | **56.89/s** | **0.262%** | 35 |
| **网页轮询**（同上） | Agent 1 | 302s | 37.20 | 5.95 | 18.69 | 3.50 | 109 | 1047.73/s | 3.832% | 91 |
| **网页轮询**（同上） | Agent 2 | 302s | 38.50 | 7.01 | 18.66 | 4.88 | 111 | 1129.22/s | 3.987% | 114 |

**主控 SQLite 语句吞吐对比：**

| 阶段 | 时长 | Queries (`SELECT`) | Execs (`INSERT`/`UPDATE`/`DELETE`) | 总计 | 平均 QPS |
|---|---:|---:|---:|---:|---:|
| 空载（2 节点，0 流量） | 602s | 1,385 | 206 | **1,591** | **2.64/s** |
| 常态负载（2 节点，30 长连 @ 2.89 MB/s） | 601s | 2,116 | 1,263 | **3,379** | **5.63/s** |
| 网页轮询（1 管理员开仪表盘+连接页） | 302s | 1,790 | 633 | **2,423** | **8.02/s** |

> 注：常态负载 10 分钟内 30 条跨 6 协议并发长连接稳定保持 `30/30` 活跃、**0 次断线重连**，累计双向转发 **1,735.9 MB**（平均 2.89 MB/s）。

---

## 2. 空载 10 分钟剖析

### 2.1 30s CPU Profile 与唤醒分析
- **30s CPU Profile**：Master 与 Agent1/Agent2 在空载 30s 采样窗口内均为 `0 samples`（CPU 占比 < 0.08%，低于 100Hz 采样周期单次命中阈值），但 `/proc/<pid>/task/*/schedstat` 清晰暴露出持续唤醒：Master **17.06 次/秒**、Agent 1/2 **12.09–13.95 次/秒**。
- **空载 SQLite 1,591 次语句分解（10 分钟，仅 2 节点）**：
  1. `SELECT value FROM settings WHERE key = ?`：**784 次（49.3%）** — 每次心跳/流量/定时任务反复查 `timezone` 与各类配置键，且触发 `time.LoadLocation` 读盘。
  2. `SELECT ... FROM nodes`：**210 次（13.2%）** — 告警监控、Hub、状态任务高频全表读节点。
  3. `SELECT ... FROM ip_blocks`：**121 次（7.6%）** — `ip_block_manager` 每 **5s** 轮询一次（即便表为空）。
  4. 心跳计费 4 连查询（`SELECT last_net_rx` / `UPDATE nodes` / `INSERT node_traffic_daily` / `SELECT SUM(rx,tx)`）：**各 80 次 = 320 次（20.1%）** — 2 节点 × 每 15s 一次，空载无流量变化也照写 WAL。
  5. `SELECT ... FROM users`（扫描全部 16+ 凭据列）：**40 次（2.5%）** — 每 15s 由 `LoadEffectiveOnlineIPLimits` 全表读取。
  6. `SELECT up.user_id, p.max_online_ips ... FROM user_plans`：**40 次（2.5%）**。

### 2.2 全量周期性唤醒 Ticker / Timer 清单（结合 Goroutine Dump 与源码核对）

#### Agent 侧（空载实测 30 goroutines，12–14 唤醒/秒）
| 位置（文件:行） | 周期 | 用途 | 空载是否活跃 | 覆盖情况 |
|---|---:|---|---|---|
| `internal/core/stats/stats.go:113` | **1s** | `StartPeakSampler` 峰值带宽采样 | **是（高频）** | F(PERF1) 已覆盖（无流量自动停） |
| `internal/agent/manager/portguard.go:858` | **1s** | `startPortGuardLoop` 端口防护巡检 | **是（未启用也空转）** | F(PERF1) 已覆盖（禁用/空闲降频） |
| `internal/agent/snell/supervise.go:35` | **500ms** | Snell 子进程看护（有 Snell 入站时） | 仅 Snell 启用时 | F(PERF1)/C(PERF2) 提及 |
| `internal/agent/upgrade/upgrader.go:458` | **200ms** | 平滑升级排空轮询 | 仅升级期间 | F(PERF1) 已覆盖 |
| `internal/agent/logtail/logtail.go:180,182` | **500ms / 2s** | 日志尾随轮询与刷新 | 仅开启日志流时 | F(PERF1) 已覆盖 |
| `internal/agent/manager/ipblock.go:235` | **15s–60s** | `startIPBlockMaintenanceLoop` 过期屏蔽与 nft 同步 | 是 | 未覆盖 |
| `internal/agent/client/session.go:628` | **15s** | `startHeartbeatWorker` 节点心跳上报 | 是 | 未覆盖 |
| `internal/agent/client/session.go:677` | **30s** | `startTrafficWorker` 流量批量上报 | 是 | 未覆盖 |
| `internal/agent/client/session.go:726` | **15s** | `startOnlineIPWorker` 在线 IP 上报 | 是 | 未覆盖 |
| `internal/agent/client/session.go:769` | **30s** | `startIPBlockReportWorker` 屏蔽命中上报 | 是 | 未覆盖 |
| `internal/agent/client/session.go:814` | **30s** | `startIPListReportWorker` IP 列表命中上报 | 是 | 未覆盖 |
| `internal/agent/client/session.go:858` | **30s** | `startPortGuardReportWorker` 端口防护丢包上报 | 是 | 未覆盖 |
| `internal/agent/client/logreport_worker.go:55` | **30s** | 错误日志批量上报 | 是 | 未覆盖 |
| `internal/watchdog/watchdog.go:230` | **30s** | 进程看门狗自检 | 是 | 未覆盖 |
| `internal/agent/client/publicip.go:128` | **10m** | 公网 IP 探测 | 低频 | — |
| `internal/agent/accesslog/accesslog.go:382` | **24h** | 访问日志轮转清理 | 低频 | — |

#### Master 侧（空载实测 28 goroutines，17 唤醒/秒）
| 位置（文件:行） | 周期 | 用途 | 空载是否活跃 | 覆盖情况 |
|---|---:|---|---|---|
| `internal/master/server/ip_block_manager.go:176` | **5s** | `StartExpiryWatcher` 扫描过期 IP 屏蔽 | **是（空表也查库）** | **未覆盖** |
| `internal/master/hub/session.go:164` | **30s × N 节点** | WebSocket Ping 保活（每在线节点 1 个） | 是 | — |
| `internal/master/errlog/collector.go:178` | **5s–10s** | 错误日志聚合刷盘 | 是 | — |
| `internal/master/alerts/monitors.go:32` | **15s–30s** | 节点离线/负载/流量告警检查 | 是（全表扫 nodes） | F(PERF1) 部分覆盖 |
| `internal/master/plans/service.go:107` | **1m** | 套餐周期重置与到期评估 | 是 | F(PERF1)/C(PERF2) 提及 |
| `internal/master/backup/scheduler.go:78` | **1m** | 自动备份调度检查 | 是 | — |
| `cmd/master/main.go:392` | **1m** | 节点配额/状态定时检查 | 是 | — |
| `internal/master/server/ip_list_manager.go:301` | **1m** | IP 列表远端刷新检查 | 是 | — |
| `internal/master/auth/auth.go:296` | **1h** | 过期 Session 清理 | 低频 | — |
| `internal/master/certs/acme_tasks.go:346` | **6h** | ACME 证书续期检查 | 低频 | — |
| `cmd/master/main.go:465` / `main.go:312` | **6h / 24h** | 历史数据清理 / 每日维护 | 低频 | F(PERF1) 新增 `ShrinkMemory` |

---

## 3. 常态负载 10 分钟剖析（6 协议 × 5 并发长连接 = 30 连接 @ 2.89 MB/s）

### 3.1 Agent 1 CPU Profile（30s，Total 710ms = 2.37% CPU；Agent 2 740ms = 2.47%）
| 排名 | 函数 | Flat | Flat% | Cum | Cum% |
|---:|---|---:|---:|---:|---:|
| 1 | `internal/runtime/syscall/linux.Syscall6` | 290ms | 40.85% | 290ms | 40.85% |
| 2 | `runtime.futex` | 70ms | 9.86% | 70ms | 9.86% |
| 3 | `crypto/internal/fips140/aes/gcm.gcmAesEnc` | 20ms | 2.82% | 20ms | 2.82% |
| 4 | `runtime.lock2` | 20ms | 2.82% | 20ms | 2.82% |
| 5 | `zproxy/internal/core/router.(*Router).copyDirection`（Agent 2） | 20ms | 2.70% | 390ms | 52.70% |
| 6 | `github.com/xtls/xray-core/common/buf.copyInternal` | 10ms | 1.41% | 210ms | 29.58% |
| 7 | `internal/poll.(*FD).Write` / `Read` | 20ms | 2.82% | 340ms | 47.88% |
| 8 | `runtime.mallocgcSmallScanNoHeader` | 10ms | 1.41% | 30ms | 4.23% |
| 9 | `runtime.selectgo` | 10ms | 1.41% | 30ms | 4.23% |

- **Goroutine 放大**：Agent 1 从空载 30 个增至 **109 个**（+79，15 条活跃连接平均 **5.27 goroutines/conn**），其中 `router/tcp.go` 的 `relayTCP` 为每条连接固定起 3 个子协程（`func1`/`func2` 双向转发 + `func3` 空闲看门狗）+ 1 个父协程 = 4 个/连接。

### 3.2 Agent 1 Heap `inuse_space` Top（Total 5.18 MB 采样）
| 排名 | 函数 | Flat | Flat% |
|---:|---|---:|---:|
| 1 | `runtime.mallocgc` | 1025.05 kB | 19.80% |
| 2 | `github.com/sagernet/sing-shadowsocks/shadowaead.NewReader` | 548.84 kB | 10.60% |
| 3 | `zproxy/internal/core/router.init.func1`（2×32KB TCP 中继缓冲） | **528.17 kB** | **10.20%** |
| 4 | `regexp.onePassCopy` | 513.00 kB | 9.91% |
| 5 | `github.com/xtls/xray-core/transport/internet/tls.map.init.2` | 512.88 kB | 9.91% |
| 6 | `github.com/xtls/xray-core/app/reverse.init` | 512.75 kB | 9.90% |
| 7 | `encoding/json.typeFields` | 512.62 kB | 9.90% |
| 8 | `google.golang.org/protobuf/internal/filedesc.(*File).initDecls` | 512.23 kB | 9.89% |
| 9 | `github.com/xtls/xray-core/transport/pipe.(*pipe).ReadMultiBuffer` | 512.05 kB | 9.89% |

### 3.3 Agent 1 `alloc_space` Top 20（Total 171.50 MB）
| 排名 | 函数 | Flat | Flat% | Cum | Cum% |
|---:|---|---:|---:|---:|---:|
| 1 | **`zproxy/internal/core/proto/anytls.WriteFrame`** | **69.82 MB** | **40.71%** | **69.82 MB** | **40.71%** |
| 2 | **`zproxy/internal/core/proto/anytls.readFrameWithIdle`** | **56.22 MB** | **32.78%** | **56.72 MB** | **33.07%** |
| 3 | `github.com/xtls/xray-core/common/buf.New` | 10.00 MB | 5.83% | 10.00 MB | 5.83% |
| 4 | **`time.newTimer`**（60% 来自 `xray/conn.go` `ReadMultiBufferTimeout`） | **5.00 MB** | **2.92%** | **5.00 MB** | **2.92%** |
| 5 | `github.com/xtls/xray-core/common/buf.(*Buffer).Release` | 5.00 MB | 2.92% | 5.00 MB | 2.92% |
| 6 | **`time.NewTimer`**（100% 来自 `pipe.ReadMultiBufferTimeout`） | **4.00 MB** | **2.33%** | **7.00 MB** | **4.08%** |
| 7 | `xray-core/common/crypto.(*AuthenticationReader).ReadMultiBuffer` | 3.00 MB | 1.75% | 7.00 MB | 4.08% |
| 8 | `xray-core/common/crypto.(*AuthenticationWriter).writeStream` | 2.00 MB | 1.17% | 6.50 MB | 3.79% |
| 9 | `crypto/tls.(*Conn).readFromUntil` | 2.00 MB | 1.17% | 2.00 MB | 1.17% |
| 10 | `runtime/pprof.StartCPUProfile`（观测开销） | 1.72 MB | 1.00% | 1.72 MB | 1.00% |
| 11 | `runtime/pprof.writeGoroutineStacks`（观测开销） | 1.16 MB | 0.67% | 1.16 MB | 0.67% |
| 12 | `runtime.mallocgc` | 1.00 MB | 0.58% | 1.00 MB | 0.58% |
| 13 | `compress/flate.NewWriter` | 0.88 MB | 0.51% | 1.45 MB | 0.85% |
| 14 | `xray-core/common/buf.(*ReadVReader).ReadMultiBuffer` | 0.50 MB | 0.29% | 1.50 MB | 0.87% |
| 15 | `compress/gzip.(*Writer).Write` | 0 | 0% | 1.45 MB | 0.85% |
| 16 | `crypto/tls.(*Conn).Read` | 0 | 0% | 2.00 MB | 1.17% |
| 17 | `crypto/tls.(*Conn).readRecord` | 0 | 0% | 2.00 MB | 1.17% |
| 18 | `crypto/tls.(*Conn).readRecordOrCCS` | 0 | 0% | 2.00 MB | 1.17% |
| 19 | `github.com/coder/websocket.(*Conn).Read` | 0 | 0% | 1.00 MB | 0.58% |
| 20 | `xray-core/common/buf.(*Buffer).ReadFrom` | 0 | 0% | 3.50 MB | 2.04% |

> **关键发现**：仅 3 条 AnyTLS 连接（占 Agent1 15 条连接的 20%）的 `WriteFrame` + `readFrameWithIdle` 就产生了 **126.04 MB（73.49%）** 的全进程内存分配，直接推高 Agent GC 频率（61–77 次/10min）。

### 3.4 Master `alloc_space` Top 20（Total 28.79 MB）与常驻 SQLite
| 排名 | 函数 | Flat | Flat% | Cum | Cum% |
|---:|---|---:|---:|---:|---:|
| 1 | `compress/flate.NewWriter`（含 pprof gzip 输出） | 2707.76 kB | 9.40% | 3358.38 kB | 11.66% |
| 2 | `modernc.org/sqlite.(*conn).columnText` | 1536.03 kB | 5.33% | 1536.03 kB | 5.33% |
| 3 | `runtime/pprof.StartCPUProfile`（观测开销） | 1184.27 kB | 4.11% | 1184.27 kB | 4.11% |
| 4 | `runtime/pprof.writeGoroutineStacks`（观测开销） | 1184.27 kB | 4.11% | 1184.27 kB | 4.11% |
| 5 | **`zproxy/internal/master/store.(*Store).ListUsers`**（100% 来自 `LoadEffectiveOnlineIPLimits`） | **1031.96 kB** | **3.58%** | **3080.12 kB** | **10.70%** |
| 6 | `strings.Fields` | 1024.56 kB | 3.56% | 1024.56 kB | 3.56% |
| 7 | **`time.readFile`**（100% 来自 `time.loadTzinfoFromDirOrZip`） | **1024.56 kB** | **3.56%** | **1024.56 kB** | **3.56%** |
| 8 | `internal/bytealg.MakeNoZero` | 1024.44 kB | 3.56% | 1024.44 kB | 3.56% |
| 9 | `database/sql.(*Rows).nextLocked` | 1024.34 kB | 3.56% | 3072.37 kB | 10.67% |
| 10 | `encoding/json.(*decodeState).objectInterface` | 1024.28 kB | 3.56% | 1024.28 kB | 3.56% |
| 11 | `encoding/json.(*RawMessage).UnmarshalJSON` | 1024.27 kB | 3.56% | 1024.27 kB | 3.56% |
| 12 | `compress/flate.(*compressor).init` | 650.62 kB | 2.26% | 650.62 kB | 2.26% |
| 13 | `github.com/xtls/reality.init` | 521.05 kB | 1.81% | 521.05 kB | 1.81% |
| 14 | `zproxy/internal/master/configbuild.selectInboundUsers` | 514.63 kB | 1.79% | 514.63 kB | 1.79% |
| 15 | `mime.map.init.0` | 514.38 kB | 1.79% | 514.38 kB | 1.79% |
| 16 | `runtime.mallocgc` | 513.00 kB | 1.78% | 513.00 kB | 1.78% |
| 17 | `compress/flate.newHuffmanEncoder` | 512.56 kB | 1.78% | 512.56 kB | 1.78% |
| 18 | `net/http.(*routingIndex).addPattern` | 512.56 kB | 1.78% | 512.56 kB | 1.78% |
| 19 | `database/sql.driverArgsConnLocked` | 512.34 kB | 1.78% | 512.34 kB | 1.78% |
| 20 | `modernc.org/sqlite.newRows` | 512.31 kB | 1.78% | 1024.32 kB | 3.56% |

- **常态负载 Master CPU（30s，10ms = 0.033%）**：100% 命中 `database/sql.(*Tx).Commit` → `modernc.org/sqlite/lib._pagerWalFrames`（WAL 写盘）。
- **常态负载 SQLite 3,379 次语句**：除空载基线外，新增 **480 次**逐用户 `SELECT ... FROM user_plans`（N+1）、**960 次**流量/IP upsert（`traffic_hourly`/`traffic_daily`/`traffic_peak_hourly`/`user_ip_daily` 各 240 次）、**80 次** `SELECT id, tag FROM inbounds`（`traffic_peak_hourly` 拆在第二事务里导致多查一倍）。

---

## 4. 主控网页（仪表盘 + 连接页）5 分钟轮询剖析

模拟 1 位管理员打开仪表盘（`DashboardPage`）+ 连接页（`ConnectionsPage`）的真实前端轮询：
- `GET /api/nodes/{1,2}/conns`（每 5s，共 120 次）
- `GET /api/nodes`（每 10s，共 31 次）
- `GET /api/stats/overview`（每 15s，共 21 次）
- `GET /api/stats/traffic?granularity=hour`、`GET /api/forwards`（每 30s，各 11 次）
- `GET /api/nodes/metrics?ids=1,2&limit=15`、`GET /api/audit-logs?limit=5`（每 60s，各 6 次）

**实测影响（仅 1 个浏览器标签页）：**
- Master CPU 从常态 0.103% 升至 **0.262%（+154%）**，唤醒次数从 20.48/s 升至 **56.89/s（+178%）**。
- 30s CPU Profile（60ms = 0.20% CPU）中 **50% cum 落在 `database/sql.(*DB).QueryContext` / `BeginTx`**（纯 SQLite 查询与 SQL 解析 `modernc.org/sqlite/lib._keywordCode` / `_valueFromExpr`）。
- 5 分钟累计 **2,423 次 SQLite 语句（8.02 QPS）**，网页轮询额外贡献的核心查询：
  1. **Session 鉴权查库**：`SELECT s.token_hash, ... FROM sessions s JOIN admins a` **208 次**（每次 HTTP API 请求都查一次 SQLite）。
  2. **`GET /api/nodes` 6 连查询**：31 次调用 × 6 条 SQL（`nodes`、`node_traffic_daily`、`warp`、`forwards GROUP BY`、`agent_upgrades`、`node_port_guard`）= **186 次**。
  3. **`GET /api/stats/overview` 5 连查询**：21 次调用 × 5 条 SQL（含全量 16 列 `ListUsers`）= **105 次**。
  4. **`GET /api/nodes/{id}/conns`**：每 5s 向每个在线节点发 WebSocket RPC 拉取连接快照，同时触发 Master 查库鉴权与节点查询（120×2 = **240 次**）。

---

## 5. 热点汇总与优化建议（按预计收益排序）

| 优先级 | 热点位置（文件:行） | 实测占比 / 频次 | 建议改法 | 预计收益 | F(PERF1) / C(PERF2) 覆盖状态 |
|---:|---|---|---|---|---|
| **1** | `internal/core/proto/anytls/frame.go:74`（`WriteFrame`）<br>`internal/core/proto/anytls/session.go:194`（`readFrameWithIdle`） | Agent1 常态 **`alloc_space` 73.49%**（126.04 MB / 171.50 MB） | 帧头+载荷复用 `sync.Pool` 缓冲（按需借用/归还，避免每帧 `make([]byte, 7+n)`） | AnyTLS 场景 Agent 总分配 **-70%+**，GC 次数 **-60%+** | **C(PERF2) 已覆盖**（anytls 缓冲池化） |
| **2** | `internal/core/router/tcp.go:227-279`（`relayTCP` / `bufPool`） | Agent1 常态 `inuse_space` **10.20%**（528 KB / 15 连）；每连接 **4 goroutines**（15 连占 60 协程） | 原始 TCP 用 `SyscallConn` 懒借缓冲，非原始连接 4KB 起步自适应；用 `time.AfterFunc` 替代每连接空闲看门狗 goroutine | 高并发静默/长连场景堆内存 **-80%+**，goroutine 数 **-25%~50%** | **C(PERF2) 已覆盖** |
| **3** | `internal/master/store/online_ip.go:56`（`LoadEffectiveOnlineIPLimits` → `ListUsers`）<br>`internal/master/hub/v9b_online_ip.go:370` | Master **`alloc_space` 10.70%**（3.08 MB），每 15s 全表扫 16 列 `users`（空载/常态均 40 次/10min） | 改为只查 `SELECT id, max_online_ips, online_ip_action FROM users WHERE enabled = 1` 并加版本号/短 TTL 缓存（用户/套餐变更时失效） | 消除 Master 最大单点堆分配（**-10% alloc**），500 用户规模下收益放大 **25×** | **未覆盖（新发现）** |
| **4** | `internal/master/store/settings.go`（`LoadTimezone` / `GetSetting`）→ `time.loadTzinfoFromDirOrZip` | 空载 SQL **49.3%**（784 次/10min），Master `alloc_space` **3.56%**（1.02 MB 读盘 zoneinfo） | 内存缓存 `*time.Location` 与常用 `settings` 键值（写 `settings`/恢复备份时失效） | 削减主控 **~50% 空载 SQLite 查询**与 100% 重复 zoneinfo 磁盘 I/O | **F(PERF1) 已覆盖**（`LoadTimezone` 缓存） |
| **5** | `internal/master/store/user_plans_usage.go:524,563`（流量入库逐用户查 `user_plans`）<br>`internal/master/store/traffic.go`（`IngestTrafficReport`） | 常态负载 **480 次 N+1 查询** + **960 次未预编译 upsert** + 重复查 `inbounds`（80 次） | 流量入库前一次 `IN (...)` 批量拉取涉及用户的 `user_plans`；合并 `traffic_peak_hourly` 进同一事务并预编译语句 | 常态主控 SQLite 语句 **-45%**，WAL 提交耗时显著下降 | **F(PERF1) 部分覆盖**（已预编译+合事务；**N+1 `user_plans` 未覆盖**） |
| **6** | `internal/master/store/node_quota.go:266,282`（心跳计费 4 连 SQL） | 空载/常态每节点每 15s 固定 **4 条 SQL**（2 节点 320 次/10min，100 节点将达 16,000 次/10min） | 在内存缓存节点上次 `(last_net_rx, last_net_tx)`；delta 为 0 时跳过 `UPDATE nodes` 与 `INSERT node_traffic_daily`，或按 60s 合并刷盘 | 削减主控 **20% 空载 SQL** 与 **~80% 空载 WAL 写盘** | **未覆盖（新发现）** |
| **7** | `internal/master/store/sessions.go:41`（每次 HTTP API 请求查 `sessions JOIN admins`） | 网页轮询 5 分钟 **208 次**（占比 8.6%），随并发管理员/标签页线性放大 | 增加 5–10s 内存 LRU/TTL 鉴权缓存（登出、改密、吊销会话时立即失效） | 消除网页轮询 **~90% 鉴权查库**，降低主控 API 尾延迟与 SQLite 读锁竞争 | **未覆盖（新发现）** |
| **8** | `internal/core/xray/conn.go:88`（`(*linkConn).readMultiBuffer` → `ReadMultiBufferTimeout`） | Agent1 常态 **`alloc_space` 7.00 MB（4.08% cum）** 来自每包 `time.NewTimer` | 当 `readDeadline` 远大于单次读间隔（如 5 分钟空闲超时）时，复用单个 `time.Timer`（`Reset`）或通过 `SetReadDeadline` 触发关闭而非每次 `Read` 新建 Timer | VLESS/Trojan/VMess 吞吐路径消除 **100% 读定时器分配**，降低 GC 压力 | **未覆盖（新发现）** |
| **9** | `internal/master/server/ip_block_manager.go:25,176`（5s 定时扫 `ip_blocks`） | 空载 **121 次/10min**（7.6% 空载 SQL），空表也每 5s 查库 | 内存维护最近一条 `earliestExpiresAt`（仅在新增/编辑/删除时更新）；无到期条目时完全跳过 SQL 轮询 | 消除 **100% 空表/无近期过期时的无效查库**与每秒唤醒 | **未覆盖（新发现）** |
| **10** | `internal/master/server/nodes.go:67`（`GET /api/nodes` 6 连查询）<br>`web/src/api/conns.ts:68`（5s 轮询 `/conns`） | 1 个标签页 5 分钟触发 **186 次**节点子查询 + **240 次**连接轮询，主控 CPU **+154%** | 前端不可见标签页停轮询；`GET /api/nodes` 静态元数据（warp/forwards/portguard）加短缓存或合并查询；`overview` 用轻量 `ListUserIDNames` | 网页轮询期主控 CPU **-40%~60%**，SQLite QPS **-50%** | **F(PERF1) 部分覆盖**（前端可见性暂停 + `ListUserIDNames`；**`/api/nodes` 6 连查询未覆盖**） |
| **11** | `internal/core/stats/stats.go:113`（1s）<br>`internal/agent/manager/portguard.go:858`（1s）<br>`internal/agent/client/session.go:628-858`（6 个独立上报 ticker） | Agent 空载 **12–14 唤醒/秒**（CPU 0.04%，主要为定时器唤醒） | `stats` 与 `portguard` 空闲/禁用时停 ticker；将 Agent 6 个 15s/30s 上报 ticker 合并为统一调度或无增量跳过 | Agent 空载唤醒从 **12–14/s → < 2/s（-85%）** | **F(PERF1) 部分覆盖**（`stats`/`portguard` 已覆盖；**6 个上报 ticker 合并未覆盖**） |
| **12** | `internal/master/store/store.go:72,87-89`（SQLite 4×16MB 页缓存） | 主控空载 RSS 33.36 MB（SQLite 页缓存随库增长最多占 64 MB） | `cache_size` 降至 4MB（`-4000`）、`MaxIdleConns=2`、每日 `wal_checkpoint` + `shrink_memory`；默认按 cgroup 设 `GOMEMLIMIT` | 大库场景主控常驻内存 **-30~48 MB**，小内存 VPS 不 OOM | **F(PERF1) 已覆盖** |
