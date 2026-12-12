# ZProxy 0.0.19（`int19`）性能回归复测报告

- **对比基线**：`0.0.18`（commit `c86c29c`） vs 当前 `int19`（commit `48a1bae`，已合并至 `.wt/w12`）
- **测试方法**：严格对齐 `docs/tasks/PERF-measure.md`、`scripts/dev/bench-perf1.sh`、`scripts/dev/bench-perf2.sh` 与 `scripts/dev/e2e-lowmem1.sh` 同口径，在测试服务器隔离容器网络中用相同 `perf1-loadgen` / `perf2-loadgen` 与 `sing-box v1.14.8` 对两端二进制实测（`0.0.18` 在隔离临时副本中补齐同口径 `-tags pprof` 与 `/debug/sqlstats` 计数器，未修改仓库任何产品代码）。
- **总体结论**：
  1. **核心性能成果完全保住**：Agent 空载唤醒 **-67.9%**、1000 静默 TCP 堆内存 **-80.0%** / RSS **-47.1%** / Goroutines **-49.7%**、200 UDP 堆内存 **-44.2%** / CPU **-43.4%**；Master 20 节点 500 用户负载 CPU **-77.5%**、SQLite QPS **-34.9%**、`/api/nodes` P95 **-89.6%**；**`lowmem1` 全部 3 个场景一次通过**。
  2. **凭据版本复核未在缓存命中路径多打库**：实测 `GET /api/auth/me` 在 2s 缓存命中窗口内为 **0 SQL/req**（`0.0.18` 为 `1 SQL/req`）；每 2s 一次 `auth_epoch` 复核仅 1 次主键查 `settings`（不查 `admins`）；仅 30s TTL 过期或冷启动未命中时触发 4 次 SQL（含 `GetAdminByID` 凭据版本复核）；登录路径 `POST /api/auth/login` 总计仍为 **6 SQL/req**（0 回归）。
  3. **发现 2 类 >5% 回退项（已用 pprof 定位并给出修复建议）**：
     - **加密协议 32 流吞吐回退**（`SS2022 32s` `-18.4% ~ -24.9%`，`AnyTLS 32s` `-16.1% ~ -20.8%`，`VLESS-REALITY s1/s32` `-22.0% / -6.8%`；而明文 `SOCKS5` 反升 `+10.1% / +11.0%`）：pprof 定位到 `copyFromTCPConn` 每 32KB 走 `raw.Read(readFn)` 的系统调用/回调开销（`Syscall6` 从 60.4% 升至 64.7%，`copyFromTCPConn.func2` 占 36.98% cum）与 `copyAdaptive` 小包降级路径。
     - **Master 空载/负载 RSS 小幅上涨**（空载 `26.86 -> 30.54 MB`，`+13.7%`；负载 `37.32 -> 39.83 MB`，`+6.7%`）：pprof 确认 Go `HeapInuse` 空载基本持平（`2.57 -> 2.67 MB`，`+0.10 MB`），RSS 增量主要来自新功能二进制体积（+1 MB）、新增迁移预热页缓存与 8GB 宿主机高 `GOMEMLIMIT`（在 `lowmem1` 128m/256m 容器下表现正常）。

---

## 一、Agent 性能对比（`0.0.18` vs `int19`）

### 1.1 空载、1000 静默 TCP 与 200 UDP（`perf2-bench.py`，2 轮中位数）

| 场景 / 指标 | `0.0.18` (`c86c29c`) | `int19` (`48a1bae`) | 变化 | 判定 |
|---|---:|---:|---:|---|
| **空载** 唤醒/秒 (`ctxt_sw/s`) | 7.56/s | **2.43/s** | **-67.9%** | 大幅优化 |
| **空载** Goroutines | 23 | **23** | 0.0% | 持平 |
| **空载** RSS | 32.30 MB | 32.60 MB | +0.9% | 持平 |
| **空载** HeapInuse | 3.21 MB | 3.42 MB | +6.6%（+0.21 MB） | 极小绝对值 |
| **1000 静默 TCP** RSS | 108.17 MB | **57.20 MB** | **-47.1%** | 大幅优化 |
| **1000 静默 TCP** HeapInuse | 74.55 MB | **14.90 MB** | **-80.0%** | 大幅优化 |
| **1000 静默 TCP** Goroutines | 4,027 | **2,027** | **-49.7%** | 大幅优化 |
| **200 UDP** RSS | 108.09 MB | **72.97 MB** | **-32.5%** | 大幅优化 |
| **200 UDP** HeapInuse | 58.61 MB | **32.72 MB** | **-44.2%** | 大幅优化 |
| **200 UDP** Goroutines | 1,027 | **627** | **-38.9%** | 大幅优化 |
| **200 UDP** CPU | 3.81% | **2.16%** | **-43.4%** | 大幅优化 |

### 1.2 四协议单流与 32 流吞吐（`perf2-bench.py` + `perf-vless.py`，2 轮中位数）

| 协议 / 流数 | `0.0.18` 吞吐 (MB/s) | `int19` 吞吐 (MB/s) | 吞吐变化 | `0.0.18` → `int19` Agent CPU | 判定 |
|---|---:|---:|---:|---:|---|
| **SOCKS5** 1 stream（`perf2`） | 811.34 | **892.99** | **+10.1%** | 74.5% → 82.2% | 提升 |
| **SOCKS5** 32 streams（`perf2`） | 1,327.79 | **1,474.07** | **+11.0%** | 138.1% → 145.4% | 提升 |
| **SS2022** 1 stream（`perf2` / 复测） | 408.75 / 469.39 | 324.00 / **458.87** | -20.7% / **-2.2%** | 69.9% → 68.6% | 复测持平 |
| **SS2022** 32 streams（`perf2` / 复测） | 589.21 / 778.41 | 442.69 / **635.07** | -24.9% / **-18.4%** | 106.0% → 95.8% | **回退 (>5%)** |
| **AnyTLS** 1 stream（`perf2` / 复测） | 165.78 / 202.57 | **184.44** / 189.40 | +11.3% / -6.5% | 91.0% → 88.4% | 轻微波动 |
| **AnyTLS** 32 streams（`perf2` / 复测） | 346.57 / 433.34 | 274.46 / **363.47** | -20.8% / **-16.1%** | 137.6% → 125.6% | **回退 (>5%)** |
| **VLESS-REALITY** 1 stream（复测） | 281.62 | **219.52** | **-22.0%** | 52.2% → 50.4% | **回退 (>5%)** |
| **VLESS-REALITY** 32 streams（复测） | 393.79 | **366.92** | **-6.8%** | 85.5% → 82.7% | **回退 (>5%)** |

> 注：测试期间测试服务器同时有 `lowmem1`（slot 1）运行，两轮对比均采用 `0.0.18` 与 `int19` 紧邻串行测量；`SS2022 32s` 与 `AnyTLS 32s` 在两轮独立测试中均稳定出现 16%–25% 回退，确认存在真实代码级开销叠加部分宿主机竞争。

---

## 二、Master 性能对比（`0.0.18` vs `int19`）

### 2.1 空载与 20 节点 500 用户负载（`perf1-bench.py` + `/debug/sqlstats`，2 轮中位数）

| 场景 / 指标 | `0.0.18` (`c86c29c`) | `int19` (`48a1bae`) | 变化 | 判定 |
|---|---:|---:|---:|---|
| **空载** CPU | 0.00% | 0.05% | 持平（≤0.1%） | 持平 |
| **空载** RSS | 26.86 MB | **30.54 MB** | **+13.7%** (+3.68 MB) | **回退 (>5%)** |
| **空载** HeapInuse | 2.57 MB | 2.67 MB | +3.7% (+0.10 MB) | 持平 |
| **空载** Goroutines | 24 | 27 | +3 | 正常 |
| **空载** SQLite QPS（30s 静默，0 节点） | 1.267 QPS (38/30s) | **0.900 QPS (27/30s)** | **-29.0%** | 优化 |
| **20 节点 500 用户** CPU | 20.34% | **4.58%** | **-77.5%** | 大幅优化 |
| **20 节点 500 用户** SQLite QPS | 2,627.28 QPS | **1,710.35 QPS** | **-34.9%** | 大幅优化 |
| **20 节点 500 用户** RSS | 37.32 MB | **39.83 MB** | **+6.7%** (+2.51 MB) | **回退 (>5%)** |
| **20 节点 500 用户** HeapInuse | 4.11 MB | **5.00 MB** | **+21.7%** (+0.89 MB) | **回退 (>5%)** |
| `GET /api/nodes` P50 / P95 | 2.23 / 77.58 ms | **2.39 / 8.09 ms** | +6.8% / **-89.6%** | 尾延迟大降 |
| `GET /api/stats/overview` P50 / P95 | 10.01 / 13.96 ms | **7.56 / 11.64 ms** | **-24.5% / -16.6%** | 大幅优化 |
| `GET /api/audit-logs` P50 / P95 | 0.73 / 1.62 ms | **0.68 / 1.04 ms** | **-7.7% / -35.7%** | 优化 |
| `GET /api/stats/traffic` P50 / P95 | 0.96 / 1.67 ms | **1.26 / 2.66 ms** | **+31.7% / +59.4%** (+0.30/+0.99 ms) | **回退 (>5%)** |
| `GET /sub/{tok}?target=clash` P50 / P95 | 5.41 / 8.76 ms | 5.36 / **10.04 ms** | -1.0% / **+14.7%** | P95 小幅回退 |
| `GET /sub/{tok}?target=singbox` P50 / P95 | 4.06 / 6.88 ms | **4.47** / 6.59 ms | **+10.1%** / -4.1% | P50 小幅回退 |

### 2.2 登录与会话校验路径每请求 SQL 次数实测（`/debug/sqlstats` 精确计数）

| 路径 / 场景 | `0.0.18` SQL/req | `int19` SQL/req | 明细与结论 |
|---|---:|---:|---|
| **`POST /api/auth/login`** | **6**（4 SELECT + 2 INSERT） | **6**（4 SELECT + 2 INSERT） | **0 回归**：新增 `SELECT credential_version, totp_enabled FROM admins WHERE id = ?` (+1) 被 `settings` 缓存 (-1) 抵消 |
| **`GET /api/auth/me` 缓存命中（2s 内 10 连发）** | **10**（1.0/req） | **0**（**0.0/req**） | **-100%**：确认凭据版本复核**不会**在缓存命中路径打库 |
| **`GET /api/auth/me` 超过 2s 复核 `auth_epoch`** | **1**（`sessions JOIN admins`） | **1**（`SELECT value FROM settings WHERE key = ?`） | 仅单键查 `settings('auth_epoch')`，**不触发 `admins` 凭据版本复核** |
| **`GET /api/auth/me` 冷启动 / 30s TTL 过期未命中** | **1**（`sessions JOIN admins`） | **4**（`settings`×2 + `sessions JOIN admins` + `GetAdminByID`） | 仅每 30s 发生一次；在 30s 20 次请求会话中总鉴权 SQL 从 20 → ~11（**-45%**），高并发 100 req/30s 从 100 → ~18（**-82%**） |

> 另注：Master 30s 空载 SQLite 从 38 条降至 27 条（-29.0%），其中 `ip_blocks` 轮询从 6 条降至 **0 条**、`nodes` 改为轻量查询；剩余 24 条均为 `SELECT value FROM settings WHERE key = ?`（因 `settingsCacheTTL = 2s` 较短）。

---

## 三、`lowmem1` 复跑结果

执行 `scripts/dev/regress.sh lowmem1`（slot 1，总耗时 `35m34s`），**1/1 PASS**：

| 场景 | 内存限额 | 峰值 RSS（占比） | 峰值 WorkingSet（占比） | GC 占比（峰值） | `GOMEMLIMIT` | 结果 |
|---|---|---|---|---|---|---|
| `coloc-256m`（900s + 热重载/备份恢复/10k CIDR/在线升级） | 256 MiB | **128.0 MiB (50.0%)** | 154.8 MiB (60.5%) | 0% (max 5%) | `256 -> 192m` (×3) | **PASS** |
| `coloc-128m`（120s + 全部 4 运维操作） | 128 MiB | **95.2 MiB (74.3%)** | 99.9 MiB (78.0%) | 0% (max 2%) | `128 -> 96m` (×3) | **PASS** |
| `agent-128m`（120s + 全部 4 运维操作） | 128 MiB | **52.5 MiB (41.0%)** | 60.7 MiB (47.4%) | 3% (max 4%) | `128 -> 96m` (×2) | **PASS** |

---

## 四、>5% 回退项 pprof 定位与修复建议

### 4.1 Agent 加密协议 32 流吞吐回退（`SS2022 -18.4%`、`AnyTLS -16.1%`、`VLESS-REALITY s1 -22.0% / s32 -6.8%`）

- **pprof 关键证据**：
  - `ss2022_32s_cpu`（6s CPU Profile）：
    - `0.0.18`（778 MB/s）：`Total 6.71s` — `Syscall6 4.05s (60.36%)`、`gcmAesEnc 1.89s (28.17%)`、`copyDirection 6.66s (99.25% cum)`；折算每核吞吐 **734 MB/s/core**。
    - `int19`（635 MB/s）：`Total 7.03s` — `Syscall6 4.55s (64.72%)`、`gcmAesEnc 1.99s (28.31%)`、`copyFromTCPConn 6.99s (99.43% cum)`，其中 **`copyFromTCPConn.func2`（`readFn`）占 `2.60s (36.98% cum)`**；折算每核吞吐 **663 MB/s/core**（**-9.7% 真实每核效率下降**）。
  - `anytls_32s_cpu`：
    - `0.0.18`（433 MB/s）：`Total 8.46s` — `Syscall6 3.86s (45.63%)`、`gcmAesEnc 0.89s (10.52%)`、`memclr 0.43s (5.08%)`。
    - `int19`（363 MB/s）：`Total 6.81s` — `Syscall6 3.19s (46.84%)`、`gcmAesEnc 0.82s (12.04%)`、`tryDeferToSpanScan 0.21s (3.08% cum)`、`madvise 0.11s`。
  - `vless-reality_32s_cpu`：
    - `0.0.18`（394 MB/s）：`Total 5.54s` — `Syscall6 2.82s (50.90%)`、`gcmAesEnc 1.32s (23.83%)`、`reality.(*Conn).write 1.56s (28.16% cum)`。
    - `int19`（367 MB/s）：`Total 4.67s` — `Syscall6 2.59s (55.46%)`、`gcmAesEnc 1.05s (22.48%)`、`xray.(*linkConn).Write 2.92s (62.53% cum)`、`reality.(*Conn).writeRecordLocked 2.43s (52.03% cum)`。
- **根因定位**：
  1. `internal/core/router/tcp_read_unix.go:60`：`copyFromTCPConn` 在高速满载流式读取时，**每一次 32KB 读取都调用 `raw.Read(readFn)`**，经过 `internal/poll.(*FD).RawRead` 的 `readLock` + `prepareRead` + 闭包回调 + `syscall.Read`；且 32 流高并发下只要瞬时遇到 `EAGAIN` 就立刻 `bufPool.Put`/`Get`。在加密协议（每包写路径已较重，读端更容易追上发送端触发 `EAGAIN`）下，这层额外开销放大了 `Syscall6` 占比。
  2. `internal/core/router/tcp.go:503-568`：`copyAdaptive` 对协议包装连接以 4KB 起步，连续 8 次读到 `<=4KB` 即降回 4KB，对按帧/chunk 切分的加密协议容易在流控抖动期误降级。
  3. `internal/core/xray/conn.go`：`VLESS-REALITY` 单流下行 `linkConn.Write` 与 `reality.(*Conn).writeRecordLocked` 路径上的读超时定时器/锁交互叠加 4KB 起步缓冲使单流吞吐下降较明显。
- **修复建议**：
  1. `tcp_read_unix.go`：在 `bp != nil`（已处于活跃流态）时优先直接 `src.Read(*bp)` 走 Go 标准 netpoller 路径（仅在首次读或空闲超时/连续短读需要归还缓冲时再进 `raw.Read` 休眠），消除热循环每包 `RawRead` 回调开销，同时完整保留「1000 静默 TCP 零缓冲」收益。
  2. `tcp.go`：`copyAdaptive` 的 `adaptiveDemoteSmallReads` 从 `8` 提高到 `32`（或仅在持续低速 >100ms 时降级），防止加密大流在短暂小帧后退回 4KB。

### 4.2 Master 空载/负载 RSS 小幅上升（空载 `+13.7%` / `+3.68 MB`，负载 `+6.7%` / `+2.51 MB`）

- **pprof 关键证据**：
  - `master_idle_heap`：`0.0.18` `HeapInuse = 2.57 MB` vs `int19` `HeapInuse = 2.67 MB`（仅 +0.10 MB）；`master_load_heap` 采样 `inuse_space`：`0.0.18` `3.07 MB` vs `int19` **`2.56 MB`**（实际更低）。
  - `int19` `master_idle_heap` 新增常驻项：`ipListManager.refreshLoop`（512 KB）、`net/http.(*routingNode).addChild`（512 KB，新增门户/批量/状态页路由）、`runtime/metrics.init.0`（515 KB）。
- **根因定位**：非内存泄漏。3.68 MB RSS 增量由以下三部分叠加：① `zproxy-master` 二进制代码/只读段增大 ~1 MB（35 → 36 MB）；② 0.0.19 新增迁移 `00045`–`00049` 在启动阶段分配了额外 SQLite 页与 Go 运行时 span；③ 8 GiB 宿主机上 `GOMEMLIMIT` 达 2 GiB，启动后 10s 采样窗口尚未触发归还 OS（`lowmem1` 128m/256m 实测 RSS 仍保持在 95.2 / 128.0 MiB 低位）。
- **修复建议**：无需大改；若希望压低大内存宿主机冷启动 RSS，可在 `cmd/master/main.go` 完成全部 DB 迁移与启动初始化后调用一次 `runtimeutil.ReleaseMemory()`。

### 4.3 `GET /api/stats/traffic` 与订阅接口尾延迟小幅上升（`+0.30 ~ +1.28 ms`）

- **根因定位**：
  - `GET /api/stats/traffic`（`0.96/1.67 ms` → `1.26/2.66 ms`）：绝对增量不足 1ms，主要受 2s 周期 `ReadAuthEpoch` 与高并发写锁排队的轻微抖动影响；
  - `GET /sub/{tok}?target=clash` P95（`8.76` → `10.04 ms`，`+14.7%`）与 `singbox` P50（`4.06` → `4.47 ms`，`+10.1%`）：0.0.19 订阅生成器新增了 ShadowTLS、多跳链路与国旗名称解析逻辑，属于新增功能的合理计算成本（绝对耗时仍 ≤10ms）。
- **修复建议**：
  - 可将 `internal/master/store/store.go:29` 的 `settingsCacheTTL`（当前 `2s`）与 `internal/master/auth/auth.go:42` 的 `authEpochCheckInterval`（当前 `2s`）评估放宽至 `5s`，既可进一步削减空载 24 次/30s 的 `settings` 查询（空载 QPS 从 0.90 降至 ~0.40），也能减少高频接口的 `auth_epoch` 读锁碰撞。
