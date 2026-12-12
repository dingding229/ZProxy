# TRAFFIC-V1：流量计费链路核心正确性修复设计

> 关联审核条目：`docs/tasks/CODEX-V1-AUDIT.md` 中的 **H05、H06、H07、M14、M15、M16、M30**。
> 目标：在不破坏新旧 Agent（0.0.15/0.0.16）与新旧主控双向兼容的前提下，保证断线、崩溃重启、平滑升级、跨日/跨月/换套餐与超大批次场景下的流量入账精确性。

## 1. 核心数据结构与磁盘 Spool 格式（H05 / H06 / H07 / M15 / M30）

### 1.1 每代独立 Spool 目录（`DataDir/traffic-spool/`）

原实现将所有未确认流量和序号水位分别写入单文件 `pending-traffic.json` 与 `traffic-last-seq`，存在父子进程共写竞争（H07）以及水位与队列非原子提交（M30）。新实现改为目录级 Spool：

- **增量 WAL + 周期压缩（R-09）**：
  - 首次落盘生成 checkpoint `traffic-spool/active-<genID>.json`，后续每次 30s 采样（`op:"add"`）与 ACK（`op:"ack"`，约 55 B）仅追加写入 `traffic-spool/active-<genID>.wal`（NDJSON + `fsync`），不再每 30s 全量重写整个离线队列；
  - 仅在 WAL 累积满 `120` 条操作（约 1 小时）或 `4 MiB`，或发生整桶压缩 / `NackResplit` / 交接接管时，执行一次原子 checkpoint 压缩并清理 `.wal`；
  - 写放大对比（离线 7 天、30s 采样 = 2,880 次/天）：
    - **200 活跃用户**：全量重写 ~28.8 GiB/天 → WAL + 小时压缩 **~285 MiB/天**（约 45 MiB WAL + 240 MiB checkpoint，降 **~100×**）；
    - **2,000 活跃用户**：全量重写 ~245 GiB/天 → WAL + 小时压缩 **~1.1 GiB/天**（约 464 MiB WAL + 672 MiB checkpoint，降 **>200×**）。
- **降级尽力兼容（R-06）**：
  - 每次 checkpoint 压缩、`Close()`、`SealDrainHandoff()` 均同步更新 `<DataDir>/traffic-last-seq`，保证降级/回滚回旧版 Agent 后 `seq` 水位不回退；
  - 触发 `OnDowngrade` 时调用 `ExportLegacyForDowngrade()`，将当前未确认队列按旧版格式（`batches[0]` 为顶层、`batches[1:]` 聚合入 `buffered`）导出至 `<DataDir>/traffic-pending.json`。
  - **单写者保证**：每个 Agent 进程仅写入自己的 `active-<genID>.json`，绝不与其他进程共享写路径。
  - **水位与队列原子提交**：`last_seq` 与 `batches` 放在同一个 JSON 文件中，通过 `WriteFileAtomicSync` 原子落盘并 `fsync`。即使 `batches` 为空也不删除该文件，确保 `last_seq` 水位永不丢失、错误绝不被吞（M30）。
- **交接封账文件**：`traffic-spool/handoff-<genID>-<phase>.json`
  - 平滑升级时，父进程在 `Switchover` 启动子进程前将既有未确认队列封账为 `handoff-<parentGen>-pre.json`（保留在途批次的原始 `Seq` 与 `sent=true` 语义，确保不重复入账）。
  - 父进程排空旧连接后，将排空期间新产生的流量（从未发往主控）封账为 `handoff-<parentGen>-drain.json`（标记 `unsent=true`）。
  - 子进程启动时及周期性扫描 `handoff-*.json`：
    - 对 `unsent=false` 的 `pre` 交接文件，原样保留原 `Seq` 排入队列前端，先于子进程自身新批次发送；
    - 对 `unsent=true` 的 `drain` 交接文件，为其中每批分配严格大于当前 `last_seq` 的新 `Seq` 并排入队列，避免被主控 `last_traffic_seq` 误判为旧序号。
  - 若升级切换失败（子进程未 READY），父进程在 `RecoverSwitchover` 中回收 `handoff-<parentGen>-pre.json`，不丢数据。
- **崩溃遗留与运行期孤儿接管（`flock` 防 PID 复用）**：
  - 每个世代对其旁路锁文件 `traffic-spool/active-<genID>.lock` 持有独占非阻塞文件锁 `flock(LOCK_EX|LOCK_NB)` 直至退出或 `SealDrainHandoff()` 完成；`pid` 字段仅用于日志诊断，绝不以 `kill(pid, 0)` 判定存活（彻底消除容器重启或升级后 PID 复用导致的永久卡死）。
  - 启动时及运行期每次 `Pending()` / `Collect` / `Ack` 均周期性扫描其他 `active-*.json`：尝试对其 `.lock` 执行 `flock(LOCK_EX|LOCK_NB)`，拿不到说明原持有者存活（如平滑升级排空中的父进程，绝不抢占），拿得到说明原持有者已死，立即接管水位与未确认批次并清理旧 `.json` 与 `.lock`。
  - 若存在旧版 `pending-traffic.json` / `traffic-last-seq`（从 0.0.15/0.0.16 升级而来），同样原子接管并清理，且在运行期持续扫描以兼容旧父进程排空后写入的 `traffic-pending.json`。

### 1.2 Spool 文件 Schema

```json
{
  "version": 2,
  "gen_id": "1733980000000-12345",
  "pid": 12345,
  "last_seq": 1733980030000,
  "unsent": false,
  "batches": [
    {
      "seq": 1733980030000,
      "time": 1733980030,
      "sent": true,
      "items": [...],
      "forwards": [...],
      "conn_events": [...],
      "conn_events_dropped": 0,
      "outbounds": [...],
      "rule_hits": [...],
      "net_snapshots": [
        {"time": 1733980030, "rx_total": 1000, "tx_total": 2000}
      ]
    }
  ]
}
```

### 1.3 错误分类与可恢复降级（M30）

- 区分 **`ErrCorruptSpool`**（JSON 语法/结构损坏）与**临时 I/O 错误**（`EACCES`、`ENOSPC`、`EIO` 等）。
- 仅对 `ErrCorruptSpool` 将损坏文件改名隔离为 `<file>.corrupt.<ts>` 并重新初始化。
- 遇到临时 I/O 错误时，**不改名不删除原文件，也不永久退化为无路径内存模式**；Reporter 保持目标目录路径并置 `degraded=true`（暴露 `Degraded()` 与 `LastPersistErr()`，输出结构化日志供 `log.report` 采集），后续每次采样/ACK 自动重试落盘与补读，I/O 恢复后自动退出降级状态。

## 2. 批次切分、序号与时间桶（H05 / H06 / M15）

### 2.1 进程级采集与 WS 发送解耦（H06）

- 流量采集（含代理流量、Snell nftables、端口转发流量/连接事件、出站流量、规则命中、网卡累计快照）移至 `Client.Run(ctx)` 级别的独立协程，与单次 WS 会话（`runOnce`）解耦。
- WS 断开期间，采集协程继续按周期采样并落盘到 Spool 队列；WS 仅负责从队头取批次发送、接收 `traffic.ack` / `traffic.nack` 并推进队列。

### 2.2 按条数与编码字节数分批（H05）

- Agent 端**移除对计费键（`items`、`forwards`、`outbounds`、`rule_hits`）的静默丢弃上限**。
- 每次采样入队时，按以下双上限切分为多批，每批独立分配单调递增 `Seq`，共享该次采样的原始 `Time`：
  - 单批条数上限：`items <= 2048`、`forwards <= 2048`、`outbounds <= 2048`、`rule_hits <= 2048`、`conn_events <= 1000`（远低于主控 4096 上限）；
  - 单批 JSON 编码字节上限：`<= 512 KiB`（远低于 1 MiB WS 帧上限，为 `Envelope` 与 `Online` 留足余量）。
- **主控超限拒绝**：主控收到任一计费维度超过 `4096` 的 `traffic.report` 时，**严禁截断前缀后返回 `traffic.ack`**；若 Agent 声明了 `traffic.v2` 能力，返回 `traffic.nack`（`reason: "batch_too_large"` 附带各维度上限），否则返回 `error`（`code: "traffic_batch_too_large"`）。Agent 收到 `traffic.nack` 后将队头批次按主控上限重新拆分并分配新 `Seq` 持久化重发。

### 2.3 有界队列与原始时间桶合并（H06 / M15）

- **最长补报窗口（7 天，与主控 H13 8 天历史授权窗口对齐）**：Agent 本地 `DefaultMaxBackfillAge = 7 * 24h`。在 `Pending()`、入队与交接时自动淘汰超过 7 天的过期离线批次（累计至可观测的 `ExpiredStats()`），保证 Agent 补报严格不超过 7 天，避免超出主控 H13 8 天持久化授权窗口被过滤或污染当前账期。
- **同小时桶有界合并、FIFO 溢写与最坏体积估算（R-03 / R2-03 / N23）**：内存队列硬上限默认 `maxQueuedBatches = 512`。超过上限时，保持在途队头 `batches[0]` 不可变，仅对 `batches[1:]` 按**同 UTC 小时时间桶（`t / 3600`）**从最老桶起全量去重聚合后再调用 `splitBatch` 重切分（并重排尾部 `Seq` 保证严格递增），**绝不跨小时、跨天或全尾部合并**，以保证主控按小时计费桶差分入账时在线逐批与离线压缩结果严格一致；同小时聚合后仍超 `512` 批的尾部批次由 `spillOverflowLocked` 按 FIFO 溢写至磁盘分段文件，内存队列保持有界且绝不丢弃计费字节。
  - **2,000 活跃用户 × 7 天（168 小时）最坏体积**：每小时聚合后 `2,000 <= 2,048` 仅占 1 批，7 天共 **168 批**（远低于 512 上限），单批 ~165 KiB，磁盘最坏约 **27.7 MiB**、常驻内存约 **40 MiB**；即便 2,500 活跃用户 × 7 天也仅 `168 × 2 = 336` 批（约 34 MiB），彻底杜绝 OOM。
- **队列 `Seq` 单调与在途不变性（R-01 / R-04 / R-05 / R-07）**：
  - 任何时刻队列严格满足 `batches[0].Seq < batches[1].Seq < ... <= lastSeq`；
  - `NackResplitEx` 拆分队头后同步为 `batches[1:]` 重排严格递增的新 `Seq`；
  - 不可再拆分批次收到 `traffic.nack` 时走有界指数退避（默认最多 3 次），耗尽后隔离至 `traffic-spool/rejected-<seq>-<ts>.json` 并打印 Error（经 `log.report` 上报主控 `error_logs`），立即解除队列阻塞；
  - 接管旧版 `traffic-pending.json` 复用 `adoptLegacyPendingLocked` 保留原 `st.Seq`（防双倍计费）；接管死父 `active-*.json/.wal` 时，若队头尚未发送则按 `Seq` 有序归并，若队头已在途则追加至尾部并重排递增 `Seq`，绝不插到在途 `batches[0]` 之前。
- 队头批次（`batches[0]`，已发送在途）**严格不可变**，绝不与后续采样合并。
- 当未发送队列超过 `maxQueuedBatches` 时，实际执行规则如下（与 `internal/agent/traffic/split.go` / `reporter.go` 一致）：
  1. 先按 7 天补报保留窗口淘汰超期离线批次（`pruneExpiredLocked`）；
  2. 仅对未发送尾部（`batches[1:]`）按同 UTC 小时桶（`t / 3600`）从最老桶起整桶聚合并重切分，严格不跨小时或跨天合并；
  3. 若同小时聚合后仍超过 `maxQueuedBatches`，按 FIFO 将超限尾部批次溢写到磁盘分段文件（`spillOverflowLocked`），待队头陆续 ACK 后按序回填，**绝不丢弃有效计费字节**。

## 3. 主控入账、单事务与历史套餐计费（M14 / M15）

### 3.1 全维度单事务入账（M14）

- 将 `outbound_traffic_daily`、`route_rules.hit_count` 与 `RecordNodeNetCounterSnapshots`（R-08）全部移入 `IngestTrafficReportFullWithNet` 的同一个 SQLite 事务（与主流量、套餐扣费、转发、连接日志及 `nodes.last_traffic_seq` 原子提交）。
- 任意维度失败则整笔回滚，主控不发 `traffic.ack`，等待 Agent 重发同一 `Seq`。
- 重连瞬间若 Agent 尚有待补报历史流量（`HasPending()==true`），心跳暂不附带 `NetRxTotal/NetTxTotal`（R-02），避免主控先推进 `nodes.last_net_at` 跳过后续历史 `NetSnapshots`。
- 若无历史有效套餐且采样时刻早于当前唯一候选套餐 `starts_at` 超过 5 分钟（如旧套餐被硬删除，R-10），保留明细但跳过当前套餐扣费。

### 3.2 时间窗口策略与历史套餐归属（M15）

主控对 `TrafficReport.Time` 执行三段式策略（同步写入 `docs/DESIGN.md`）：

| 报告时间 `reportTime` 范围 | 处理方式 |
|---|---|
| `<= 0`（缺失/非法） | 使用主控当前时间 `masterNow`，记录警告日志 |
| `> masterNow + 5m`（异常未来时间） | 钳位至 `masterNow` 并记录警告，禁止记入未来账期 |
| `[masterNow - 7d, masterNow + 5m]`（正常与合法补报） | **保留原始 `reportTime`**，按原始时间桶写入小时/日表与当时有效套餐周期（严格落在主控 H13 8 天历史授权窗口内） |
| `< masterNow - 7d`（超 7 天过旧补报/损坏时钟） | 记录告警；按原始时间写入明细表，**跳过当前活跃套餐扣费**，绝不静默改记到 `masterNow` 污染当前账期 |

**历史有效套餐选择**：在 `chargeTrafficItemsTx` 中按 `reportTime` 判断套餐当时是否生效：
- 优先选择在 `reportTime` 时刻有效的套餐：`starts_at <= reportTime` 且 `(expires_at == 0 || reportTime < expires_at)` 且 `(deactivated_at == 0 || reportTime < deactivated_at)`（非 active 且 `deactivated_at == 0` 时回退 `reportTime <= updated_at`），同层按 `priority ASC, id ASC`；
- 仅在无严格命中（例如轻微时钟偏差）时，回退至原候选排序逻辑。
- 选中套餐后，以 `CalcPeriodWindow(plan, reportTime, loc)` 计算对应历史周期并记入 `user_plan_usage`。

## 4. 网卡分时快照与多周期归档（M16）

- **Agent 网卡快照**：进程级采样循环采集网卡开机累计字节（`NetRxTotal`, `NetTxTotal`），随 `TrafficReport.NetSnapshots` 持久化并顺序上报（队列合并时按小时保留每个小时的末次快照，保证离线跨多日仍能精确分摊到每一天）。
- **主控分摊与不可分摊标记**：
  - 新增迁移 `00050_traffic_v1.sql`：为 `node_traffic_daily` 增加 `unapportioned INTEGER NOT NULL DEFAULT 0`。
  - 主控按时间序消费 `NetSnapshots`，逐段计算差值写入各自 `DayStartUnix(snap.Time, loc)`。
  - 若旧 Agent（无快照）或单步间隔跨日且超过 1 小时（`DayStart(now) > DayStart(prev) && now - prev > 3600`），该日增量仍记入接收日，同时置 `unapportioned = 1` 并在节点额度报表 `NodeQuotaDailyPoint.Unapportioned` 中明确标注。
- **按边界逐周期归档**：`EvaluateNodeQuota` 在 `pStartUnix > node.QuotaPeriodStart` 时按 `QuotaPeriodBounds` 逐周期循环归档每个已结束周期（校准值 `quota_calib_bytes` 仅计入首个旧周期，后续空周期校准值为 0），设迭代上限防脏数据死循环。

## 5. 双向兼容策略

| 组合 | 行为 |
|---|---|
| **新 Agent ↔ 新主控** | 双方握手交换 `CapTrafficV2`（`traffic.v2`），启用全部能力：分批、`traffic.nack` 拆分重试、网卡分时快照、历史时间桶与单事务全维度入账。 |
| **旧 Agent（0.0.15/0.0.16）↔ 新主控** | 旧 Agent 不声明 `traffic.v2`、不发 `net_snapshots`；新主控正常单事务入账并回 `traffic.ack`。若旧 Agent 发送超 4096 项的报告，新主控拒绝部分截断并返回 `error(traffic_batch_too_large)`（不发假 ACK）。旧 Agent 离线跨日重连的网卡差值自动标 `unapportioned = 1`。 |
| **新 Agent ↔ 旧主控** | 新 Agent 依然按 `<= 2048` 项与 `<= 512 KiB` 分批发送标准 `traffic.report`（旧主控忽略未知字段 `net_snapshots`），旧主控正常入账并回 `traffic.ack`，新 Agent 按序推进队列。 |
