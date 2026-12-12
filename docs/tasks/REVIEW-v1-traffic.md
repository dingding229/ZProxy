# TRAFFIC-V1 独立复审报告

- **审查对象**：`.wt/w16` 分支 `codex2`（commit `64ae032`，相对 `int19` 的全部 28 个文件改动）
- **参考设计**：`.wt/w16/docs/tasks/TRAFFIC-V1.md`
- **复审方式**：只读逐文件源码审查 + 测试服务器 `-race` 单测验证 + `0.0.18` / `0.0.19 (codex2)` 双向真实容器兼容实测
- **总体结论**：架构方向正确（`traffic-spool/` 每代独立文件 + `flock` 判活 + 进程级定时采样 + 单事务 `IngestTrafficReportFull` + `traffic.v2` 协商与向前/向后兼容实测均通过），但在**合入 `int19` 前有 5 项高危缺陷必须修复**（其中 3 项会导致直接丢账或重复入账，1 项使 M16 离线网卡分摊失效，1 项在活跃用户 >2048 离线时导致 spool/内存无上限膨胀）。

---

## 问题总览

| 编号 | 严重度 | 维度 | 位置（`codex2`） | 一句话摘要 |
|---|---|---|---|---|
| **R-01** | **高** | 正确性（NACK 状态机） | `internal/agent/traffic/reporter.go:952-962` | `NackResplit` 给拆分后的子批分配了大于后续未发批次的新 `Seq`，导致主控把 `batches[1:]` 全部当旧 `seq` 静默丢账 |
| **R-02** | **高** | 正确性（`net_snapshots` 分摊） | `internal/agent/client/session.go:157,167`、`internal/master/hub/session_dispatch.go:181-217,424-439`、`internal/master/store/node_quota.go:378` | 重连瞬间 `heartbeat` 抢在 `traffic.report` 之前落库，把离线多日网卡流量一次性记到重连当天并推进 `last_net_at`，导致后续 `net_snapshots` 全部被跳过 |
| **R-03** | **高** | 资源上限（离线 spool/内存） | `internal/agent/traffic/split.go:545-588` | `coalesceTailBatches` 仅做相邻两两合并；单次采样 >2048 活跃条目拆成多批后相邻两批均超限，`maxQueuedBatches=512` 完全失效，离线 7 天 OOM + 数 GiB 写盘 |
| **R-04** | **高** | 平滑升级（旧父→新子） | `internal/agent/traffic/reporter.go:593-611` | `adoptHandoffsLocked` 接管旧版 `0.0.15/0.0.16` 父进程的 `traffic-pending.json` 时丢弃原 `st.Seq` 强行分配新 `Seq`，若旧父已入账未收 ACK 则**重复计费** |
| **R-05** | **高** | 平滑升级（handoff 顺序） | `internal/agent/traffic/reporter.go:395-430,553-579,808` | `adoptSpoolFileLocked` 允许将更小 `Seq` 追加到更大 `Seq` 之后（死父 `active-*.json` 接管）或把 `pre` 插到在途 `batches[0]` 之前，造成丢账或破坏在途 ACK 匹配 |
| **R-06** | **中** | 平滑升级（新版降级回旧版） | `cmd/agent/main.go:323,351`、`internal/agent/traffic/reporter.go:388-390,766-863` | 新版启动删了 `traffic-last-seq` 且新数据只在 `traffic-spool/`，降级/崩溃回滚回 `0.0.15/0.0.16/0.0.18` 后旧 Agent 看不到新 spool 中的所有待报与排空流量 |
| **R-07** | **中** | 正确性（NACK 边界） | `internal/agent/client/handlers.go:323-332`、`internal/agent/traffic/reporter.go:949-951` | 不可再拆分的单条超限批收到 `traffic.nack` 后，`handleTrafficNack` 立即清零 `trafficInFlightSeq` 并 `notifyTrafficSend()`，形成无退避死循环并永久堵死队列 |
| **R-08** | **中** | 正确性（事务原子性） | `internal/master/hub/session_dispatch.go:408-450` | `RecordNodeNetCounterSnapshots` 在 `IngestTrafficReportFull` 提交之后的独立事务执行；若该步失败或主控崩溃，已 ACK 或重试时 `applied=false` 导致快照丢失 |
| **R-09** | **中** | 资源（SSD 写放大） | `internal/agent/traffic/reporter.go:969-995` | 每次入队/ACK 全量重写并 `fsync` 整个 `active-<genID>.json`；在线每日 5,760 次 `fsync`，离线 7 天 200 用户下每 30s 重写 ~10 MiB，每日写入约 28.8 GiB（7 天 ~200 GiB） |
| **R-10** | **低** | 正确性（套餐硬删除边界） | `internal/master/store/user_plans_usage.go:736-742` | 旧套餐被硬删除（`DELETE FROM user_plans`）且新套餐在 `T_switch` 创建后，`t < starts_at` 的历史补报因无其它候选仍会落入新套餐扣费 |

---

## 一、正确性审查

### R-01 [高] `NackResplit` 拆分队头后产生 `Seq` 倒挂，导致后续未发送批次全部被主控静默丢弃

- **位置**：`internal/agent/traffic/reporter.go:952-962`
- **触发条件**：
  1. 队列中有至少 2 个批次：`[B0(seq=1000), B1(seq=1001), B2(seq=1002)]`（`r.lastSeq = 1002`）。例如离线恢复或单次大采样拆分出 3 批。
  2. Agent 发送队头 `B0(seq=1000)`，主控因其超过当前限制返回 `traffic.nack`。
  3. Agent 调用 `NackResplit` 将 `B0` 拆成 `S0, S1`，代码给 `S0, S1` 分配新 `Seq`：`S0(seq=1003), S1(seq=1004)`，然后直接拼接 `rest := r.batches[1:]`：
     ```go
     // reporter.go:952-962
     for i := range subs {
         seq := r.nextSeqLocked(now)
         subs[i].Seq = seq
         r.lastSeq = seq
     }
     rest := r.batches[1:]
     next := make([]trafficBatch, 0, len(subs)+len(rest))
     next = append(next, subs...)
     next = append(next, rest...)
     r.batches = next
     ```
  4. 队列变为 `[S0(1003), S1(1004), B1(1001), B2(1002)]`。
- **后果**：
  - `S0(1003)`、`S1(1004)` 依次入账后，主控 `nodes.last_traffic_seq` 推进到 `1004`。
  - Agent 接着发送 `B1(1001)`、`B2(1002)`。主控 `store/traffic.go:238` 执行 `if int64(seq) <= lastSeq { return false, nil }`，认为它们是重复包并照常返回 `traffic.ack`。
  - Agent 收到 ACK 后删除 `B1, B2`——**`B1, B2` 内的全部流量永久静默丢失，且两端均无错误日志**。
  - 注：H 的单测 `TestH05_SplitByEncodedBytesAndNackResplit`（`traffic_v1_test.go:136-148`）遍历队列时漏掉了 `b.Seq > prevSeq` 断言，因此未捕获该 bug。
- **建议修法**：
  - 由于 `batches[1:]` 从未发往主控（Agent 单在途窗口只发 `batches[0]`），`NackResplit` 给 `subs` 分配完新 `Seq` 后，必须顺次为 `rest` 中每一批重新分配严格递增的 `Seq`（并更新 `r.lastSeq`）。
- **复现单测**：见附录 `TestReview_R01_NackResplitCausesSeqInversion`。

### R-02 [高] 重连时 `heartbeat` 抢跑推进 `last_net_at`，导致 M16 `net_snapshots` 跨日分摊失效

- **位置**：
  - `internal/agent/client/session.go:157,167`（先起 `startHeartbeatWorker`，再起 `startTrafficSender`）
  - `internal/master/hub/session_dispatch.go:181-217,424-439`
  - `internal/master/store/node_quota.go:378`
- **触发条件**：
  1. 节点离线 3 天（Day 1 ~ Day 3），`traffic-spool` 中累积了 Day 1、Day 2、Day 3 的多个批次及其 `NetSnapshots`。
  2. Day 4 网络恢复，Agent 建立 WS 会话。`startHeartbeatWorker` 立即发送首条 `heartbeat`（携带 Day 4 当前网卡累计值 `NetRxTotal/NetTxTotal`）。
  3. 主控 `handleHeartbeat`（`session_dispatch.go:181-217`）检查 `!s.hasFlushedNet`，立即调用 `RecordNodeNetCounters(..., now=Day4)`：
     - 将 Day 1 ~ Day 4 整整 3 天的增量一次性写入 Day 4 的 `node_traffic_daily`（`unapportioned=1`），并把 `nodes.last_net_at` 更新为 `Day 4`。
  4. 几毫秒后（或第 2 批及之后），`handleTrafficReport` 调用 `RecordNodeNetCounterSnapshots`，其中 `node_quota.go:378`：
     ```go
     if prevAt > 0 && snap.Time < prevAt {
         continue
     }
     ```
     Day 1 ~ Day 3 的所有历史快照全部满足 `snap.Time < Day 4`，被静默跳过。
  5. 即使第 1 批 `traffic.report` 侥幸抢在 `heartbeat` 之前，只要重连待补报队列有多个批次且 `heartbeat` 在批间到达（或 `netFlushMinInterval` 触发），后续批次的历史快照同样会被丢弃。
- **后果**：
  - M16 离线跨日/跨周期网卡流量分摊在真实重连场景下大概率失效，离线多日流量依然全部堆到重连当天并标记 `unapportioned=1`。
- **建议修法**：
  - Agent 侧：在 `c.reporter.HasPending()` 为 true（存在待补报历史队列）时，`heartbeat` 暂不附带 `NetRxTotal/NetTxTotal`（或置零/跳过本次网卡上报），待 `traffic.report` 队列清空后再由 `heartbeat` 接管实时网卡计数；
  - 同时主控侧在 `hasTrafficV2` 会话首次收到 `heartbeat` 时，也可等待短暂宽限或优先信任 `traffic.report` 的 `NetSnapshots`。

### R-07 [中] 不可拆分批次收到 `traffic.nack` 时死循环重试并永久阻塞队列

- **位置**：`internal/agent/client/handlers.go:323-332`、`internal/agent/traffic/reporter.go:949-951`
- **触发条件**：
  - 队头批次 `batchEntryCount(&head) <= 1`（例如单条记录本身触发主控 NACK，或仅含超长 `NetSnapshots` 而 `halveBatch` 未覆盖的维度，或主控返回了一个非拆分类 NACK 原因）。
  - `NackResplit` 返回 `split=false, err=nil`。
  - `handlers.go:328-331` 判断 `if split || c.trafficInFlightSeq.Load() == nack.Seq`，由于后半条件为 true，立即把 `trafficInFlightSeq` 清零并调用 `c.notifyTrafficSend()`，**无任何退避地瞬间重发同一个 `seq`**。
- **后果**：
  - Agent 与主控之间陷入毫秒级 `traffic.report` ↔ `traffic.nack` 死循环，打满日志与 CPU，且队列中所有后续正常流量永久被队头阻塞。
- **建议修法**：
  - 当 `split == false` 时，不要立即 `notifyTrafficSend()`：应走指数退避重发（或区分不可恢复的 `reason` 进行隔离/丢弃超限坏记录并告警），至少等待下个发送周期或退避计时器。

### R-08 [中] `RecordNodeNetCounterSnapshots` 不在 `IngestTrafficReportFull` 事务内

- **位置**：`internal/master/hub/session_dispatch.go:408-450`
- **触发条件**：
  1. `IngestTrafficReportFull` 成功提交，更新了 `nodes.last_traffic_seq = rep.Seq`。
  2. 紧接着调用 `RecordNodeNetCounterSnapshots` 时因 SQLite `SQLITE_BUSY` 失败，或主控在此间隙崩溃重启。
- **后果**：
  - 若是失败：`handleTrafficReport` 仅记了一条 Warn 日志（`session_dispatch.go:427`），随后第 448 行仍然发送了 `traffic.ack`；
  - 若是主控崩溃未发 ACK：Agent 重发同 `rep.Seq`，但 `IngestTrafficReportFull` 返回 `applied=false`，第 424 行 `if applied && len(rep.NetSnapshots) > 0` 跳过快照写入。
  - 两种情况都会导致该批的网卡分时快照永久丢失（直到下次心跳以 `unapportioned=1` 兜底）。
- **建议修法**：
  - 将 `recordNodeNetCounterSnapshotsTx` 合并进 `IngestTrafficReportFull` 的同一个 SQLite 事务中。

### R-10 [低] 时间桶套餐扣费在「旧套餐硬删除」场景下会误扣新套餐

- **位置**：`internal/master/store/user_plans_usage.go:736-742,787-823`
- **核实情况**：
  - **换套餐（旧套餐停用/过期 + 新套餐新建）**：`planEffectiveAt` 通过 `starts_at` / `expires_at` / `deactivated_at` 精确命中旧套餐，行为正确。
  - **续期（`RenewUserPlan`）**：`RenewUserPlan` 后 handler 会调用 `EvaluateUsers` 将 `deactivated_at` 清零，过期前/续期后流量均归属该套餐并按 `CalcPeriodWindow(up, reportTime, loc)` 落入对应周期，行为正确。
  - **跨月边界**：`CalcPeriodWindow(cand.up, reportTime, loc)` 使用采样时刻 `reportTime` 而非 `Now()`，1 月 31 日 23:55 的延迟流量在 2 月 1 日补报时准确计入 1 月周期，行为正确。
  - **边界缺陷**：若管理员在 `T_switch` **硬删除**了旧套餐（`DELETE FROM user_plans`）并创建了 `starts_at = T_switch` 的新套餐，当 `t < T_switch` 的延迟流量补报到达时，候选集里只剩新套餐（`effective=false, startedByTime=false`），但 `user_plans_usage.go:737` 中 `!exists` 仍会选中它并把旧流量扣到新套餐额度上。
- **建议修法**：
  - 若候选套餐 `starts_at > 0 && reportTime < starts_at - clockSkewTolerance`（例如早于新套餐开始时间超过 5 分钟），应跳过扣费（明细 `traffic_hourly` 仍照常入库），避免跨套餐误扣。

### 其余已核实无问题的正确性点
- **ACK 丢失重发 / 断线重连旧 `seq` 重放**：主控单事务更新 `nodes.last_traffic_seq`，`int64(seq) <= lastSeq` 幂等返回 `applied=false` 并回 ACK；Agent `batches[0]` 不可变，重发同 `Seq` 不会重复入账（前提是未触发 R-01/R-04/R-05）。
- **主控重启**：`last_traffic_seq` 持久化在 SQLite，重启后不丢水位。
- **主控回滚到 `0.0.18`**：见第四节实测（Pair C），`00050_traffic_v1.sql` 仅追加带 `DEFAULT 0` 的 `unapportioned` 列，`0.0.18` 主控可直接启动并继续入账。

---

## 二、平滑升级 Handoff 审查

### R-04 [高] `adoptHandoffsLocked` 接管旧版 `0.0.15/0.0.16` 父进程 `traffic-pending.json` 时丢弃原 `Seq`，造成重复计费

- **位置**：`internal/agent/traffic/reporter.go:593-611`（对比 `adoptLegacyPendingLocked` 第 432-463 行）
- **触发条件**：
  1. 旧版 `0.0.15/0.0.16` 父进程升级到新版 `0.0.19` 子进程。
  2. 切换前父进程有一条在途 `pending(seq=1000)`：主控**已经入账**（`last_traffic_seq = 1000`），但因网络抖动或父进程提前退出，父进程未收到 ACK。
  3. 父进程排空结束落盘 `traffic-pending.json`（保留 `seq=1000`；若有额外排空增量，旧版写入 `buffered` 字段）。
  4. 新版子进程在运行期 `adoptHandoffsLocked` 扫描到 `traffic-pending.json`，代码第 596-610 行**完全忽略了 `st.Seq`**，直接给 `st` 分配了一个全新的 `sub.Seq > 1000`。
- **后果**：
  - 子进程上报新 `Seq` 时，主控无法用 `last_traffic_seq = 1000` 去重，**导致旧父进程的在途批次被重复入账一次（双倍计费）**。
  - 注：`loadInitialLocked` 调用的 `adoptLegacyPendingLocked`（`reporter.go:432-463`）正确保留了 `st.Seq`（仅对 `st.Buffered` 分配新 `Seq`），但运行期的 `adoptHandoffsLocked` 没有复用它。
- **建议修法**：
  - `adoptHandoffsLocked` 对旧版 `traffic-pending.json` 的处理应区分：`st.Seq > 0` 且在子进程当前 `lastSeq` 之后/等于时保留原 `st.Seq`（或仅在 `st.Seq == 0` / 旧版已明确合并新排空数据时才分配新 `Seq`），并与 `adoptLegacyPendingLocked` 逻辑对齐。
- **复现单测**：见附录 `TestReview_R04_AdoptLegacyPendingInRuntimeDoubleBills`。

### R-05 [高] `adoptSpoolFileLocked` 接管文件时破坏 `r.batches` 的 `Seq` 单调性与队头在途不变性

- **位置**：`internal/agent/traffic/reporter.go:395-430,553-579,808`
- **触发条件**（两条独立路径）：
  - **路径 A（死父 `active-*.json` 接管，`reporter.go:557-579`）**：
    1. 父进程在 `PrepareSwitchover` 后异常崩溃，遗留 `active-parent.json`（内含 `B_old(seq=1000)`）。
    2. 子进程已运行一段时间，产生并上报了 `B_child(seq=2000)`（主控 `last_traffic_seq = 2000`），当前队列含 `B_child2(seq=2001)`。
    3. 子进程 `adoptHandoffsLocked` 通过 `flock` 确认父进程已死，调用 `adoptSpoolFileLocked(sf, false)`：因为 `sf.Unsent == false` 且 `B_old.Seq == 1000 != 0`，代码直接把 `B_old(1000)` **append** 到 `r.batches` 尾部 → `[B_child2(2001), B_old(1000)]`。
    4. 子进程先发 `2001`、再发 `1000` → 主控因 `1000 <= 2001` **静默丢弃 `B_old`**！
  - **路径 B（`prependPre=true` 插入队头，`reporter.go:424-425,553,808`）**：
    1. 子进程正在发送 `batches[0](seq=2000)`（`trafficInFlightSeq = 2000`）。
    2. 此时子进程扫描到父进程的 `handoff-*-pre.json`（`B_pre(seq=1999)`），调用 `adoptSpoolFileLocked(sf, true)`，直接执行 `r.batches = append(imported, r.batches...)`，把 `B_pre(1999)` 塞到 `batches[0]`，原在途 `2000` 退到 `batches[1]`。
    3. 主控回复 `Ack(2000)` 时，`Reporter.Ack(2000)`（`reporter.go:714-716`）只检查 `r.batches[0].Seq == seq`（`1999 != 2000`），**直接忽略该 ACK**；随后子进程发送 `B_pre(1999)`，主控已入账 `2000`，**直接静默丢弃 `B_pre(1999)`**，之后再重发 `2000`（幂等）。
- **后果**：
  - 两种路径均会导致父进程遗留批次被主控当旧 `Seq` 静默丢账；路径 B 还会破坏队头在途批次的不可变假设。
- **建议修法**：
  - 维护队列核心不变量：**任何时刻 `r.batches` 必须严格按 `Seq` 递增，且 `r.batches[0]` 在途期间永不被前置插入**。
  - 若 `adoptSpoolFileLocked` 接管到的批次 `b.Seq <= r.lastSeq`（且 `b.Seq` 未被确认已入账，例如 `otherActives` 或滞后到达的 `pre`），需将其与当前队列关系分清：
    - 对 `pre` 文件：子进程在启动阶段（尚未产生/发送任何自有批次前）应同步完成 `loadInitialLocked` 接管；运行期收到任何 `handoff`/`active` 文件，绝不能插到在途 `batches[0]` 之前。
    - 若 `imported` 中存在 `Seq <= r.lastSeq` 的未发送/需补报批次，且确定主控未入账（或按时间序重排未发送尾部并统一重赋单调递增 `Seq`），避免出现 `2001` 之后发送 `1000` 的必然丢账。
- **复现单测**：见附录 `TestReview_R05_AdoptOutOfOrderSeqGetsDroppedByMaster`。

### R-06 [中] 新版 Agent 降级或崩溃回滚回旧版（`0.0.15/0.0.16/0.0.18`）时，`traffic-spool/` 数据孤立丢失

- **位置**：`cmd/agent/main.go:323,351`、`internal/agent/traffic/reporter.go:388-390,766-863`
- **触发条件**：
  1. 新版 Agent 启动后，`loadInitialLocked` 删除了旧版 `traffic-last-seq`（`reporter.go:389`），所有未上报流量均写入 `<DataDir>/traffic-spool/active-*.json` 或 `handoff-*.json`。
  2. 管理员执行降级（`OnDowngrade`）回 `0.0.18/0.0.16`，或新版升级未确认崩溃回滚回旧版。
  3. 旧版 Agent 只认识 `<DataDir>/traffic-pending.json` 和 `<DataDir>/traffic-last-seq`，完全不知道 `traffic-spool/` 目录。
- **后果**：
  - 降级/回滚窗口内的新版待报队列与排空流量全部滞留在 `traffic-spool/` 无人上报（直至未来再次升回新版，若超过 7 天还可能失去分摊意义或超过 90 天不扣套餐）。
- **建议修法**：
  - 在 `OnDowngrade` / 降级前封账路径（或检测到目标是旧版时），将 `traffic-spool/` 中未确认流量汇总写回一份兼容旧版的 `traffic-pending.json`（与 `traffic-last-seq`），或至少在发布说明中明确降级前需等队列清空。

### 已核实的平滑升级正向设计
- **新父 → 新子正常切换**：父子各自持独立 `active-<genID>.json` + `flock` 锁文件，互不覆盖；`PrepareSwitchover` 写 `handoff-<genID>-pre.json`，子进程启动接管；`RecoverPreSwitchover` 在子进程失败时重新收回（前提是修复 R-05 的 `prependPre` 顺序）；排空结束 `SealDrainHandoff` 写 `Unsent=true` 的 `handoff-<genID>-drain.json`，由子进程分配新 `Seq` 上报。`flock` 判活规避了 PID 复用误删风险。

---

## 三、资源与 SSD 磨损评估

### R-03 [高] `coalesceTailBatches` 在活跃条目 >2048 时完全失效，离线 7 天导致 OOM 与多 GiB 写盘

- **位置**：`internal/agent/traffic/split.go:545-588`
- **触发条件**：
  - 假设某大节点有 **2,500 个活跃 `(user_id, inbound_tag)` 组合**（超过 `DefaultMaxBatchItems = 2048`）。
  - 每次 30s 采样经 `splitBatch` 拆成 2 个批次：`A_i`（2048 条）、`B_i`（452 条）。
  - 节点离线后，队列形如 `[head, B_1(452), A_2(2048), B_2(452), A_3(2048), B_3(452), ...]`。
  - 当队列超过 `maxQueuedBatches = 512` 时，`coalesceTailBatches` 只检查**相邻**的 `(tail[i], tail[i+1])`：
    - `mergeTwoBatches(B_1, A_2)`：去重合并后有 2,500 条 > `MaxItems(2048)` → `batchWithinLimits` 返回 `false`；
    - `mergeTwoBatches(A_2, B_2)`：同样 2,500 条 > `MaxItems(2048)` → 返回 `false`。
  - 三个阶段（`sameHour`、`sameDay`、`anyPair`）全部 `mergedAny == false`，直接退出！
- **后果**：
  - `maxQueuedBatches = 512` 上限完全被绕过，队列长度随离线时间**线性无界增长**。
  - 离线 7 天（`20,160` 次 30s 采样）：
    - 队列累积 **40,320 个批次**，约 `5.04 × 10^7` 条 `TrafficItem`；
    - 内存占用：**数 GiB**（每个 `TrafficItem` 含 string 约 48~64B + 切片开销 ≈ 3 GiB，JSON Marshal 峰值再翻倍至 6+ GiB → 节点 OOM 被杀）；
    - 磁盘与 SSD：每 30s 全量 Marshal 并 `fsync` 单个 `active-*.json`（最终达 ~3–4 GiB）→ 瞬间打满磁盘并造成 TB 级无效写入。
- **建议修法**：
  - 超过 `maxQueuedBatches` 时，不要用相邻两两 `mergeTwoBatches`；改为**按时间桶（先同 UTC 小时，仍超限再同 UTC 天）把整个桶内所有尾部批次的 `Items/Forwards/Outbounds/RuleHits` 全量聚合去重到 map，再调用一次 `splitBatch` 重新切分**。这样 2,500 个活跃用户同小时内 120 次采样只会聚合成 **2 个批次**（而不是 240 个），7 天（168 小时）严格控制在 `168 × 2 = 336` 个批次以内（总计 ~25 MiB），彻底封顶。
- **复现单测**：见附录 `TestReview_R03_CoalesceBypassedAboveMaxBatchItems`。

### R-09 [中] 单文件全量重写 + `fsync` 的 SSD 磨损与内存/CPU 量化估算

- **位置**：`internal/agent/traffic/reporter.go:969-995`（`persistLocked` → `writeSpoolFileAtomic` → `safego.WriteFileAtomicSync`）
- **实测/推算模型**（30s 采样周期 = 2,880 次/天；每条 `TrafficItem` JSON 约 65~85 B）：

| 场景 | 队列大小 | `active-*.json` 文件体积 | 每日写盘+`fsync` 次数 | 每日逻辑写入量（不含 SSD WAF） | 7 天累计逻辑写入量 | 内存占用（常驻 / Marshal 峰值） |
|---|---|---|---|---|---|---|
| **在线常态（100 用户）** | 0~1 批 | ~8 KiB（ACK 后 75 B） | **5,760 次/天**（采样 + ACK 各 1 次） | ~23 MiB/天 | ~160 MiB | < 1 MiB |
| **在线常态（500 用户）** | 0~1 批 | ~40 KiB | **5,760 次/天** | ~115 MiB/天 | ~805 MiB | < 2 MiB |
| **离线 7 天（200 用户，合并生效）** | 封顶 512 批 | ~8–10 MiB（~16 KiB/批） | **2,880 次/天**（每 30s 全量重写） | **~23–28.8 GiB/天** | **~160–200 GiB** | ~15 MiB / ~35 MiB |
| **离线 7 天（2,000 用户，合并生效）** | 封顶 512 批 | ~80–85 MiB（~165 KiB/批） | **2,880 次/天**（每 30s 全量重写） | **~230–245 GiB/天** | **~1.6–1.7 TiB** | ~120 MiB / ~300 MiB |
| **离线 7 天（2,500 用户，触发 R-03）** | **40,320 批（失控）** | **~3.5 GiB** | 2,880 次/天 | **TB 级（磁盘满/OOM）** | 不可用 | **> 6 GiB（OOM）** |

- **CPU 评估**：
  - 在线常态（100–500 用户）：每 30s 一次 JSON Marshal + `fsync`，CPU < 0.1%，可忽略。
  - 离线满队列（512 批、2,000 用户、85 MiB JSON）：每 30s 全量 `json.Marshal` 85 MiB 耗时约 300–600ms，伴随 ~200 MiB 临时堆分配与 GC 抖动，且持 `r.mu` 锁阻塞 `Pending`/`HasPending`。
- **建议优化**（不必推翻架构，小改即可降 2 个数量级写放大）：
  - 离线多批落盘时，不要每次 30s 把已冻结的历史批次重复序列化重写；可将每小时/已封口批次存为独立不可变段文件（或 append-only JSONL + 定期 compact），仅对最新活跃批次写小文件，或在离线状态下将已合并的尾部与当前活跃页分离。即便暂不改分片格式，也建议对 `maxQueuedBatches` 与离线单文件字节总上限做显式约束，并先修复 R-03。

---

## 四、跨版本兼容审查与测试服务器实测

### 4.1 源码与协议协商核对

- **新增 wire 字段（`internal/wire/wire.go`）**：
  - `wire.CapTrafficV2 = "traffic.v2"`（在 `hello.capabilities` / `welcome.capabilities` 中协商）；
  - `TrafficReport.NetSnapshots []NetCounterSnapshot`（`json:"net_snapshots,omitempty"`）；
  - 新增下行类型 `wire.TypeTrafficNack = "traffic.nack"`（`TrafficNack` 载荷）。
- **新 Agent (`codex2`) ↔ 旧主控 (`0.0.18`)**：
  - 旧主控 `json.Unmarshal` 自动忽略未知字段 `net_snapshots`；
  - 新 Agent 发送批次默认受 `DefaultMaxBatchItems=2048`、`DefaultMaxBatchBytes=512KiB` 限制，严格小于旧主控 `4096` 上限，不会触发旧主控的 4096 截断；
  - 旧主控不发送 `traffic.nack`，只返回 `traffic.ack`，新 Agent 正常推进队列；
  - 旧主控仍通过 `heartbeat` 记录 `node_traffic_daily`，功能正常。
- **旧 Agent (`0.0.18`) ↔ 新主控 (`codex2`)**：
  - 旧 Agent `hello.capabilities` 不含 `traffic.v2`，新主控 `session.hasTrafficV2 = false`（`internal/master/hub/session.go:84`）；
  - 新主控对无 `traffic.v2` 的旧 Agent：不会发送旧 Agent 不认识的 `traffic.nack`（`session_dispatch.go:349` 检查 `s.hasTrafficV2`），超限时保持旧版截断兼容行为；
  - `NetSnapshots` 为空时走 `heartbeat` + 离线跨日标记 `unapportioned=1`。
- **主控 DB 回滚（新主控迁移 `00050` → 旧主控 `0.0.18`）**：
  - `migrations/sqlite/00050_traffic_v1.sql` 仅执行 `ALTER TABLE node_traffic_daily ADD COLUMN unapportioned INTEGER NOT NULL DEFAULT 0`；
  - `0.0.18` 主控对 `node_traffic_daily` 的全部读写均使用显式列名，不依赖 `SELECT *`；`goose.Up` 遇到库中已有更高版本号时无报错跳过。

### 4.2 测试服务器真实二进制实测记录

在测试服务器临时隔离目录与独立网络 `zproxy-trv-net` 中，分别编译 `master-v0.0.18`（`old-master`、`old-agent`）与 `.wt/w16` `codex2` `64ae032`（`new-master`、`new-agent`）四个真实 Linux/amd64 二进制，通过真实 SOCKS5 入站向 TCP Echo 服务器发送 65,536 字节（上行 + 下行共 131,072 字节），验证结果如下（测完已清理全部 `zproxy-trv-*` 资源）：

1. **`codex2` 现有 `-race` 单测**：
   - `zproxy/internal/agent/traffic`：PASS (`1.926s`)
   - `zproxy/internal/agent/client`：PASS (`1.807s`)
   - `zproxy/internal/master/hub`：PASS (`5.693s`)
   - `zproxy/internal/master/store`：PASS (`52.201s`)
2. **实测 Pair A：`new-agent (0.0.19 codex2)` ↔ `old-master (0.0.18)`** — **PASS**
   - 节点正常上线（`version=0.0.19`, `rev=1`），SOCKS5 代理转发 65,536 B Echo 成功；
   - 30s 周期后主控 `/api/stats/overview` 准确入账 `delta=131072`（`before=0 after=131072`）；
   - Agent `traffic-spool/active-*.json` 收到 ACK 后收缩至 75 字节，无协议错误或 NACK。
3. **实测 Pair B：`old-agent (0.0.18)` ↔ `new-master (0.0.19 codex2)`** — **PASS**
   - 节点正常上线（`version=0.0.18`, `rev=1`），SOCKS5 转发 65,536 B Echo 成功；
   - 30s 周期后主控准确入账 `delta=131072`（`before=0 after=131072`）；
   - 旧 Agent `traffic-pending.json` 正常清空，新主控日志 0 error / 0 warn。
4. **实测 Pair C：主控 DB 回滚（`new-master` 已跑完迁移 `00050` → 停机换 `old-master 0.0.18` 启动）** — **PASS**
   - `old-master 0.0.18` 直接启动成功并服务 API；
   - `old-agent 0.0.18` 自动重连并再发 65,536 B Echo，主控准确累加至 `after=262144`（`delta=131072`）。

---

## 附录：可复现高危缺陷的 Go 单元测试

以下测试可直接保存为 `internal/agent/traffic/review_repro_test.go`，在 `codex2`（`64ae032`）上运行即会稳定失败，修复 R-01 / R-03 / R-04 / R-05 后应全部通过。

```go
package traffic_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/agent/traffic"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

// 复现 R-01：NackResplit 给拆分后的子批分配了比后续未发送批次更大的 Seq，
// 导致主控按 seq <= last_traffic_seq 静默丢弃后续全部批次。
func TestReview_R01_NackResplitCausesSeqInversion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Unix(1_700_000_000, 0)

	rep, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithBatchLimits(traffic.BatchLimits{MaxItems: 4, MaxBytes: 64 * 1024}),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}

	// 8 条拆成 2 批：B0(seq=S1, 4条), B1(seq=S2, 4条)
	snap := make([]stats.Item, 8)
	for i := range snap {
		snap[i] = stats.Item{UserID: int64(i + 1), InboundTag: "inb-1", Up: 100, Down: 200}
	}
	head, err := rep.CollectAndSave(snap, nil)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	// 主控 NACK B0，要求 MaxItems=2 -> 拆成 S0, S1，但 B1 仍保留旧 Seq
	split, err := rep.NackResplit(wire.TrafficNack{Seq: head.Seq, Reason: "batch_too_large", MaxItems: 2})
	if err != nil || !split {
		t.Fatalf("nack resplit failed: split=%v err=%v", split, err)
	}

	// 模拟主控严格按 seq <= lastSeq 去重
	var masterLastSeq uint64
	var masterAcceptedItems int
	for {
		b, ok := rep.Pending(nil)
		if !ok {
			break
		}
		if b.Seq <= masterLastSeq {
			t.Errorf("seq inversion: got seq=%d <= masterLastSeq=%d (master silently drops %d items!)",
				b.Seq, masterLastSeq, len(b.Items))
		} else {
			masterLastSeq = b.Seq
			masterAcceptedItems += len(b.Items)
		}
		if err := rep.Ack(b.Seq); err != nil {
			t.Fatalf("ack %d: %v", b.Seq, err)
		}
	}
	if masterAcceptedItems != 8 {
		t.Fatalf("master accepted %d/8 items (dropped %d due to seq inversion)", masterAcceptedItems, 8-masterAcceptedItems)
	}
}

// 复现 R-03：当单次采样条目数 > MaxItems 时，coalesceTailBatches 相邻合并全部失败，
// 导致队列长度突破 maxQueuedBatches 无上限增长。
func TestReview_R03_CoalesceBypassedAboveMaxBatchItems(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic-pending.json")
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

	const maxItems = 10
	const maxQueued = 6
	rep, err := traffic.NewReporter(path,
		traffic.WithNow(func() time.Time { return now }),
		traffic.WithBatchLimits(traffic.BatchLimits{MaxItems: maxItems, MaxBytes: 1 << 20}),
		traffic.WithMaxQueuedBatches(maxQueued),
	)
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}

	// 每次采样 12 个活跃用户（> maxItems=10），拆成 10 + 2 两批；同一小时内采样 10 次
	snap := make([]stats.Item, 12)
	for i := range snap {
		snap[i] = stats.Item{UserID: int64(i + 1), InboundTag: "inb-1", Up: 10, Down: 20}
	}
	for round := 0; round < 10; round++ {
		now = now.Add(30 * time.Second)
		if _, err := rep.CollectAndSave(snap, nil); err != nil {
			t.Fatalf("round %d collect: %v", round, err)
		}
	}

	// 期望同小时合并后队列被压回 <= maxQueued；实际会膨胀到 20 批（完全未合并）
	if got := rep.QueueLen(); got > maxQueued {
		t.Fatalf("queue bypassed maxQueuedBatches: got=%d want<=%d", got, maxQueued)
	}
}

// 复现 R-04：运行期 adoptHandoffsLocked 接管旧版 traffic-pending.json 时忽略原 st.Seq，
// 若主控已入账 st.Seq 但旧父未收到 ACK，子进程分配新 Seq 会导致双倍计费。
func TestReview_R04_AdoptLegacyPendingInRuntimeDoubleBills(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_700_000_100, 0)

	rep, err := traffic.NewReporter(legacyPath, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}

	// 模拟旧版 0.0.16 父进程在子进程启动后落盘了一个带原 Seq=1700000000000 的未确认 pending
	const oldSeq uint64 = 1_700_000_000_000
	legacy := map[string]any{
		"seq":   oldSeq,
		"time":  1_700_000_000,
		"items": []wire.TrafficItem{{UserID: 7, InboundTag: "inb-1", Up: 500, Down: 1000}},
	}
	raw, _ := json.Marshal(legacy)
	if err := os.WriteFile(legacyPath, raw, 0o600); err != nil {
		t.Fatalf("write legacy pending: %v", err)
	}

	if _, err := rep.AdoptHandoffs(); err != nil {
		t.Fatalf("adopt handoffs: %v", err)
	}
	b, ok := rep.Pending(nil)
	if !ok {
		t.Fatalf("expected adopted batch")
	}
	if b.Seq != oldSeq {
		t.Fatalf("adopted legacy pending changed seq from %d to %d -> master will double-bill!", oldSeq, b.Seq)
	}
}

// 复现 R-05：死父遗留的 active-*.json（较老 Seq）被子进程运行期接管后追加到较新 Seq 之后，
// 导致主控将其当旧 Seq 丢弃。
func TestReview_R05_AdoptOutOfOrderSeqGetsDroppedByMaster(t *testing.T) {
	dir := t.TempDir()
	legacyPath := filepath.Join(dir, "traffic-pending.json")
	now := time.Unix(1_700_000_100, 0)

	child, err := traffic.NewReporter(legacyPath, traffic.WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("new child reporter: %v", err)
	}
	// 子进程已产生较新批次 B_child(seq >= 1700000100000)
	childBatch, err := child.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "inb-1", Up: 10, Down: 20}}, nil)
	if err != nil {
		t.Fatalf("child collect: %v", err)
	}

	// 模拟已退出父进程遗留的 active-dead.json（无 flock 持有者），携带较老 Seq
	spoolDir := filepath.Join(dir, "traffic-spool")
	deadFile := filepath.Join(spoolDir, "active-dead-parent.json")
	deadSpool := map[string]any{
		"version":  2,
		"gen_id":   "dead-parent",
		"pid":      999999,
		"last_seq": childBatch.Seq - 1000,
		"batches": []map[string]any{{
			"seq":   childBatch.Seq - 1000,
			"time":  1_700_000_050,
			"items": []wire.TrafficItem{{UserID: 2, InboundTag: "inb-1", Up: 999, Down: 888}},
		}},
	}
	raw, _ := json.Marshal(deadSpool)
	if err := os.WriteFile(deadFile, raw, 0o600); err != nil {
		t.Fatalf("write dead active spool: %v", err)
	}

	if _, err := child.AdoptHandoffs(); err != nil {
		t.Fatalf("adopt handoffs: %v", err)
	}

	var prevSeq uint64
	for {
		b, ok := child.Pending(nil)
		if !ok {
			break
		}
		if b.Seq <= prevSeq {
			t.Fatalf("adopted dead parent batch has out-of-order seq=%d after prevSeq=%d (will be dropped by master)", b.Seq, prevSeq)
		}
		prevSeq = b.Seq
		if err := child.Ack(b.Seq); err != nil {
			t.Fatalf("ack: %v", err)
		}
	}
}
```
