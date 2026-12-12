# FA-H｜v1.0.0 发布前最终审核报告（流量上报链路）

- **审核基线**：`int19` `2b52c14`（工作区 `/Volumes/SSD/项目/ZProxy/.wt/w16`，分支 `codex2`）
- **审核范围**：Agent 流量采集 / WAL / spool / 分批 / 溢出分段 / 上报、主控接收入账（`hub` + `store`）、OpenRC 平滑升级交接、网卡计数器复位与额度重算。
- **审核方式**：逐文件静态精读源码（本轮只审核不修改代码，未运行 `regress.sh`，未提交 git）。

## 一、总体结论

当前基线已解决前几轮审核中的核心问题（WAL 代次+LSN 防重复重放、handoff 不可变 `TransferID`、在线快照与可靠计费分离的 `OnlineSnapshot`、网卡计数器复位边界对保留、SQLite `synchronous(FULL)`、同 UTC 小时桶差分计费等）。

但在「**磁盘溢出分段（`spillFiles`）与 NACK 拆批/交接接管的交互**」及「**损坏分段隔离与 OpenRC 封账失败后状态恢复**」路径上，仍核实出 **2 个高危、4 个中危、2 个低危**问题。建议在发布 v1.0.0 前优先关闭 2 个高危与中危问题。

---

## 二、发现清单

### 高严重度

#### FA-H-01 [高] `NackResplitEx` 拆批重排 Seq 时未同步处理已溢出分段 `spillFiles` 与 `tailBatches`，导致后续积压被主控按旧 Seq 静默丢弃
- **位置**：`internal/agent/traffic/reporter.go:1765-1787`、`internal/agent/traffic/reporter.go:1540-1571`、`internal/master/store/traffic.go:272-274`
- **触发条件**：节点离线积压超过 `maxQueued` 触发磁盘分段溢出（`len(r.spillFiles) > 0`），重连后队头 `r.batches[0]` 收到主控 `traffic.nack`（如 `batch_too_large`）并进入 `NackResplitEx` 拆批分支。
- **后果**：
  - `NackResplitEx` 为拆出的 `subs` 与内存剩余 `r.batches[1:]` 重新分配了严格大于原 `r.lastSeq` 的新 `Seq`，并推进了 `r.lastSeq`；
  - 但已落盘的 `r.spillFiles` 以及 `r.tailBatches` 中的批次仍保留旧 `Seq`（全部 `< subs[0].Seq`）；
  - 待内存 `r.batches` 排空后，`refillFromSpillLocked()` 直接将 `sf.Batches` 装载进 `r.batches` 发送给主控，未校验或重排 `Seq`；
  - 主控 `IngestTrafficReportFullWithNet`（`traffic.go:272`）判定 `int64(seq) <= lastSeq` 后直接跳过入账并返回 `traffic.ack`，导致**全部溢出分段与 `tailBatches` 中的计费流量永久静默丢失**。
- **建议修法**：在 `Reporter`（及 `spoolFile` checkpoint）中维护已发送/已重排的最小水位（或直接在 `refillFromSpillLocked()` 加载分段/提升 `tailBatches` 时，若发现批次 `Seq <= prevMaxSeq` 或曾发生重排，为这些从未发送过的溢出批次分配严格大于 `r.lastSeq` 的递增新 `Seq` 并原子落盘 checkpoint 后再发送）。

#### FA-H-02 [高] `adoptSpoolFileLocked` 在涉及 `spillFiles` 时存在提前返回丢弃分段及高 Seq 倒挂两处丢账缺陷
- **位置**：`internal/agent/traffic/reporter.go:786-788`、`internal/agent/traffic/reporter.go:808-835`
- **触发条件**：
  1. **路径 A**：崩溃进程或平滑升级父进程已存在 `spillFiles`/`tailBatches`，但其队头内存窗口 `sf.Batches` 为空（例如刚 ACK 完队头窗口最后一批尚未 refill 时崩溃/交接），新进程接管该文件；
  2. **路径 B**：当前进程自身已存在 `len(r.spillFiles) > 0`，运行期接管父进程排空写出的 `handoff-*-drain.json`（`sf.Unsent == true`，分配 `> r.lastSeq` 的新 `Seq`）。
- **后果**：
  1. **路径 A**：786 行 `if len(imported) == 0 { return }` 直接提前返回，跳过 814–834 行，**整个 `sf.SpillFiles` 与 `sf.TailBatches` 被静默丢弃**，且随后源文件被删除导致永久丢账；
  2. **路径 B**：810 行将 `imported`（`Seq > r.lastSeq`）追加到了队头窗口 `r.batches`（位于 `r.spillFiles` 之前）而非 `r.tailBatches`。这些高 `Seq` 批次会先于 `r.spillFiles` 发送并推进主控 `nodes.last_traffic_seq`，导致后续加载的整个 `r.spillFiles` 被主控按旧 `Seq` 全部丢弃。
- **建议修法**：移除 786 行提前返回，始终处理 `sf.SpillFiles`/`sf.TailBatches`；当 `len(r.spillFiles) > 0` 且接管 `sf.Unsent == true` 或晚于分段水位的批次时，统一追加到 `r.tailBatches`（必要时触发 `spillOverflowLocked()`），严格维持 `batches < spillFiles < tailBatches` 的全局 Seq 单调不变量。

---

### 中严重度

#### FA-H-03 [中] `refillFromSpillLocked` 遇到损坏分段文件未隔离，导致后续整个队列永久死锁且无日志
- **位置**：`internal/agent/traffic/reporter.go:1105-1114`、`internal/agent/traffic/reporter.go:1544-1554`
- **触发条件**：内存队头排空并调用 `refillFromSpillLocked()` 加载 `r.spillFiles[0]` 时，该 `spill-*.json` 文件因磁盘损坏/截断返回 `ErrCorruptSpool`。
- **后果**：`refillFromSpillLocked()` 直接返回错误，未像 `adoptHandoffsLocked()` 那样将损坏文件调用 `quarantineCorruptFile` 隔离并跳过；且 `Pending()`（1110 行）用 `_ = r.refillFromSpillLocked()` 吞掉错误。此后每次 30s 周期都会卡死在同一损坏分段、静默返回 `ok=false`，**所有后续正常 `spillFiles` 与 `tailBatches` 永久停滞且无任何日志线索**。
- **建议修法**：`refillFromSpillLocked()` 遇到 `ErrCorruptSpool` 时隔离损坏分段文件、弹出 `r.spillFiles[0]`、更新 checkpoint 并继续加载下一分段；同时记录 `degraded`/`lastPersistErr` 并向上层暴露以输出 `ERROR` 日志（含 `spill_file`、`err`）。

#### FA-H-04 [中] `Pending()` 中过期清理在 refill 之后执行、无 checkpoint 时直写 WAL 且三处磁盘错误被静默吞掉
- **位置**：`internal/agent/traffic/reporter.go:1105-1121`
- **触发条件**：
  1. `r.batches` 全部超过 7 天窗口被 `pruneExpiredLocked` 淘汰，但 `r.spillFiles` 中仍有未过期批次；
  2. `r.hasCheckpoint == false`（如刚从降级态恢复）时触发过期清理；
  3. `adoptHandoffsLocked`、`refillFromSpillLocked` 或 `persistWALAppendLocked` 发生 I/O 错误。
- **后果**：
  - 淘汰清空 `r.batches` 后未再次 refill，本轮 `Pending()` 误返 `false` 延迟上报；
  - 1113 行未判断 `!r.hasCheckpoint || r.degraded`，直接追加 `Epoch=0` 的 WAL 记录；
  - 1108/1110/1113 行三处持久化/接管错误均被 `_ =` 静默吞掉，出故障时无法从日志快速定位。
- **建议修法**：调整为循环「`pruneExpiredLocked` → 若空则 `refillFromSpillLocked`」直到拿到未过期队头或队列彻底为空；`prune` 持久化在 `!r.hasCheckpoint || r.degraded` 时走 `persistCheckpointLocked()`；暴露或记录上述错误（含 `spool_dir`、`last_seq`、`err`）。

#### FA-H-05 [中] OpenRC 升级中 `FlushTraffic` 失败后，旧进程停监听且 `draining=true` 未复位，进入「进程存活但不可用」僵尸态
- **位置**：`internal/agent/upgrade/upgrader.go:457-495`、`internal/agent/client/handlers.go:576-603`、`internal/agent/client/client.go:456`
- **触发条件**：OpenRC 环境下（`ZPROXY_OPENRC=1`），`runInstallTransaction` 已将磁盘正式二进制替换为新版本、`onSwitched()` 已置 `draining=true` 并唤醒切换、`StopAccepting()` 已关闭监听，随后 `FlushTraffic()`（`SealDrainHandoff`）因磁盘满或目录 `syncDir` 失败返回错误。
- **后果**：`runUpgrade`（`handlers.go:595-602`）捕获错误后不调用 `onUpgradeExit()`，仅重置了 `switching=false`、`upgradeInProgress=false`，但 **`draining` 仍为 `true`** 且 **`StopAccepting()` 关闭的监听器未调用 `RecoverSwitchover` 恢复**。旧进程继续存活却无法接收任何新代理连接，且因 `draining=true`，后续进程收到终止信号时 `flushPendingTraffic()`（`client.go:456`）会直接跳过落盘。
- **建议修法**：OpenRC 路径在 `FlushTraffic()` 失败时先做有界重试（或回退调用 `FlushToDiskAllWithNet` 写回本代 `active-*.json`）；若决定不退出，必须复位 `draining=false` 并调用 `RecoverSwitchover` 恢复监听，同时输出带 `upgrade_id`/`target_version`/`err` 的 `ERROR` 日志。

#### FA-H-06 [中] 主控入账对无效 `forward_id` 静默丢弃无日志，超限/未知 `inbound_tag` 日志缺少 `seq` 与 `user_id` 上下文
- **位置**：`internal/master/store/traffic.go:362-374, 436-444, 483-486`、`internal/master/hub/session_dispatch.go:435-437`
- **触发条件**：`traffic.report` 中存在超过 `MaxSingleTrafficDelta` 的条目、未知 `inbound_tag`，或已删除/未同步的 `forward_id`（转发流量及转发连接日志）。
- **后果**：
  - `traffic.go:442-444` 与 `484-486` 对无效 `forward_id` 直接 `continue` 且**没有任何日志**，转发流量或连接日志被静默丢弃时运维无法察觉；
  - `traffic.go:363`、`437` 使用全局 `slog.Warn` 且缺少 `seq` 字段；`session_dispatch.go:436` 的 `onUnknownTag` 缺少 `seq` 与 `user_id`，在多用户/高并发节点上难以定位具体丢失的报文与用户。
- **建议修法**：在 `IngestTrafficReportFullWithNet` 的未知/超限告警中补齐 `node_id`、`seq`、`user_id`/`forward_id`、`inbound_tag`；对同批次内被跳过的 `forward_id` 按 ID 去重记录 `Warn` 日志。

---

### 低严重度

#### FA-H-07 [低] 部分主控/Agent 流量错误处理日志缺少定位字段、级别偏低或吞掉审计事件写入错误
- **位置**：
  - `internal/master/hub/session_dispatch.go:390`：`upsert user_ip_daily failed` 缺 `seq`、`online_count`；
  - `internal/master/hub/session_dispatch.go:416`：`touch users last_active_at failed` 缺 `seq`、`user_count`；
  - `internal/master/store/node_quota.go:530`：`_ = insertEventTx(ctx, tx, EventNodeQuotaPeriodAdjusted, ...)` 吞掉事务内审计事件写入错误；
  - `internal/agent/client/handlers.go:320`：`ack traffic failed` 使用 `Warn` 级别且未附带 `degraded`/`queue_len`，磁盘满导致 ACK 持久化失败时不会触发 `Error` 级别上报主控 errlog。
- **后果**：磁盘满或 SQLite 锁竞争时，告警归并库可能漏报或缺少关键定位字段；归档周期调整审计事件写入失败被静默忽略。
- **建议修法**：补齐结构化日志字段；将 `ack traffic failed` 提升为 `Error` 并附带 `degraded`/`queue_len`；处理或至少记录 `insertEventTx` 返回的错误（带 `node_id`、`period_start`）。

#### FA-H-08 [低] `writeLegacyLastSeq` 在 `Close()` 与 `persistCheckpointLocked()` 中的写入错误被静默吞掉
- **位置**：`internal/agent/traffic/reporter.go:249`、`internal/agent/traffic/reporter.go:1897`
- **触发条件**：Agent 退出 `Close()` 或 checkpoint 压缩时，`<dataDir>/traffic-last-seq` 写入或目录同步失败。
- **后果**：错误被 `_ =` 忽略且无日志；若后续手动降级回旧版 Agent（0.0.15/0.0.16），旧版读取的 `traffic-last-seq` 可能落后于实际已确认水位。
- **建议修法**：`Close()` 返回该错误供 `cmd/agent/main.go` 输出 `Warn` 日志；`persistCheckpointLocked()` 记录可观测告警或通过回调日志上报。

---

## 三、敏感信息泄露与专项核查

- **令牌 / 密码 / 密钥泄露**：已核查 `internal/agent/traffic/`、`internal/agent/client/`、`cmd/agent/main.go`、`internal/master/hub/session_dispatch.go`、`internal/master/store/{traffic,billing_buckets,user_plans_usage,node_quota}.go` 中全部日志与持久化结构，未发现节点令牌、用户密码、代理密钥或 `.dev/` 凭据泄露。
- **SQLite 持久性（N03）**：`internal/master/store/store.go:242` 已启用 `synchronous(FULL)` + `journal_mode(WAL)` + `_txlock=immediate`，确认已闭合主控 ACK 强于落盘持久性的缺口。
- **网卡计数器复位（N05）**：`compactNetSnapshotsPreservingResets` 与 `RecordNodeNetCounterSnapshots`（`sort.SliceStable`）能完整保留单小时内单次及多次计数器复位（含复位后超过复位前峰值），无回绕丢失。
- **在线快照分离（N13）**：Agent 侧仅在独立 `Seq=0` 在线快照设置 `OnlineSnapshot=true`，主控侧对 `CapTrafficV2` 仅在 `rep.OnlineSnapshot` 为真时调用 `setOnlineUsers`，旧 Agent 保持向后兼容，逻辑一致。
