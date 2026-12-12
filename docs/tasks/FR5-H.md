# FR5-H 交付报告（流量队列与升级预封账）

## 完成情况

### 一、必修项（全部完成并补齐回归测试）
- [x] **R5-01（ACK WAL 恢复丢失重排下界 + 正常重启旧尾倒序）**：
  - `internal/agent/traffic/spool.go`：`readSpoolWithWALAndHash` 回放 `case "ack"` 时同步推进 `sf.LastAckedSeq = max(sf.LastAckedSeq, entry.Seq)` 与 `sf.LastSeq`，确保在最后一次 ACK 写完 WAL 后、`refillFromSpillLocked` 写新 checkpoint 前重启时，已确认下界不丢失。
  - `internal/agent/traffic/reporter.go`：新增 `ensureLoadedBatchesAboveFloorLocked`；在 `adoptSpoolFileLocked` 接管 `sf.TailBatches` 且 `SpillFiles` 已空、直接晋升到 `r.batches` 时，按 `max(lastAckedSeq, maxSeq(batches))` 严格递增重排未发送尾批，消除正常重启恢复出倒序漏账的路径。
  - 回归测试：`TestR5_01_AckWALReplayPreservesLastAckedSeqAcrossRestart`（真实主控 `store.IngestTrafficReportFullWithNet` 验证每笔 `applied == true` 且按用户/方向守恒）、`TestR5_01_NormalRestartPromotesTailBatchesAboveExistingBatches`。
- [x] **R5-03（过期溢出分段先提交清单再删文件，启动只回收无引用文件）**：
  - `internal/agent/traffic/reporter.go`：`pruneExpiredSpillFilesLocked` 不再在 checkpoint 提交前直接 `os.Remove`，改为返回待删除文件列表；`enqueueAndSaveLocked` 先成功落盘不含过期段的 checkpoint，再删除已淘汰分段并 `syncDir`（若 checkpoint 失败则回滚内存中的 `spillFiles` 与过期统计，保留磁盘分段）；启动 `loadInitialLocked` 新增 `gcOrphanSpillFilesLocked`，保守回收未被任何 `active-*.json`/`handoff-*.json`/当前队列引用的孤儿 `spill-*.json`。
  - 回归测试：`TestR5_03_ExpiredSpillPruneCommitsCheckpointBeforeUnlinkAndGCsOrphans`（覆盖 checkpoint 失败不提前删文件 + `after_prune_spill_checkpoint_before_remove` 崩溃重启后自动 GC 孤儿且新鲜批次正常发送）。
- [x] **R5-04（Agent 端压缩身份）**：
  - `internal/agent/traffic/split.go`：`aggregateBatchGroup` 为每个聚合实体（`(UserID, InboundTag)`、`ForwardID`、`Outbound.Tag`、`RuleID`）记录其自身首次出现时间 `firstTime`，并按 `firstTime` 分拆输出子批次（按时间升序切分），绝不再将小时中途才获授权的新用户/实体拉回同小时更早其他用户的采样时刻导致主控按批次时间误拒。
  - 回归测试：`TestR5_04_CompactionPreservesPerEntityFirstSeenTimeForScopeAuth`。
- [x] **R5-13（升级提交前预封账失败阻断切换）**：
  - `internal/agent/upgrade/upgrader.go`：`Hooks` 新增 `PrepareTrafficSwitchover func() error`，在 systemd（`SwitchoverWithMeta`）与 OpenRC（`switchoverOpenRC`）两条路径中均在 `PrepareSwitchover` / `ExportListeners` / `runInstallTransaction` 之前执行，失败直接阻断切换并返回错误（OpenRC 若后续 `runInstallTransaction` 失败则调用 `RecoverSwitchover` 收回预封账）。
  - `cmd/agent/main.go`：将 `rep.SealPreSwitchover()` 接入 `PrepareTrafficSwitchover`，失败记录 `ERROR` 日志并阻断切换。
  - 回归测试：`TestR5_13_PreSwitchoverTrafficSealFailureBlocksSwitchover`（覆盖 `systemd` 与 `openrc`）。

### 二、已知限制（降级不做代码修复，已确认 ERROR 日志可观测）

> 以下条目按 FR5-H 补充通知降为 v1.0 已知限制，由 F 汇总进发布说明；均已确认触发时输出 `ERROR` 级日志（含 `spool_dir`/`gen_id`/`last_seq`/`pending_path`/`upgrade_id`/`err` 等定位字段）。

1. **R5-02（大溢出写盘中途失败或 pre-handoff 与未清空 active 并存的双引用风险）**
   - **现象**：极端磁盘空间耗尽导致多块 spill 写入中途失败，或平滑升级 `SealPreSwitchover` 写完 `handoff-*-pre.json` 后、清空父 `active-*.json` 前崩溃重启时，同一分段文件名或未确认尾批可能被重复引用；前者可能导致重复计费，后者在首份分段消费删除后可能触发第二份引用缺段阻断。
   - **触发条件**：单次大积压跨多块溢写时第 2+ 块写盘失败；或平滑升级在 `handoff-*-pre.json` 写完与清空父 `active-*.json` 之间（毫秒级窗口）发生宿主机硬掉电/强杀且队列含磁盘溢出分段。
   - **发现方式**：Agent 日志出现 `level=ERROR msg="traffic spill overflow write failed"`（含 `spool_dir`/`gen_id`/`last_seq`/`err`）或 `level=ERROR msg="traffic spill segment unreadable; halting refill without skipping segment"`（含 `segment`/`gen_id`/`last_acked_seq`/`last_seq`）。
   - **人工处理办法**：先恢复磁盘空间；用 `zproxy-agent --inspect-spool` 检查 `traffic-spool/` 目录，确认主控已入账水位后清理重复的 `active-*.json` 或已消费分段引用，再重启 Agent。

2. **R5-09（traffic 路径 rename 后父目录 fsync 失败的持久性歧义）**
   - **现象**：`writeSpoolFileAtomic` 在 `os.Rename` 替换 checkpoint 后若父目录 `fsync` 失败，上层按失败处理（如 NACK 重排回滚内存），但磁盘上可能已是新文件；极端掉电下内存与重启后状态可能短暂不一致。
   - **触发条件**：底层文件系统或存储卷在 `rename` 成功后的瞬间返回 `EIO` 导致目录 `fsync` 失败。
   - **发现方式**：Agent 日志出现 `level=ERROR msg="traffic checkpoint persist failed"`（含 `spool_dir`/`gen_id`/`epoch`/`last_seq`/`err`）。
   - **人工处理办法**：排查底层磁盘/文件系统健康状态（`dmesg` / `smartctl`）；存储恢复后重启 Agent 让其从磁盘 checkpoint + WAL 重新对齐状态。

3. **R5-13 其余部分（提交后排空期 `SealDrainHandoff` 及回写 active 均持续失败）**
   - **现象**：平滑升级已完成二进制替换与 `StopAccepting` 不可逆提交后，若排空尾批写 `handoff-*-drain.json` 失败且回写 `active-*.json` 亦因持续磁盘满/I/O 故障失败，旧进程按 `FA-J-01` 退出交由新进程接管时，该排空窗口内的末批流量无法随文件带给新进程。
   - **触发条件**：升级提交后的排空阶段发生持续磁盘满或只读文件系统故障。
   - **发现方式**：Agent 日志依次出现 `level=ERROR msg="drain handoff fallback checkpoint failed; tail batches remain unpersisted"`（含 `gen_id`/`batches`/`last_seq`/`err`）、`level=ERROR msg="seal drain traffic handoff failed"` 与 `level=ERROR msg="post-switchover traffic flush failed; exiting for new agent takeover"`（含 `upgrade_id`/`target_version`/`mode`/`err`）。
   - **人工处理办法**：升级前确保 `/var/lib/zproxy` 剩余空间充足；若已发生，排查磁盘故障并参考日志中的 `gen_id`/`batches`/`last_seq` 进行对账。

4. **R5-17 流量体积（溢出分段按批数而非字节限、过期与导出读盘开销）**
   - **现象**：离线极长且单批接近 512 KiB 预算时，单个 `spill-*.json` 分段（按半窗 256 批切分）理论序列化体积可达数十至上百 MiB；每次新增采样检查过期会读最老分段，离线导出也会全量读取分段后校验。
   - **触发条件**：高并发多用户节点长时间断网（数天以上）且持续产生满载批次。
   - **发现方式**：节点容器内存/磁盘 I/O 升高，或 `--export-legacy-pending` 耗时较长/因超旧版 1 MiB 限制报错拒绝。
   - **人工处理办法**：为高并发节点预留足够内存与 `/var/lib/zproxy` 磁盘空间；断网恢复后优先等待在线排空队列，避免在积压大量溢出分段时执行降级导出。

5. **R5-19（旧版超大队头迁移、在线降级导出失败告警、离线排他启动降级）**
   - **现象**：从极旧版本迁移若 `traffic-pending.json` 队头单帧已超 1 MiB WS 上限，无法在线自动拆分重报；在线降级执行 `ExportLegacyForDowngrade` 失败时仅记录 `ERROR` 不中止降级；离线 `--export-legacy-pending` 持目录排他锁期间若强行启动 Agent，`openTrafficReporter` 会进入可恢复降级态并在 `Pending` 中记录 `ERROR`。
   - **触发条件**：携带 >1 MiB 未 ACK 旧版 `traffic-pending.json` 升级；在存在网卡快照或跨小时积压时在线降级到旧版；离线导出未完成前并发拉起 Agent 服务。
   - **发现方式**：Agent 日志出现 `level=ERROR msg="export legacy traffic pending for downgrade failed"`（含 `pending_path`/`err`）或 `level=ERROR msg="load traffic spool failed with transient I/O error; entering recoverable degraded mode"`（含 `path`/`err`）。
   - **人工处理办法**：降级前务必先停服、确认无积压（`zproxy-agent --inspect-spool`）后再执行 `--export-legacy-pending`，待导出命令完全退出后再启动服务；若遇到超 1 MiB 旧版 `traffic-pending.json`，对照主控 `nodes.last_traffic_seq` 确认是否已入账后手工归档清理。

## 修改的文件
- `internal/agent/traffic/spool.go`：R5-01 回放 `ack` WAL 时同步推进 `LastAckedSeq` 与 `LastSeq`。
- `internal/agent/traffic/reporter.go`：R5-01 `adoptSpoolFileLocked` 晋升旧 `TailBatches` 经 `ensureLoadedBatchesAboveFloorLocked` 保证单调递增；R5-03 过期溢出段先提交 checkpoint 再删文件并新增启动孤儿段保守 GC；补齐溢写/checkpoint/drain 失败 `ERROR` 日志。
- `internal/agent/traffic/split.go`：R5-04 `aggregateBatchGroup` 按各实体首次出现时间分拆输出批次，避免小时中途新授权实体被拉回更早时间戳。
- `internal/agent/upgrade/upgrader.go`：R5-13 新增 `PrepareTrafficSwitchover func() error`，systemd 与 OpenRC 路径预封账失败均直接阻断切换。
- `cmd/agent/main.go`：R5-13 将 `rep.SealPreSwitchover()` 接入 `PrepareTrafficSwitchover` 并在失败时记 `ERROR` 阻断切换；降级导出失败提升为 `ERROR` 日志。
- `internal/agent/traffic/r5_audit_test.go`：新增 R5-01（双路径）、R5-03、R5-04 回归测试。
- `internal/agent/upgrade/r5_13_preseal_test.go`：新增 R5-13（systemd/openrc）预封账失败阻断切换回归测试。

## 验证
1. **静态检查**：`scripts/dev/go.sh vet ./...` → 退出码 `0`（无告警）。
2. **改动包定向 `-race -count=1` 回归测试**：
   ```bash
   CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v \
     -run 'TestR5_|TestFAH0|TestH04_NetSnapshotCompaction|TestR3_N04|TestR3_N05|TestR3_N15' \
     ./internal/agent/traffic ./internal/agent/upgrade ./cmd/agent
   ```
   关键输出：
   ```
   --- PASS: TestFAH01_SpillPlusNackResplitKeepsAllBatchesBilledInMasterStore (5.51s)
   --- PASS: TestFAH02_PathA_AdoptEmptyBatchesWithSpillFilesPreservesAllData (0.05s)
   --- PASS: TestFAH02_PathB_AdoptDrainHandoffWhileSpilledPreservesOrder (0.10s)
   --- PASS: TestFAH03_CorruptOrMissingSpillSegmentHaltsWithoutSkippingAndResumesAfterRestore (0.08s)
   --- PASS: TestFAH04_PendingPrunesExpiredThenImmediatelyRefillsSpill (0.03s)
   --- PASS: TestH04_NetSnapshotCompactionDifferentialWithStore (6.02s)
   --- PASS: TestR3_N04_SealDrainHandoffPreservesSentHeadIdentity (0.02s)
   --- PASS: TestR3_N04_SealDrainHandoffPersistFailureKeepsState (0.01s)
   --- PASS: TestR3_N05_NetSnapshotsPreserveCounterResets (0.00s)
   --- PASS: TestR5_01_AckWALReplayPreservesLastAckedSeqAcrossRestart (1.14s)
   --- PASS: TestR5_01_NormalRestartPromotesTailBatchesAboveExistingBatches (0.02s)
   --- PASS: TestR5_03_ExpiredSpillPruneCommitsCheckpointBeforeUnlinkAndGCsOrphans (0.08s)
   --- PASS: TestR5_04_CompactionPreservesPerEntityFirstSeenTimeForScopeAuth (0.00s)
   ok  	zproxy/internal/agent/traffic	14.146s
   --- PASS: TestFAH05_OpenRCFlushTrafficFailureReturnsPostSwitchoverError (0.03s)
   --- PASS: TestFAH05_SystemdFlushTrafficFailureReturnsPostSwitchoverError (0.04s)
   --- PASS: TestR5_13_PreSwitchoverTrafficSealFailureBlocksSwitchover (0.00s)
       --- PASS: TestR5_13_PreSwitchoverTrafficSealFailureBlocksSwitchover/systemd (0.00s)
       --- PASS: TestR5_13_PreSwitchoverTrafficSealFailureBlocksSwitchover/openrc (0.00s)
   ok  	zproxy/internal/agent/upgrade	1.142s
   --- PASS: TestR3_N15_ExportLegacyPendingCLI (0.05s)
   ok  	zproxy/cmd/agent	1.088s
   ```
3. **工作区检查**：`git diff --check` 退出码 `0`；未修改 `internal/safego/atomic.go`、`internal/wire/wire.go`、`internal/master/`，未执行 `git commit`。

## 偏离与问题
无。
