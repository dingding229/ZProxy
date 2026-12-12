# V1-AUDIT-R5-marker-20261212｜ZProxy v1.0.0 第五轮静态验收

**2026-12-12｜主控：不放行。Agent：不放行。**

最优先的三个问题：**NACK 后只重放 ACK 日志会丢失重编号下界；授权不确定的旧账会堵住整队直至 Agent 过期删除；正常升级入口强制签发旧 Agent 无法回传的任务标识。** 另外，GET 读票在写出响应头时释放，诊断包随后仍读库、写审计；该包装还会使节点日志 SSE 直接返回 500。不能用现有单模块测试的成功代替这些跨模块验收。

## 1. 范围与读法

- 工作树 `/Volumes/SSD/项目/ZProxy/.wt/w3`。`int19`、`a036323` 取自任务单；未使用 Git，未独立确认 HEAD 或提交边界。依据 `AGENTS.md`、`docs/DESIGN.md`、R4、FA-A 至 FA-J、当前源码、迁移、部署与测试脚本交叉核对。FA 文档包含在较早基线上给出的发现和建议，并非每一条都是已合入的修复。按报告问题、相关调用链与文件时间线审查，不把时间戳当作完整 diff，也不把既存风险一律归因于本次提交。
- 仅静态阅读。没有构建、编译、执行测试或联调，未访问密钥或受限目录。**断言到位表示测试源码足以捕捉指定反例，不表示运行通过。** “确定”指可由代码推出；注明待验证的实际表现需要规划者在测试服务器确认。
- 所有路径相对 `w3`。为压缩表格：`T/` = `internal/agent/traffic/`，`C/` = `internal/agent/client/`，`U/` = `internal/agent/upgrade/`，`A/` = `internal/agent/manager/`，`H/` = `internal/master/hub/`，`W/` = `internal/master/server/`，`S/` = `internal/master/store/`，`B/` = `internal/master/backup/`，`P/` = `internal/core/proto/socks5/`，`SQL/` = `migrations/sqlite/`。测试名均为实际函数名，表内 `文件:起始行` 指向测试入口，后列断言范围。
- **R4 的 26 项：已修复 8，部分修复 17，未修复 1。** 判定以 R4 原问题为单位；“已修复”不是对所在模块的整体放行。新发现及交叉反例另列 R5 编号，不重复计入这 26 项。

## 2. R4 逐条核验

### 2.1 高严重度原项

| R4 | 结论 | 实现证据 | 对应测试与断言评价 |
|---|---|---|---|
| H01 | **已修复** | `T/reporter.go:1021–1027,1061–1088,1383–1409` 不因空头提前退出，能接管仅有段/尾的队列。 | `T/fa_h_fixes_test.go:144–187` `TestFAH02_PathA_AdoptEmptyBatchesWithSpillFilesPreservesAllData` 构造空头 pre，回放上/下 3500/4600。原反例到位；未从真实 ACK WAL 生成空头，见 R5-01。 |
| H02 | **部分修复** | `T/reporter.go:1023–1027,1988–2004,2042–2058,2082–2093,2137–2169` 新采样和 drain 不再越过旧尾，分段按 ACK 下界重排。`T/spool.go:369–373` 回放 ACK 只弹头。 | `T/fa_h_fixes_test.go:21–138` `TestFAH01_SpillPlusNackResplitKeepsAllBatchesBilledInMasterStore` 查严格递增、每笔 applied、真实库总量；`:192–243` `TestFAH02_PathB_AdoptDrainHandoffWhileSpilledPreservesOrder`、`:332–384` `TestR4_H02_NewSampleAfterLastSpillLoadedDoesNotJumpTailBatches` 查累计。正常顺序到位，缺重排后中断和无段旧尾重启。 |
| H03 | **已修复** | `T/reporter.go:1373–1408,1531–1536,2014–2029` 缺文件或解析失败停止回灌，保留段引用、记错误和降级，导出失败。 | `T/fa_h_fixes_test.go:249–326` `TestFAH03_CorruptOrMissingSpillSegmentHaltsWithoutSkippingAndResumesAfterRestore` 实际移走文件，检查不越段、段名日志、拒导出、恢复总量 1000/2000。缺段到位；未覆盖合法 JSON 但空段或内容篡改。 |
| H04 | **已修复** | `T/split.go:261–305,341,407–410,723–736` 组首、小时首、峰谷和双零保留，超 512 分批而非裁点。 | `T/h04_diff_test.go:137–365` `TestH04_NetSnapshotCompactionDifferentialWithStore` 比对实际库基线、日账、未分摊标志、归档及大批点数；`C/h04_net_snap_test.go:15` `TestH04_CollectNetSnapshotsPreservesZeroZero`。原复位反例到位；非整时区跨日另见 R5-06。 |
| H05 | **部分修复** | `S/plan_terms_history.go:172–239,286–315`、`S/user_plans_usage.go:957–983,1013–1059` 增加历史状态、小时内授权并集和整点已开始套餐优先。并集能追溯改变旧套餐的可选性，期限仍读当前值。 | `S/fx_d_audit_test.go:501–602` `TestR4_H05_MidHourInboundAddDisableReenableAndNewHighPrioPlan` 断言新增入站 300、停用期 B=200/A=0、新建高优先级套餐旧 100 新 250。未测已有高优先级套餐中途扩权与低优先级重叠。 |
| H06 | **部分修复** | `S/user_plans.go:234–305` 仅 days 统一向下取整；`S/billing_buckets.go:90–107,150–165` 使用严格小于水位，`SQL/00056_billing_buckets_node_idx.sql:16–17` 新增字段。 | `S/fx_d_audit_test.go:608–668` `TestR4_H06_UnifiedPeriodAndResetWatermark` 查 11:00 迟报不重建、14:40 用量 120 及加量 500。缺 14:29 旧样本、同小时混合、连续两次清零、半小时时区月结。 |
| H07 | **部分修复** | `H/report_scope.go:47–66,638–686,908–925` 撤销后容差 300s 与历史保留期分离；`SQL/00055_node_report_scope_intervals.sql:34–43` 负值表示起点未知。无最终对账/隔离路径。 | `H/r4_h07_scope_test.go:11–41` `TestR4_H07_ScopeIntervalSeparationAndLegacyIndeterminate` 断言撤销后一天拒绝与未知起点返回不确定；`S/fx_d_audit_test.go:198–284` `TestFXD_H3_And_M1_Migration00055And00056` 查负值、Down 和索引。未覆盖已执行旧 55 的库、整队重试至过期。 |
| H08 | **部分修复** | `W/auth.go:380–403,544–580`、`W/portal.go:385–398,437–450`、`W/subscriptions.go:238–259,313–321` 已持票并校验派生写。`W/diagnostics.go:104,183–255,295` 首写后还有数据库操作。 | `W/audit_r4_h08_test.go:19,68,108` `TestAuditR4_H08_AdminGETRejectedAcrossRestore`、`TestAuditR4_H08_ReadTicketReleasedBeforeResponseWrite`、`TestAuditR4_H08_DerivedWritesRejectStaleInstance` 查 401、首写释放和旧实例无副作用。没有测试首写后继续查询或真实 SSE。 |
| H09 | **部分修复** | `B/backup.go:203–226,274–292,341–414`、`B/backup_create.go:145–150,221–235`、`B/remote_ops.go:168–192` 增加三态、摘要和候选库验证。但内层把部分运行时错误包成确定无效。 | `B/audit_r4_test.go:21–83,89–158` `TestAuditR4_H09_TransientInspectFailureDoesNotPersistInvalidAndBlocksPrune`、`TestAuditR4_H09_SameSizeContentCorruptionDetectedBySHA256` 查无错误 sidecar、保留文件、恢复后可校验、同尺寸破坏且远端零 PUT/DELETE。缺真实 SQLite 查询失败被重新分类的路径。 |
| H10 | **部分修复** | `C/client.go:434–449`、`C/session.go:931–947`、`T/reporter.go:1780–1804,1823–1862` 增加冻结、独立 drain-pre、失败回存。`cmd/agent/main.go:491–501` 预封账仅告警，`C/handlers.go:636–656` 提交后失败仍退出。 | `T/fa_h_fixes_test.go:388–417` `TestR4_H10_SealDrainHandoffFailurePreservesNewSnapshot` 查同进程 1500/2600；`C/fa_h05_upgrade_test.go:34–163` `TestFAH05_RunUpgradePostSwitchoverFlushFailureExitsWithoutReportingFailed` 查退出、不误报失败及日志。两个测试没有联合证明退出后新进程拿到末批。 |
| H11 | **部分修复** | `W/upgrades.go:386–455`、`S/upgrades.go:291–327,377–465,516–537`、`H/session_dispatch.go:588–657` 有任务标识、事务校验、行数和冲突处理；绑定值缺失、旧端、缺记录 ACK 仍不闭合。 | `H/audit_r4_h11_test.go:16–223` `TestR4H11UpgradeTaskBindingAndSingleTxTransition` 查错 ID/摘要/非空代次、冲突、重复 ACK、零行。`H/audit_fa_j_test.go:14–95` `TestFAJ04UpgradeResultAckForMissingAndLegacyZeroIDRecords` 仅测旧端无历史与未知任务 ACK，不是旧端完成新主控签发任务。 |
| H12 | **部分修复** | `U/transaction.go:230–273`、`U/journal.go:837–878` 终态与 PendingDelivery 同一份 state；`internal/safego/atomic.go:44–60` 上抛多数同步错误。`U/journal.go:490–514` 下一次安装直接替换 state。 | `U/audit_r4_h12_m07_test.go:13–84,87–142` `TestR4H12ConfirmAndOutboxSingleDurableCommitPoint`、`TestR4H12EnqueueOutboxDoesNotWipeOnIOErrorAndPropagatesDirSyncError` 检查确认失败不出队、成功一份、读失败不擦除。`:45–48` 整个写函数被替换为立即返回错误，未发生真实 rename 后失败。 |
| H13 | **部分修复** | `P/socks5.go:304–315,786–824,941–945,1049–1088,1112–1150,1232–1287` 单个 hub 内有独占退役和共享口隔离，未交接独占租约。 | `P/h13_audit_test.go:91–265,273–354,359–502` `TestH13_FallbackPortRecycleCrossUserQuarantine`、`TestH13_SwitchoverFailedPauseResumePreservesCrossUserCooldown`、`TestH13_SwitchoverSuccessChildInheritsIsolationAndDrainsStaleQueue` 查回收拒绝、切换前后回包和计费。最后一个针对旧共享端口，不是父进程旧独占口被子进程复用。 |

### 2.2 中、低严重度原项

| R4 | 结论 | 实现证据 | 对应测试与断言评价 |
|---|---|---|---|
| M01 | **已修复** | `B/backup_restore.go:231–253,270,284,314,503–516` 首次移动前同步三级目录，rename 后同步两端。 | `B/audit_r4_test.go:250–350` `TestAuditR4_M01_DependencyOrderedDirFsyncBeforeFirstOriginalMove` 查 dataDir→workDir→rollbackDir→preparing→rename，注错后零原库移动。顺序断言到位，不代替目标卷断电。 |
| M02 | **部分修复** | `T/reporter.go:1529–1560,1604–1635` 导出拒绝快照、跨小时尾及超限；`:1092–1112` 原样导入旧队头，`H/hub.go:26,526` 读取上限在解码前。 | `T/fa_h_fixes_test.go:422–458` `TestR4_M02_ExportLegacyRefusesLossyNetSnapshotsAndCrossHour` 两种拒绝到位；缺大于 1 MiB 已发/未发旧头、在线降级拒绝和跨版本实账。 |
| M03 | **部分修复** | `cmd/agent/main.go:125–192`、`T/reporter.go:300–356,423–528,1654–1689` 检查改为只读、导出与运行共享锁互斥、逐项检查删除。生产启动仍把锁冲突当可降级 I/O。 | `cmd/agent/export_legacy_test.go:43–123` `TestR3_N15_ExportLegacyPendingCLI` 校验错误配置、文件摘要不变、持锁时 NewReporter 失败和清理。没有通过生产初始化入口验证拒启或验证损坏水位错误。 |
| M04 | **已修复** | `internal/agent/nft/nft.go:173–199,299–345` 持同一锁重试最新期望，探测和执行失败均记 pending/退避。 | `internal/agent/nft/r4_m04_test.go:40–93,100–149` `TestR4_M04_FlushFailureRecordsPendingAndBackoff`、`TestR4_M04_RetryUsesLatestDesiredHopsAndNeverWipesNewRules` 查计数、退避、恢复及脚本包含最新规则。原反例到位。 |
| M05 | **部分修复** | `H/session_dispatch.go:377–386` 兼容过渡版快照；`W/nodes_ops.go:82–146` 给出三态，但以节点配置而非独立访问规则确认作为生效证据。 | `H/r3_n12_n13_n22_test.go:152–289` `TestN13_OnlineSnapshotExplicitAndLegacyCompat` 查旧端、过渡端非空、账单保留、空清除，充分；`W/fx_b_test.go:584–629` `TestR4_M05_AccessControlThreeStateModel` 用合成节点配置确认，未测访问策略发送失败。 |
| M06 | **部分修复** | `T/reporter.go:1893–1983` 分段限批数、整段淘汰；`:1529–1538,1952–1959` 导出全读、采样重复读取最老段。`H/report_scope.go:474,533–555,593` 退避仍用查询前时刻。 | `T/fa_h_fixes_test.go:463–500` `TestR4_M06_ExpiredSpillSegmentsPrunedDuringLongOffline` 查过期统计，`T/r3_audit_test.go:177–251` `TestR3_N23_HardMaxQueuedSpillAnd100kBacklogReplayRSS` 断言批数及总量，VmHWM 仅打印。`H/r3_n12_n13_n22_test.go:293–364` `TestN22_IndeterminateScopeFailureBackoffAndSharedError` 未覆盖慢失败。 |
| M07 | **部分修复** | `U/transaction.go:402–443`、`C/handlers.go:542–574`、`C/session.go:513–565,628–632` 增加已投递标记、失败落盘、连接内重发。读取失败可能永久休眠，重装会删除嵌入的待报。 | `U/audit_r4_h12_m07_test.go:145–199,201–246` `TestR4M07NoRollbackRegenerationAfterAckAcrossReconnects`、`TestR4M07ClearMaintenanceRequiresBinaryCheckAndExplicitForceForJournal`；`C/audit_r4_m07_test.go:17–92` `TestR4M07LiveConnectionPeriodicRetryOnDroppedAckAndRestartAfterFailed`。普通丢 ACK 到位，缺瞬时读错、连续升级和重装。 |
| M08 | **部分修复** | `B/backup.go:694–739,866–884,913–955,967–1026` 异步回填、按名去重；`:203–226` 已有 sidecar 的列表调用仍以后台 context 完整算 SHA。 | `B/audit_r4_test.go:163–245` `TestAuditR4_M08_ListNonBlockingAndAsyncVerifyWorker`、`B/audit_fx_i_test.go:74–149` `TestListContextCancelAndDedupLegacyInspect` 查不内联 inspect、去重及取消，不统计命中缓存时读了多少归档字节。 |
| M09 | **已修复** | `S/backup.go:337–354,580,623–624,690–704` 条件唯一索引不算全表唯一，校验 partial 及准备关键写语句。 | `S/audit_r2_schema_test.go:112–232` `TestAuditR3_N19_SchemaPrecheckConstraintsAndNoErrorCaching` 保留 `terms_version`，指定主键和 partial 错误文本，原假阳性已消除；Prepare 不等于执行写入成功。 |
| M10 | **已修复** | `S/plan_terms_history.go:172–239,286–355` 基准点查、只取小时内调整，坏 JSON 返回错误；`S/user_plans_usage.go:1003–1042` 按真实用户入站遍历；`cmd/master/main.go:771–780` 分开清历史。 | `S/fx_d_audit_test.go:674–717` `TestR4_M10_CorruptPlanInboundsJSONErrorsAndHistoryCompaction` 查保留 `[2000,5000]` 和坏 JSON 失败。功能到位；大量版本下实际 SQL 等待未测。 |
| L01 | **未修复** | `CHANGELOG.md:73` 仍概括为恢复前 30 秒排空；`W/auth.go:26,105–112,240–250` 两段分别计时，`B/backup_restore.go:174–193` 顺序进入，未见共同截止。 | `W/audit_r3_restore_test.go:166–210` `TestAuditR3_N18_MaintenanceDrainTimeoutAndBoundedBodyPreRead` 仅验证单屏障超时、恢复接单、413。没有多阶段合计上限断言。 |
| L02 | **部分修复** | `C/handlers.go:542–568`、`S/upgrades.go:87,131`、`W/reqid.go:155` 有清洗；`H/session_dispatch.go:529,602–615` 到 `S/upgrades.go:345,478–486,524` 实际新事务未统一清洗。 | `internal/logx/ratelimit_redact_test.go:82` `TestR4_L02_SanitizeErrorAndLogOutput`；`W/fxe_l02_test.go:19–96` `TestR4_L02_PlaceholderRedactedInTaskAPIAndDiagnostics` 检查传统 Create/Update、通用错误和 ZIP，没走 WS→新事务→任务详情。 |
| L03 | **已修复** | `docs/DESIGN.md:124`、`CHANGELOG.md:69` 已区分同小时聚合、溢写和在线快照；两联调脚本补了时间/状态断言。 | `scripts/dev/e2e-t1.sh:289–328` N13 记录连续在线后是否掉零；`scripts/dev/e2e-f2.sh:1146–1158,1188–1235` Case 4g 统一变量并查耗时下界。原文案和单次采样缺陷已改，仍不能据此证明完整观察期或嵌入式 ACK，见 R5-20。 |

## 3. 本轮阻断项与交叉反例（高）

以下反例区分“能从控制流直接证明的事实”和“尚需故障注入确认的运行表现”。编号不代表发现所属提交。

### R5-01｜ACK WAL 恢复丢失重排下界，仍会漏账【确定】

- **代码**：`T/reporter.go:2261–2284,2134–2169,2317–2347,2359–2374`，`T/spool.go:342–373`，`T/reporter.go:974–979,1988–2004,2042–2059`，`S/traffic.go:301–309`，`H/session_dispatch.go:438–451,469–479`。
- **时序**：用逻辑编号简写。原内存 `[1,2]`、段 `[3,4]`。NACK 后内存重排为 `[5,6,7]`，checkpoint 保存 `LastSeq=7`、旧 `LastAckedSeq`。主控提交到 7；Agent ACK(7) 已持久追加，但在 refill 的新 checkpoint 前中断。回放只把头删掉，不做 `sf.LastAckedSeq=max(...,entry.Seq)`，因此 `[3,4]` 仍以旧号发送。主控将其当成重复、返回 `applied=false,nil` 并 ACK，Agent 删除从未入账的内容。只要最后几次 ACK 尚未触发压缩，就不需要文件损坏。
- **另一条路径**：`T/reporter.go:1068–1087` 接管时若 `SpillFiles` 已空，会将旧 `TailBatches` 直接追加到 `batches`；除非恰好触发 coalesce，不经 `ensureLoadedBatchesAboveAckedLocked`。最后一个磁盘段已重编号、尚有旧尾时正常重启，也可恢复出倒序。**仅修 ACK replay 不够。**
- **修法/验收**：回放有效 ACK 同步推进已确认水位；所有可证明未发送的段、尾统一走有序晋升并在发送前持久化，可能已发送的头不得改号。不能用已分配上界 `LastSeq` 代替已确认下界。组合 `TestFAH01…` 与 `T/final_audit_test.go:274–296` 的 `after_wal_append`，在最后 ACK 和不同 refill 边界逐一重启；要求真实主控每份唯一载荷恰好一次 applied，按用户、方向、小时、套餐分别守恒。

### R5-02｜分段写入失败或重复接管时，同一数据可能获得两个新身份【确定有双引用；重复计入按所述时序成立】

- **代码**：`T/reporter.go:1901–1934,2105–2114,1988–2004,1696–1731,846–917,980–1019,1061–1081`。
- 初次大溢出分若干块。每成功一块立即把文件名追加到正式清单，**全部成功后**才裁掉内存尾。若第二块失败，成功块已在清单，原内容仍完整留在 `batches`。降级后的下一次 checkpoint 可把两份都写实。先按原序发送内存内容，后装入该段时会因序号小于等于 ACK 下界重编号，同一数据再次入账。
- 类似地，pre 已发布、旧 active 尚未清空时中断，两份来源会被同时扫描。头按 seq 去重，但 `SpillFiles` 和 `TailBatches` 直接追加。相同段名被消费并删除后，第二个引用会触发永久缺段；同一旧尾的两份引用还可能被赋不同序号。
- **修法/验收**：先在私有清单准备全部新段，再以一次 checkpoint 替换队列根；失败保留旧队列并回收未发布文件。跨来源按稳定队列/段/载荷身份去重，不能仅比较头的 seq。注入第 2 段失败和 `after_pre_handoff_write_before_parent_clear`，同时保留非空尾，核对无重复、无悬挂段。

### R5-03｜过期清理先删文件、后提交清单；重启会把后续新账卡死【确定】

- **代码**：`T/reporter.go:1946–1983,2094–2113,2014–2029,1370–1415`。
- `pruneExpiredSpillFilesLocked` 直接 unlink 已过期段，后续才写 checkpoint。中断或 checkpoint 失败后旧根仍引用已经不存在的段。新 H03 正确地不跳过缺段，但无证据区分“已完整淘汰”与“损坏丢失”，因此更新鲜的合法批次也发不出去。`TestR4_M06_ExpiredSpillSegmentsPrunedDuringLongOffline` 仅检查计数。
- **修法/验收**：先提交不含过期段的清单、过期统计及回收意图，再删除文件并同步目录；启动只回收无引用文件。对每个阶段打断两次，检查旧段不会复活，新批无需人工补回已删段即可发送。

### R5-04｜负哨兵没有最终处置；另有时间聚合导致合法样本被当成确定拒绝【确定】

- **代码**：`SQL/00055_node_report_scope_intervals.sql:34–43`，`S/node_report_scopes.go:119–155,277–316`，`H/report_scope.go:47–66,441–463,638–686,908–929,982–1000`，`H/session_dispatch.go:345–353`，`T/reporter.go:23–25,571–610,1382–1415`。
- **实际结论不是“已归档待对账”**：旧行的 `LastIssuedAt` 读回仍等于负 `GrantedAt`，早于已知下发时间减 300 秒的样本会返回不确定。保持原授权不会更新这个开放区间的起点。重查相同数据不会产生新证据。任一条不确定就整帧不入账、不 ACK，也不返回能隔离该条的结果。正常时钟、默认保留期下，Agent 会反复发同一头，直到其时间超过 7 天被本地裁掉；同批确定合法项也一起消失。存在主控重试告警和 Agent 内存过期计数，但没有可还原的逐条待对账记录。关闭过期机制时可无限等待；无起点的 `-1` 哨兵尤其如此。
- **已迁移库**：改写 00055 的 Up 对已经跑过旧 00055 的数据库不起作用。00056 只改计费，00057 只改升级，不能把旧回填的正时间纠正为未知。相同数据的两种升级起点会分别得到“不确定”和“确定拒绝”。
- **与压缩交叉**：`T/split.go:616–623,723–736` 整组共用最早时间。14:05 的其他用户与 14:40 才获授权用户的 14:45 样本合并后，后者按 14:05 接受授权判断，可能被过滤后整帧 ACK；在线逐笔则被接受。这里即使不是旧库也成立。
- **修法/验收**：新增正向迁移，仅对可识别的历史回填行补救。将瞬时依赖失败与永久缺证据分开：前者退避，后者把原始数据、身份、原因和处理状态持久化后才允许推进，提供受控补记/拒绝及审计；不得直接 ACK 丢弃或盲目放行。压缩保留条目对应的授权代次或时间范围。分别从 54、旧 55 和新库执行混合用户轨迹，将假时钟推进到第 8 天，证明每个字节均有唯一去向。

### R5-05｜同小时授权并集会回溯抢占已发生流量【确定】

- **代码**：`S/plan_terms_history.go:172–239,286–315`，`S/user_plans_usage.go:927–938,963–976,1013–1059,1081–1088`，`SQL/00056_billing_buckets_node_idx.sql:7–17`。
- A 和 B 都在整点前已生效，A 优先级较高但仅 B 覆盖入站 X。14:10 在线扣 B；14:30 A 新增 X。若同一笔 14:10 此时才上报，代码把 A 在整小时内出现过的 X 并入 14:00 授权，A、B 的 `effectiveStart` 都为真，结果改扣 A。不同倍率会改变总额，即使倍率相同也会改变哪个套餐耗尽。新建实例优先级保护无法解决已有实例扩权。状态版本也没有冻结 starts/expires，修改期限后仍可能改变迟报的 `notExpired`。
- **修法/验收**：在生效边界按授予代次切分样本，或明确整点已有匹配者优先、当小时新增授权只补原本无候选的空缺；对期限、优先级、授权使用一致的快照。用两个已有套餐、不同倍率做扩权前后逐笔、合并与乱序的实例级对照。

### R5-06｜周期只对齐 days；非整小时时区月结及同小时清零不满足强等价【确定，清零取舍需产品确认】

- **代码**：`S/user_plans.go:243–305,313–321`，`S/user_plans_usage.go:1086–1088`，`S/billing_buckets.go:90–107,150–165`，`S/traffic.go:357`，`S/node_quota.go:407–415`，`T/split.go:289–305,616–623`，`docs/DESIGN.md:138–141`。
- **月结**：UTC+05:30 的当地月初 00:10 对应前一 UTC 日 18:40。查询、加量和清零传真实时刻，monthly 已进入新月；扣费传 18:00，即当地前日 23:30，仍进旧月。days 分支虽对齐了归属，但返回的周期结束秒仍可早于当前显示时刻。网卡及原始流量按本地日记账，单 UTC 小时压缩同样可能跨当地午夜；仅保留首末点会移动一部分增量到次日。
- **清零**：`reset_before_hour` 只拦截严格更早的小时。这符合新文档的窄定义，不能证明按发生时刻清零。14:29 已产生上行 100，14:30 清零，14:40 下行 80，`max` 模式下先在线入账再清零为 80，清零后才交付合并样本则为 100。同小时二次清零也没有新代次。
- **修法/验收**：统一月/日周期判定、显示和重置，定义时区变化及本地日边界；跨账期不要合并。清零若以实际发生时间为准，必须引入分界标识或封账；若只清已入账余额，API、UI 和发布说明要明确同小时迟报仍会扣费，收窄等价声明。补半小时/45 分钟时区、两次重置及迟到混合样本的真实账本对照。

### R5-07｜旧 Agent 无法完成新签发的绑定任务；v2 缺字段的校验又不够严格【确定】

- **代码**：`W/upgrades.go:386–455`，`internal/wire/wire.go:81,613–638`，`H/session_dispatch.go:588–616,642–657`，`S/upgrades.go:298–334,384–465,516–524`，`C/handlers.go:489–507`。
- 新主控不查节点是否支持任务绑定就生成非空 `task_uid`。旧端返回数字 ID 或零 ID 时，`AllowLegacyNoID` 只决定能否查 latest，并不免除随后对非空 UID 的校验。旧父进程也无法把没有识别的字段传给新子进程。旧协议与早期已有 `upgrade.v2` 但没有绑定字段的版本都可能安装成功却长期显示中间态。当前 Agent 的“未配置升级器/已有升级在进行”两个早退结果也缺任务 UID 和实例 ID，无法完成绑定失败记录。
- 反方向，已有 UID 的结果允许缺 `DBInstanceID`，已有代次时仅当上报代次非空才比较；多架构清单无法确定目标时返回空预期摘要并仍派发。缺任务记录只要未明确来自另一实例就可能 ACK，找不到记录不等于已处理过该终态。
- **修法/验收**：增加独立绑定能力，强绑定任务要求全部必要字段和目标制品证据。旧版走受限制、可观测的迁移流程，无法证明时拒派并说明离线升级方式，而非删除绑定校验。统一所有失败构造器。对未知任务至少持久化对账记录或保留任务墓碑。测试新主控真实签发→旧父→新子、旧 v2、缺字段、忙拒绝、恢复后同 ID、无历史/已清理两种缺记录路径。

### R5-08｜单提交点不是多任务队列：下一次安装或重装可覆盖未 ACK 终态【确定】

- **代码**：`U/transaction.go:109–121,230–273`、`U/journal.go:490–508,837–878`、`U/outbox.go:53–65,158–186,197–215`、`internal/master/install/install-agent.sh.tmpl:394–396,413–439`、`W/upgrades.go:33–40,354–356,434–439,536–570,731`、`C/handlers.go:499–510`。
- 任务 A 的 `confirmed` 或 `rolled_back` 待报只存在其 `state.json.pending_delivery`。ACK 尚未到达时，任务 B 直接以全新 State 写入 `unconfirmed`；没看到先迁移旧待报或拒绝覆盖。重装脚本虽保留独立 outbox，却删除整个 state。`installed` 未纳入单节点排他判定，批量也未复用相同检查；查询后再创建没有事务内互斥。观察期内再次安装还会改变 `.prev` 的含义。
- `outboxMu` 仅覆盖部分路径且为进程内锁。旧 ACK 读 state、下一安装替换 state、旧 ACK 再写旧 state 的时序也缺持久代次比较。ACK 匹配仅在双方 UID 都非空时核 UID，缺 UID 会退回数字 ID。
- **修法/验收**：按节点在事务中预留不可重用的任务槽，明确是否允许 installed 后再升级。用同一持久根保存多条未 ACK 结果或先幂等转存再替换；ACK 精确比较 UID、实例、终态和状态代次。重装前保全待报。用真实 A 终态丢 ACK→B 安装→迟到 ACK/重启/重装，检查两份任务均不丢不串。

### R5-09｜rename 已成功后的同步错误被当成“没有提交”【确定有歧义窗口；断电表现待验证】

- **代码**：`internal/safego/atomic.go:44–60`，`U/journal.go:111,490–522`、`U/transaction.go:97–103,265–273`、`U/outbox.go:158–177`，`T/spool.go:149–166`、`T/reporter.go:1859–1862,2277–2283,2374–2384`。
- 公共原子写先 rename，后打开目录并 Sync/Close；后者报错时新文件已经可读。`MarkUnconfirmed` 返回错误后可能回滚二进制并删 journal，而磁盘仍有新任务的 unconfirmed 状态。确认返回错误也可能已留下能被投递的 PendingDelivery。流量 NACK 失败则恢复旧内存，但磁盘可能已是新编号；若再发旧载荷，重启后两种身份不一致。测试用整体写函数立即失败模拟目录错误，未走 rename。
- **修法/验收**：区分未替换、已替换但持久性不明、已持久三种结果。后两者不得仅回内存或只回滚二进制；以事务/摘要/代次复核，未能证明时保留日志进入受限状态。故障点应在真实 rename 之后、目录打开/同步/关闭和二次恢复处。

### R5-10｜GET 首写即放票，诊断导出可以跨库；读票不等于整条业务快照【确定】

- **代码**：`W/auth.go:56–91,380–403,544–580`、`W/diagnostics.go:100–104,183–193,241–255,295`、`W/system_logs.go:706–716`；`W/subscriptions.go:219–253`。
- 管理员 GET 在鉴权之后取得读票、复核代次，这部分正确。但 ZIP 先 `WriteHeader(200)`，随后读取问题库、节点、数据库诊断和设置，最后用原管理员身份写审计，`WithoutCancel` 也不等于实例校验。若此时恢复，旧请求可以读取新库并将审计留在新库。公共订阅的 IP 禁止与客户端策略在取得票之前读取，换库后仍可能沿用旧决策。
- **修法/验收**：在票内冻结所有依赖数据库的内容和审计身份，票外只消费快照；大文件可按实例逐段校验并中止，不能把网络写入当作数据库生命周期结束。订阅在同一代次内取策略。用可阻塞响应器在首写后换库，比对 ZIP 不含新库哨兵、新库无旧请求审计、慢接收不阻塞恢复。

### R5-11｜备份三态仍会把运行时查询错误记成永久损坏【确定分类错误；误删需满足保留条件】

- **代码**：`B/backup.go:290–292,379–396,405–424`，`S/backup.go:140–163,717–744,753–765`，`B/backup_create.go:145–189`。
- 解压失败分类有改善，但 SQLite 层在 `integrity_check` 失败、迭代错误、设置 PRAGMA 或查询管理员失败时用 `%w` 包 `ErrInvalidBackup`，实际底层错误用 `%v`。上层只要匹配该哨兵就认定为永久无效。临时读失败、运行期资源错误或内层超时仍可能被写入 `invalid`；后续 SHA 相同会复用该判断。清理拒绝 unknown 而非 invalid，最后一份本可恢复的旧文件仍可能被删除。
- **修法/验收**：底层以结构化错误区分“成功读取后证实非法”和“无法完成证明”，保留原始错误链，后者只算 unknown，阻断本地和远端破坏性清理。测试须从实际 SQL 查询/游标层注错，不能只让外层校验函数返回普通 error。恢复 I/O 后无需人工删除 sidecar 即可复验。

### R5-12｜SOCKS5 独占租约没有跨代共享【确定缺少跨代数据；实际错归待回环验证】

- **代码**：`P/socks5.go:304–315,786–820,877–886,913–924,941–945,1049–1088,1112–1150,1728–1742`、`A/switchover.go:39–89,228–257`。
- 子进程只继承共享 FD，并在保护期把新关联引向回退端口；`fallbackQuarantine` 是各自 hub 的内存表。父进程刚退役或在排空中释放的独占端口在子进程表中没有记录。小范围端口复用时，同一公网 IP 的迟到旧包仍可能被新用户当首包，造成错向回复、计费错误。固定范围内还存在先查冷却、后 bind 的时间窗。`drainStaleUDPPackets` 在 `:827–840` 设已过期的 deadline 后读，不能仅据函数名证明内核队列已排空。
- **修法/验收**：交接旧进程的活动及退役租约，或为新旧代次划互斥回退范围并延迟释放；无证据时拒绝歧义分配。补父 A 占用独占口、子接管后父关闭、子 B 请求相同范围的回环测试，核对旧包不交付、目的端及两用户双向账。

### R5-13｜流量交接只保留了失败进程内的末批，不能保证退出后可取【确定】

- **代码**：`cmd/agent/main.go:491–501,524–533`，`C/client.go:434–449,476`，`C/session.go:932–947`，`U/upgrader.go:52–59,275–281,483–486`，`T/reporter.go:1782–1804,1839–1862`，`C/handlers.go:636–656`。
- 预封账失败依旧继续切换；发送方在取头后、实际 WS 写前解锁。最终封账失败会把尾批放回内存，但补写 checkpoint 的错误被忽略。若持续空间不足或同步失败，旧进程仍走升级完成退出，新进程没有这份末批。FA-H-05 修复了僵尸进程，却不能以退出成功证明交接成功。
- **修法/验收**：提交前的预封账失败必须阻断切换；为已提交后的排空保留可恢复介质或带接收确认的代际转移，失败明确记录未交接范围，不能仅在即将退出的进程里重试。对“首写及补写均失败、旧进程退出、子进程接管”作跨进程差分。

## 4. 其他发现：控制面、资源、兼容与日志

### 中严重度

**R5-14｜策略队列的“最新”按入队顺序，不按有效代次；溢出重连无法保证一次性事件执行。**  
`C/policy_queue.go:66–105,109–158`、`C/handlers.go:92–132,239–250`、`C/session.go:152–155`、`A/v9b_online_ip.go:18–65`、`H/v9b_online_ip.go:486–508,564–588,617–627`、`internal/core/tracker/ip_policy.go:46–90`。**确定队列语义，乱序到达概率待联调。** 单个 worker 卡住时，较新快照先排队、较旧快照后排队，后者能覆盖前者；即使执行器拒绝旧 revision，被覆盖的高版本也不会执行。事件与快照交替消费只保证各自内部顺序。第 4097 个事件触发取消后，剩余事件没有持久游标。重连全量策略含 BlockedIPs，能重建拒绝列表，但不调用 `KickUserIP` 内的现有连接断开动作，不能宣称事件不丢。`C/fxa_audit_test.go:22–93,100–174,180–245` 的 `TestFXA_M05_PolicyQueueCoalescesSnapshotsWithoutBlockingOrDropping`、`TestFXA_M05_PolicyQueuePreservesEventsInOrder`、`TestFXA_M05_PolicyQueueEventOverflowTriggersResync` 分别测递增到 200、FIFO、溢出一次回调/取消/日志，未建立新会话检查存量连接。建议按策略类别和单调代次比较；一次性事件有确认与重放，或全量应用时对现存连接做等效幂等对账。补逆序、交替、溢出后真实重连断言。

**R5-15｜访问控制显示“已确认”的依据不是这份策略。**  
`W/nodes_ops.go:82–146` 取 `ConfigResult/Heartbeat.Revision` 与节点配置比较；`W/settings.go:614–626,681–682`、`W/v9c_access_rules.go:38–64` 独立发送 `access_rules.apply`；`S/access_rules.go:345–350,380–392` 的 revision 为规则最大更新时间，不包含独立模式变化；`A/v9c_access_rules.go:11–18`、`internal/core/router/router.go:203–210` 直接替换，未见该消息对应的独立生效回执。**确定。** 节点主配置正常、访问策略发送失败或排队时，面板仍可把期望值显示成已应用；删除最新规则、同秒修改也无法据最大更新时间判断新旧。建议为完整策略（含模式和展开后的用户范围）生成唯一递增版本或摘要，回传实际应用结果。未知前保持 unknown，内核将模式和规则作为一个不可分割快照发布。补发送失败、配置成功但策略失败、仅切模式及重连测试。

**R5-16｜管理员 GET 包装使节点实时日志失效，日志订阅仍有停止/启动乱序。**  
`W/server.go:638–645`、`W/limits.go:48–55`、`W/auth.go:382–403,544–580`、`W/logs.go:18–21,62–66`。**确定，在启用读屏障的正常路由上。** 读票包装仅实现 WriteHeader、Write 和 Unwrap，嵌入的接口是 `http.ResponseWriter`；下层 `statusRecorder.Flush` 不会使外层自动实现 `http.Flusher`。日志 handler 直接做类型断言而不解包，返回 500，甚至尚未到 broker。另 `H/logs.go:104–123,125–146` 首订阅发送失败已能清同组订阅，但最后一个退订在解锁后才发 Follow=false，新订阅可能先发 Follow=true，旧 stop 后到。建议使用能解包的响应控制器或正确转发 Flush 并配合读票；对同一日志流串行化启停、核对订阅世代。以真实 `Server.Handler()` 和带 Flush 的 writer 验证首帧、恢复时释放和最后退订与首订阅交叉，不能只测 limiter/broker。

**R5-17｜流量与备份的资源上限不完整。**  
`T/reporter.go:1226–1246,1529–1538,1893–1942,1946–1969`、`T/spool.go:135–146`、`B/backup.go:190–226,866–883,934–951,997–1026`、`H/report_scope.go:474,533–555,583–594`。**确定工作量，峰值待压测。** 分段按批数而非实际字节限制，默认半窗 256 批，按 512 KiB/批预算单段序列化量级可达约 128 MiB，尚未包括结构体、临时 JSON 和解码副本；这不是实测 RSS。每次有新增数据都可能完整读取最旧段判断过期，导出则将全部分段加载后才判能否无损。备份列表虽不再内联解压，却仍扫描并同步计算每个缓存命中归档的 SHA，使用 `context.Background()`，取消调用不能立即终止这次散列。按名去重也不等于总队列有上限。scope 的 2–15s 失败退避从刷新开始算，慢查询可耗尽退避。建议按字节限段，清单放时间范围与摘要，流式校验导出；普通列表不重复读大文件，把昂贵核验移至受控 worker 和删除/上传前，绑定调用 context。退避从操作完成起算。用低内存容器和大历史量测 RSS、读写量、P99 与故障重试次数，设可失败阈值。

**R5-18｜脱敏覆盖传统更新，却绕过实际升级事务；读取和投递错误可能沉默。**  
`H/session_dispatch.go:529,601–615,626–628` → `S/upgrades.go:345,478–486,524` → `W/upgrades.go:479–488`。`S/upgrades.go:87,131` 的清洗没有覆盖新事务。**确定有未清洗文本路径，未观察到实际秘密。** 旧端或其他来源的错误文本可进入 `message`/`conflict_note`；冲突只做字节截断，任务详情直接返回。`U/outbox.go:165–186,207–215` 忽略 LoadState 错误，`C/session.go:530–541` 又把读取错误与空队列一并处理，等待下一次唤醒；持续连接下短故障恢复后可能没有唤醒。`H/report_scope.go:533–555` 丢掉构建或数据库错误原因，主控仅记 node、seq，无法区分历史起点未知和暂时读失败。建议持久化入口及 API 出口双重清洗、按 UTF-8 限长；读取失败有界退避而不是休眠，按节点/任务/阶段输出限频原因码。用合成标记覆盖 WS、冲突、任务详情、日志、ZIP 的完整链路；不要使用真实凭据。

**R5-19｜旧版迁移和离线排他仍有断点。**  
`docs/DEPLOY.md:251–255`、`T/reporter.go:1092–1112,1373–1415,1461–1475,1529–1560,1604–1635`、`H/hub.go:26,526`、`H/session_dispatch.go:307–338`、`cmd/agent/main.go:524–525,746–769`、`U/upgrader.go:52–59,275–281`。**确定。** 旧头必须先被完整读取才可能收到 NACK；超 WS 上限仍无法自动补报，不能简单重编号，否则已入账丢 ACK 的旧头会重扣。在线降级导出拒绝后只记警告，不能中止降级。离线排他时 `NewReporter` 确实失败，但生产初始化仍退回 `NewDegradedReporter`，不代表 Agent 本身拒启；`Pending` 在接管失败时仍可发送已有内存数据，存在旧账未接管即推进主控水位的风险。检查器 `T/reporter.go:430–432,466–477` 也忽略部分水位/锁读取错误。建议显式区分排他冲突与瞬时 I/O；完成本代队列接管前不得发送可能越过旧账的新号。用主控已提交水位协商旧头能否拆，不能保证则拒绝升级/降级并保留源数据。测试从生产启动入口而非构造器开始。

### 低严重度

**R5-20｜联调下界和 ACK 观测对象已落后于实现（确定）。** `scripts/dev/e2e-f2.sh:1191–1192,1215–1235,1342–1352` 以启动命令前的本地秒数和容器时间比较，允许 `window−2s`；不能严格证明连续存活满窗。回滚用例只检查独立 `outbox.json` 不存在，而现在正常终态可以从一开始就只写入 `state.json.pending_delivery`。建议从同一时钟观察进程启动与首次确认，同时检查对应任务的 pending 消失、ACK 标记存在、重连不再投递。`scripts/dev/e2e-t1.sh:289–328` 轮询比原来强，但无法证明两个轮询点间从未闪空，仍需保留帧级测试。

**R5-21｜设计与排障口径未完全同步（确定）。** `CHANGELOG.md:73`、`W/auth.go:105–112,240–250`、`B/backup_restore.go:174–193` 的排空不是单次总 30s。`docs/DESIGN.md:124–125,133–145` 的体积模型与当前全段读回、降级“尽力汇总”、迁移截止 00056 与实际 00057 不完全对应；`docs/DESIGN.md:86–87` 对嗅探与跨代 UDP 的绝对描述也应按代码能力收窄。明确每段预算、峰值测量条件、支持升级矩阵和降级拒绝条件。检查维护日志能分别显示等待类别、用时和恢复状态。

## 5. FA-A 至 FA-J 横向复核索引

下表补列 R4 表外的检查点，区分已落地的具体改动与尚未取得的验收证据。不是将各 FA 报告原结论照搬为本轮通过。

| 范围 | 实现、测试与剩余判断 |
|---|---|
| **FA-A 控制面** | `H/hub.go:611–629` 先入队 welcome 再注册；`H/config_sync.go:36–45,355–364` 分离发送和应用退避。`H/fxa_audit_test.go:25–105,112–138` 检查并发首帧及重试时间。`A/switchover.go:70–79,242–257,273–311` 停循环和 detach，`A/manager.go:539,619–690` 拆分预检、停旧、启新。`A/fxa_audit_test.go:24,52,117,160,216,258,305` 覆盖 nft 归属、ShadowTLS 部分失败、端口互换、放行与策略串行。单条校验先于关闭不等于整次 Apply 全有或全无；重点补多入站中途失败及 R5-14/16。 |
| **FA-B HTTP/API** | `W/inbounds.go:461`、`W/nodes.go:455` 删除通知及 `S/user_access_nodes.go:9–16` 套餐关联查询，见 `W/fx_b_test.go:104,175,246`；同文件 `:318,353,390,442,463,510,546` 检查门户清理、用户停用、删除套餐断连、封禁缓存、路径脱敏、输入和端口防护。仍需用真实中间件验收 R5-10/16，而非仅依赖单 handler。 |
| **FA-C 协议和资源** | `internal/core/proto/ss2022/chacha20.go:177`、`ss2022/fa_c_test.go:33,62,144` 涵盖 panic、导出失败和并发关闭；`internal/core/proto/anytls/session.go:244–286,550–573,613` 缩减读/写开销，写错关闭，但 FIN 队满只改善日志，不等于可靠送达；`internal/core/xray/conn.go:296–315,405–415` 先中断再回收，`internal/agent/forward/udp.go:39` 增大报文缓冲，`internal/agent/snell/apply.go:393` 使用运行期上下文。`WaitReadable` 降低借用量不表示所有协议空闲零缓冲；需验证阻塞关闭和高并发峰值。独占租约见 R5-12。 |
| **FA-D 存储** | `S/user_ports.go:142,242–283`、`S/user_plans.go:727`、`S/user_plans_usage.go:192,290,507,635` 接入套餐授权和范围端口同步；`S/fx_d_audit_test.go:24–197,198–284,289–494` 检查受影响节点、仅套餐用户端口、迁移索引、额度重置等。00056 的 node_id 前导索引正确；多用户操作逐人全范围同步仍值得压测。历史、周期、迁移见 R5-04–06。 |
| **FA-E 日志** | `internal/core/xray/log.go:53–59` 先判断级别再限频；`internal/core/router/tcp.go:72–77`、`internal/logx/ratelimit.go:18–45` 有按键抑制；`internal/logx/redact.go:51–54,223–224,292–293`、`ratelimit_redact_test.go:10,49,82` 检查 Basic、Cookie、凭据 URL、容量及错误清洗。`H/logs_fxe11_test.go:12–45` 证明首订阅失败会唤醒同伴，不证明 HTTP 流可用或启停有序。新事务盲区见 R5-18。 |
| **FA-F 前端** | `web/src/components/inbounds/inboundFormSubmit.ts:153–160` 开发日志只列摘要；`components/settings/BackupSection.tsx:88–97,237–271,523` 配合 `web/src/api/backup.ts:85–108,204–209` 传取消信号、区分密码错误与普通 403。`web/src/lib/errorReporter.ts:106–123` 传请求号，`web/src/pages/portal/PortalLoginPage.tsx:47–48` 避免重复。`web/src/components/nodes/NodeOverviewTab.tsx:150–192` 展示未知与已应用；`:154` 缺能力字段时仍可能显示支持，且上游依据见 R5-15。未执行浏览器/构建验收；未发现这些改动新增原始 HTML 注入。 |
| **FA-G 路由** | `internal/core/router/access_rules.go:201` 延迟高优先级域名规则未决时的预拦截，`router/fa_g_test.go:21,96` 有优先级与随机差分。`internal/core/router/matcher.go:436–465`、`internal/core/outbound/direct/direct.go:157–185,284–286` 增加 DNS 轮转/归一化，`direct/fa_g_test.go:15,46`、`manager/fa_g_test.go:34` 检查首选轮转与 IPv6 探测。轮转起点不证明单次查询在首个 UDP 服务器静默时能于剩余预算内成功回退，需联调。`internal/agent/forward/dns.go:317` 有代次保护。 |
| **FA-H 流量** | 真库差分已显著增强，尤其网卡与已归档周期。`H/session_dispatch.go:438–451` 已带 node、seq、tag；`T/reporter.go:273–278,2393–2396` 有兼容水位失败告警。缺少把 WAL、NACK、整段删除和二次中断组合在一起的测试，见 R5-01–04、13、17、19。 |
| **FA-I 备份及部署** | `B/backup_restore.go:231–253` 的前置持久顺序已改。`B/audit_fx_i_test.go:20,74,150,182,228` 覆盖远端未知拒绝、取消去重、元数据失败清理、设置事务和临时文件清理。`internal/master/install/install_test.go:111` 的重装清理应和 PendingDelivery 一起验收，不能只断言旧状态被删除；见 R5-08、11、17。 |
| **FA-J 升级与发布** | `W/upgrades.go:683–705` 批量超时只条件更新提示；`W/audit_fa_j_test.go:19,88,156` 覆盖迟到成功、无签名公钥和版本不一致。`:138–148` 主要调用状态判断函数，并非两个并发 HTTP 派发。`U/audit_fa_j_test.go:11,65` 覆盖同制品重装与回滚日志保全；`scripts/release/release.sh:93,121–122` 改用清理钩子与随机临时文件。不能由此证明跨版本签发、连续任务或失败后投递闭合，见 R5-07–09、13、18。 |

## 6. 发布结论与最低放行条件

| 对象 | 决定 | 必须先关闭的风险 |
|---|---|---|
| **主控** | **不发 v1.0.0** | R5-04–07 的授权、时点和任务兼容；R5-08 的任务互斥；R5-10/11 的跨库及备份误判。恢复真实 SSE，不能把策略能力误报为已生效，确认 R5-18 的交付路径无凭据原文。 |
| **Agent** | **不发 v1.0.0** | R5-01–03 队列丢失/重复/卡死；R5-04 压缩身份与不确定账处置；R5-07–09 任务绑定、终态及持久性；R5-12/13 跨用户 UDP 和升级交接。R5-14、19 若未修复，须关闭无法保证的投递/跨版本路径，不得默认启用后仅靠告警。 |

**最小可判定门槛（仅建议在项目规定的测试服务器上执行，本轮未运行）：**

1. **流量**：真实 Agent 队列与真实主控 store 联动，在最后一个 ACK 追加后、每个段发布/删除前后、pre 与 active 并存、NACK、drain、补写失败处各打断两次。恢复后逐项比较唯一载荷、seq/水位、用户/入站明细、各套餐小时桶和额度、网卡日账及归档；不能以“队列为空”或“总字节相同”代替。
2. **迁移和历史**：从 54、旧 55、当前全新库三条路径进入最新 schema。混合确定/不确定记录推进超过七天，证明每份数据已入账或有可检索、可幂等处理的持久凭据。对重叠授权、半小时时区和同小时清零明确规则并逐账本验证。
3. **恢复**：两个库使用相同数字 ID、不同哨兵。普通 GET、门户、订阅、诊断 ZIP 与写请求横跨切库，旧授权不能产生新库读取或写入。SQL 层临时故障不得留下永久 invalid；在最后一份可用备份处检验本地/远程均不误删。验证实际 SSE 首帧和读票释放。
4. **升级**：单节点双请求及批量相撞、旧 Agent 实际升级、A 未 ACK 即 B 安装、重装、旧 ACK、丢 ACK、读错和 rename 后同步失败；保证一个节点只有一个可提交任务，运行制品、state、待报、主控终态一致。不支持的版本组合在派发前明确拒绝。
5. **网络、资源和日志**：同 NAT 独占端口跨进程回收、策略逆序与事件溢出后真实重连，核对既有连接和新连接的最终效果。低内存环境测峰值、慢盘退避与恢复时限；用合成敏感标记核验实际 WS→数据库→API/日志/诊断包。对所有新并发结构补服务器竞态检查。

**结论不依赖真实断电能否复现。** 单凭 R5-01 的 ACK 回放遗漏、R5-05 的同小时授权反例、R5-07 的旧协议不匹配和 R5-10 的诊断读取顺序，就不足以签署本次双端发布验收。
