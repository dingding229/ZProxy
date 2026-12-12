# V1-AUDIT-R6-marker-20261212｜ZProxy v1.0.0 第六轮验收

**主控：暂缓发布。Agent：暂缓发布。** 按日常使用标准，阻断原因是升级协议和任务生命周期的实际故障、审批结果回读不一致，以及本轮验收脚本与文档错误。没有把已登记的故障时序、非整点时区或恢复并发限制重新计为产品阻断。

范围：`w3`（任务方标识 `int19 / ef70c6b`）。依据 R5、FR5-B 至 FR5-J、当前源码及测试静态核对；未执行 Git、编译、构建或测试。下文“已修复”仅针对指定原反例，不代表测试已运行。路径简写：`T/C/U` = `internal/agent/traffic/client/upgrade` 三个并列目录；`H/S/W/B` 分别为 `internal/master/` 下的 `hub/store/server/backup`；`SQL` = `migrations/sqlite`。

## 一、R5 必修项：8 项已修复，4 项未修复

| R5 | 判定 | 当前代码与测试断言 |
|---|---|---|
| 01 | 已修复 | `T/spool.go:369–380` 回放 ACK 推进水位；`T/reporter.go:1142–1155,2066–2089` 旧尾晋升取已确认和现有批次的较大下界。`T/r5_audit_test.go:21–214,222–280` 的 `TestR5_01_AckWALReplayPreservesLastAckedSeqAcrossRestart`、`TestR5_01_NormalRestartPromotesTailBatchesAboveExistingBatches` 检查真实主控逐笔 applied、分用户守恒和重启顺序。 |
| 03 | 已修复 | `T/reporter.go:2025–2063,2205–2225,975–1033` 先提交清单再删除，启动回收无引用段。`T/r5_audit_test.go:287–400` `TestR5_03_ExpiredSpillPruneCommitsCheckpointBeforeUnlinkAndGCsOrphans` 检查提交失败保留、提交后中断、重启清理及新账可发。 |
| 04 | 已修复 | **原阻塞及 ACK 顺序已修复**，审批新问题见 R6-04。`SQL/00058_r5_billing_and_reconciliation.sql:5–42` 修正旧 55 回填；`H/report_scope.go:64–83,1025–1054` 区分缺证据和暂时失败；`S/traffic.go:320–335,577–593` 同事务写待对账和水位，`H/session_dispatch.go:354–374,473–517` 成功后 ACK。`H/r5_04_reconciliation_test.go:21–166` `TestR5_04_MixedFramePersistsLegacyUnknownAndAdvancesQueue`、`S/r5_04_reconciliation_test.go:114–247` `TestR5_04_StoreReconciliationApproveRejectAndIdempotency` 查混合帧、重放与补记；`T/r5_audit_test.go:405–467` `TestR5_04_CompactionPreservesPerEntityFirstSeenTimeForScopeAuth` 查各实体时间与字节。 |
| 07 | **未修复** | `W/upgrades.go:474–528` 已区分兼容派发和强绑定，但实际收发字段不一致，见 R6-01/02。`H/audit_fr5_j_test.go:14–143,146–216` `TestFR5R507StrictBoundTaskValidationRejectsMissingFields`、`TestFR5J1LegacyCompatibleUpgradeModeCompletesForOldAndV2Agents` 手工构帧，未覆盖旧父→新子换会话；`C/audit_fr5_j_test.go:16–61` 只核早退失败字段。 |
| 08 | **未修复** | `SQL/00059_upgrade_slot_and_reconcile.sql:3–18`、`S/upgrades.go:101–130` 已互斥至 installed；`U/transaction.go:112–146` 先保全待报。`W/audit_fr5_j_test.go:84–204` `TestFR5J2bCancelAgentUpgradeReleasesSlotAndAudits`、`TestFR5R508TransactionalActiveSlotIncludesInstalledAndBlocksConcurrentDispatch` 查取消、409、六选一；`U/audit_fr5_j_test.go:10–109` `TestFR5R508NextInstallAndReinstallPreserveUnackedTerminalAndExactAck` 查两任务及缺 UID 拒清。未覆盖错误释放在途任务和迟到结果，见 R6-03。 |
| 11 | 已修复 | `S/backup.go:23–29,88–130`、`B/backup.go:323–327` 区分已证实非法与未完成。`B/audit_r5_test.go:114–265` `TestAuditR5_11_SQLQueryAndCursorErrorsClassifiedAsIncompleteAndRetryableWithoutDeletingSidecar` 从查询、游标注错，查不写 invalid、不删旧备份、远端零写删及恢复后可复验。 |
| 14 | 已修复 | `C/policy_queue.go:33–39,97–122`、`C/handlers.go:94–136` 仅 online_ip、ip_block、ip_list 拒绝低代次，访问规则和 PortGuard 按到达顺序。`C/fr5_g_test.go:16,124,218` `TestR5_14_PolicyQueueOutOfOrderSnapshotDoesNotOverwriteNewer`、`TestR5_14_PolicyQueueAlternatingSnapshotsAndEvents`、`TestR5_14_AccessRulesLatestWinsWhenRevisionDecreases` 覆盖逆序、交替和降版。 |
| 16 | 已修复 | `W/auth.go:405–410`、`W/logs.go:21–46,94–135` 转发 Flush；`H/logs.go:133–165,187–202` 按流串行并复核代次。`W/fr5_b_r516_test.go:49–209` `TestR5_16_NodeLogsSSEThroughRealServerHandler` 查真实首帧、日志与开流期间排空；`H/logs_fxe11_test.go:53–122` `TestR5_16_LogBrokerSerializesFollowStopAndStart` 查 `[true,false,true]`。 |
| 17 | 已修复 | `B/backup.go:216–258,908–923,1060–1093` 列表只读元数据，验证/清理按上下文核摘要，待验证队列有限。`B/audit_r5_test.go:273–338` `TestAuditR5_17_ListDoesNotHashCachedArchivesAndVerifyRespectsContextAndQueueLimit` 查缓存命中零散列、取消和队列上限。 |
| 18 | 已修复 | `S/upgrades.go:320–322,534–539`、`W/upgrades.go:47–51`、`H/session_dispatch.go:642–670` 清洗消息；`C/session.go:531–565,585–599` 读错退避。`W/audit_fr5_j_test.go:208–289` `TestFR5R518UpgradeMessageAndConflictNoteSanitizedAndUTF8Bounded`、`C/outbox_r5_18_test.go:21–83` `TestR5_18_UpgradeOutboxReadErrorRetriesWithBoundedBackoff`、`H/report_scope_r5_18_test.go:18–112` `TestR5_18_ReportScopeDistinguishesDBFailureAndHistoryUnknown` 覆盖占位值、UTF-8、读错重试、原因码与限频。 |
| 20 | **未修复** | `scripts/dev/e2e-f2.sh:1196–1259,1368–1417` Case 4g/4h 已增加时钟、嵌入式 ACK 和重连检查，但 4h 对非零 ID 必然发生类型错误。`web/tests/fr5_f.test.mjs:25–35` `FR5-F / R5-20` 仅匹配脚本文本。见 R6-05。 |
| 21 | **未修复** | `CHANGELOG.md:104`、`docs/DESIGN.md:133` 仍称实际迁移是预留项。`web/tests/fr5_f.test.mjs:37–54` `FR5-F / R5-21` 还要求占位描述，并要求 DESIGN 含当前不存在的 `00057`。见 R6-06。 |

## 二、只列必修阻断项与最低放行条件

### 产品行为

**R6-01｜主控：旧父进程升级到新子进程后，零任务 ID 结果会被拒。** `agent 0.0.15` 兼容任务不签发绑定字段是正确方向，但 `H/session_dispatch.go:644–657` 依据**回报会话**的 `hasUpgradeV2` 决定能否用零 ID。旧父未传 ID 时，`U/fdpass.go:181–191` 返回 0，`C/handlers.go:313–325` 原样上报；新子却声明 v2（`cmd/agent/main.go:570`）。`S/upgrades.go:357–363` 在查兼容任务前便拒绝，目标版本 hello 又只推进 connected（`H/hub.go:550–575`）。若旧父未另报成功，任务不能自动完成。现有测试只配对“旧会话+零 ID”和“v2 会话+正 ID”。**放行**：按签发时协议匹配唯一未绑定活跃任务，校验节点、版本并拒绝歧义，绝不放宽强绑定任务；用旧父→新子实际换会话验证成功、回滚、ACK 及下一次派发。拒绝分支确定，旧二进制实际回报顺序待服务器验证。

**R6-02｜Agent：强绑定正常升级会自行发出不合约的阶段消息。** `C/handlers.go:314–322` 的子进程 ready 和 `:632–639` 的 OpenRC 父进程 installed 均无 `BinarySHA256`；`S/upgrades.go:480–498` 明确拒绝。后续带摘要的 installed/confirmed 可能补进度，不能说所有升级都失败，但 ready 无法按设计绑定代次，OpenRC 排空期间也无法正常报告已安装。`H/audit_fr5_j_test.go:74–100` 用手造的有摘要 ready，而且只看无 ACK 不能证明非终态被拒。**放行**：子进程填实际运行摘要，OpenRC 父进程取刚提交的目标摘要与代次；将真实发送函数的结果送入 Hub，逐阶段读库断言。

**R6-03｜主控：短暂断线就能把仍在下载的任务判失败并提前释放槽。** `C/handlers.go:518–519,599–620` 下载/自检使用进程 `runCtx`，直到切换才冻结；`C/client.go:276–298` 允许原版本重连。`H/hub.go:581–606` 不核任务是否仍执行，直接置 failed；之后合法 confirmed 走冲突分支且不 ACK（`H/session_dispatch.go:675–679`）。普通网络波动即可触发，无需断电。手工释放接口 `W/upgrades.go:543–583`、`S/upgrades.go:680–731` 是标记失败而非停止 Agent，也需处理迟到终态。离线预检与同步发送失败的独立 5 秒释放已实现（`W/upgrades.go:473–476,529–537`），但 `H/session.go:147–172,194–203` 入队成功不等于 WS 已送达。`TestFR5J2aHelloWithNonTargetVersionReleasesPendingDownloadingSwitchingSlot`（`H/audit_fr5_j_test.go:219–264`）直接调用 store，没走 hello。**放行**：区分仍在执行与确已中止，给失联任务有界核对机制；显式释放后的迟到结果须能安全停止重发。覆盖慢下载重连、入队后断线、实际回滚、释放后迟报及再次派发。

**R6-04｜主控：审批时覆盖是否扣套餐，回读却显示原决定。** `W/traffic_reconciliation.go:100–137,152–172` 接受 `skip_plan_charge`；`S/traffic_reconciliation.go:269–285,358–370,385–393` 只把覆盖值用于扣费和返回对象，UPDATE 未保存该字段。原值 false、批准时传 true，实际未扣、POST 和审计为 true，刷新列表却为 false（`:123–159`）。这是普通审批可复现的数据错误，不是旧库迁移本身。**放行**：事务内持久化最终决定，若要保留原值则分列；`W/r5_04_reconciliation_test.go:109–120` 的 `TestR5_04_TrafficReconciliationAPIAndAudit` 增加两个方向覆盖、重新查询、实际 usage 和重复审批断言。

### 验收与发布材料

**R6-05｜Case 4h 的 ACK 断言不可执行。** `U/transaction.go:31` 的 `upgrade_id` 是 JSON 数字，`U/outbox.go:49–55` 的投递键是字符串。`scripts/dev/e2e-f2.sh:1380–1384` 对非零值执行 `int in str` 会抛 `TypeError`，阻止后续重连验证。按键格式精确比较 ID 和 phase，不能仅把 ID 转字符串做子串判断；在测试服务器跑通非零 ID 的 Case 4h。

**R6-06｜发布文档与已合入版本不一致。** 迁移已到 00059，更新 `CHANGELOG.md:104`、`docs/DESIGN.md:133` 和对应文本测试，保留 00057 绑定说明。另 `docs/tasks/FR5-G.md:53` 的 R5-14 事件溢出限制未出现在 `CHANGELOG.md:121–132`、`docs/DEPLOY.md:308–320` 两个清单中，应补登记；该边界本身不作产品阻断。

**放行结论**：主控先关闭 R6-01、03、04，Agent 先关闭 R6-02 并联合验证 R6-01、03；共同发布前完成 R6-05、06。已接受的限制不要求重新设计。
