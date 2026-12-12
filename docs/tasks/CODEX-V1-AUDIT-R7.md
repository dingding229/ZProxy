# V1-AUDIT-R7-marker-20261212｜ZProxy v1.0.0 第七轮复核

**主控暂缓发布；Agent 本轮未发现独立必修阻断，双端联合发布暂缓。** 六项原问题中，静态核对 **5 项已修复，R6-03 未修复**。剩余两条路径都在主控升级任务处理，不需要断电、磁盘错误或恢复并发即可触发。

范围：仅复核 `w3` 的 R6-01～06 及直接改动。`int19 / 1f676e9` 为任务方标识。未执行 Git、构建或测试；下表判断代码和断言，不代表实测通过。真实 0.0.15 跨版本联调及 Case 4h 运行结果由规划者另核。路径中 `H`、`S`、`W` 分别指 `internal/master/hub`、`internal/master/store`、`internal/master/server`，`C` 指 `internal/agent/client`。

## 逐项核对

| 编号 | 结论 | 实现及测试证据 |
|---|---|---|
| R6-01 | 已修复 | `S/upgrades.go:363–441,489–553` 按节点选唯一未绑定活跃任务并核版本，强绑定拒绝零 ID。`H/audit_fr6_j_test.go:16–120` `TestFR6R601OldParentZeroIDToNewChildV2BindSessionSuccessRollbackAckAndNextDispatch` 模拟新会话零 ID，断言 ready、installed、成功及重复 ACK、回滚 ACK、再派发后强绑定不被零 ID 推进。释放后先再派发再迟报的组合见下。 |
| R6-02 | 已修复 | `C/handlers.go:313–317,503–542,683–691` 子进程取运行摘要，OpenRC 父进程读安装状态中的摘要和代次。`C/audit_fr6_j_test.go:18–136` `TestFR6R602RealChildReadyAndOpenRCInstalledResultsAdvanceBoundTasks` 用真实构造函数，核摘要并读库断言阶段、代次。测试直接调用 store、手填目标状态，未穿过 Hub；另核 `H/session_dispatch.go:595–604,644–657` 字段映射一致。 |
| R6-03 | **未修复** | `C/handlers.go:568–574,654–682`、`C/session.go:403–413`、`H/hub.go:828–854` 已能保留匹配的在途下载。`H/audit_fr6_j_test.go:123–241` `TestFR6R603HelloActiveUpgradeAndManualCancelLateTerminalAck` 断言在途保留、未执行释放、旧端两次 hello、手动释放后迟报留痕并 ACK。缺下列两个顺序。 |
| R6-04 | 已修复 | `S/traffic_reconciliation.go:265–289,362–374,389–397` 同一事务保存最终决定并据此扣费。`W/r5_04_reconciliation_test.go:146–235,258–273` `TestR5_04_TrafficReconciliationAPIAndAudit` 双向覆盖，断言 POST 与列表一致、用量 0→4000、两次重复均 409、明细与审计数量正确。 |
| R6-05 | 已修复 | `scripts/dev/e2e-f2.sh:1378–1392,1395–1420` Case 4h 要求正整数 ID，按 `internal/agent/upgrade/outbox.go:49–55` 构造四段键做全等比较，重连后再查待报为空且键不变。`web/tests/fr5_f.test.mjs:25–38` 的 `FR5-F / R5-20` 断言脚本文本不再使用整数子串判断。 |
| R6-06 | 已修复 | `CHANGELOG.md:104,129`、`docs/DESIGN.md:133`、`docs/DEPLOY.md:317` 已列明 00057–00059 的用途，并在两份限制清单补入 R5-14。`web/tests/fr5_f.test.mjs:40–61` 的 `FR5-F / R5-21` 检查迁移编号、用途、非占位及两处登记。 |

## 剩余必修阻断（均属 R6-03）

1. **旧端只重连一次，30 分钟后仍可能一直占槽。** `H/session.go:155–172,194–203` 入队成功不等于送达。旧端未收到任务，5 分钟后重连并持续在线，`H/hub.go:552,773–775,841–852` 只在 hello 时检查超时，提前返回后没有到期复核。`W/upgrades.go:34–44,387–400` 的 10 分钟预检放行也绕不过 `S/upgrades.go:101–116` 的活跃槽。测试 `H/audit_fr6_j_test.go:167–188` 在第 35 分钟主动再发一次 hello，掩盖了缺口。**放行**：增加独立到期复核，按原任务身份和状态条件更新，避免误释放已推进的任务；测试只发一次 hello、持续心跳至超时，确认可再派发。
2. **先释放并再派发，旧零 ID 终态无法停止重发。** 旧父签发的兼容任务 A 经管理员释放，新子已在线，另派强绑定 B，随后 A 才确认或重发。`S/upgrades.go:405–440` 有活跃 B 时直接拒绝零 ID；B 完成后也只查最新 B。A 到不了 `:608–627` 的取消留痕分支，`H/session_dispatch.go:675–683,708–711` 不发 ACK；`C/session.go:651–681` 继续保留待报。现有测试 `H/audit_fr6_j_test.go:190–240` 使用正 ID，并且先 ACK 再派发。**放行**：对零 ID 迟到终态单独核对可唯一识别的历史兼容任务，留痕后按原身份 ACK，不得更新 B 或放宽强绑定。补 A 释放→B 派发→A 迟报，在 B 活跃和完成两种状态下均验证 A 停发、B 不变，歧义不得猜测归属。
