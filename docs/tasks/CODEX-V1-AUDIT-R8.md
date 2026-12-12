# V1-AUDIT-R8-marker-20261213｜ZProxy v1.0.0 第八轮复核

**R7 两条原阻断均已修复。主控暂缓发布：新增 1 条误释放在途任务的并发路径。Agent 本轮未发现独立阻断，可单独放行；双端联合发布暂缓。**

仅静态复核 `w3` 当前源码与测试断言，未执行 Git、编译、构建或测试，不代替服务器联调。下文 `H/`、`S/`、`W/` 分别为 `internal/master/hub/`、`internal/master/store/`、`internal/master/server/`。

## R7 放行条件

1. **旧端周期复核：已修复。** `H/hub.go:369–370,783–847,864–875` 每分钟独立扫描，旧端满 30 分钟不需再发 hello。`S/upgrades.go:925–969` 校验库实例，按原 ID、状态、UID 条件更新，已推进的任务不命中。`H/audit_fr7_j_test.go:17–145` 的 `TestFR7J1PeriodicReaperReleasesLegacyStaleTaskWithSingleHelloAndKeepsConnectedReady` 只调用一次 hello 处理，模拟心跳，断言第 5 分钟仍下载、第 35 分钟已失败并可再派发，connected/ready 不变。`H/hub.go:416–435,783–804` 同步逐轮执行，关闭取消、停 ticker 并等待退出；未见日常循环泄漏或日志刷屏。
2. **释放 A 后另派强绑定 B，A 的零 ID 终态迟到：已修复。** `S/upgrades.go:402–448,457–474,485–513,681–700` 仅匹配同节点、版本唯一、已手动释放的兼容任务，冲突留痕后由 `H/session_dispatch.go:627–639,675–683` 按原身份 ACK。`H/audit_fr7_j_test.go:147–316` 的 `TestFR7J2ZeroIDLateTerminalAfterManualCancelAndNewBoundTaskB` 断言 B 活跃及完成时均回零 ID、原阶段 ACK，A 留痕、B 不变；两条同版本候选或与 B 同版本时不 ACK。该测试检查 Hub 发出的 ACK，未直接运行 Agent 清队列。

## 唯一新增必修阻断：强绑定复核把任务创建时间当成派发时间

**触发顺序（静态可达，未实测）：** 派发先检查旧会话，`S/upgrades.go:92–93,121–136` 在事务开始前取秒级 `started_at`。若跨秒重连，新会话在该行提交前完成 hello 核对，所报在途 ID 为 0；随后任务提交，`W/upgrades.go:474–481,506–529`、`H/hub_state.go:99–107` 实际把命令发给**这个新会话**。Agent 已开始下载，但 `H/hub.go:544–553,572–584` 保存的是收命令前的 hello。只要下载持续到下一次扫描，`:849–864` 就可因连接时间晚于 `started_at` 且 ID 不符而立即判失败。任务仍是 downloading，事务条件全部匹配，因而会错误释放槽；后续真实成功又会因非手动取消冲突被扣留 ACK（`H/session_dispatch.go:685–688`）。不需要掉电或写盘失败。

**最低放行条件：** 周期扫描只处理旧端超时；如保留强绑定回收，须以实际接收派发的会话代次为界，不能用派发前的 hello 作否定证据。补一个受控交错测试：取创建时间后暂停，跨秒注册新会话，再提交并向它派发；保持下载跨过扫描，断言任务不失败、槽仍互斥，最终正常确认并 ACK。
