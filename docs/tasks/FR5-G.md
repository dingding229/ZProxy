# FR5-G 交付报告（Agent 策略队列与访问规则）

- **工作区**：`/Volumes/SSD/项目/ZProxy/.wt/w15`（基线 `int19` @ `a036323`）
- **范围调整**：按补充通知收窄为两档，并完成返工修正：
  - **必修**：R5-14 策略快照按策略类别与单调代次（revision）比较，仅对主控侧可证明单调的类别拒绝旧代次覆盖新代次，非单调类别保持 latest-wins；补逆序、交替及非单调版本号下降回归测试。
  - **降为已知限制**：R5-14 一次性事件队列溢出重连后对现存连接的幂等断连对账；R5-15 全部（不实现 `access_rules.applied` 回执、不改 `wire`/`router`）。

---

## 完成情况
- [x] **R5-14（按策略类别区分单调/非单调代次）**：
  - 在 [policy_queue.go](file:///Volumes/SSD/项目/ZProxy/.wt/w15/internal/agent/client/policy_queue.go) 新增 `(policySnapshotKind).hasMonotonicRev()`，仅对主控侧可证明单调的 3 类（`OnlineIPPolicy`、`IPBlock`、`IPList`）执行按类别独立的 `maxSnapRev` 校验；`AccessRules` 与 `PortGuard` 不做代次比较，始终按入队顺序 latest-wins 覆盖（代码注释写明原因）。
  - 在 [handlers.go](file:///Volumes/SSD/项目/ZProxy/.wt/w15/internal/agent/client/handlers.go) 中：`TypeOnlineIPPolicy`、`TypeIPBlockApply`、`TypeIPListApply` 调用 `enqueuePolicySnapshotWithRev` 透传 `Revision`；`TypeAccessRulesApply` 与 `TypePortGuardApply` 改回 `enqueuePolicySnapshot`（latest-wins）并附注释说明。
- [x] **5 类策略快照主控侧 Revision 单调性逐类核实**：见下方「各策略类别代次单调性核实依据」。
- [x] **R5-14（回归测试）**：
  - 在 [fr5_g_test.go](file:///Volumes/SSD/项目/ZProxy/.wt/w15/internal/agent/client/fr5_g_test.go) 包含 3 组回归测试：
    - `TestR5_14_PolicyQueueOutOfOrderSnapshotDoesNotOverwriteNewer`：验证单调类别（`OnlineIPPolicy`、`IPBlock`）在 worker 阻塞期间逆序入队（`10 -> 5 -> 8 -> 0`）、跨类别独立代次、以及 `rev=10` 执行后再来 `rev=9` 仍拒绝而 `rev=11` 正常执行。
    - `TestR5_14_PolicyQueueAlternatingSnapshotsAndEvents`：验证 3 类单调快照（`IPList`、`OnlineIPPolicy`、`IPBlock`，混入逆序版本）与 FIFO 事件交替消费不饿死、事件严格 FIFO、每类快照只执行最高代次。
    - `TestR5_14_AccessRulesLatestWinsWhenRevisionDecreases`：验证 `AccessRules` 先下发 `rev=200` 再下发 `rev=100`（模拟删除最新规则）与 `rev=0`（删光规则），在「已执行后到达」与「worker 阻塞期间同批覆盖」两种场景下后者都必须被执行；同时验证 `PortGuard` 从 `rev=6` 回退到已确认 `rev=5` 时后者同样被执行。
- [x] **降级项日志核实与回滚清理**：
  - 工作区仅保留本次 R5-14 改动及报告，无 R5-15 或溢出连接对账残留代码。
  - 已核实事件溢出路径（[policy_queue.go:120](file:///Volumes/SSD/项目/ZProxy/.wt/w15/internal/agent/client/policy_queue.go#L120)）在触发溢出断连时输出 `ERROR` 级日志 `"policy event queue overflow, triggering session resync"`，携带 `limit` 与 `queued` 字段。

## 各策略类别代次单调性核实依据

| 策略类别 | 主控侧 Revision 生成依据（文件:行） | 单调性结论 | Agent 处理策略 |
|---|---|---|---|
| `AccessRulesApply` | `internal/master/store/access_rules.go:345-350, 388-392`：`Revision` 取所有规则的 `MAX(r.UpdatedAt)`（无规则为 `0`）。删除最新规则、删光规则（`rev=0`）、套餐活跃用户变化或仅改 `access_control_mode` 都会导致 `Revision` 下降或不变。 | **非单调** | **不比较代次**（`enqueuePolicySnapshot`，latest-wins） |
| `OnlineIPPolicy` | `internal/master/hub/v9b_online_ip.go:55, 79-80, 506-508, 524-529, 567-578`：`Reset()`（79-80）与 `reconcileOnlineIPs()`（506-508）两处 `policyRev++` 共用同一 `onlineIPManager.policyRev` 计数器（受 `mu` 保护），广播经 `broadcastMu` 串行化且总发最新 `lastPolicy`。主控重启虽会重置内存 `policyRev`，但重启必然断开 WebSocket，Agent 每次新建会话都在 `internal/agent/client/session.go:822` 重建全新 `policyQueue`，不会跨主控重启误拒。 | **单会话内严格单调** | **按代次比较**（`enqueuePolicySnapshotWithRev`） |
| `IPBlockApply` | `internal/master/server/ip_block_manager.go:109-148, 535-586`：启动时 `initRevision` 加载持久化水位 `LoadIPBlockRevision` 并取 `max(saved, nowMs)`；唯一发送点 `pushSingleNode`（535-586）在按节点串行锁 `lockForNode(nid)` 内调用 `nextRevision`，在 `revMu` 保护下取 `max(lastRev, nowMs)+1` 并持久化 `SaveIPBlockRevision`。 | **严格单调（跨重启持久化）** | **按代次比较**（`enqueuePolicySnapshotWithRev`） |
| `IPListApply` | `internal/master/server/ip_list_manager.go:110-153, 738-785`：启动时 `initRevision` 加载持久化水位 `LoadIPListRevision` 并取 `max(saved, nowMs)`；唯一发送点 `pushNode`（738-785）在按节点串行锁 `nodeLock(nodeID)` 内调用 `nextRevision`，在 `revMu` 保护下取 `max(lastRev+1, nowMs)`，无论落库成功与否均推进内存水位 `lastRev`。 | **严格单调（跨重启持久化）** | **按代次比较**（`enqueuePolicySnapshotWithRev`） |
| `PortGuardApply` | `internal/master/server/port_guard_manager.go:172-183, 385-425`、`internal/master/server/port_guard.go:465-475, 661-670, 776-820`：虽然新配置变更通过 `nextRevisionLocked` 取 `max(rec.Revision, live.Revision)+1` 并落库，但 `port_guard_manager.go:411-425` 在 `HandleReport` 收到 `state == store.PortGuardStateOff`（**同一会话内非重连也会触发**）且 `rec.ConfirmedRevision > 0` 时，会直接下发 `Revision: rec.ConfirmedRevision`；当存在未确认的新变更（`rec.Revision > rec.ConfirmedRevision`）时，该回退下发的版本号严格小于已下发的 `rec.Revision`。 | **非单调（同会话内存在合法回退至 `ConfirmedRevision`）** | **不比较代次**（`enqueuePolicySnapshot`，latest-wins） |

## 修改的文件
- [policy_queue.go](file:///Volumes/SSD/项目/ZProxy/.wt/w15/internal/agent/client/policy_queue.go)：新增 `hasMonotonicRev()` 区分单调/非单调策略类别，仅对 `OnlineIPPolicy`、`IPBlock`、`IPList` 执行 `maxSnapRev` 单调代次比较，`AccessRules` 与 `PortGuard` 保持 latest-wins。
- [handlers.go](file:///Volumes/SSD/项目/ZProxy/.wt/w15/internal/agent/client/handlers.go)：`TypeAccessRulesApply` 与 `TypePortGuardApply` 改回 `enqueuePolicySnapshot` 并注释原因；其余 3 类单调快照保持 `enqueuePolicySnapshotWithRev`。
- [fr5_g_test.go](file:///Volumes/SSD/项目/ZProxy/.wt/w15/internal/agent/client/fr5_g_test.go)：更新交替消费测试使用 3 类单调快照，并新增 `TestR5_14_AccessRulesLatestWinsWhenRevisionDecreases` 覆盖 `access_rules` 200→100→0 与 `port_guard` 6→5 版本下降场景。
- [FR5-G.md](file:///Volumes/SSD/项目/ZProxy/.wt/w15/docs/tasks/FR5-G.md)：本交付报告（含逐类单调性核实依据与已知限制说明）。

## 验证
- `cd /Volumes/SSD/项目/ZProxy/.wt/w15 && scripts/dev/go.sh vet ./...`：通过（exit 0）。
- `cd /Volumes/SSD/项目/ZProxy/.wt/w15 && CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/agent/client`：通过（`ok zproxy/internal/agent/client 6.323s`）。
- 未运行 `regress.sh`，未提交 git。

## 偏离与问题
- 按逐类核实结果，除 `AccessRules` 外，`PortGuard` 在同会话内同样存在 `ConfirmedRevision < Revision` 的合法回退下发（`port_guard_manager.go:411-425`），因此一并改为不做代次比较（latest-wins），避免回退同步被误丢弃。
- 其余两项（事件溢出后现存连接幂等对账、R5-15 全部）按补充通知记入下方已知限制。

---

## 已知限制（供 F 汇总进 v1.0.0 发布说明）

### 1. R5-14：策略事件队列极端溢出后，重连全量下发不会自动断开被踢 IP 的既有长连接
- **现象**：当 Agent 侧策略事件队列（上限 4096 条，承载 `online_ip.kick` 等一次性事件）发生溢出并触发会话断连重同步后，主控在重连时会重新下发全量 `online_ip.policy`（包含 `BlockedIPs`），Agent 会阻止该 IP 的**新连接**，但不会对溢出前已经建立且仍存活的**既有长连接**自动执行断开。
- **触发条件**：单节点策略 worker 持续卡顿期间，短时间内涌入超过 4096 条 `online_ip.kick` 事件。
- **发现方式**：Agent 日志出现 `level=ERROR` 记录：`policy event queue overflow, triggering session resync`（包含 `limit`、`queued` 字段）；面板活跃连接列表仍可见来自已被踢 IP 的旧连接。
- **人工处理办法**：管理员在面板「连接管理」中对该用户或指定连接手动执行「断开连接」，或在队列恢复后重新点击一次「踢出该 IP」即可断开存量连接。

### 2. R5-15：访问控制模式/规则生效状态暂无独立回执，极端异常下面板状态与节点实际策略可能短暂不一致
- **现象**：主控向 Agent 下发 `access_rules.apply`（包含访问控制规则与 `strict`/`remote_dns_compat` 模式）后，Agent 暂不回传独立的 `access_rules.applied` 回执，面板节点详情页展示的访问控制模式依据节点声明的能力与主控配置版本推算；若节点主配置正常但 `access_rules.apply` 发送失败、仍在排队，或仅切换访问控制模式而规则未变，面板可能提前展示为期望模式；此外内核中模式与规则的更新仍非单一原子回执闭环。
- **触发条件**：主控向节点发送 `access_rules.apply` 时遇瞬时网络抖动/写入失败，或管理员仅切换全局访问控制模式而未触发节点重连。
- **发现方式**：查看主控日志中的 `access_rules.apply` 发送失败告警，或查看 Agent 日志中 `decode access_rules.apply failed` / `snell audit nft sync on access rules failed` 告警。
- **人工处理办法**：若怀疑节点访问控制模式或规则未同步，可在面板重新保存一次访问控制规则/设置触发重推，或重启对应节点 Agent 触发上线全量同步。
