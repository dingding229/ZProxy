# FR5-J 交付报告（升级与发布：R5-07 / R5-08 / R5-18 及已知限制）

## 完成情况
- [x] **R5-07（绑定能力协商、旧版兼容在线升级、严格绑定校验、统一失败构造器）**：
  - `internal/wire/wire.go`（add-only）新增能力常量 `CapUpgradeBindV1 = "upgrade.bind.v1"`，Agent（正常模式与维护模式）与主控 `Welcome.Capabilities` 均已声明并在 `hub.session` 跟踪。
  - **旧版兼容模式（FR5-J 返工 #1）**：未声明 `upgrade.bind.v1` 的现网旧节点（如 Agent 0.0.15）不再被拒派，改为走「旧版兼容模式」在线升级——派发时不签发 `task_uid`/`db_instance_id`/`expected_sha256`（空值），消息前缀标注 `[legacy] 旧版兼容模式：upgrade dispatched`（不新增迁移，API 与日志可见），结果按旧协议数字 ID / `AllowLegacyNoID` 正常推进到终态；声明 `upgrade.bind.v1` 的节点继续走强绑定校验（多架构缺目标摘要仍拒派）。
  - `TransitionAgentUpgradeStateTx` 收紧强绑定任务校验：要求非空且精确匹配的 `TaskUID`、`DBInstanceID`、`BinarySHA256`（`ready`/`installed`/`confirmed`）以及已绑定 `Generation`（`installed`/`confirmed`/`rolled_back`）。
  - 统一 `internal/agent/client/handlers.go` 的所有早退失败构造器（`upgrader == nil`、`upgradeInProgress`），均携带 `UpgradeID`/`TaskUID`/`DBInstanceID`/`Version`/`Phase=failed`。
  - 缺任务记录（`UpgradeTransitionNotFound`）按补充要求不做墓碑表，改为输出 `ERROR` 级定位日志（含 `node_id`、`upgrade_id`、`task_uid`、`reported_db_instance_id`、`master_db_instance_id`、`phase`、`version`、`reason`），跨实例绝不 ACK。
- [x] **R5-08（节点级事务内任务槽互斥、防永久占槽三道兜底、多任务未 ACK 终态保全、精确 ACK、重装保全）**：
  - 新增迁移 `migrations/sqlite/00059_upgrade_slot_and_reconcile.sql`：建立部分唯一索引 `idx_agent_upgrades_active_node_slot`（覆盖 `pending`/`downloading`/`switching`/`connected`/`ready`/`installed`），并在迁移前收敛同一节点除最新记录外的陈旧非终态记录。
  - `CreateAgentUpgradeWithBindingForInstance` 在同一写事务内检查节点活跃槽并捕获唯一约束冲突返回 `store.ErrUpgradeInProgress`；`isUpgradeActiveInProgress` 纳入 `installed` 观察期，单节点与批量升级复用同一排他逻辑。
  - **防永久占槽（FR5-J 返工 #2）**：
    - (2a) `hello` 时若 Agent 以非目标版本（旧版本）重新连上且最新任务处于 `pending`/`downloading`/`switching`，按「已回滚/未生效」自动收敛为 `failed` 并释放槽；
    - (2b) 新增管理端接口 `POST /api/upgrades/{id}/cancel`（仅对非终态记录生效，已终态返回 `409`，写审计 `node.upgrade.cancel`），前端 `NodeUpgradeCard` 为非终态任务提供「标记失败并释放」按钮及二次确认弹窗；
    - (2c) 派发前校验在线不预占槽，发送失败时使用独立 5s 超时上下文立即收敛为 `failed`，不残留占槽记录。
  - `MarkUnconfirmed` 在 `outboxMu` 保护下先将旧 `state.json` 中尚未 ACK 的 `PendingDelivery` 幂等转存至 `outbox.json`，再递增 `StateGen` 写入新任务 `state.json`，确保连续任务均不丢失未 ACK 终态。
  - `wire.UpgradeResultAck`（add-only）新增 `DBInstanceID` 与 `Generation`；Agent 新增 `AckOutboxExact` 精确比对 `TaskUID`、`DBInstanceID`、`Phase`、`Generation`（有 `TaskUID`/`DBInstanceID` 时绝不退回仅按数字 ID 匹配）。
  - 新增 CLI `zproxy-agent -preserve-upgrade-outbox [-data-dir <dir>]`，并在 `internal/master/install/install-agent.sh.tmpl` 删除 `state.json` 前调用，确保重装前保全未 ACK 终态至 `outbox.json`。
- [x] **R5-18（升级事务入口与 API 出口双重清洗与 UTF-8 限长）**：
  - `store/upgrades.go` 所有升级写入口（`CreateAgentUpgradeWithFinished`、`CreateAgentUpgradeWithBindingForInstance`、`UpdateAgentUpgradeStateForInstance`、`UpdateAgentUpgradeMessageIfInStates`、`TransitionAgentUpgradeStateTx` 的 `message` 与 `conflict_note`）统一经 `logx.SanitizeError("", ..., 512)` 脱敏并按 UTF-8 边界安全限长；`session_dispatch.go` 升级结果日志同步脱敏。
  - `server/upgrades.go` 的 `handleGetNodeUpgrade` 与 `handleTriggerNodeUpgrade` 出口经 `sanitizeUpgradeRecordForAPI` 对 `Message`/`ConflictNote` 做双重脱敏与限长。
  - `upgrade.LoadOutbox` 与 `upgrade.AckOutboxExact` 不再忽略 `LoadState` 错误，显式上抛供 E 会话的 `startUpgradeOutboxRetryWorker` 退避重试使用（按补充通知已撤回 `session.go` 中的退避改动，避免与 E 冲突）。
- [x] **R5-09（按补充通知降为已知限制）**：已撤回 `internal/safego/atomic.go` 三态改造，保留 `cmd/agent/main.go` 确认写盘失败的 `ERROR` 级结构化日志（含 `upgrade_id`/`task_uid`/`target_version`/`err`），并在下方「已知限制」中说明。

## 修改的文件
- `migrations/sqlite/00059_upgrade_slot_and_reconcile.sql`：新增节点级活跃升级任务槽部分唯一索引（含 `installed`）。
- `internal/wire/wire.go`：add-only 新增 `CapUpgradeBindV1` 与 `UpgradeResultAck.{DBInstanceID, Generation}`。
- `internal/master/store/upgrades.go`：事务内活跃槽互斥 `ErrUpgradeInProgress`、R5-07 强绑定校验、R5-18 入口脱敏与 UTF-8 限长。
- `internal/master/hub/session.go`、`internal/master/hub/hub.go`、`internal/master/hub/hub_state.go`：协商与查询 `CapUpgradeBindV1`。
- `internal/master/hub/session_dispatch.go`：精确 ACK 字段回传、缺任务记录 `ERROR` 级日志、日志脱敏。
- `internal/master/server/upgrades.go`：旧 Agent 拒派与离线升级说明、多架构缺摘要拒派、`installed` 纳入活跃判重、API 出口双重清洗。
- `internal/agent/upgrade/outbox.go`：`AckOutboxExact` 精确匹配、`PreservePendingDeliveryToOutbox`、`LoadOutbox`/`AckOutboxExact` 上抛 `LoadState` 错误。
- `internal/agent/upgrade/transaction.go`：`State.StateGen`、`MarkUnconfirmed` 覆盖前保全未 ACK `PendingDelivery`。
- `internal/agent/client/handlers.go`：统一 `handleUpgrade` 早退失败构造器携带 `TaskUID`/`DBInstanceID`、ACK 改调 `AckOutboxExact`。
- `internal/agent/client/session.go`：旧主控兼容分支改调 `AckOutboxExact`（未改 `startUpgradeOutboxRetryWorker`）。
- `cmd/agent/main.go`：声明 `CapUpgradeBindV1`、新增 `-preserve-upgrade-outbox`/`-data-dir`、确认写盘失败打 `ERROR` 日志。
- `internal/master/install/install-agent.sh.tmpl`：重装清理 `state.json` 前调用 `-preserve-upgrade-outbox` 保全待报。
- 测试文件：`internal/master/server/audit_fr5_j_test.go`、`internal/master/hub/audit_fr5_j_test.go`、`internal/agent/upgrade/audit_fr5_j_test.go`、`internal/agent/client/audit_fr5_j_test.go`（及同步更新 `audit_r4_h12_m07_test.go`/`audit_r4_m07_test.go` 使用 `AckOutboxExact`）。

## 验证
- `scripts/dev/go.sh vet ./...` → **PASS**
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v ./internal/agent/upgrade -run 'TestFR5|TestR4|TestFAJ'` → **PASS** (`1.134s`, 8/8)
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v ./internal/agent/client -run 'TestFR5|TestR4|TestFAJ|TestFAAM07'` → **PASS** (`1.110s`, 4/4)
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v ./internal/master/hub -run 'TestFR5|TestR4|TestFAJ'` → **PASS** (`5.092s`, 5/5)
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v ./internal/master/server -run 'TestFR5|TestFAJ'` → **PASS** (`5.526s`, 6/6)
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v ./internal/master/install` → **PASS** (`1.230s`)
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./cmd/agent/...` → **PASS** (`1.274s`)

## 已知限制（供发布说明汇总）
1. **R5-09：原子写 `os.Rename` 成功后父目录 `fsync` 失败存在提交歧义窗口**
   - **现象**：升级安装写 `state.json` 或确认期落盘 `confirmed` 时，若目标文件已完成 `os.Rename` 但随后的父目录 `open/fsync/close` 失败，上层可能将其视为写盘失败并触发重试或回滚，而磁盘上实际已存在新文件内容。
   - **触发条件**：极端文件系统 I/O 错误、磁盘满或只读重挂载恰好发生在 `os.Rename` 之后、父目录 `fsync` 之前。
   - **发现方式**：Agent 日志中出现 `ERROR confirm upgrade state failed; will retry`（含 `upgrade_id`/`task_uid`/`target_version`/`err`）或 `ERROR agent upgrade switchover failed` / 节点进入维护模式（`<data_dir>/upgrade/maintenance.json`）。
   - **人工处理办法**：检查节点磁盘空间与文件系统健康状态，核对 `zproxy-agent -version` 与 `<data_dir>/upgrade/state.json`、`install-journal.json`；若处于维护模式，确认正式二进制可用后执行 `zproxy-agent -clear-maintenance`（存在残留 journal 时核验后加 `-force`）并重启服务，或使用安装脚本重装。
2. **R5-07：升级任务记录被清理后缺少墓碑表区分「已清理」与「未知任务」**
   - **现象**：Agent 上报的升级终态在主控 `agent_upgrades` 中查无记录时，主控无法仅凭数据库区分该记录是被保留期清理还是从未存在。
   - **触发条件**：节点离线时间超过主控升级历史保留期（被 `CleanupOldAgentUpgrades` 清理）后重新上线补报终态，或数据库恢复到更早快照且上报未携带不同 `db_instance_id`。
   - **发现方式**：主控日志输出 `ERROR upgrade.result references missing upgrade_id (pruned or unknown)` 或 `ERROR upgrade.result references missing task from different db_instance_id`（均包含 `node_id`、`upgrade_id`、`task_uid`、`reported_db_instance_id`、`master_db_instance_id`、`phase`、`version`、`reason`）。
   - **人工处理办法**：跨实例场景主控已自动扣留 ACK，需人工核对节点实际运行的 Agent 版本与主控面板记录是否一致；确认无误后在节点侧通过重装脚本或手工清理对应旧 outbox 条目即可。

## 偏离与问题
- **设计取舍说明**：R5-08 将 `installed` 明确纳入节点级排他槽，禁止节点在观察期（未确认前）接受第二次在线升级，以保护 `.prev` 回滚点不被覆盖。
- 按补充通知已撤回 R5-09 的 `safego` 三态改造、R5-07 的墓碑/孤儿表以及 `session.go` 的 outbox 退避改动（后者由 E 会话负责）。未提交 git，全量 `-race` 回归留待合并后统一运行。
