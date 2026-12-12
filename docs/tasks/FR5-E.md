# FR5-E：日志与诊断修复报告（R5-16 Hub 部分 / R5-18）

- **工作区**：`/Volumes/SSD/项目/ZProxy/.wt/w9`（基于 `int19` `a036323`，未提交 git）

## 完成情况
- [x] **R5-16（Hub 日志流启停串行化与世代校验）**：
  - 在 `internal/master/hub/logs.go` 中为 `logStream` 增加单调递增订阅世代 `gen`，为每个 `(nodeID, source)` 维护独立串行控制锁 `logStreamCtrl`。
  - 首订阅发送 `Follow=true` 前在串行锁内复核当前流世代，避免流已关闭/替换后发送过期 `Follow=true`；最后退订发送 `Follow=false` 前在串行锁内复核是否存在更新世代的活跃订阅（`cur.gen > stopGen`），确保旧 `Follow=false` 绝不会在新 `Follow=true` 之后到达 Agent 导致静默停推。
  - 新增并发测试 `TestR5_16_LogBrokerSerializesFollowStopAndStart`（在 `unsub1` 持有 `Follow=false` 发送期间并发触发 `sub2` 首订阅，验证严格串行序列 `[true, false, true]`；修复前 `sub2` 会抢跑导致 `[true, true, false]`）。
- [x] **R5-18（`report_scope` 保留构建/数据库错误原因与限频原因码）**：
  - 在 `internal/master/hub/report_scope.go` 新增 `scopeLoadOutcome` 与明确原因码：`history_unknown`（00052 迁移遗留历史起点未知）、`scope_db_read_failed`（`ListNodeIssuedScopes` 读库失败）、`scope_build_failed`（`BuildForNodeDetailed` 构建失败）、`scope_fail_backoff`（退避窗口内共享前序失败原因）、`scope_no_store`。
  - `ensureNodeScopeLoadedDetailed` 保留底层脱敏错误摘要（`logx.SanitizeError`），`filterTrafficReportForNodeDetailed` 将原因码与错误摘要透传至 `internal/master/hub/session_dispatch.go`，按 `(node_id, reason_code)` 限频输出带 `node_id`/`seq`/`reason_code`/`err`/`suppressed` 的 `Warn` 日志；同时退避截止时间改为操作完成时刻 `h.now().Add(backoff)`。
  - 新增测试 `TestR5_18_ReportScopeDistinguishesDBFailureAndHistoryUnknown`（分别构造 `granted_at < 0` 历史起点未知、以及删除 `node_scope_user_intervals` 表注入真实 `ListNodeIssuedScopes` 读库失败，验证原因码区分、退避期保留错误摘要及 `handleTrafficReport` 限频日志输出）。
- [x] **R5-18（Agent `session.go` 读取错误与空队列分离及有界退避）**：
  - 在 `internal/agent/client/session.go` 的 `startUpgradeOutboxRetryWorker` 中拆分 `err != nil` 与 `len(entries) == 0`：空队列继续零轮询挂起等待 `outboxWakeCh`；读取错误不再休眠等待外部唤醒，而是限频记录 `reason_code="outbox_read_failed"` 告警并按 `[baseInterval .. maxInterval]` 有界指数退避自动重试（同时仍支持 `outboxWakeCh` 提前唤醒与 `sessCtx.Done()` 退出）。
  - 新增测试 `TestR5_18_UpgradeOutboxReadErrorRetriesWithBoundedBackoff`（注入前 2 次临时磁盘读错、第 3 次恢复，全程不调用 `wakeOutboxRetry()`，验证 worker 自动退避重试并成功投递待确认终态且记录 `reason_code="outbox_read_failed"`；修复前会永久阻塞直至超时）。
- [x] 按边界未修改 `internal/master/store/upgrades.go` 与 `internal/agent/upgrade/`，未新增数据库迁移，未修改 `internal/wire/`。

## 修改的文件
- [logs.go](file:///Volumes/SSD/项目/ZProxy/.wt/w9/internal/master/hub/logs.go)：`LogBroker` 增加按 `(nodeID, source)` 串行化 `Follow` 启停控制锁与订阅世代 `gen` 核对。
- [logs_fxe11_test.go](file:///Volumes/SSD/项目/ZProxy/.wt/w9/internal/master/hub/logs_fxe11_test.go)：新增 `TestR5_16_LogBrokerSerializesFollowStopAndStart` 并发交叉测试。
- [report_scope.go](file:///Volumes/SSD/项目/ZProxy/.wt/w9/internal/master/hub/report_scope.go)：新增 `ensureNodeScopeLoadedDetailed` / `filterTrafficReportForNodeDetailed` 及原因码与 `indeterminateRL` 限频器，保留构建与读库失败原因。
- [session_dispatch.go](file:///Volumes/SSD/项目/ZProxy/.wt/w9/internal/master/hub/session_dispatch.go)：`handleTrafficReport` 调用 `filterTrafficReportForNodeDetailed`，按 `(node_id, reason_code)` 限频记录结构化原因码与错误摘要。
- [report_scope_r5_18_test.go](file:///Volumes/SSD/项目/ZProxy/.wt/w9/internal/master/hub/report_scope_r5_18_test.go)：新增 `TestR5_18_ReportScopeDistinguishesDBFailureAndHistoryUnknown` 测试。
- [client.go](file:///Volumes/SSD/项目/ZProxy/.wt/w9/internal/agent/client/client.go)：新增 `loadOutboxFn` 内部测试注入钩子（默认 `upgrade.LoadOutbox`）。
- [session.go](file:///Volumes/SSD/项目/ZProxy/.wt/w9/internal/agent/client/session.go)：`startUpgradeOutboxRetryWorker` 分离 `LoadOutbox` 读错与空队列，读错时限频记录 `outbox_read_failed` 并按有界指数退避自动重试。
- [outbox_r5_18_test.go](file:///Volumes/SSD/项目/ZProxy/.wt/w9/internal/agent/client/outbox_r5_18_test.go)：新增 `TestR5_18_UpgradeOutboxReadErrorRetriesWithBoundedBackoff` 测试。

## 验证
- `scripts/dev/go.sh vet ./...`：通过（0 错误）。
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v -run 'TestFXE_E11|TestR5_16|TestR5_18|TestR4M07|TestR3_N12' ./internal/master/hub ./internal/agent/client`：全部通过：
  - `TestFXE_E11_ConcurrentSubscribeSendTailFailureUnblocksPeers`：PASS (`0.00s`)
  - `TestR5_16_LogBrokerSerializesFollowStopAndStart`：PASS (`0.05s`)
  - `TestR5_18_ReportScopeDistinguishesDBFailureAndHistoryUnknown`：PASS (`3.59s`)
  - `ok zproxy/internal/master/hub 4.688s`
  - `TestR4M07LiveConnectionPeriodicRetryOnDroppedAckAndRestartAfterFailed`：PASS (`0.07s`)
  - `TestR5_18_UpgradeOutboxReadErrorRetriesWithBoundedBackoff`：PASS (`0.15s`)
  - `ok zproxy/internal/agent/client 1.293s`

## 偏离与问题
无
