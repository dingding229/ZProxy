# FR5-B 交付报告（主控 HTTP）

## 完成情况
- [x] **R5-16（必修，HTTP 部分）**：
  - `releaseBeforeWriteRW`（`internal/master/server/auth.go`）新增 `Flush()`：在流式刷新前先释放 `admin_get` 短期读代次票，并通过 `http.NewResponseController(w.ResponseWriter).Flush()` 向下转发。
  - `maxBytesResponseWriter`（`internal/master/server/limits.go`）补充 `Flush()` 转发；`statusRecorder.Flush()`（`internal/master/server/reqlog.go`）改用 `http.NewResponseController(r.ResponseWriter).Flush()` 向下转发。
  - `handleNodeLogsSSE`（`internal/master/server/logs.go`）移除直接的 `w.(http.Flusher)` 断言，改为沿 `Unwrap()` 链检查底层 writer 能力（`responseSupportsFlush`）并使用 `http.NewResponseController(w).Flush()` 输出帧。
  - 新增真实中间件链集成测试 `TestR5_16_NodeLogsSSEThroughRealServerHandler`（`internal/master/server/fr5_b_r516_test.go`）：通过真实 `httptest.NewServer(srv.Handler())` + 真实模拟 Agent WebSocket 验证 `GET /api/nodes/{id}/logs` 返回 `200 text/event-stream`、立即收到首帧 `: connected` 与实时日志数据帧；验证 SSE 连接保持打开期间 `writeBarrier.BeginMaintenance` 可立即进入维护态（读票已释放不阻塞恢复）；同时验证最底层 writer 不支持 `Flush` 时仍返回 `500 streaming unsupported`。
- [x] **R5-10（降为已知限制）**：按补充通知撤回超范围改动；在 `diagnostics.go`（`diagnostics export crossed database restore boundary`）与 `subscriptions.go`（`public subscription policy evaluated across database restore boundary`）确认出现跨库恢复边界时输出 `ERROR` 级结构化日志（含 `request_id`、`actor`/`ip`、前后代次/实例 ID）。
- [x] **R5-15（降为已知限制）**：按补充通知撤回超范围改动（未改 `internal/wire`）；将 `v9c_access_rules.go` 中构建/推送/广播访问控制策略失败的日志级别提升为 `ERROR`（含 `node_id`、`revision`、`mode`、`err`）。

## 修改的文件
- `internal/master/server/auth.go`：`releaseBeforeWriteRW` 实现 `Flush()`（释放读票并转发 `ResponseController.Flush()`）。
- `internal/master/server/limits.go`：`maxBytesResponseWriter` 实现 `Flush()` 转发。
- `internal/master/server/reqlog.go`：`statusRecorder.Flush()` 改用 `http.NewResponseController(r.ResponseWriter).Flush()` 转发。
- `internal/master/server/logs.go`：新增 `responseSupportsFlush`，`handleNodeLogsSSE` 改用 `http.ResponseController` 刷新 SSE 帧。
- `internal/master/server/diagnostics.go`：检测诊断包导出跨越数据库恢复实例边界时记录 `ERROR` 日志。
- `internal/master/server/subscriptions.go`：检测公共订阅策略判定跨越数据库恢复代次边界时记录 `ERROR` 日志。
- `internal/master/server/v9c_access_rules.go`：访问控制策略构建/下发/广播失败日志提升为 `ERROR` 并补充 `node_id`/`revision`/`mode` 定位字段。
- `internal/master/server/fr5_b_r516_test.go`：新增 R5-16 真实 `Server.Handler()` SSE 首帧、实时日志、读票释放与非 Flusher 500 测试。
- `docs/tasks/FR5-B.md`：本交付报告。

## 验证
- `gofmt -l` 检查上述全部 8 个 Go 文件 → 输出为空（全部符合格式）。
- `scripts/dev/go.sh vet ./...` → 退出码 0（无报错）。
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 -v -run 'TestR5_16_NodeLogsSSEThroughRealServerHandler|TestFAB_M12|TestR2_11_AccessControlMode' ./internal/master/server` → 全部 `PASS`（`11.173s`）：
  - `TestR5_16_NodeLogsSSEThroughRealServerHandler` — PASS (`5.16s`)
  - `TestFAB_M12_AdminPathRedactedInLogsAndDiagnostics` — PASS (`4.51s`)
  - `TestR2_11_AccessControlModeSettingAndRollback` — PASS (`0.39s`)
- 全量 `-race` 与回归按要求交由合并后统一执行。

## 已知限制（供发布说明汇总）

### 1. R5-10：数据库恢复期间并发导出诊断包或公共订阅请求
- **现象**：
  - 管理员在下载诊断包（`GET /api/system/diagnostics.zip`）期间若发生整库备份恢复，由于诊断包先写出 HTTP 响应头（释放 `admin_get` 读票）再逐项读取数据库，导出内容可能混合恢复前后的数据库记录，且导出审计日志可能写入恢复后的新库。
  - 公共订阅（`GET /sub/...`）在进入 `sub_get` 读票前先检查 IP 封禁与仅限代理客户端策略，若检查瞬间与整库恢复并发，该次请求可能沿用恢复前的策略判定。
- **触发条件**：仅在管理员正在执行整库恢复（`/api/backups/restore`）的极短时间窗内，同时并发触发诊断包导出或公共订阅拉取时发生。
- **发现方式**：主控日志会记录 `ERROR` 级日志：
  - `diagnostics export crossed database restore boundary`（含 `request_id`、`actor`、`auth_db_instance_id`、`current_db_instance_id`）
  - `public subscription policy evaluated across database restore boundary`（含 `request_id`、`ip`、`before_restore_gen`、`after_restore_gen`）
- **人工处理办法**：避免在执行数据库恢复期间导出诊断包；若日志出现上述告警，待恢复完成后重新导出诊断包即可（公共订阅客户端下次自动刷新即应用新库策略）。

### 2. R5-15：访问控制策略下发状态确认粒度
- **现象**：访问控制规则与全局模式通过独立的 `access_rules.apply` 消息异步下发至在线节点，当前协议未引入独立的策略应用回执消息；前端面板文案相应调整为「已下发」。若节点主配置正常但某次访问策略构建/推送失败或仍在队列中，面板可能短暂显示已下发而节点尚未完成更新。
- **触发条件**：修改访问控制规则/全局模式或节点重连时，出现规则构建错误、节点发送队列满或瞬时网络中断导致 `access_rules.apply` 下发失败。
- **发现方式**：主控日志会记录 `ERROR` 级日志：
  - `build access rules for node failed` / `push access rules to node failed` / `build access rules for broadcast failed` / `broadcast access rules to node failed`（含 `node_id`、`revision`、`mode`、`err`）。
- **人工处理办法**：检查主控 `ERROR` 日志定位受影响节点；在面板中重新保存一次访问控制设置（或任意编辑/重排规则）触发全量重新广播，或重启/重连对应节点 Agent（上线时主控会自动全量下发最新策略）。

## 偏离与问题
无。未改 `internal/wire`、未新增迁移、未提交 git。
