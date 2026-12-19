# ops：审计、系统事件、运行问题与告警

## 职责

ops 记录管理操作、登录历史和业务事件，聚合主控、Agent、网页的运行问题，管理告警渠道与规则并执行巡检、投递和去重。持久化的 `StoredEvent` 与通知用的 `Event` 是两种不同的数据，不会自动互相转换。

B1 不接管配置历史、通用设置页、状态页、原始日志文件、日志级别、诊断包组装或看门狗。登录和门户鉴权仍归 server/auth。运行问题的自动解决天数仍通过原设置接口配置。

## 表和事务

| 独占写入表 | 用途 | SQL 文件 |
|---|---|---|
| `audit_logs` | 操作记录、登录历史及新 IP 判断 | `repo_audit.go`、`repo_alerts.go`（读取） |
| `events` | 套餐、节点配额等业务事件 | `repo_events.go` |
| `error_logs` | 指纹聚合、版本、解决及清理 | `repo_error_logs.go` |
| `alert_channels` | 渠道配置及加密凭据 | `repo_alerts.go` |
| `alert_rules` | 阈值、渠道选择和冷却时间 | `repo_alerts.go` |
| `alert_deliveries` | 投递结果、重试次数和跨重启去重 | `repo_alerts.go` |

沿用 `migrations/sqlite/00001_init.sql`、`00008_error_logs_version.sql`、`00016_issue_versions.sql`，无新增迁移。

- `InsertAuditTx`：节点创建把已有 `*sql.Tx`、审计字段和时间传入。详细信息保留原 JSON 编码及错误处理。
- `InsertEventTx`：节点配额、套餐状态变更传入同一 `*sql.Tx`、类型、用户/套餐/节点 ID、已序列化载荷和业务时间。调用方保留各自的错误上下文。两个函数都不提交、不回滚、不另开连接。
- 非事务调用经 `NewRepository` 构造的 `Repository` 读写。`CreateEventForInstance` 先在事务内核验实例 ID，防止跨恢复写入；`CreateEvent` 不指定实例。普通审计使用 `CreateAuditLog`。

### 跨模块只读

- `nodes`：`ListErrorLogs` 左连接节点名和当前 Agent 版本，保证同一次分页查询得到版本对照；`ResolveVersionIssuesAt` 在条件更新中核验当前节点版本，仅写 `error_logs`。
- `nodes`、`node_traffic_daily`、`certificates`、`probe_targets`：告警巡检通过 `MonitorReader` 获取离线投影、额度快照与汇总、证书到期信息及探测目标名，不直接写业务表。额度汇总按需使用同一节点快照和主控时区。
- `settings`：通过 `platform/db` 读取自动解决天数、时区及实例标识。`SQLiteDiagnostics` 供诊断包只读检查 SQLite、goose 版本及库内各用户表行数，不维护其他表。

## 对外接口

跨模块入口见 [api.go](api.go)。`cmd/master` 组装共享仓储、告警服务和收集器，`server/ops.go` 注册 HTTP。旧 `alerts`、`errlog` 和 `store/ops_compat.go` 仅保留过渡入口。

| 调用方 | 接口与数据 | 语义 |
|---|---|---|
| server、认证 | `ListAuditLogs`、`ListAdminLoginHistory`、`CheckAdminLoginIPHistory` | 按游标读取 `AuditLog`；历史 IP 判断返回此前是否登录及是否见过该 IP |
| 事件查询 | `ListEvents(EventFilter)` | 按类型、节点或用户过滤，返回 `StoredEvent` 列表和总数 |
| 主控、Hub、网页 | `NewCollector`、`Entry`、`Handler`、`Record`、`FlushNow`、`Stats`、`WithSkipCollector` | 聚合后以 `UpsertErrorLogs` 落库，刷新失败保留重试；`Start`/`Close` 管理生命周期，恢复期间 `Pause`/`Resume` |
| 问题库、诊断 | `ListErrorLogs`、`ResolveErrorLog`、`ResolveAllErrorLogs`、`CountUnresolvedErrorLogs`、`CountUnresolvedErrors`、`CountUnresolvedWarnings` | 按 `ErrorLogFilter` 查询/批量处理，单条不存在返回 `db.ErrNotFound` |
| 定时维护 | `CleanupOldAuditLogs`、`CleanupOldEvents`、`CleanupOldAlertDeliveries`、`CleanupErrorLogs`、`LoadErrorLogAutoResolveDays`、`AutoResolveStaleErrorLogs`、`AutoResolveOldVersionErrors` | 按截止时间、条数或版本执行原有维护策略，返回处理数量或错误 |
| 告警生产方 | `SetDefault`、`DefaultService`、`Emit`、`Emitter`、`Event`、`Subject`、`Severity` | 共享一个默认分发器；规则、冷却、重试和去重由 `Service` 处理 |
| 主控、Hub | `NewService`、`SetIsNodeOnline`、`Start`、`Stop`、`Wait`、`CheckNodesOffline`、`CheckCertificatesExpiring`、`CheckNodeQuotaAlerts`、`RecordProbeResults`、`RecordAdminLoginFailure`、`CheckAndEmitAdminLoginNewIP` | 监控与触发；探测输入沿用 `wire.ProbeResult`，Agent `log.report` 仍由 Hub 解码，无新增 wire 消息 |
| 告警管理 | `ListChannels`、`CreateChannel`、`UpdateChannel`、`DeleteChannel`、`TestChannel`、`ListRules`、`GetRule`、`UpdateRule`、`RuleThreshold`、`ListAlertDeliveries` | `ChannelInput` 到脱敏 `ChannelView`，`RuleUpdateInput` 到 `RuleView`；保留 `db.ErrConflict`、`ErrChannelNeedsReentry`、`ErrUnknownEventType` 等错误映射 |
| 恢复与密钥维护 | `HandleKeyMismatch`、`ReloadKeyCache`、`InvalidateRuleCache` | 密钥不匹配需重新录入，恢复后清理本地缓存 |

### HTTP 与权限

`NewHTTP` 接收 `HTTPHooks`，复用 server 的会话、IP、请求号、分页限制、解码、响应和审计逻辑。`HTTP.Register` 使用现有 `ServeMux` 和管理员鉴权；门户入口单独经 `withPortalAuth` 包装，用户 ID 只取自已验证会话。写操作沿用原请求校验。

- `GET /api/audit-logs`、`GET /api/auth/login-history`、`GET /api/events`。
- `GET /api/system/error-logs`、`GET /api/system/error-logs/summary`、`POST /api/system/error-logs/{id}/resolve`、`POST /api/system/error-logs/resolve-all`。
- `POST /api/client-errors`（管理员）、`POST /api/portal/client-errors`（门户用户）。
- `GET|POST /api/alerts/channels`、`PUT|DELETE /api/alerts/channels/{id}`、`POST /api/alerts/channels/{id}/test`。
- `GET /api/alerts/rules`、`PUT /api/alerts/rules/{eventType}`、`GET /api/alerts/deliveries`。

## 依赖

共享层：`platform/db`、`buildinfo`、`logx`、`master/safehttp`、`safego`、`watchdog`、`wire`。无其他业务模块的直接依赖。`store/ops_reader.go` 提供 `MonitorReader`，组装方通过 `SecretCodec` 注入原有密钥加载、派生、加解密实现。业务包不导入 `store`、`auth`、`server` 或 `hub`；外部测试使用实际适配器。

## 验证

从仓库根目录执行。需要测试服务器、可用的隔离槽位和 Docker；联调先通过 `scripts/dev/ssh.sh 'ss -tlnp'` 确认端口，使用测试数据与模拟渠道。

```bash
scripts/dev/go.sh test -count=1 ./internal/master/mod/ops/...
CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./internal/master/mod/ops/...
ZPROXY_ARCH_ENFORCE=1 scripts/dev/go.sh test -v -count=1 ./internal/archtest/
scripts/dev/regress.sh log1 diag1 ui
scripts/dev/regress.sh v9a subl1 pk1
scripts/dev/regress.sh d2 f3 m1 m8 p1 relayaddr1 tp1
```

- `log1`：问题汇总、网页上报、日志和看门狗；`diag1`：诊断包脱敏及导出审计；`ui`：审计、告警设置及问题库页面。
- `v9a`：模拟渠道、通知与投递记录；`subl1`：订阅风险告警规则；`pk1`：系统事件查询。
- `d2`、`f3`、`m1`、`m8`、`p1`、`relayaddr1`、`tp1`：各自场景的审计记录与字段断言。
- 如改动通知模板，人工核对模拟渠道接收的文案、字段和脱敏结果。改动共享层、跨模块契约或发布时另跑全量回归和升级测试。
