# MOD-B1：运维模块 ops（审计、事件、错误日志、告警）

先读 `docs/plans/modularization.md`、`docs/modules/README.md`、AGENTS.md（第 3 节的 SQL 规则已更新）。本批**只调整结构、不改行为**：API 路径和返回格式、告警文案、审计 action 名、日志字段都保持不变。

## 范围

新建 `internal/master/mod/ops`，拥有这些表：`audit_logs`、`events`、`error_logs`、`alert_channels`、`alert_rules`、`alert_deliveries`。

要搬进来的代码：
- `internal/master/store/audit.go`、`events.go`、`error_logs.go`、`alerts.go` 里的 SQL，放进 `mod/ops/repo.go`（文件太长可以拆成 `repo_audit.go` 这类，但都以 `repo` 开头）。
- `internal/master/alerts`、`internal/master/errlog` 包的业务逻辑。
- `internal/master/server` 里只属于这几张表的 handler，例如审计日志、告警渠道/规则、错误日志的列表和设置接口，放进 `mod/ops/http.go`，路由注册方式保持不变（可以由 server 调用 `ops` 暴露的注册函数）。

这批**不**搬配置历史、设置页、状态页，它们留到后面的批次。

## 跨模块的处理

- **其他代码写审计和事件**：`store` 里有些事务会顺带写 `audit_logs` 或 `events`（比如 admins.go、node_quota.go、user_plans_usage.go）。为了保持同一个事务，在 `mod/ops/api.go` 提供接收 `*sql.Tx` 的写入函数，例如 `InsertAuditTx`、`InsertEventTx`，store 改为调用它们。不要把事务拆开。
- **告警读取别的模块的数据**：比如节点离线检查、节点配额汇总。在 `mod/ops/api.go` 定义需要的只读接口，由 `cmd/master` 或 server 在组装时用现有的 store 实现注入。`ops` 不得 import `store`。
- **兼容层**：`store` 上原来的方法名，以及 `alerts`、`errlog` 包对外的名字，如果外部调用点很多，可以先保留为转发，注明 `// Deprecated: 使用 mod/ops`；调用点少的直接改掉。在报告里列出保留了哪些转发。
- `ops` 只能 import 共享层（`internal/platform/...`、wire、logx、safehttp、config 等）。

## 文档与检查

- 新建 `internal/master/mod/ops/README.md`，按 `docs/modules/README.md` 的模板写。e2e 列表至少包括 `log1` 和 `diag1`；如果有别的 e2e 覆盖告警或审计，也一并列上。
- archtest 的 SQL 基线里，这 6 张表的写入只能出现在 `internal/master/mod/ops`。如果 `store` 里还有写入，必须是调用 ops 的 Tx 函数，不能是 SQL 字符串。
- archtest 新增一条规则，用 `ZPROXY_ARCH_ENFORCE=1` 验证能通过：除了 `mod/ops`，其他包的 SQL 不得写这 6 张表。

## 验收（都在测试服务器执行）

- `scripts/dev/go.sh vet ./...`
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./...`
- `ZPROXY_ARCH_ENFORCE=1 scripts/dev/go.sh test -v -count=1 ./internal/archtest/`
- 以非 root（uid 1001）跑 `go test ./internal/master/... ./internal/platform/...`
- `scripts/dev/regress.sh log1 diag1 ui`
- 命令输出都重定向到文件，只看关键的几十行。

## 限制

- 不改契约文件，不新增迁移，不新增依赖。
- 原有测试不能删掉或放宽，只能随代码搬家或改调用入口。
- 按 AGENTS.md 的格式写交付报告。
