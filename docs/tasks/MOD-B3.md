# MOD-B3：管理员认证 auth、用户 users（含用户门户）

先读 `docs/plans/modularization.md`、`docs/modules/README.md`、AGENTS.md 第 3 节，再看已完成的 `internal/master/mod/ops`、`certs`、`routing`、`ipcontrol`（README、api.go、repo*.go、http*.go、兼容层、`server/modules.go` 的组装方式），本批照同样的方式做。

本批**只调整结构、不改行为**。这一批涉及登录，下面这些必须和现在逐字节一致：
- Cookie 名称、属性（Path、HttpOnly、Secure、SameSite、过期时间）；
- 会话令牌的生成、哈希方式、有效期、续期规则和缓存失效；
- 登录限速、账号锁定、失败审计（含 HARDEN1 加的用户名长度限制和摘要计数）；
- TOTP、恢复码的校验逻辑；首次初始化管理员的流程；
- API 路径、返回格式、错误码和错误文案、审计 action 名。

## 范围

| 模块 | 目录 | 拥有的表 | 要搬进来的代码 |
|---|---|---|---|
| auth | `internal/master/mod/auth` | admins、admin_recovery_codes、sessions | `internal/master/auth` 包；`store/admins.go`、`store/sessions.go`；server 里 `auth.go`、`auth_totp.go`、`login_audit_throttle.go`、`admin_path.go` 等管理员登录、TOTP、会话相关 handler |
| users | `internal/master/mod/users` | users、user_sessions、user_ports、user_recovery_codes、user_batch_requests | `store/users.go`、`user_portal.go`、`user_ports.go`、`user_batch_idempotency.go` 里属于这些表的 SQL；server 里 `users.go`、`users_helpers.go`、`users_batch.go`、`users_socks.go`、`portal.go`、`portal_auth.go`、`portal_overview.go` |

- 表清单以代码实际为准：漏了或归属不对的，在报告里说明并按实际归属处理。
- 本批**不**搬：套餐和访问规则（`plans_user.go`、`user_access*.go`、`store/user_plans*.go`、`store/user_batch.go` 里写 user_plans/user_plan_usage 的部分，归 B4 plans）；门户里的外部订阅（`portal_ext_sources.go`，归 B7 extsub）和订阅排序（`portal_sub_order.go`，归 B7 subscription）；在线 IP 统计（`store/online_ip.go`，先留在 store，如它写 users 表，按下面「跨模块」处理）。

## 跨模块的处理（同前几批）

- 模块不得 import store、server、hub，只能 import 共享层和别的 `mod/X` 的 `api.go`。
- **跨表事务**：有的事务同时写本模块的表和尚未迁移的表，例如删除用户时清理 `access_rules`、`user_plans`、流量数据，批量建用户时写 `user_plans`。保持同一个事务：事务由拥有主实体的模块发起，别的表的写入通过在组装时注入的 `func(ctx, *sql.Tx, ...) error` 钩子完成（现在由 store 提供实现，B4 以后改由 plans 模块提供）。反过来，store 的事务里需要写本模块的表时，调用本模块 `api.go` 里接收 `*sql.Tx` 的函数。不要把事务拆开，也不要改变写入顺序。
- 需要读别的领域的数据（套餐、节点、入站、流量），在本模块 `api.go` 定义最小只读接口，由组装层注入。
- **认证中间件**：其他 handler 现在用的「取当前管理员/当前用户」「校验会话」之类的函数，改为由 auth/users 模块导出，server 通过 `api.go` 调用。中间件的执行顺序和判断条件不变。
- 兼容层：调用点多的旧名字保留为转发并注明 `// Deprecated: 使用 mod/<name>`；调用点少的直接改掉。报告里按模块列出保留了哪些转发。

## 文档与检查

- 两个模块各写 `README.md`，并更新 `docs/modules/README.md` 的模块列表。
- e2e 列表：用 `grep` 找出覆盖登录、TOTP、用户、门户、SOCKS 凭据 API 的 `scripts/dev/e2e-*.sh`，写进各自 README（已知至少有 `ui`、`sockscred1`）。
- archtest：把这两个模块的表加进统一的表归属清单，`ZPROXY_ARCH_ENFORCE=1` 下必须通过；前几批的检查继续生效。

## 格式

- 新增和修改的 .go 文件都要 `gofmt`。本任务特许在本地对本批改动的文件运行 `gofmt -w`，不要格式化其他文件。

## 验收（都在测试服务器执行）

- `scripts/dev/go.sh vet ./...`
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./...`
- `ZPROXY_ARCH_ENFORCE=1 scripts/dev/go.sh test -v -count=1 ./internal/archtest/`
- 以非 root（uid 1001）跑 `go test ./internal/master/... ./internal/platform/... ./cmd/...`
- `scripts/dev/regress.sh ui sockscred1 subn1 subl1 extentry1` 以及上面 grep 出来的 e2e。较旧的 e2e 失败时，先判断是本批造成的还是脚本早已过时：前者必须修，后者不改断言，在报告里写明原因和证据。
- 命令输出都重定向到文件，只看关键的几十行。

## 限制

- 不改契约文件，不新增迁移，不新增依赖。
- 原有测试不能删掉或放宽，只能随代码搬家或改调用入口。
- 不执行 git 命令，不提交。
- 按 AGENTS.md 的格式写交付报告，附上新的 SQL 写表基线。
