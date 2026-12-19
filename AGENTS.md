# ZProxy 执行者须知

你是 ZProxy 的**执行者**。Claude 负责规划、审核、验收，你负责按任务单写代码。
开始任何任务前先完整阅读 `docs/DESIGN.md` 和本文件。

## 1. 硬性规则

1. **本地禁止任何编译、构建、测试**：不得在本机运行 `go build/test/vet/run`、`go mod tidy`、`npm install/run`、`vite` 等。
   所有这类操作只能通过 `scripts/dev/*.sh` 在测试服务器的容器里执行。
2. **测试服务器上还有别的服务**：
   - 只能在 `/root/docker/ZProxy` 里操作；容器、卷、网络名一律以 `zproxy-` 开头。
   - 不得修改、停止、重启任何非 `zproxy-` 前缀的容器或系统服务，不得改防火墙、sshd、系统配置。
   - 联调需要的端口先用 `scripts/dev/ssh.sh 'ss -tlnp'` 确认空闲。
3. **不要修改契约文件**，除非任务单明确允许：`internal/wire/`、`internal/core/core.go`、`internal/core/registry.go`、`migrations/sqlite/00001_init.sql`。
   觉得契约有问题，在交付报告里提出，由 Claude 决定。新的表结构变更写新迁移文件（`00002_*.sql`）。
4. 不得提交 git commit；不得把 `.dev/` 下的任何内容（SSH 密钥）写进代码、日志或报告。
5. 只做任务单范围内的事，不顺手重构无关代码。

## 2. 常用命令（都在测试服务器执行）

| 用途 | 命令 |
|---|---|
| 同步源码 | `scripts/dev/sync.sh` |
| 整理依赖（自动拉回 go.mod/go.sum） | `scripts/dev/go.sh mod tidy` |
| 编译检查 | `scripts/dev/go.sh build ./...` |
| 静态检查 | `scripts/dev/go.sh vet ./...` |
| 单元测试 | `scripts/dev/go.sh test -race ./...`（race 需要 `CGO_ENABLED=1 scripts/dev/go.sh test -race ./...`） |
| 交叉编译二进制 | `scripts/dev/build.sh [version]` → 远程 `bin/` |
| 前端 npm | `scripts/dev/web.sh install` / `scripts/dev/web.sh run build` |
| 远程任意命令 | `scripts/dev/ssh.sh '<命令>'` |

所有脚本都会先把本地源码 rsync 到服务器，本地是唯一的事实来源。

## 3. 代码约定

- Go 1.26，模块名 `zproxy`。只用标准库 + 已批准依赖：
  `modernc.org/sqlite`、`github.com/pressly/goose/v3`、`gopkg.in/yaml.v3`、`gopkg.in/natefinch/lumberjack.v2`、
  `github.com/coder/websocket`、`golang.org/x/crypto`、`github.com/sagernet/sing-shadowsocks`（M3）、`github.com/xtls/reality`（M4）。
  需要其他依赖，先在报告里说明理由。
- 日志用 `log/slog`，结构化字段；不得打印令牌、密码、密钥（日志中显示为 `***`）。
- 错误要带上下文（`fmt.Errorf("xxx: %w", err)`）；不得吞掉错误。
- SQL 只放在拥有该表的模块里：已迁移的模块放在 `internal/master/mod/<name>/repo.go`，尚未迁移的仍放在 `internal/master/store`（按领域分文件）；连接、迁移、事务、settings 在 `internal/platform/db`。时间用 `db.Now()`（`store.Now()` 为兼容别名）。模块之间只通过对方的 `api.go` 交互，规则见 `docs/plans/modularization.md`，`internal/archtest` 会检查。
- 并发结构（Hub、Tracker、用户表）必须有单元测试，并通过 `-race`。
- 注释和日志用中文或英文均可，标识符用英文。

## 4. 交付报告格式

每个任务完成后，最后一条回复按以下格式：

```
## 完成情况
- [x] 任务单条目…（逐条对应）
## 修改的文件
- path：一句话说明
## 验证
- 执行的命令及结果（贴关键输出）
## 偏离与问题
- 与任务单/设计不一致之处及原因；没有写「无」
```
