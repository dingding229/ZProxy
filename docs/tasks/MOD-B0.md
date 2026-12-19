# MOD-B0：模块化基础层

先读 `docs/plans/modularization.md`（已获批的方案）和 AGENTS.md。本批**只调整结构、不改任何行为**：API、wire 协议、表结构、日志字段都保持不变。

## 任务

1. **共享数据库层 `internal/platform/db`**
   - 把 `internal/master/store` 里与业务无关的部分移进来：打开连接与 PRAGMA、goose 迁移、事务辅助、`Now()`、`ErrNotFound` 等通用错误、settings 的读写与缓存、时区加载。
   - `store` 保留原有导出名，改为委托给 `platform/db`（类型别名或转发函数），**其他包一行都不用改**。
   - `platform/db` 不得引用 `internal/master/...` 或 `internal/agent/...`。
2. **边界检查 `internal/archtest`（只出报告、不让测试失败）**
   - 只用标准库 `go/parser`、`go/build` 读取 import。
   - 规则写成表驱动，先实现这几条：`platform` 不得引用 master 或 agent；agent 与 master 不得互相引用；`internal/master/mod/X` 只能引用共享层和其他模块的 `api.go`（目前还没有模块，先把规则和测试框架搭好，用临时测试数据验证规则能抓出违规）。
   - 另写一条 SQL 归属检查：扫描非测试 Go 文件里的 SQL 字符串，列出「哪个包写了哪些表」，输出到 `go test -v` 的日志，作为后续拆分的基线。
   - 默认只用 `t.Log` 报告；设置环境变量 `ZPROXY_ARCH_ENFORCE=1` 时违规才 `t.Fatal`。
3. **删除死代码**：删掉 `store` 里非测试代码没有任何调用的导出方法。逐个用 grep 确认；只被测试调用的，连同对应测试一起删掉。在报告里列出删掉的方法名。不确定的保留并说明。
4. **CI**：`.github/workflows/ci.yml` 的 web job 在 build 前加一步 `npm run lint`。
6. **topo1 测试时序（顺带修）**：`scripts/dev/e2e-topo1.sh` 第 6 步先发一次探测，再分别通过两次远程连接发第二次探测，检查是否返回 429。服务器负载高时，两次请求之间可能超过 5 秒冷却期，于是拿到 200（1.0.18 验收时出现过一次，重跑 3 次都通过）。改成在同一次 `remote` 调用里连续发两个请求，并检查第二个返回 429；断言不放宽。
5. **模块文档目录**：新建 `docs/modules/README.md`，写清楚模块 README 的模板：负责什么、拥有哪些表、对外接口、依赖哪些模块、对应的 e2e 列表、单独测试这个模块的命令。

## 验收（都在测试服务器执行）

- `scripts/dev/go.sh vet ./...`
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./...`
- `scripts/dev/go.sh test -v -run Arch ./internal/archtest/`：贴出报告摘要
- `scripts/dev/web.sh run lint`
- 非 root（uid 1001）跑 `go test ./internal/master/... ./internal/platform/...`
- 不需要跑 e2e，规划方会跑完整验收和升级测试。
- 命令输出重定向到文件，只看关键几十行。

## 限制

- 不改契约文件（`internal/wire/`、`internal/core/core.go`、`internal/core/registry.go`、`migrations/sqlite/00001_init.sql`）；不新增迁移；不新增依赖。
- 不要移动 `store` 里的业务方法，那是后面批次的事。
- 按 AGENTS.md 的格式交付报告。
