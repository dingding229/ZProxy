# MOD-B2：证书 certs、路由 routing、IP 管控 ipcontrol 三个模块

先读 `docs/plans/modularization.md`、`docs/modules/README.md`、AGENTS.md 第 3 节，再看 B1 的成品 `internal/master/mod/ops`（README、api.go、repo_*.go、兼容层写法），本批照同样的方式做。

本批**只调整结构、不改行为**：API 路径和返回格式、下发给 Agent 的配置、审计 action 名、日志字段、错误文案都保持不变。

## 范围

新建三个模块，每个模块拥有的表如下：

| 模块 | 目录 | 拥有的表 | 要搬进来的代码 |
|---|---|---|---|
| certs | `internal/master/mod/certs` | certificates、acme_accounts、dns_credentials | `internal/master/certs` 包；`store/certificates.go`、`store/tls_domain.go` 里属于这几张表的 SQL；server 里证书和 DNS 凭据的 handler |
| routing | `internal/master/mod/routing` | outbounds、route_rules、route_sets、warp_accounts、geodata | `internal/master/routing` 包；`store/routing.go`、`routing_nodes.go`、`routing_sets.go`；server 里路由、出站、WARP、geodata 的 handler |
| ipcontrol | `internal/master/mod/ipcontrol` | ip_lists、ip_list_nodes、ip_blocks、ip_block_nodes、ip_block_candidates、known_client_ips | `internal/master/iplist` 包；`store/ip_blocks*.go`、`ip_lists.go`；server 里 IP 名单、封禁、候选的 handler 和 `ip_block_manager.go` |

- SQL 放进各模块的 `repo*.go`。HTTP handler 放进各模块的 `http*.go`，由 server 调用模块暴露的注册函数，路由路径不变。
- 表清单以代码实际为准：如果发现某张表其实主要由别的领域写（或上面漏了表），在报告里说明并按实际归属处理，不要硬搬。
- 本批**不**搬 configbuild、hub、nodes、inbounds、forwards。它们读这三个模块的数据时，改为调用模块的 `api.go`（或者暂时继续调 store 上的 Deprecated 转发），不要把它们的代码搬进来。

## 跨模块的处理（同 B1）

- 模块之间、模块和 store 之间不得互相 import 内部实现。模块只能 import 共享层（`internal/platform/...`、wire、logx、safehttp、config 等）和别的 `mod/X` 的 `api.go` 里导出的类型/函数。**模块不得 import store、server、hub。**
- 需要读别的领域的数据（例如节点名称、入站列表、节点在线状态），在本模块 `api.go` 定义最小只读接口，由 `cmd/master` 或 server 在组装时用现有实现注入。
- store 里如果有事务顺带写这些表（例如删除节点时清理 ip_block_nodes、ip_list_nodes，删除入站时清理证书引用），为了保持同一个事务，在模块 `api.go` 提供接收 `*sql.Tx` 的函数，store 改为调用它们。不要把事务拆开。
- 兼容层：调用点多的旧名字可以先保留为转发，注明 `// Deprecated: 使用 mod/<name>`；调用点少的直接改掉。报告里按模块列出保留了哪些转发。
- 三个模块之间如果有依赖（例如 routing 需要证书），也只能通过对方的 `api.go`，并且不能形成 import 循环。

## 文档与检查

- 每个模块新建 `README.md`，按 `docs/modules/README.md` 的模板写，并更新 `docs/modules/README.md` 的模块列表。
- e2e 列表：先用 `grep` 找出覆盖该模块 API 的 `scripts/dev/e2e-*.sh`（目前已知：证书 `rs1 m7 e4 dcy1`，路由 `e2`，IP 管控 `iplc1 ipl1 ipl2 ib1 pg3`，三者都被 `ui` 覆盖），写进各自 README。
- archtest：
  - SQL 写表检查：这三个模块的表，只能由各自的 `mod/X` 写。store 里如果还有写入，必须是调用模块的 Tx 函数，不能是 SQL 字符串。
  - 把 B1 加的「ops 表归属」规则推广成通用规则：从各模块 README 的表清单读取归属（或者在 archtest 里维护一张表 → 模块的清单），对所有已迁移模块统一检查。B1 的 ops 检查要继续生效。
  - `ZPROXY_ARCH_ENFORCE=1` 下必须通过。

## 格式

- 新增和修改的 .go 文件都要 `gofmt`。本任务特许在本地运行 `gofmt -w`（只对本批改动的文件），不要格式化仓库里其他文件。

## 验收（都在测试服务器执行）

- `scripts/dev/go.sh vet ./...`
- `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./...`
- `ZPROXY_ARCH_ENFORCE=1 scripts/dev/go.sh test -v -count=1 ./internal/archtest/`
- 以非 root（uid 1001）跑 `go test ./internal/master/... ./internal/platform/... ./cmd/...`
- `scripts/dev/regress.sh ui iplc1 nftmiss1 owrt1` 以及上面 grep 出来的各模块 e2e。
  - 如果某个较旧的 e2e 失败，先判断是本批改动造成的，还是脚本本身早已过时（例如引用了已删除的接口）。前者必须修；后者不要改脚本的断言，在报告里写明失败原因和证据。
- 命令输出都重定向到文件，只看关键的几十行。

## 限制

- 不改契约文件，不新增迁移，不新增依赖。
- 原有测试不能删掉或放宽，只能随代码搬家或改调用入口。
- 不执行 git 命令，不提交。
- 按 AGENTS.md 的格式写交付报告，报告里附上新的 SQL 写表基线（store 还剩多少张表）。
