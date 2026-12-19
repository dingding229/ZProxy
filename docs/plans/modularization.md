# 模块化拆分方案（草案，待确认）

目标：改一个功能时，只需要改、只需要测对应的模块；模块之间只通过接口打交道，各自拥有自己的表和 SQL。
原则：每一批只调整结构、不改行为；每批都跑完整验收和升级测试。

## 1. 现状

- 主控的 `server` 包有 4.6 万行，`store` 包有 3.1 万行。`store` 共 70 个文件、493 个方法，都挂在同一个 `Store` 结构上。`server` 依赖了全部 21 个主控包。
- 几乎每个业务都直接调用 `store`（server 有 84 个文件调用了 315 个方法），也都直接通过 `hub` 下发配置。
- 有 60 个 store 方法在非测试代码里没有任何调用，属于死代码。
- Agent 和 core 已经按功能分好了包（snell、nft、forward、traffic 等），问题不大。
- 前端分层已经比较干净：`api`、`lib` 不依赖组件，页面之间几乎不互相引用。
- 目前没有任何 import 边界检查。CI 也没跑前端 lint。

## 2. 目标结构

```
internal/
  platform/            共享层（不含业务）
    db/                连接、迁移、事务、Now()、ErrNotFound、settings 读写
    wire, core, release, logx, safehttp, ipgeo, config, buildinfo（原位保留）
  master/
    mod/               业务模块，每个模块一个目录
      <name>/
        api.go         对其他模块公开的接口和类型（只有这个文件能被外部引用）
        service.go     业务逻辑
        repo.go        本模块自己的表和 SQL
        http.go        本模块的 HTTP 路由和 handler
        *_test.go      单元测试
        README.md      负责什么、拥有哪些表、对外接口、对应的 e2e 列表
    app/               组装层：创建各模块、注入依赖、注册路由（替代现在的 server.go）
    hub/               只负责 Agent 连接收发，业务回调走接口
    configbuild/       通过各模块的接口读取数据，生成节点配置
```

## 3. 模块划分

| 模块 | 拥有的表（主要） | 原来的位置 |
|---|---|---|
| auth | admins, admin_recovery_codes, sessions | auth, store/admins, sessions, server/auth* |
| users | users, user_sessions, user_ports, user_recovery_codes | store/users*, user_portal, server/users*, portal_* |
| plans | plans, plan_sub_nodes, user_plans, user_plan_usage*, access_rules, 历史表 | plans, store/plans*, user_plans*, billing* |
| nodes | nodes, agent_upgrades, node_port_guard*, probe_*, node_quota*, node_scope_* | store/nodes*, upgrades, port_guard, probes, server/nodes*, install |
| inbounds | inbounds, inbound_xhttp_splits | store/inbounds*, server/inbounds*, validate_* |
| forwards | forwards（中转链） | store/forwards*, relay*, server/forwards* |
| subscription | sub_nodes, sub_order, sub_fetches, sub_ip_bans, sub_fetch_ips, ext_entries | subscription, store/sub_*, server/sub* |
| extsub | user_ext_sources, user_ext_cache | extsub, store/ext_sources |
| routing | outbounds, route_rules, route_sets, warp_accounts, geodata | routing, store/routing*, server/routing* |
| certs | certificates, acme_accounts, dns_credentials | certs, store/certificates |
| ipcontrol | ip_lists*, ip_blocks*, ip_block_candidates, known_client_ips | iplist, store/ip_*, server/ip* |
| traffic | traffic_*、*_peak_hourly、user_ip_daily、forward_conn_logs 等 | store/traffic*, server/stats*, conn_* |
| topology | 不拥有表，只读其他模块的接口 | store/topology, server/topology* |
| ops | alerts*, audit_logs, events, error_logs, config_history*, settings 页面, 状态页 | alerts, errlog, store/audit/events, server/settings*, config_history* |
| backup | 不拥有业务表，通过 db 层整库备份/恢复 | backup, store/backup |
| update | 发布同步、更新检查 | releasesync, updatecheck, cfips |

### 跨模块查询怎么办

- `nodes.go`、`traffic*.go`、`backup.go` 这几个文件各涉及 10～13 张表，必须先拆。
- 规则是：写操作只能由拥有该表的模块执行；别的模块要数据，调用拥有者的接口。
- 有少量读操作必须联表才能保证性能，比如拓扑、流量统计。这类查询放进只读的「查询模块」（topology、traffic），并在它的 README 里逐条列出要读哪些别人的表。边界检查会把这份清单当作白名单。

### 迁移

- 迁移仍然是一条有序的 goose 序列，保证升级顺序不变。
- 以后新增迁移，文件名带上模块名，例如 `00018_nodes_xxx.sql`。
- 00001 到 00017 不动。

## 4. 边界检查（跑在 CI 里）

- 新增 `internal/archtest`，只用标准库 `go/parser` 读 import，规则如下：
  - `mod/X` 只能引用共享层，以及其他模块的 `api.go` 类型。不能引用别的模块的内部，也不能引用 `app`、`hub` 或 `server`。
  - 只有 `mod/X` 自己能对它的表写 SQL。检查方法是扫描 SQL 字符串里的表名，对照各模块 README 的表清单。
  - `platform` 不能引用 `master`、`agent`。
  - `agent` 和 `master` 不能互相引用。
- 前端用 eslint 的 `no-restricted-imports` 规则，禁止各功能目录直接互相引用内部文件；同时把 `npm run lint` 加进 CI。
- 第一批先只打印报告、不拦截，等迁完的模块足够多再改成拦截。

## 5. 测试方式

- 每个模块的 README 写明对应的 e2e 列表，例如 extsub 对应 `extentry1`、`subn1`、`subl1`。
- 平时只改一个模块时，只跑这个模块的单元测试和它的 e2e。
- 改了共享层、`api.go` 的接口，或者要发布时，跑完整验收和升级测试。

## 6. 分批计划

每一批由 Codex 实现，我来审核验收。每批完成后合并，但不单独发版。

| 批次 | 内容 | 风险 |
|---|---|---|
| B0 | 搭 `platform/db`；archtest 先出报告；删 60 个死方法；CI 加前端 lint；`docs/modules/` 目录 | 低 |
| B1 | ops（审计、事件、错误日志、告警、设置） | 低 |
| B2 | certs、routing、ipcontrol | 中 |
| B3 | auth、users（含门户） | 中，涉及登录 |
| B4 | plans | 中 |
| B5 | nodes（升级、端口守护、探测、配额） | 高，hub 改走接口 |
| B6 | inbounds、forwards | 高，configbuild 改走接口 |
| B7 | subscription、extsub | 中 |
| B8 | traffic、topology、backup；`server` 包清空，由 `app` 取代 | 高 |
| B9 | 前端按功能目录整理，加 eslint 边界 | 中 |
| B10 | Agent 侧只补边界规则；archtest 改为拦截模式 | 低 |

另加一批 **PG0（预留 PostgreSQL 接口）**，排在 B3 之后、B4 之前，见第 9 节。

## 7. 需要改的规则

- AGENTS.md §3「所有 SQL 只放在 `internal/master/store`」改为「SQL 只放在拥有该表的模块的 `repo.go`；共享层 `platform/db` 只管连接、迁移和事务」。
- 每批开始前，在 AGENTS.md 里写明哪些目录属于已迁移的模块，Codex 只按新规则改这些目录。

## 8. 不做的事

- 不拆进程，也不改部署方式：仍然是一个主控二进制加 Agent。
- 不改 wire 协议、数据库表结构，也不改 API 路径和返回格式。
- 不在模块化过程中顺手改功能。发现的 BUG 记下来，单独修。

## 9. 预留 PostgreSQL 接口（PG0）

用户 2026-12-19 要求预留 PostgreSQL 接口。现在不换库，也不引入 PG 驱动；目标是以后只改 `platform/db` 和各模块 repo 就能接上 PG。

- **方言接口**：`platform/db` 增加 `Dialect`（名称、占位符改写 `?`→`$n`、插入后取回主键、唯一约束/忙错误识别、表是否存在等），目前只有 SQLite 实现。
- **驱动选择**：配置增加 `database.driver`，默认 `sqlite`；填 `postgres` 时启动报「尚未支持」，不静默回退。
- **取主键**：`LastInsertId`（约 24 个文件）统一改走 `db` 的辅助函数，PG 实现时可换成 `RETURNING id`。
- **SQLite 专有写法**：`PRAGMA`、`sqlite_master`、`VACUUM`、`INSERT OR …`、`rowid` 等只允许出现在 `platform/db` 及备份的 SQLite 实现里；archtest 增加规则，已迁移模块拦截，store 先报告。
- **备份**：整库快照与恢复抽成接口，SQLite 实现保持现有行为。
- **迁移**：迁移仍在 `migrations/sqlite`；预留 `migrations/postgres` 目录（只放说明）。
- PG0 之后的批次（B4 起），新模块的 repo 必须按上面的规则写；B1–B3 已迁移的模块在 PG0 里一并改掉。

### 数据快速转换（用户 2026-12-19 要求：以后换库时能快速转换数据）

- **通用导出/导入工具**：PG0 里实现 `zproxy-master db dump` / `db restore`。导出为与数据库无关的格式：一个 manifest（schema 版本、各表行数、校验和）加每张表一个 JSONL 文件；导入按外键依赖顺序逐表写入，按批提交，结束后核对行数和校验和，任何一项不符就整体回滚并报错。
- **现在就能用、能测**：先实现 SQLite → 文件 → SQLite 的完整往返，作为测试和逻辑备份；以后加 PG 只需补一个写入端，转换流程就是「停主控 → dump → restore 到 PG → 改 `database.driver` → 启动」。
- **schema 版本必须一致**：restore 前检查目标库的迁移版本与 manifest 相同，不一致就拒绝。
- **类型约定**：时间统一为 Unix 秒整数，布尔统一 0/1 整数，JSON 存 TEXT；导出端按列声明类型输出，导入端按目标库类型转换。新迁移（00018 起）只用 INTEGER / TEXT / REAL / BLOB 和标准约束，archtest 检查迁移文件里的 SQLite 专有写法（报告模式）。
- **验收**：一个装满测试数据的库做 dump → restore 往返后，用升级测试的快照比对，结果必须 SNAPSHOT IDENTICAL；大库（例如 100 万行流量数据）的往返时间写进报告。
