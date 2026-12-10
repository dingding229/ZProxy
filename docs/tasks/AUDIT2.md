# AUDIT2：按审查清单实施修复（第二阶段）

清单见 `docs/audit/*.md`（已提交）。六条线并行，各自在独立工作树/分支里做，Claude 审核后合并。

## 分线
| 线 | 会话 | 工作树 / 分支 | 负责代码 | 条目 |
|---|---|---|---|---|
| L1 | d10d84e7 | `.wt/w1` / audit-l1 | `internal/agent/**`、`cmd/agent` | AGT-02、05、08、09、10、11、12、17、18、19、21、22、24、25、27、32、34，以及 AGT-15/16/35/36 中位于 internal/agent 的部分 |
| L2 | f5aa722b | `.wt/w2` / audit-l2 | `internal/core/**`（不含 core.go、registry.go 契约）、`internal/release` | AGT-01、03、04、06、07、13、14、20、23、26、28、29、30、31，以及 AGT-15/16/35/36 中位于 internal/core 的部分 |
| L3 | 16dddf21 | `.wt/w3` / audit-l3 | `internal/master/**`（不含 store）、`cmd/master` | MASTER-01～19、22～31、33～36，外加 DB-01（与 MASTER-07 恢复流程一起做） |
| L4 | 49ee7edc | `.wt/w4` / audit-l4 | `internal/master/store/**`、`migrations/sqlite/`，以及 DB 条目涉及的 server 调用点 | DB-02～21、DB-23，外加 MASTER-20、MASTER-21（与 DB-03/08/09 合并实施） |
| L5 | 2e2234b3 | `.wt/w5` / audit-l5 | `web/src/api`、`web/src/lib`、`web/src/pages`、`web/src/router.tsx`、`web/vite.config.*` | WEB-01～21、WEB-23（WEB-18 剪贴板交给 L6） |
| L6 | 318abb29 | `.wt/w6` / audit-l6 | `web/src/components/**`、`web/src/index.css` | UI-01～16、UI-18，外加 WEB-18（与 UI-13 合并：统一 `copyText` 工具 + `CopyButton`） |

**本轮不做**（大规模拆文件，改动面大、收益低、易冲突）：AGT-33、MASTER-32、DB-22、WEB-22、UI-17。

## 每条的处理流程（必须遵守）
1. **先核实**。审查清单有误报和定级偏高（例如 MASTER-09 实际只会返回 301 重定向，不是鉴权绕过；AGT-02 的端口在主控侧已用 `ParseAccessPortRanges` 校验，Agent 侧只是纵深防御）。
   每条先读代码确认：能写失败用例的先写失败用例；确认是误报的不改，在报告里写明理由。
2. **重新定级**：报告里每条给出「核实结论（属实/部分属实/误报）+ 实际级别」。
3. **修复**：最小改动，带上下文的错误、`slog` 结构化日志、不打印密钥。并发/生命周期修复必须有 `-race` 单元测试。
4. 跨线的问题（需要改别人负责的目录）不要改，写进报告「偏离与问题」，由 Claude 协调。

## 约束
- 契约文件（`internal/wire/`、`internal/core/core.go`、`internal/core/registry.go`、`00001_init.sql`）默认不改；确需改动，wire 只能新增字段/常量，先在报告说明。
- **L4 迁移编号**：只用 `00038_*.sql`（如需第二个用 00039）。其他线不得新增迁移。新索引要用 `EXPLAIN QUERY PLAN` 前后对比证明有效；删索引要确认没有查询依赖。
- 前端两条线：L5 不改 `components/`，L6 不改 `pages/`、`api/`、`lib/`（新增 `lib/clipboard.ts` 一类的工具文件归 L6，L5 不要同时新建同名文件）。
- 本地禁止编译/测试；全部通过 `scripts/dev/*.sh` 在测试服务器执行（工作树里执行即可，脚本会同步该工作树）。不提交 git。
- `CHANGELOG.md` 的 `[Unreleased]` 下按线追加一个小节（`### 审查修复（L1 Agent）` 之类），列主要修复；不改 ROADMAP。

## 验收（每条线）
- Go 线：`scripts/dev/go.sh build ./...`、`vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...` 全过；`scripts/dev/go.sh fmt` 只格式化你改过的文件。
- 前端线：`scripts/dev/web.sh run build` 与 `run lint` 通过；L6 额外跑 `scripts/dev/regress.sh ui`。
- 改动涉及的 e2e 至少挑 2～3 个相关脚本用 `scripts/dev/regress.sh <名字...>` 跑过（L4 必须跑涉及用户/流量/告警/备份的 e2e）。
- 交付报告（AGENTS.md 第 4 节格式，以「## 完成情况」开头）：逐条列「编号 — 核实结论 — 实际级别 — 处理（已修/误报不改/跨线待协调）」。
