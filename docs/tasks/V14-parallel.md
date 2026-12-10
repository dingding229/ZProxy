# v0.0.14 并行开发约定

v0.0.14 由 6 个 agy 会话并行开发，每条开发线一个独立 git worktree（均基于 main `e6a2b51`）。任务内容见 `docs/tasks/V14-batch.md`。

## 开发线分配

| 线 | 会话 | worktree（本地） | 分支 | 任务 | 迁移编号 |
|---|---|---|---|---|---|
| w1 | T3 `d10d84e7` | `.wt/w1` | `v14-w1` | DIAG1 节点一键自检 | 00040（如需） |
| w2 | T2 `f5aa722b` | `.wt/w2` | `v14-w2` | UPD1 新版本提示与批量升级 | 00039（如需） |
| w3 | T5 `16dddf21` | `.wt/w3` | `v14-w3` | SUBL1 订阅泄露检测 | 00037 |
| w4 | T4 `49ee7edc` | `.wt/w4` | `v14-w4` | ALS1 访问记录统计视图 | 00041（如需） |
| w5 | T6 `2e2234b3` | `.wt/w5` | `v14-w5` | BKR1 备份异地存放 | 00038（如需） |
| w6 | T7 `318abb29` | `.wt/w6` | `v14-w6` | DCY1 偷自己诱饵站点伪装改进 | 00042（如需） |

迁移编号预先分配，只能用自己的编号；需要更多迁移用 `000NN_a`、`000NN_b` 后缀。

## 规则

1. **只在自己的 worktree 里改文件**（`/Volumes/SSD/项目/ZProxy/.wt/<线>/`），所有命令先 `cd` 到该目录再运行 `scripts/dev/*.sh`。不得修改主目录或其他线的 worktree。
2. 在 worktree 里运行 `scripts/dev/*.sh` 时远程目录自动是 `/root/docker/ZProxy/.wt/<线>`；测试槽位锁全局共享，不要手工删除锁文件。
3. 不提交 git、不切换分支、不 rebase；Claude 负责提交与合并。
4. 共享文件只做最小、局部的追加：`internal/wire/wire.go`（只追加）、`server.go` 路由注册（一行 `registerXxxRoutes`）、`internal/master/alerts/event.go`（只加自己的事件常量与文案）、`docs/API.md`、`CHANGELOG.md` `[Unreleased]`、`smoke.mjs`（独立函数 + 入口一行）、`regress.sh`（注册一行）、设置页、侧边栏、节点详情头部。不重排、不格式化别人的代码。
5. 涉及 Agent 的线（w1、w4、w6）：Agent 版本号不用改，发布时由 Claude 统一打 `agent-v0.0.11`。
6. 验证：`go vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...`、本线新增 e2e、`scripts/dev/regress.sh ui`。全量回归由 Claude 合并后统一跑。
7. 完成后按 AGENTS.md 格式交付报告，并列出改动过的共享文件。
