# v0.0.9 并行开发约定

v0.0.9 由 5 个 agy 会话并行开发，每条开发线一个独立 git worktree。任务内容见 `docs/tasks/V9-batch.md`。

## 开发线分配

| 线 | 会话 | worktree（本地） | 分支 | 任务 | 迁移编号 |
|---|---|---|---|---|---|
| w1 | T2 `f5aa722b` | `.wt/w1` | `v9-w1` | V9F → V9H → V9G | 00029（V9F）、00030（V9G） |
| w2 | T4 `49ee7edc` | `.wt/w2` | `v9-w2` | V9A 告警通知 | 00031 |
| w3 | T5 `16dddf21` | `.wt/w3` | `v9-w3` | V9D 变更历史与回滚 | 00032 |
| w4 | T3 `d10d84e7` | `.wt/w4` | `v9-w4` | V9B → V9C | 00033（V9B）、00034（V9C） |
| w5 | T6 `2e2234b3` | `.wt/w5` | `v9-w5` | V9E ShadowTLS v3 | 00035 |

迁移编号是预先分配的，只能用自己的编号；同一条线需要更多迁移时用 `000NN_a`、`000NN_b` 的后缀形式（例如 `00031_a_xxx.sql`，按字典序执行）。

## 规则

1. **只在自己的 worktree 里改文件**（`/Volumes/SSD/项目/ZProxy/.wt/<线>/`），所有命令先 `cd` 到这个目录，再运行 `scripts/dev/*.sh`。不得修改主目录或其他线的 worktree。
2. 在 worktree 里运行 `scripts/dev/*.sh` 时，远程目录自动是 `/root/docker/ZProxy/.wt/<线>`；测试槽位锁全局共享（多个会话会排队），不要手工删除锁文件。
3. 不提交 git、不切换分支、不 rebase；Claude 负责提交与合并。
4. 共享文件（`server.go` 路由注册、`docs/API.md`、`scripts/dev/ui-smoke/smoke.mjs`、设置页、侧边栏导航、`CHANGELOG.md`）只做最小、局部的追加改动：
   - 新路由放在自己的文件里，用 `registerXxxRoutes(mux)` 形式，`server.go` 里只加一行调用；
   - smoke 新增交互用独立函数，入口处只加一行；
   - 不重排、不格式化不属于自己的代码。
5. 跨线依赖：
   - w1 的 V9G 门户需要 V9B 的在线 IP 数据：先做接口适配层，数据源不可用时显示「暂无数据」；合并后由 Claude 联调。
   - w4 的 V9B / V9C 告警与 w2 的 V9A 联动：w4 通过一个事件接口 `alerts.Emit(ctx, Event)` 发出事件；w2 负责提供该接口的定义（`internal/master/alerts/event.go`，事件类型常量见 V9-batch.md），w4 在自己的 worktree 里先放一个同签名的桩文件，合并时以 w2 的为准。
6. 每条线完成后按 AGENTS.md 格式交付报告，列出改动的共享文件，便于合并。
7. 验证：`go vet`、`go test -race`、本线新增的 e2e、`regress.sh ui`。全量回归由 Claude 合并后统一跑。
