# CLEAN1：v0.0.1 发布前整体整理

目标：在不改变外部行为的前提下，整理代码、数据库、接口、前端与 UI，为 v0.0.1 首个版本做准备。
原则：**行为不变**（除非发现 bug，bug 修复单独列出）；每个会话只改自己负责的区域；契约文件改动先在报告里提出，不直接改。
所有会话完成后，Claude 跑全量回归、合并 API 文档、打 v0.0.1 标签。

## 分工

| 会话 | 区域 | 内容 |
|---|---|---|
| 后端（318abb29） | `internal/master/server`、`internal/master/configbuild`、`cmd/master` | API 一致性：路径命名、HTTP 状态码、错误响应格式统一为 `{"error":{"code","message"}}`（如已统一则核对）、分页参数统一、所有写操作有审计；删除死代码与重复辅助函数；把分散的 `*-api.md`（plans/sec/sq/td/e2）与现有接口合并为一份 `docs/API.md`（按领域分节，含请求/响应示例）。 |
| T7 | `migrations/`、`internal/master/store` | 数据库复查：每张表的索引是否覆盖实际查询（对照 store 里的 SQL，必要时新迁移 `00024_indexes.sql` 补索引）；外键与 ON DELETE 是否一致；保留期清理是否覆盖所有时序表；在全新库上 up 到最新、再 down 到 0、再 up，全部成功；store 内重复的 scan/列清单合并。写 `docs/DB.md`（表清单、用途、保留策略、ER 关系文字版）。 |
| T4 | `internal/core`、`internal/agent`、`cmd/agent` | 死代码、重复逻辑、日志字段一致性（slog 字段名统一，如 `inbound`/`user_id`/`node_id`）、错误包装上下文；goroutine 泄漏复查（ctx 取消路径）。 |
| T1 | `internal/core/xray`、`internal/core/hysteria2` | 同 T4，专注 Xray / Hysteria2 适配层；顺带确认 GO-2026-5288（hysteria）是否已有上游修复，有则升级。 |
| T2 | 前端：入站、用户、转发、设置、套餐相关页面 | 前端代码：未使用组件/导出/依赖、重复 hooks 合并、API 类型集中到 `web/src/api/types`、表单校验与后端一致；UI：空状态、加载、错误提示、确认框文案统一，表格列对齐、数字单位格式化统一（字节、速率、时间）。 |
| T3 | 前端：节点、证书、出站与分流、流量、日志页面 + 公共组件 | 同 T2；另负责全局：导航分组与顺序、页面标题与面包屑一致、深浅色都检查一遍；`scripts/dev/e2e-ui.sh` 全路由冒烟 + 截图存 `.devdata/clean1-ui/`。 |
| T5 | `docs/`、`README.md`、`scripts/` | README 更新为 v0.0.1 功能清单与快速开始；新增 `CHANGELOG.md`（v0.0.1）；DEPLOY/RELEASE 与当前代码核对（镜像名 Docker Hub、环境变量、端口）；`scripts/dev` 中废弃脚本清理（不要删被 regress 引用的）。 |
| T6 | 依赖 | 评估 GitHub 上 12 个 Dependabot PR（`gh pr list --repo dingding229/ZProxy`，只读，不要在 GitHub 上操作）：能安全升级的在本地 go.mod / package.json 升级并跑相关测试；大版本（zod 4、eslint 10、vite plugin 6、sing 0.9、actions v6/v7）逐个评估，能升就升、不能升写明原因；跑 govulncheck 与 `npm audit`。 |

## 共同要求
- 本地禁止编译测试，全部通过 scripts/dev；不提交 git；不在 GitHub 上做任何操作。
- 自己区域的 `vet` / `-race` 单测 / 相关 e2e 必须通过；前端 `web.sh run build` 与 lint 通过。
- 报告里列出：删除了什么、合并了什么、发现并修复的 bug（单列）、建议但没做的。

## 验收时已知的待整理项
- 用户详情「所属入站」对有套餐的用户仍显示入站的「全部用户」标签，应改为按套餐授权显示（T2）。
- `web.sh run lint` 有 6 条 warning（来自 `components/common/`、`components/nodes/`，T3）。
- T2 的套餐进度条用的是 `ui/progress.tsx`，T3 建了 `common/QuotaProgressBar.tsx`，统一成一个（T2/T3 协商，T3 主导）。
- 主控版本号未暴露：后端会话新增 `GET /api/meta`（version、protocol_version、bundled_agent_version、build_time 若有），T3 在侧栏底部与设置页「关于」显示。
- 设置页缺「订阅追加剩余流量/到期信息节点」开关（settings 键 `sub_show_plan_info`，T2）。

## 并行协调
- 8 个会话同时进行，共用同一份本地源码：只改自己区域的文件，别人的文件发现问题写进报告。
- `go.mod` / `go.sum` / `web/package.json` / `web/package-lock.json` 只有 T6 能改；其他会话需要新依赖写进报告。
- `docs/API.md` 归后端会话，`docs/DB.md` 归 T7，T5 不碰这两个文件。
- 编译失败若来自别人正在改的区域，等几分钟重试，不要去改别人的代码。
