# AUDIT1：全量代码审查与优化（第一阶段：只审查，不改代码）

## 目标
对前端、后端、数据库、UI 做一次系统审查，产出**可执行、按优先级排序的问题清单**。
Claude 审核清单后，再按清单派发第二阶段（实施）。**本阶段不修改任何源码**，只新增 `docs/audit/<区域>.md`。

## 分区（每个会话只看自己的区域，跨区问题记在「跨区」小节）
| 区域 | 范围 | 输出 |
|---|---|---|
| agent | `cmd/agent`、`internal/agent/**`、`internal/core`（内核/协议实现）、`internal/release` | docs/audit/agent.md |
| master | `cmd/master`、`internal/master/**`（**不含** store）、`internal/wire` 使用方式 | docs/audit/master.md |
| db | `internal/master/store/**`、`migrations/sqlite/**`，以及 server 层对 store 的调用模式 | docs/audit/db.md |
| web | `web/src/api`、`web/src/lib`、`web/src/pages`、路由、数据获取/状态/性能、构建配置 | docs/audit/web.md |
| ui | `web/src/components/**`、`index.css`：视觉一致性、交互、可访问性、移动端、空/错/加载态 | docs/audit/ui.md |

## 重点关注
- **正确性**：并发/竞态、资源泄漏（goroutine、连接、文件、定时器）、错误被吞、边界条件、时区、权限校验遗漏、SQL 注入、XSS、敏感信息入日志。
- **性能**：N+1 查询、无索引的热点查询、全表扫描、无界增长的表/内存/缓存、频繁分配、前端重复请求/重复渲染/大包体积。
- **数据库结构**：缺失或多余的索引（用 `EXPLAIN QUERY PLAN` 在测试服务器上验证热点 SQL）、缺失约束/外键/ON DELETE、冗余列、历史迁移遗留、
  会无限增长的表的清理策略（流量统计、审计、告警、sub_fetch_ips 等）、事务边界、`busy_timeout`/WAL/连接池设置。
- **可维护性**：重复代码可合并处、死代码、过大文件/函数的合理拆分点、不一致的命名或错误码。**不要**列纯格式/风格问题。
- **UI**：同类组件不一致（按钮、表格、对话框、徽章、空状态）、信息密度、移动端溢出、键盘/读屏、深浅色。

## 清单格式（每条）
```
### <区域缩写>-<序号> 标题
- 级别：P0 缺陷/安全 | P1 性能/数据 | P2 可维护性/体验
- 位置：path:line（可多个）
- 问题：现象 + 为什么是问题（有证据：代码片段、EXPLAIN 输出、复现步骤）
- 建议：具体改法
- 影响面/风险：会动哪些文件；是否触及契约文件（wire/core.go/registry.go/00001）；是否需要新迁移；是否需要新 Agent
- 工作量：S / M / L
```
- 每个区域控制在**最多 40 条**，按级别排序；宁缺毋滥，没把握的标「待确认」。
- 文末给出「建议分批」：哪些条目可以并行实施、哪些必须一起改。

## 规则
- 遵守 AGENTS.md：本地禁止编译/测试；需要验证（EXPLAIN、跑测试看覆盖、看包体积）只能通过 `scripts/dev/*.sh` 在测试服务器执行。
- 只新增 `docs/audit/<区域>.md`，不改其他任何文件，不提交 git。
- 完成后回复交付报告（AGENTS.md 第 4 节格式，以「## 完成情况」开头），在报告里给出 P0/P1/P2 各多少条和最重要的 5 条摘要。
