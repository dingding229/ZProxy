# 任务单 F1-UI：端口转发页面（合并 Forward-Go）

背景：见 `docs/design/forward-merge.md`。后端由 T4 在做 F1（`docs/tasks/F1-port-forward.md`，**先完整读它**），接口字段以它为准，`internal/wire/wire.go` 的「端口转发（F1）」一节说明了各字段的语义。
参考：Forward-Go 的 Vue 页面（`https://github.com/dingding229/Forward-Go` 的 `frontend/src/views/RulesView.vue`、`components/RuleDrawer.vue`、`RuleTrafficModal.vue`、`TrafficChart.vue`），可以 clone 到 `/tmp` 阅读功能点，**不复制代码和样式**，一律按 ZProxy 的 Atlas 设计语言重做。

## 阶段 1：静态原型（先做，交给 Claude 审）
- 产出 `docs/design/proposals/t2-forwards/index.html`，加一份 `README.md`。在 t2-atlas-v2 原型的基础上增加转发页面：侧栏「资源」组加一项「转发」。
- **页面一：转发列表**
  - 按节点筛选、状态筛选、搜索（名称、端口、目标）。
  - 列：名称、节点、监听（`[::]:8443`，带 tcp / udp / tcp+udp 标签）、目标（第一个 + `+N`，悬停显示全部，带健康点）、负载均衡方式、今日流量 ↑↓、状态（正常 / 错误：消息悬停 / 节点离线 / 已停用）、操作（启用、停用、编辑、删除）。
  - 空状态、骨架屏、错误态。
- **页面二：新建 / 编辑表单**（抽屉或对话框，与入站表单风格一致）
  - 字段：节点、名称、监听 IP（默认 `::`）、端口、协议（tcp / udp / tcp+udp）。
  - 目标列表：可增删、拖动排序，每行是地址和权重。
  - 负载均衡：轮询、按来源 IP、故障转移。选「故障转移」时自动开启健康检查，并提示「按顺序使用第一个健康目标」。
  - 健康检查开关、连接日志开关、UDP 空闲超时（高级，折叠）、备注。
  - 校验提示：端口冲突（显示和谁冲突）、目标格式、故障转移至少 2 个目标。
- **页面三：转发详情**
  - 头部：名称、节点、监听、状态、操作。
  - 流量图：24 小时、7 天、30 天，按小时或天；上行、下行两条，复用 Atlas 图表规范。
  - 目标健康表：地址、权重、健康、延迟、最后检查时间、错误原因（timeout / refused / dns / unreachable / connect 翻译成中文）。
  - 在线连接：来源、目标、时长、流量，可以断开。
  - 连接日志：时间、来源 IP、协议、目标，分页（向前翻）。IP 归属地列先留位置（F4 再接）。
- **节点详情**：增加「转发」区块（数量 + 列表链接）。概览页的流量构成里要能区分「代理」和「转发」，用示意数据即可。
- 移动端（<768px）三个页面都要可用。

## 阶段 2：实现（Claude 审过原型后才开始）
- 路由 `/forwards`、`/forwards/$id`，懒加载；API 写在 `web/src/api/forwards.ts`，用 zod schema，查询键独立。
- 表单用 react-hook-form + zod，规则和后端校验一致；后端 400 的 `port_conflict` 等错误码映射到对应字段。
- 等 F1 交付后，按它报告里的「前端字段说明」对齐，再用真实后端联调。

## 交付
- 阶段 1：原型路径，以及一段要点说明。
- 阶段 2：lint、build 通过；附主要页面的截图说明。只改 `web/` 和 `docs/design/proposals/t2-forwards/`。
