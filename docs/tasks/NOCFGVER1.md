# NOCFGVER1：取消节点「配置版本」显示

## 需求（用户原话）
「取消节点的配置版本显示」

## 范围
界面上不再展示配置版本号（`revision` / `applied_rev`，如 `r12`、`r12 / r11`、「主控配置版本 rX，节点已应用 rY」）。涉及：
- `web/src/pages/NodesPage.tsx`：节点表格的「配置版本」列整列移除（表头、单元格、列宽重新分配、移动端卡片如有也移除）。
- `web/src/components/nodes/NodeDetailHeader.tsx`：去掉带版本号的 Tooltip/徽章文案。
- `web/src/pages/NodeDetailPage.tsx`：如有版本号展示一并移除。
- `web/src/pages/DashboardPage.tsx`：「实时 CPU、内存、吞吐速率与配置版本」等文案及版本号展示移除。

## 保留
- 配置**异常状态**仍然要能看到：「配置应用失败」「配置存在告警」以及节点尚未应用最新配置时的「同步中/未同步」提示（只显示状态文字，不显示版本号）。
  配置已正常同步时不需要额外徽章。仪表盘「全部节点在线且配置已同步」这类健康摘要可保留，去掉「版本」字样。
- 后端 API 字段不动（`revision`、`applied_rev` 仍在响应里，前端只是不显示）；`web/src/api/nodes.ts` 类型保留。

## 验收
- `scripts/dev/web.sh run build` 通过；`grep -rn "配置版本\|applied_rev" web/src/pages web/src/components` 只剩判断同步状态的逻辑，没有展示版本号的地方。
- 用 `scripts/dev/` 的 UI 测试流程截图确认节点列表、节点详情、仪表盘（桌面 + 移动宽度）布局正常、无空列。
- 只改前端，不提交 git。交付报告按 AGENTS.md 第 4 节格式。
