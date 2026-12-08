# UX4：所有页面不出现左右拖动

执行者：T2（UX3 完成后接着做，或与 UX3 一起交付）。开始前先读 `AGENTS.md`。

## 背景

日志中心「操作审计」表格的「来源 IP」列被截断（归属地只显示一半），表格需要左右拖动才能看全。用户要求：**所有页面都不要有左右拖动**。

根因：`web/src/components/ui/table.tsx` 的 `Table` 外层是 `overflow-x-auto`，表头 `whitespace-nowrap`，各页面的长内容（详情 JSON、IP + 归属地、目标地址、命令等）不换行，列宽之和超过容器就出现横向滚动。

## 要求

1. **通用表格**
   - `Table` 去掉横向滚动，使用 `table-fixed`（或等效的列宽分配），由各页面给列设定合理宽度或比例。
   - 单元格默认允许换行（`break-words` / `overflow-wrap:anywhere`）；需要单行的列（时间、状态、操作）用 `whitespace-nowrap` 并给足宽度。
   - 提供两个小工具组件：`TruncateCell`（单行省略，悬停 `title` 显示全文，可选复制）和 `TwoLineCell`（主文本 + 次要小字两行，各自省略）。
   - 「IP + 归属地」统一用 `TwoLineCell`：第一行 IP（等宽），第二行国旗 + 地区 + 运营商（小字，省略号截断，悬停显示全文）。
2. **逐页检查**以下全部页面在 1280px、1440px 宽度下 `document.documentElement.scrollWidth <= clientWidth`，且页面内任何表格、卡片、代码块都没有横向滚动条：
   概览、流量明细、实时连接、线路质量、节点列表、节点详情（各标签页）、用户列表、用户详情、套餐、入站列表、入站详情、转发列表、转发详情、证书列表、证书详情、出站与分流、日志中心（操作审计 / 系统事件）、设置、登录页。
   - 长命令、长 URL、订阅链接、密钥等代码块：自动换行（`break-all`），不要横向滚动。
   - 详情列（如审计「详情」）：最多两行，超出省略，点击行或悬停可看全文（已有展开逻辑就沿用）。
   - 列太多的表格：把次要列合并成两行展示，或在 < 1280px 时隐藏次要列（隐藏的信息在行展开或详情页可见）。
3. **窄屏**（< 768px）：表格改为卡片列表（每行一张卡片，字段上下排列），同样不出现横向滚动。可以做成 `Table` 的响应式模式，让各页面声明哪些列在卡片里显示。
4. **自动化检查**：在 `scripts/dev/e2e-ui.sh` 的逐路由巡检里，对每个路由在 1280、1440、390 三个宽度下断言 `scrollWidth <= clientWidth + 1`，并检查页面内所有元素没有 `scrollWidth > clientWidth` 且 `overflow-x` 为 `auto/scroll` 的情况；失败时输出路由、宽度和元素选择器。巡检前要准备足够的数据（长节点名、长归属地、IPv6 地址、长审计详情），确保能测出截断问题。

## 文件边界

- 可改：`web/src/components/ui/**`、`web/src/pages/**`、`web/src/components/**`、`scripts/dev/e2e-ui.sh`。
- **注意**：T3 正在改 `web/src/components/inbounds/**`、`InboundsPage.tsx`、`InboundDetailPage.tsx`。这三处的逐页调整等 T3 交付 RS1 之后再做（先做其它页面和通用组件；入站页面最后统一处理，处理前先重新读取文件最新内容）。
- 不改 `package.json`、不改 Go 代码；只用测试服务器构建/测试；不得 commit。
- 验证：`web.sh run lint`、`web.sh run build`、`regress.sh ui`（含新增的宽度断言）通过；附 1280px 与 390px 下日志中心、节点详情、入站列表截图。
- 交付报告按 `AGENTS.md` 格式。
