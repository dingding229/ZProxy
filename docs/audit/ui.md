# AUDIT1：UI 区域代码审查与优化清单

- 审查范围：`web/src/components/**`（102 个 `.tsx`/`.ts` 文件）、`web/src/index.css`
- 审查维度：视觉与 token 一致性、交互与状态完整度、可访问性（键盘 / 读屏 / 焦点管理）、移动端适配、空/错/加载态、组件复用与可维护性
- 总计：**18 条**（P0：2 条；P1：6 条；P2：10 条）

---

## P0 缺陷 / 安全

### UI-01 未定义的语义颜色 token `text-warning-ink` 导致告警文案失效
- 级别：P0 缺陷/安全
- 位置：
  - `web/src/index.css:47-50`、`web/src/index.css:112-115`、`web/src/index.css:172-175`
  - `web/src/components/inbounds/security/RealitySecuritySection.tsx:327,365`
  - `web/src/components/nodes/NodeDetailHeader.tsx:245`
  - `web/src/components/nodes/NodeDiagDialog.tsx:237,318`
  - `web/src/components/settings/ProbeSettingsSection.tsx:258`
- 问题：`index.css` 的 `@theme inline` 只定义了 `--color-warning`、`--color-warning-soft`、`--color-warning-border`、`--color-warning-foreground`，**未定义 `--color-warning-ink`**（与 `--color-primary-ink` 不对称）。上述 6 处使用的 `text-warning-ink` 在 Tailwind v4 编译时被静默丢弃，导致「旧版 Agent 需升级」「通配符证书提示」「节点诊断告警」等重要警示文案在浅色/深色模式下退化为普通正文色，失去视觉警示区分度。
- 建议：在 `web/src/index.css` 的 `:root`、`.dark` 与 `@theme inline` 中补齐 `--warning-ink` / `--color-warning-ink`（或统一将 6 处替换为已有语义 token `text-warning`；`--warning` 本身在浅色 `#a34107`、深色 `#fbbf24` 已满足对比度要求，建议直接统一为 `text-warning` 以减少同义 token）。
- 影响面/风险：仅前端 CSS/组件样式，无契约/迁移/Agent 影响，风险极低。
- 工作量：S

### UI-02 `RouteSetsTab` 使用浏览器原生 `window.confirm` 破坏交互一致性与可访问性
- 级别：P0 缺陷/安全
- 位置：`web/src/components/routing/RouteSetsTab.tsx:208,279`
- 问题：切换未保存的路由方案与套用预设模板时调用了原生 `window.confirm(...)`，而全站其他危险/放弃确认操作均使用 `<ConfirmDialog>`。原生 `confirm` 会阻塞主线程事件循环、无法跟随深浅色主题、在部分嵌入式 WebView/PWA 环境下会被静默拦截返回 `false` 导致用户无法切换路由方案或套用模板。
- 建议：改为组件内受控状态 + `<ConfirmDialog>`（`destructive={false}` 或 `true`），异步等待用户确认后再执行 `setSelectedId` 或 `handleApplyTemplate`。
- 影响面/风险：仅 `RouteSetsTab.tsx`，无契约/迁移/Agent 影响。
- 工作量：S

---

## P1 性能 / 数据 / 核心交互与可用性

### UI-03 `Select` 下拉菜单缺少最大高度滚动、键盘导航与 `Label` 关联
- 级别：P1 性能/数据
- 位置：`web/src/components/ui/select.tsx:56-126`
- 问题：
  1. `role="listbox"` 容器（`select.tsx:80-84`）未设置 `max-h-* overflow-y-auto`：当节点、证书、路由方案或入站数量超过 15–20 条时，下拉列表会直接溢出视口底部，或在 `Dialog` 的 `overflow-y-auto` 内容区中被截断，导致底部选项无法点选。
  2. 虽然标注了 `role="listbox"` / `role="option"` / `aria-selected`，但完全没有 `ArrowUp`/`ArrowDown`/`Home`/`End`/`Enter` 键盘导航，只支持 `Escape` 关闭，不符合 WAI-ARIA Listbox 规范。
  3. 未透传 `id` 属性，调用方 `<Label htmlFor="...">` 无法聚焦到 `<Select>` 触发按钮。
- 建议：为 `listbox` 增加 `max-h-64 overflow-y-auto`（并支持视口空间不足时向上翻转或使用 Portal）；补充 `id` 属性透传；增加键盘上下键高亮与回车选中逻辑。
- 影响面/风险：全局基础组件 `select.tsx`，改动后需跑完整 `regress.sh ui` 验证所有表单弹窗中的下拉选择。无契约/迁移/Agent 影响。
- 工作量：M

### UI-04 `Dialog` / `Drawer` 缺少 Portal、背景滚动锁定与焦点陷阱/焦点还原
- 级别：P1 性能/数据
- 位置：`web/src/components/ui/dialog.tsx:26-80`、`web/src/components/ui/drawer.tsx:24-75`
- 问题：
  1. 弹窗/抽屉直接渲染在父组件 DOM 树中（未使用 `createPortal(..., document.body)`），若父祖先存在 `transform`/`filter`/`overflow: hidden` 或独立 stacking context，`fixed inset-0 z-50` 会被裁剪或层级错乱。
  2. 打开时未锁定 `document.body` 滚动，移动端滑动或桌面滚轮到弹窗底部后会穿透滚动底层页面。
  3. 未实现打开后自动聚焦弹窗内首元素、Tab 焦点陷阱（Focus Trap）以及关闭后还原焦点到触发按钮，键盘用户按 Tab 会穿透到遮罩背后的页面控件。
- 建议：抽取共享遮罩/焦点管理 Hook（`useModalBehavior`），使用 `createPortal(..., document.body)` 渲染，打开时记录 `document.activeElement` 并锁定 body 滚动（支持嵌套弹窗引用计数），关闭时恢复焦点。
- 影响面/风险：全局基础组件 `dialog.tsx` / `drawer.tsx`，需注意测试中依赖 DOM 层级的选择器（`ui-smoke/smoke.mjs` 均通过 `page.locator` / `getByRole` 查找，Portal 兼容）。无契约/迁移/Agent 影响。
- 工作量：M

### UI-05 `ConfirmDialog` 在 `loading` 提交中仍允许通过 Esc 或点击遮罩关闭
- 级别：P1 性能/数据
- 位置：`web/src/components/ui/confirm-dialog.tsx:24-27`
- 问题：`ConfirmDialog` 将 `onOpenChange` 原样透传给 `Dialog`，虽然「取消」和「确认」按钮在 `loading` 时已禁用，但用户仍可按 `Escape` 或点击半透明遮罩关闭弹窗，导致删除/重置请求仍在后台执行而界面失去反馈，或允许用户立即对同一目标重复发起危险操作。
- 建议：在 `ConfirmDialog` 中包装 `onOpenChange={(next) => { if (!loading) onOpenChange(next) }}`，并在 `Dialog` 增加可选 `closeable?: boolean`（默认 `true`）控制关闭按钮与 Esc/遮罩关闭。
- 影响面/风险：`confirm-dialog.tsx`、`dialog.tsx`，风险低，无契约/迁移/Agent 影响。
- 工作量：S

### UI-06 `SubSecuritySection` 封禁列表表格在移动端（390px）缺少横向滚动与卡片回退
- 级别：P1 性能/数据
- 位置：`web/src/components/settings/SubSecuritySection.tsx:368-414`
- 问题：外层容器使用了 `overflow-hidden`（第 368 行）包裹 6 列 `<Table>`（`ui/table.tsx` 默认 `table-fixed`），且其中 4 列设置了 `whitespace-nowrap`（IP、来源、封禁时间、到期时间、操作），既没有 `overflow-x-auto` 也没有 `md:hidden` 移动端卡片视图。在 390px 移动端视口下各列会被压缩至约 60px 并发生文字重叠与操作按钮被裁剪。
- 建议：将外层改为 `overflow-x-auto` 并给表格设置合理 `min-w-[680px]`，或与其他列表页保持一致增加 `hidden md:block` + `md:hidden` 移动端卡片。
- 影响面/风险：仅 `SubSecuritySection.tsx`，无契约/迁移/Agent 影响。
- 工作量：S

### UI-07 `CommandPalette`（`⌘K`）不支持方向键选择与回车跳转，且缺少「变更历史」入口
- 级别：P1 性能/数据
- 位置：`web/src/components/CommandPalette.tsx:34-49,95-135`
- 问题：
  1. `CommandPalette` 定位为键盘快捷跳转面板（`⌘K`/`Ctrl+K`），但搜索框输入后按 `ArrowDown`/`ArrowUp` 无高亮移动，按 `Enter` 不会跳转到首项/高亮项，键盘用户必须连续按多次 `Tab` 才能选中条目。
  2. `STATIC_PAGES` 列表缺少 `/history`（「变更历史」），与 `AppLayout.tsx:545` 导航不一致。
- 建议：增加 `activeIdx` 状态与 `onKeyDown`（`ArrowDown`/`ArrowUp` 循环移动、`Enter` 执行跳转、query 变化重置 `activeIdx=0`、`scrollIntoView({ block: 'nearest' })`），并补齐 `/history` 静态页面项（最好与 `AppLayout` 共享一份静态路由元信息常量，避免再次漂移）。
- 影响面/风险：`CommandPalette.tsx`（及可选抽取共享导航常量），无契约/迁移/Agent 影响。
- 工作量：S

### UI-08 `DonutChart` 圆环半径硬编码导致自定义 `size < 150` 时 SVG 裁剪溢出
- 级别：P1 性能/数据
- 位置：`web/src/components/traffic/DonutChart.tsx:10-25`
- 问题：组件接受外部 prop `size = 176`，但圆环半径 `r = 64` 与描边宽 `strokeW = 22` 均为硬编码常量（外径占 `2*(64+11)=150`）。任何调用方传入 `size < 150` 时圆环会被 `viewBox` 切边；传入较大 `size` 时圆环占比过小留白过多。此外 SVG 缺少 `role="img"` 与 `aria-label`。
- 建议：按 `size` 等比派生 `strokeW = Math.round(size * 0.125)`、`r = Math.max(8, size / 2 - strokeW / 2 - 2)`，并为 `<svg>` 补充 `role="img"` 与 `aria-label`。
- 影响面/风险：仅 `DonutChart.tsx`，无契约/迁移/Agent 影响。
- 工作量：S

---

## P2 可维护性 / 体验

### UI-09 `Tooltip` 仅支持鼠标 hover，键盘聚焦不可见且无视口边缘防溢出
- 级别：P2 可维护性/体验
- 位置：`web/src/components/ui/tooltip.tsx:23-34`
- 问题：浮层显隐仅依赖 `group-hover/tip:visible group-hover/tip:opacity-100`，键盘用户 Tab 聚焦到被包裹的按钮/图标时永远无法看到提示；且使用 `whitespace-nowrap` 固定居中定位，位于页面最左/最右侧时会超出视口边缘被截断。
- 建议：补充 `group-focus-within/tip:visible group-focus-within/tip:opacity-100`，并为长文本提供 `max-w-[260px] whitespace-normal text-center` 或 `align?: 'start' | 'center' | 'end'` 选项。
- 影响面/风险：仅 `tooltip.tsx`，无契约/迁移/Agent 影响。
- 工作量：S

### UI-10 `Tabs` / `SegmentedControl` 缺少 WAI-ARIA 键盘方向键与角色语义
- 级别：P2 可维护性/体验
- 位置：`web/src/components/ui/tabs.tsx:9-92`
- 问题：`Tabs` 的 `role="tab"` 未设置 roving `tabIndex`（`active ? 0 : -1`）与 `ArrowLeft`/`ArrowRight` 切换；`SegmentedControl` 无 `role="radiogroup"` / `aria-pressed` 语义；且 `RealitySecuritySection.tsx:190,259`、`UserAccessRulesCard.tsx:48` 手写了 3 处样式略有差异的同类分段切换器而未复用 `SegmentedControl`。
- 建议：完善 `Tabs` 方向键与 roving `tabIndex`，为 `SegmentedControl` 补充 `aria-pressed` 及 `size` 变体，并将 3 处手写分段器统一替换为 `SegmentedControl`。
- 影响面/风险：`tabs.tsx` 及 2 个业务组件，无契约/迁移/Agent 影响。
- 工作量：S

### UI-11 全站 9 处手写开关（Switch）重复实现且缺少统一 `ui/switch.tsx`
- 级别：P2 可维护性/体验
- 位置：
  - `web/src/components/inbounds/SwitchRow.tsx`
  - `web/src/components/forwards/ForwardFormDialog.tsx`
  - `web/src/components/settings/AgentReleaseSection.tsx`
  - `web/src/components/settings/BackupRemoteCard.tsx`
  - `web/src/components/settings/BackupSection.tsx`
  - `web/src/components/settings/IpGeoSection.tsx`
  - `web/src/components/settings/ProbeSettingsSection.tsx`
  - `web/src/components/settings/SubSecuritySection.tsx`
  - `web/src/components/users/UserPortalConfigCard.tsx`
- 问题：上述 9 个文件各自手写了 `role="switch"` + `rounded-full` + `translate-x-*` + 硬编码 `bg-white` 圆点的开关，部分带标题说明行、部分独立按钮，尺寸（`h-5 w-9` vs `h-6 w-11`）、禁用态和深色模式滑块圆点颜色（硬编码 `bg-white` 而非 `bg-card` / `bg-primary-foreground`）不完全一致。
- 建议：新增 `web/src/components/ui/switch.tsx`（提供 `Switch` 与 `SwitchField` 两个基础组件），逐步替换 9 处手写开关。
- 影响面/风险：新增基础组件并替换 9 个文件，无契约/迁移/Agent 影响。
- 工作量：M

### UI-12 硬编码调色板颜色绕过语义 CSS 变量，存在深浅色一致性隐患
- 级别：P2 可维护性/体验
- 位置：
  - `web/src/components/history/ConfigHistoryPanel.tsx:79,92`（`bg-emerald-500/8`、`text-emerald-700 dark:text-emerald-300`、`bg-amber-500/8`）
  - `web/src/components/nodes/NodeLogsPanel.tsx`（17 处 Tailwind 调色板色 + 12 处硬编码 hex，终端区在浅色模式下为全黑 `#0c1218`）
  - `web/src/components/certificates/CertShared.tsx`（`#0f172a`、`text-slate-200/400/500`）
  - `web/src/components/nodes/NodeInstallCard.tsx`（`#0c1218`、`text-white`、`bg-white/10`）
- 问题：`ConfigHistoryPanel` 的新增/修改 diff 块未使用全站统一的 `success-soft`/`success` 与 `warning-soft`/`warning` 语义 token；终端/代码块（`NodeLogsPanel`、`NodeInstallCard`、`CertShared`）各自硬编码了不同的深色背景 `#0c1218` vs `#0f172a`，缺乏统一的代码/终端 surface token。
- 建议：`ConfigHistoryPanel` 改用 `bg-success-soft`/`text-success` 等语义 token；在 `index.css` 定义 `--terminal-bg` / `--terminal-fg` 供日志终端与安装命令代码块共用。
- 影响面/风险：仅样式调整，无契约/迁移/Agent 影响。
- 工作量：S

### UI-13 剪贴板复制逻辑在 5 处重复实现，未统一复用 `CopyButton` 或 `copyText` 工具
- 级别：P2 可维护性/体验
- 位置：
  - `web/src/components/ui/copy-button.tsx`
  - `web/src/components/ui/table.tsx:68-78`
  - `web/src/components/nodes/NodeDetailHeader.tsx:84-94`
  - `web/src/components/nodes/NodeDiagDialog.tsx`
  - `web/src/components/settings/AccountSecuritySection.tsx`
- 问题：5 个组件各自调用 `navigator.clipboard.writeText(...)` 并重复编写 `copied` 状态、`window.setTimeout(..., 1600)`（组件卸载时未清理 timer）和成功/失败 `toast`。在非 HTTPS 环境（部分内网 HTTP 面板部署）下 `navigator.clipboard` 为 `undefined`，目前会直接走 `catch` 报错而无 `execCommand('copy')` 回退。
- 建议：抽取共享 `useCopyToClipboard`（含卸载清理 timer 与非安全上下文回退），由 `CopyButton` 与 `TruncateCell` 复用，业务组件直接复用 `CopyButton` 或该 Hook。
- 影响面/风险：仅前端交互辅助，无契约/迁移/Agent 影响。
- 工作量：S

### UI-14 `Dialog` 与 `Drawer` 存在结构重复
- 级别：P2 可维护性/体验
- 位置：`web/src/components/ui/dialog.tsx:16-81`、`web/src/components/ui/drawer.tsx:15-76`
- 问题：两文件 85% 代码完全一致（Escape 监听、遮罩点击关闭、标题/描述/关闭按钮头部、滚动主体区、底部 footer），与 UI-04 叠加时若分别维护焦点陷阱和滚动锁定容易产生行为分叉。
- 建议：实施 UI-04 时一并抽取内部共享基础组件或 Hook，让 `Dialog` 与 `Drawer` 仅保留容器定位与圆角差异。
- 影响面/风险：仅 `ui/dialog.tsx`、`ui/drawer.tsx`，无契约/迁移/Agent 影响。
- 工作量：S

### UI-15 业务组件中空态 / 加载态未完全复用 `EmptyState` 与 `Skeleton`
- 级别：P2 可维护性/体验
- 位置：
  - `web/src/components/CommandPalette.tsx:109`
  - `web/src/components/settings/SubSecuritySection.tsx:364-366`
  - `web/src/components/logs/EventsTab.tsx`、`web/src/components/routing/OutboundsTab.tsx`、`web/src/components/routing/RouteSetsTab.tsx`
- 问题：`ui/empty-state.tsx` 只有 `py-12` 大尺寸形态，导致卡片内部子表格/紧凑区域（如封禁列表、命令面板、弹窗列表）无法直接复用，各自手写虚线框 `border-dashed py-6 text-center` 或纯 `div` 文案，视觉间距和字号不统一。
- 建议：为 `EmptyState` 增加 `compact?: boolean`（`py-6`、小图标/无图标、12.5px 文本），统一收口各子区块空态。
- 影响面/风险：仅 UI 展示细节，无契约/迁移/Agent 影响。
- 工作量：S

### UI-16 遗留单行重导出桥接文件 `web/src/components/InboundFormDialog.tsx`
- 级别：P2 可维护性/体验
- 位置：`web/src/components/InboundFormDialog.tsx:1`
- 问题：该文件仅包含一行 `export { InboundFormDialog } from './inbounds/InboundFormDialog'`，属于早期目录重构遗留的桥接层，导致项目中存在两个同名文件 `components/InboundFormDialog.tsx` 与 `components/inbounds/InboundFormDialog.tsx`，增加检索与导入路径歧义。
- 建议：将所有引用改为 `@/components/inbounds/InboundFormDialog` 后删除该桥接文件。
- 影响面/风险：仅调整若干 import 路径并删 1 个文件，无契约/迁移/Agent 影响。
- 工作量：S

### UI-17 多个超大型表单/业务组件（600–960 行）职责过重
- 级别：P2 可维护性/体验
- 位置：
  - `web/src/components/forwards/ForwardFormDialog.tsx`（961 行）
  - `web/src/components/forwards/AddRelayDialog.tsx`（891 行）
  - `web/src/components/users/UserAccessLogTab.tsx`（885 行）
  - `web/src/components/routing/RouteSetsTab.tsx`（855 行）
  - `web/src/components/routing/OutboundFormDialog.tsx`（841 行）
  - `web/src/components/settings/AlertsSection.tsx`（839 行）
  - `web/src/components/users/UserSubscriptionCard.tsx`（832 行）
  - `web/src/components/settings/AccountSecuritySection.tsx`（821 行）
- 问题：单个文件同时承载表单状态机、校验、子弹窗（如 `UserPlansCard` 内嵌 4 个 Dialog、`AccountSecuritySection` 内嵌 TOTP 向导/恢复码/会话列表）与表格/卡片渲染，阅读和局部回归成本高（对比 `components/inbounds/` 拆分为 protocol/security/transport 后清晰得多）。
- 建议：按「表单状态/校验 + 子弹窗拆分」分批重构，优先拆分超过 800 行的 `ForwardFormDialog`、`RouteSetsTab`、`AlertsSection` 与 `AccountSecuritySection`。
- 影响面/风险：纯前端模块拆分，无外部行为变更，无契约/迁移/Agent 影响。
- 工作量：L

### UI-18 图表组件缺少键盘/读屏无障碍描述与窄屏 tooltip 边界保护
- 级别：P2 可维护性/体验
- 位置：`web/src/components/charts/AreaChart.tsx`、`BarChart.tsx`、`LatencyChart.tsx`、`StackedSeriesChart.tsx`
- 问题：4 个 SVG 图表仅监听鼠标 `onMouseMove`/`onMouseLeave`，无 `<svg role="img" aria-label="...">` 语义摘要；其中 `AreaChart` / `BarChart` / `StackedSeriesChart` 悬浮 tooltip 依赖绝对定位，在移动端或极窄卡片内靠近左右边界时可能被容器 `overflow-hidden` 裁切。
- 建议：补充 `aria-label`（汇总数据点数/峰值或由调用方传入），并统一抽取图表 tooltip 水平位置钳位函数（clamp 在 `[8, width - tooltipW - 8]` 范围内）。
- 影响面/风险：仅 `components/charts/*`，无契约/迁移/Agent 影响。
- 工作量：S

---

## 跨区问题（供其他审查线参考）
1. **与 `web` 区交叉**：`AppLayout.tsx:79-83` 与 `CommandPalette.tsx:61-62` 在全局布局层挂载了 `useNodes()`、`useUsers()`、`useForwards()`，即使未打开 `CommandPalette` 也会随布局常驻轮询/订阅（`CommandPalette` 始终处于挂载态，仅内部 `Dialog` 通过 `open` 返回 `null`）。建议 `CommandPalette` 在 `open === false` 时不启用 `useUsers()` 等查询（传 `{ enabled: open }`）以减少无关页面上的首屏请求与重渲染。
2. **与 `web` 区交叉**：`AppLayout.tsx` 侧栏导航清单与 `CommandPalette.tsx` 的 `STATIC_PAGES` 各自维护一份路由清单，已出现 `/history` 遗漏；建议在 `web/src/lib/` 抽取单一导航定义源供两处及移动端「更多」抽屉共用。

---

## 建议分批（第二阶段实施规划）

| 批次 | 包含条目 | 协作方式 | 说明 |
|---|---|---|---|
| **Batch 1（快速修复，零风险）** | UI-01、UI-02、UI-06、UI-07、UI-08、UI-16 | 可完全并行 | 解决 P0 失效 token 与原生 `confirm`、移动端表格溢出、`⌘K` 键盘导航、DonutChart 缩放与桥接文件清理 |
| **Batch 2（基础 UI 原语加固）** | UI-03、UI-04、UI-05、UI-09、UI-10、UI-14 | **需同一会话顺序实施** | 集中改造 `components/ui/{dialog,drawer,confirm-dialog,select,tooltip,tabs}.tsx`，完成后统一跑全量 `regress.sh ui` 验证 |
| **Batch 3（组件统一与样式收口）** | UI-11、UI-12、UI-13、UI-15、UI-18 | 可按子目录并行 | 抽取 `ui/switch.tsx`、`useCopyToClipboard`、`EmptyState compact`、终端 CSS token 与图表 a11y/钳位 |
| **Batch 4（大组件拆分）** | UI-17 | 按领域分 2–3 个小任务 | 仅在无功能迭代冲突窗口期拆分 800+ 行组件，纯结构重构 |
