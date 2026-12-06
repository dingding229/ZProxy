# 任务单 UI-I：按 Atlas v2 重写前端

用户已定稿 `docs/design/proposals/t2-atlas-v2/`（原型 `index.html` 和设计说明 `README.md`）。本任务把它实现成真正的前端。
**视觉、布局、交互以原型为准**，像素级对齐；原型和本任务单冲突时，以本任务单为准。

## 0. 总原则

- **只显示真实数据**，不允许出现原型里的假数据。后端还没有接口的功能，要么不显示，要么显示明确的「尚未开放」状态（规则见 §4）。
- 只改 `web/`。后端接口缺什么，写在报告的「偏离与问题」里，由我安排后端补，**不要改 Go 代码**（318abb29 正在做 M4）。
- 构建只能用 `scripts/dev/web.sh`；联调用 `scripts/dev/up.sh` 起的测试环境（`127.0.0.1:18080`）。测试账号密码见 `scripts/dev/e2e-m1.sh`。
- 318abb29 跑 e2e 时会重建测试环境。遇到环境突然断开，等它恢复后重新登录即可。

## 1. 依赖调整

- **删除**：上一轮的主题切换框架，包括 `web/src/themes/`、`AppearanceDialog`、`data-theme` 相关逻辑、`index.html` 里与 `zproxy_ui_theme` 相关的脚本，以及不再使用的字体包（inter、inter-tight、jetbrains-mono、ibm-plex-sans、plus-jakarta-sans）。
- **保留**：亮色、暗色、跟随系统（`.dark` 类，存储键 `zproxy_theme`），首屏防闪烁脚本保留明暗部分。
- **字体**：DM Sans 和 IBM Plex Mono 用 `@fontsource` 本地打包，只引 latin 子集和用到的字重；**不得引用 Google Fonts**。
- **允许新增**（只在需要时加）：
  - `qrcode-generator`（二维码，替代原型里手写的生成器）；
  - `@radix-ui/react-dropdown-menu`、`@radix-ui/react-popover`、`@radix-ui/react-tooltip`、`@radix-ui/react-dialog`、`@radix-ui/react-tabs`、`@radix-ui/react-select`（只作交互和无障碍的底层，样式按原型写）。
  
  以上之外的依赖，先在报告里提出。

## 2. 分工与阶段

### 阶段 A（T2，先做）：基础和现有页面

1. **设计令牌**：按原型 README 的配色、字体、间距、圆角、阴影写进 `index.css` 的 `@theme`，亮色和暗色两套。
2. **布局**：左侧侧栏（232px / 64px 可折叠，折叠状态存 localStorage）、分组导航、计数徽章（数据来自真实接口）、节点在线胶囊、底部管理员菜单（明暗切换、修改密码、退出）、顶部细栏（面包屑和 ⌘K 命令面板）、768–1023px 默认折叠、<768px 底部导航和「更多」页面。
   ⌘K 能跳转到所有页面，并能搜索节点和用户（数据来自接口）。
3. **基础组件**（`web/src/components/ui/`）：Button、Input、Select（自定义下拉）、Badge 和协议标签（带协议色点）、Card、Table（规定不换行、省略号加悬停提示的列）、Dialog、Drawer、Tabs、Tooltip、Toast（sonner）、Skeleton、EmptyState、ErrorState、ConfirmDialog（危险操作二次确认）、CopyButton、MaskedSecret（打码时露出首尾 4 位）。
4. **图表**（`web/src/components/charts/`）：AreaChart、BarChart（支持堆叠）、Sparkline。从原型移植 `niceTicks`，轴文字固定 11px 不随缩放变化，悬停提示和图例照原型。不引入图表库。
5. **格式化**（`web/src/lib/format.ts`）：`fmtBytes`、`fmtRate`、`fmtPct`、`fmtDuration`、`fmtTime`，规则照原型。全站只用这几个函数。
6. **迁移现有页面到新设计**：登录、节点列表、新建节点（一次性令牌弹窗）、节点详情（系统信息、实时速率、该节点入站、实时连接和断开、重置令牌）、日志页（本阶段只有「操作审计」一个标签）、修改密码。
7. **概览仪表盘**：用 `/api/stats/overview`、`/api/stats/traffic`（24 小时，按小时）、`/api/nodes`、`/api/audit-logs` 实现原型里有数据支撑的卡片；没有数据来源的卡片按 §4 处理。
8. 完成后在回复里单独写一行「**阶段 A 完成**」，再给交付报告。

### 阶段 B（阶段 A 完成后，由我通知两个会话同时开始）

| 会话 | 负责页面 |
|---|---|
| **T1** | 用户列表、新建/编辑/删除用户、用户详情（凭据、重置凭据、重置订阅令牌、订阅链接和二维码、流量图、所属入站）、设置页（本阶段只有修改密码；其他设置项按 §4 处理） |
| **T2** | 入站列表（跨节点汇总）、新建/编辑入站（按协议切换表单）、流量分析、实时连接（跨节点汇总、单条和批量断开） |

阶段 B 只能新增各自页面的文件，以及在 `router.tsx` 里注册路由。需要修改阶段 A 的公共组件时，在回复里说明改了什么、为什么改，并且不得破坏已有页面。

### T1 在阶段 A 期间先做（不碰 UI）

在 `web/src/api/` 下按领域建类型化的接口层：`types.ts`（与后端 JSON 一一对应的 zod schema 和 TS 类型）、`users.ts`、`inbounds.ts`、`stats.ts`、`conns.ts`，每个文件提供 TanStack Query 的 hooks（查询和变更，变更后让相关查询失效）。
类型必须对照 Go 代码（`internal/master/server/*.go`、`internal/master/store/*.go`）逐字段核对，在报告里列出每个接口的请求和响应字段。
节点、认证、审计相关的接口层由 T2 在阶段 A 里整理到同一目录，**T1 不要动现有的 `lib/api.ts`**，T2 迁移时统一处理。

## 3. 协议支持状态

前端用一个常量表 `PROTOCOLS` 描述每个协议的显示名、颜色和 `available` 状态：socks5、ss2022 可用；vless_reality 在 M4 合并后可用（先设为 `false`，我会通知你们改）；anytls、snell 不可用。
不可用的协议在新建入站的协议选择里显示为禁用，标注「即将支持」。

## 4. 后端尚未提供的数据

规则：**不显示假数据**。根据情况选一种处理：

- 整块功能没有接口（例如 Agent 实时日志、系统日志、订阅服务、面板设置项、登录会话管理）：显示占位卡片，图标加一句「将在后续版本提供」，样式统一，不要做成报错。
- 某个字段没有（例如用户「最近活跃时间」、流量「按入站拆分」）：先不显示这一列或这个切换项，不要填「—」占满整列。

在报告里列出所有这类缺口（页面、需要的接口和字段），我会统一安排后端补齐。

## 5. 质量和验证

- `scripts/dev/web.sh run lint`、`scripts/dev/web.sh run build` 通过，TS strict 无错误；`grep -r "googleapis\|gstatic" web/dist` 为空。
- 用脚本在 1440、1280、1024、390 四种宽度、亮色和暗色下遍历所有路由，检查：水平溢出、图标 SVG 大于 24px、按钮/徽章/表头/规定不换行的单元格出现换行、文字对比度低于 4.5:1。在报告里贴出结果。
- 每个页面和原型并排对比截图（1440 亮色），保存到 `docs/design/impl-screenshots/<page>.png`，原型的截图也放一份，文件名加 `-proto`。
- 交付报告按 AGENTS.md §4 格式。
