# 任务单 UI-T：可切换的界面主题

目标：现有管理面板太素。做一套**主题框架**，在框架上实现 **4 套风格完全不同的主题**，用户在面板里实时切换、挑一套作为默认。
具体的视觉设计由你们（agy）自己出，下面只规定框架契约和每套主题的方向。

参考稿（只是方向，不必逐像素还原，可以做得更好）：`docs/design/ui-concepts/*.html`
（这些文件是一个设计工具的源码：`<x-dc>` 内的 HTML 加内联样式就是版面，`renderVals()` 里是示例数据和配色。只看样式，不要引用它们的 `support.js`。）

本任务分给两个会话并行：

| 会话 | 负责 |
|---|---|
| **T1** | §1 主题框架、§2 改造现有页面、主题 A 石墨、主题 B 纸本 |
| **T2** | 主题 C 值班台、主题 D 明快（只写 §3 规定的文件；框架完成前不构建、不改共享文件） |

## 0. 通用规则

- 遵守 `AGENTS.md`：本地禁止构建；构建只用 `scripts/dev/web.sh install` / `scripts/dev/web.sh run build`、`scripts/dev/web.sh run lint`。
- 不改后端、不改 `internal/`、不改 API。另一个会话（318abb29）正在做后端 M2a，不要碰它的文件。
- 不加新的 npm 依赖，除非是**字体包**（`@fontsource/*` 或 `@fontsource-variable/*`）。面板会部署在内网或被墙环境，**不得从 Google Fonts 等外部 CDN 加载任何资源**；字体必须打包进 dist（只引需要的字重和 latin 子集，中文回落到系统字体 `"PingFang SC", "Microsoft YaHei", system-ui`）。
- 两个会话共用同一个本地目录和同一个远程 `web/dist`：T2 在收到「框架已完成」通知之前，不要运行 `web.sh run build`。

## 1. 主题框架（T1）

### 1.1 两个独立维度

- **主题**（风格）：`graphite` | `paper` | `ops` | `vivid`，默认 `graphite`。
- **明暗**：保留现有 `system | light | dark`。每套主题都必须同时提供亮色和暗色两组变量（主题有自己偏好的「本色」，但另一种也要好看可用）。

`<html>` 上用 `data-theme="<id>"` 表示主题，`.dark` 类表示暗色（沿用现有）。本地存储 `zproxy_ui_theme` 存主题，`zproxy_theme` 继续存明暗。
在 `index.html` 里加一段极小的内联脚本，在首屏渲染前把这两个值设到 `<html>` 上，避免闪烁（注意 base_path 注入不受影响）。

### 1.2 主题注册表（契约，T2 依赖它）

`web/src/themes/registry.ts`：

```ts
export type LayoutVariant = 'sidebar' | 'topbar' | 'rail'
export interface ThemeMeta {
  id: 'graphite' | 'paper' | 'ops' | 'vivid'
  name: string          // 中文名，如「石墨」
  description: string   // 一句话
  layout: LayoutVariant
  preferred: 'light' | 'dark'   // 本色，首次选择该主题且明暗为 system 时不强制，只用于预览图
  swatch: [string, string, string] // 切换菜单里的三色预览：背景、表面、强调色
}
export const THEMES: ThemeMeta[]
```

每套主题一个 CSS 文件：`web/src/themes/<id>.css`，只允许写在下面两个选择器里（必要时可加 `[data-theme="<id>"] .xxx` 形式的少量补充样式，但不得写全局元素选择器）：

```css
[data-theme="<id>"] { /* 亮色变量 */ }
[data-theme="<id>"].dark, .dark [data-theme="<id>"] { /* 暗色变量 */ }
```

T1 在 `index.css` 里统一 `@import` 四个主题文件。T2 的文件在框架完成前先建好，T1 创建 `ops.css`、`vivid.css` 时如文件已存在**不要覆盖**。

### 1.3 设计令牌（每套主题都必须给全）

在现有 shadcn 变量（background、foreground、card、popover、primary、secondary、muted、accent、destructive、border、input、ring 及其 -foreground）基础上增加：

| 变量 | 用途 |
|---|---|
| `--radius` | 基础圆角（已有） |
| `--font-sans` / `--font-mono` / `--font-display` | 正文、数字和代码、标题 |
| `--density` | 1 = 标准；0.85 = 紧凑。表格行高、卡片内边距、按钮高度按它缩放 |
| `--sidebar`、`--sidebar-foreground`、`--sidebar-active`、`--sidebar-active-foreground`、`--sidebar-border` | 导航区 |
| `--success`、`--warning`、`--info`（各带 -foreground） | 在线、告警、提示 |
| `--chart-1` … `--chart-5` | 图表配色（后续流量图用） |
| `--shadow-card` | 卡片阴影（可为 none） |

在 `@theme inline` 里把新颜色映射成 Tailwind 颜色（`bg-success`、`text-warning`、`bg-sidebar` 等），字体映射成 `font-sans/font-mono/font-display`。

### 1.4 三种布局变体

`AppLayout` 按当前主题的 `layout` 渲染：

- `sidebar`：左侧完整侧栏（Logo、导航文字 + 图标、底部用户菜单）。
- `topbar`：顶部横向导航，内容区居中限宽（约 1180px）。
- `rail`：64px 窄图标栏（悬停显示提示），顶部一条全宽「状态条」：在线节点数、节点总数等（目前只有节点数据可用，其余位置留给后续里程碑，不要放假数据）。

三种都要支持手机宽度（≤768px）：统一退化为顶栏 + 抽屉菜单。

### 1.5 切换入口

用户菜单（或设置弹窗）里加「外观」：

- 4 个主题卡片，显示 swatch 三色、名称、一句话说明，点击立即切换。
- 明暗三选一（跟随系统 / 亮 / 暗）。
- 登录页右上角也放一个小的主题切换按钮，方便没登录时预览。

## 2. 改造现有页面（T1）

登录、节点列表、节点详情、审计日志、修改密码、新建节点、令牌展示这些页面和弹窗，全部只用令牌（不得写死颜色、圆角、字体）。
必须检查并修掉：写死的 `text-green-*`、`bg-red-*`、`gray-*` 之类颜色类，换成 success/warning/destructive/muted 等。
数字（CPU、内存、速率、流量、时间）统一用 `font-mono` 和 `tabular-nums`。

同时提升基础组件质感：按钮、输入框、徽章、卡片、表格、对话框的高度和间距按 `--density` 缩放；焦点环清晰可见；空状态、加载态（骨架屏）、错误态都要有样式。

## 3. 四套主题的方向

| id | 名称 | 布局 | 本色 | 方向 |
|---|---|---|---|---|
| graphite | 石墨 | sidebar | 暗 | 近黑灰底、细边框、青柠绿强调色、数字用等宽字体，工程感、克制。参考 A-graphite.html |
| paper | 纸本 | topbar | 亮 | 暖白纸色底、大号标题、胶囊形导航、宝蓝强调色、细分隔线、留白多。参考 B-paper.html |
| ops | 值班台 | rail | 暗 | 深海军蓝、高信息密度（density 0.85）、直角或极小圆角、天蓝强调色、全部数字等宽。参考 C-ops.html |
| vivid | 明快 | sidebar | 亮 | 浅紫灰底、深色悬浮圆角侧栏（侧栏与页面留间距）、大圆角卡片、紫色强调色、友好的字重。参考 D-vivid.html |

T1 做 graphite、paper；T2 做 ops、vivid。每套主题的亮色、暗色都要做，且对比度达到 WCAG AA（正文 4.5:1）。

## 4. 验证

- `scripts/dev/web.sh run lint` 与 `scripts/dev/web.sh run build` 通过（tsc strict 无错误）。
- 用测试环境（`scripts/dev/up.sh` 起的主控，`127.0.0.1:18080`）实际打开面板，逐个切换 4 套主题 × 亮/暗，桌面和手机宽度各看一遍，确认没有写死颜色导致的不可读、溢出、错位。
- dist 里不得出现 `fonts.googleapis.com`、`fonts.gstatic.com` 等外部地址：`grep -r googleapis web/dist` 为空。
- 交付报告按 AGENTS.md §4 格式，并附上 dist 体积（`du -sh web/dist`）和新增字体包列表。
