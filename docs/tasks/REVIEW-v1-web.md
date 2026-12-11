# ZProxy 前端独立回归审查报告（`main..int19`）

- **审查范围**：`git diff main..int19 -- web/`（共 175 个文件变更，+10,514 / -2,779 行）
- **审查基准**：`.wt/w10` 最新 `int19`（只读审查，未修改任何源码）
- **审查维度**：多分支合并页面状态与交互、轮询/监听/重渲染与打包体积、移动端（375px）与暗色模式、错误处理（401/403/429/5xx 与 `request_id`）

---

## 一、总览与严重度分布

| 严重度 | 数量 | 核心问题摘要 |
|---|---|---|
| **P0（阻塞/数据误操作）** | 0 | 未发现会导致崩溃或不可逆数据损坏的阻塞问题 |
| **P1（高：功能异常/误操作风险）** | 4 | `ConnectionsPage` 跨筛选误断开隐藏连接；`AuthenticatedShell` 将 5xx/429 当 401 踢回登录页；`UsersPage` 批量浮动栏遮挡分页与末行；`portalUtils` / `backup.ts` 丢失 5xx `request_id` |
| **P2（中：体验缺陷/性能/一致性）** | 10 | 分页筛选不重置；`IssuesTab`「全部已解决」忽略级别/关键字且无二次确认；`IssuesTab`/`MasterLogsTab` 搜索无防抖；非 HTTPS 面板复制错误编号静默失败；`status/main.ts` 非致命错误覆盖整页且未停轮询；429/403 全局提示不统一；下载链接嵌套 `<Button>`；大页面分包未懒加载 |
| **P3（低：细节/代码健康）** | 5 | `AuditLogsPage` 默认标签下预拉取审计日志；`UsersPage` 移动端卡片窄屏拥挤；`ConnectionsPage` 移动端无批量勾选；`errorReporter.ts` 动静混用产生构建警告；10 处 `react-hooks/exhaustive-deps` 告警 |

---

## 二、逐项问题清单

### A. 多分支合并页面（Connections / Users / Forward / Portal / Settings / Logs）

#### 1. `ConnectionsPage` 筛选变更后批量断开会作用于当前不可见的连接
- **文件:行号**：`web/src/pages/ConnectionsPage.tsx:143-150, 171-180, 191-199`
- **触发条件**：用户在搜索框输入条件 A 并勾选连接（或点击「全选」），随后更改搜索关键词为 B（或清空/收窄筛选），页面仅展示条件 B 对应的连接，此时点击顶部的「批量断开」。
- **后果**：`validSelected` 仅按全量 `allConns` 过滤，不按当前 `filtered` 过滤；`requestBulkKill` 直接从 `allConns` 取目标，导致用户误断开已被搜索条件隐藏的连接。同时 `allVisibleSelected` 按 `filtered` 计算，会出现「表头未勾选，但顶部条显示已选中 N 条」的状态割裂。
- **严重度**：**P1**
- **修法**：二选一保持语义一致——① `validSelected` 基于 `filtered` 计算（筛选变更时自动剔除不在当前筛选内的已选项）；或 ② 若有意保留跨搜索选择，则在批量操作条与 `ConfirmDialog` 中明确提示「含 X 条当前筛选外连接」，并提供「仅断开当前筛选内」选项。推荐方案 ①，与「全选当前筛选的全部连接」语义完全一致。

#### 2. `UsersPage` 底部批量操作浮动栏遮挡分页条与最后一行操作按钮
- **文件:行号**：`web/src/pages/UsersPage.tsx:147, 531-565`
- **触发条件**：在用户管理页勾选任意用户（桌面端或 375px 移动端），页面滚动到底部查看分页控件（「上一页 / 下一页」）或最后一位用户的卡片按钮。
- **后果**：`user-batch-bar` 为 `fixed bottom-[72px]`（移动端）/ `md:bottom-5`（桌面端），而页面外层容器 `<div className="flex flex-col gap-5">` 在 `selectedIds.length > 0` 时未追加底部留白（如 `pb-24 md:pb-16`），导致滚动到底部时分页条与末行按钮被浮动栏覆盖、无法点击。
- **严重度**：**P1**
- **修法**：当 `selectedIds.length > 0` 时为最外层容器增加 `pb-24 md:pb-16`（或 `pb-28` 适配移动端折行后的两行浮动栏）。

#### 3. `ConnectionsPage` 与 `UsersPage` 切换筛选/搜索条件时未重置页码 `page`
- **文件:行号**：`web/src/pages/ConnectionsPage.tsx:43, 290-315`；`web/src/pages/UsersPage.tsx:38, 199-214`
- **触发条件**：列表超过 50 条（多页），用户翻到第 2 页或第 3 页后，修改搜索关键词、节点筛选或状态筛选（如从「全部」切到「启用」），且新结果仍超过 1 页。
- **后果**：`safePage = Math.min(page, totalPages)` 只做上限截断，不会回到第 1 页；用户看到的是新筛选结果的第 2/3 页，容易误以为头部匹配项缺失。
- **严重度**：**P2**
- **修法**：在筛选/搜索变更的 `onChange` 回调中（或监听 `[search, filterNode, filterUser]` / `[search, statusFilter]` 的 `useEffect` 中）调用 `setPage(1)`。

#### 4. `IssuesTab`「全部已解决」无二次确认，且忽略级别/搜索关键字筛选
- **文件:行号**：`web/src/components/logs/IssuesTab.tsx:99-106, 171-181`
- **触发条件**：用户在「运行问题」标签页按级别（如仅看 `警告`）或关键字筛选出几条问题，随后点击工具栏「全部已解决」。
- **后果**：`handleResolveAll` 无确认弹窗，且仅向后端传 `source`，忽略 `level` 与 `query`；用户本意只解决当前筛选出的警告，实际会把该来源（或全部来源）下所有未解决的 `ERROR` 一并标记为已解决。
- **严重度**：**P2**
- **修法**：为「全部已解决」增加 `ConfirmDialog`，明确说明作用范围（「将当前来源『xxx』下全部未解决的错误与警告标记为已解决」），或在后端支持按 `level`/`q` 过滤后再批量解决。

#### 5. `IssuesTab` 与 `MasterLogsTab` 关键字/请求编号输入框无防抖
- **文件:行号**：`web/src/components/logs/IssuesTab.tsx:66-76, 125-130`；`web/src/components/logs/MasterLogsTab.tsx:37-46, 56-68`
- **触发条件**：在「运行问题」搜索框或「主控日志」关键字/请求编号框连续输入字符（如粘贴前手打 10 个字符）。
- **后果**：每次按键立即触发 `useErrorLogs` / `useMasterLogs` 发起 HTTP 请求（主控日志需服务端读文件/扫行，开启「实时刷新」时更会叠加请求），造成无谓的服务端 IO 与前端闪烁。
- **严重度**：**P2**
- **修法**：对 `query` / `keyword` / `requestId` 增加 250–300ms 防抖（或复用 `useUrlSearchParam` / `useDeferredValue` + 防抖 hook），再传入 query hook。

#### 6. `AuditLogsPage` 在默认标签页下无条件请求审计日志
- **文件:行号**：`web/src/pages/AuditLogsPage.tsx:54-57`
- **触发条件**：从侧边栏进入 `/logs`（默认 `tab = 'issues'`），或切换到 `master` / `tasks` / `events` 标签页。
- **后果**：`useAuditLogs(limit)` 未传 `enabled: tab === 'audit'`，每次进入日志中心都会多发一次 `GET /api/audit-logs?limit=50`。
- **严重度**：**P3**
- **修法**：为 `useAuditLogs` 增加 `options?: { enabled?: boolean }` 并在 `AuditLogsPage` 传入 `{ enabled: tab === 'audit' }`。

#### 7. 诊断包/主控日志下载按钮存在 `<a>` 嵌套 `<Button>` 且绕过统一鉴权/错误处理
- **文件:行号**：`web/src/pages/AuditLogsPage.tsx:77-82`；`web/src/components/logs/MasterLogsTab.tsx:102-107`；`web/src/components/settings/SystemDiagnosticsCard.tsx:62-67`
- **触发条件**：点击「下载诊断包」或主控日志「下载」；或在会话过期（401）、触发限流（429）、服务端异常（500）时点击。
- **后果**：① `<a href=...><button type="button">` 违反 HTML 交互嵌套规范，键盘 Tab 焦点会产生两次停顿；② 后端返回 401/429/500 JSON 时，浏览器直接离开 SPA 显示裸 JSON 错误文本，而非弹窗提示或跳转登录。
- **严重度**：**P2**
- **修法**：改为 `<Button onClick={...}>` 通过 `fetch` + `Blob` 下载（出错时复用 `ApiError` + `toast.error` 并触发 401 跳转），或至少改用 `buttonVariants` 样式直接渲染 `<a>` 避免 `<button>` 嵌套。

#### 8. `ForwardDetailPage` 切回「概览」标签时不立即刷新时间窗 `nowMin`
- **文件:行号**：`web/src/pages/ForwardDetailPage.tsx:65-77`
- **触发条件**：在转发详情页切到「历史」标签页停留超过 1 分钟，再切回「概览」标签页。
- **后果**：`useEffect` 重新注册 60s `setInterval`，但进入时未立即执行一次 `syncNow()`，流量趋势图时间窗会滞后最多 60 秒才更新。
- **严重度**：**P3**
- **修法**：在 `useEffect` 挂载时立即调用一次 `syncNow()`。

---

### B. 轮询、监听泄漏、重渲染与打包体积

#### 轮询与后台标签暂停审计总表
全局 `QueryClient`（`web/src/main.tsx:27`）已统一配置 `refetchIntervalInBackground: false`，覆盖全部 React Query `refetchInterval`；各手动定时器与 SSE 审计结果如下：

| 位置 | 机制 | 后台暂停 | 卸载清理 | 结论 |
|---|---|---|---|---|
| `web/src/main.tsx:27` | React Query 全局默认 | ✅ `refetchIntervalInBackground: false` | ✅ | 正常 |
| `web/src/pages/ForwardDetailPage.tsx:65-77` | `setInterval(60s)` + `visibilitychange` | ✅ `visibilityState !== 'visible'` 跳过且切 tab 停用 | ✅ | 正常（见问题 #8） |
| `web/src/pages/users/UserTrafficAndInboundsGrid.tsx:43-54` | `setInterval(60s)` + `visibilitychange` | ✅ `document.hidden` 跳过 | ✅ | 正常 |
| `web/src/api/portGuard.ts:177-189` | `setInterval(500ms)` 倒计时 | ✅ `document.hidden` 跳过 | ✅ | 正常 |
| `web/src/components/nodes/NodeLogsPanel.tsx:77-108` | `EventSource` SSE | ✅ 隐藏 >30s 自动断开 | ✅ | 正常 |
| `web/src/status/main.ts:750-759` | `setTimeout` 轮询 | ✅ `document.hidden` 清除 timer | ⚠️ 见问题 #9 | 异常分支未停轮询 |
| `web/src/components/AppLayout.tsx:90-95` | 全局 `useForwards`(30s)/`useErrorLogsSummary`(60s) | ✅ 随全局配置暂停 | ✅ | 前台常驻（合理，用于侧栏角标） |

#### 9. 公共状态页 `status/main.ts` 非致命错误会清空整页且不停止轮询
- **文件:行号**：`web/src/status/main.ts:761-796`
- **触发条件**：用户浏览器安装了任意抛出未捕获错误的扩展，或触发 `ResizeObserver loop` / 第三方脚本报错。
- **后果**：`window.addEventListener('error' | 'unhandledrejection')` 直接调用 `renderFatalBoundary()`，覆写 `document.body.innerHTML` 销毁整张状态页；且 `renderFatalBoundary` 未清理 `timerId` 或设置熔断标记，后续轮询继续在后台发请求并尝试操作已销毁的 DOM。
- **严重度**：**P2**
- **修法**：`renderFatalBoundary` 内立即 `clearTimeout(timerId)` 并置 `fatalStopped = true` 停止后续轮询；对 `window.error` 过滤跨域/扩展脚本错误（如 `!ev.filename || !ev.filename.startsWith(location.origin)`）或 `ResizeObserver` 告警，避免误杀正常页面。

#### 10. 大列表/高频渲染与 ESLint `exhaustive-deps` 告警
- **文件:行号**：`web/src/pages/UsersPage.tsx:76-78`；以及 10 个设置/证书/分流组件（`ACMESettingsSection`、`IPBlockAutoSettingsCard`、`GeoDataTab`、`AgentReleaseSection`、`AlertRuleRow`、`BackupRemoteCard`、`BackupSection`、`ProbeSettingsSection`、`StatusPageSection`、`SubSecuritySection`）
- **触发条件**：`UsersPage` 在大用户量下每次输入搜索词或勾选单个用户时；上述 10 个表单组件在服务端刷新数据时。
- **后果**：`UsersPage.tsx:76-78` 的 `enabledCount`/`onlineCount` 未包在 `useMemo` 中，每次渲染重复遍历 `users` 数组；10 个设置组件存在 `react-hooks/exhaustive-deps`（缺少 `syncFromServer`）ESLint 警告，维护时易引入闭包陈旧状态。
- **严重度**：**P3**
- **修法**：`UsersPage` 将 `enabledCount`/`disabledCount`/`onlineCount` 合并进单个 `useMemo([users])`；10 个组件用 `useCallback` 稳定 `syncFromServer` 或内联进 `useEffect`。

#### 11. Vite 生产构建 Top-10 大 Chunk 与懒加载优化建议
基于当前 `int19` 在测试服务器执行 `scripts/dev/web.sh run build`（Vite 6.4.6）实测产物：

| 排名 | Chunk 名称 | 原始体积 | Gzip 体积 | 可优化空间与原因 |
|---:|---|---:|---:|---|
| 1 | `vendor-react` | 223.26 kB | 69.26 kB | 框架核心，保持现状 |
| 2 | `vendor-tanstack` | 122.77 kB | 40.83 kB | Router + Query 核心，保持现状 |
| 3 | `NodeDetailPage` | 116.39 kB | 31.45 kB | **可拆分**：静态导入了全部 5 个 Tab（含 `NodeLogsPanel`、`NodeSettingsTab`、`ConfigHistoryPanel`）与 3 个弹窗（`NodeDiagDialog`、`EditNodeDialog`、`ForwardFormDialog`） |
| 4 | `AccessRulesPage` | 99.11 kB | 24.92 kB | **可拆分**：静态导入了含 6 个子标签的 `IPBlocksTab` 与 `AccessRuleFormDialog` |
| 5 | `vendor-zod` | 94.35 kB | 26.81 kB | 入口 `router.tsx` 静态依赖 `usePortalConfig`/`useMe` 拉入全量 zod v4（首屏必需，暂难剥离） |
| 6 | `InboundFormDialog` | 91.89 kB | 23.89 kB | **可懒加载**：虽已独立分包，但被 `InboundsPage`/`NodeInboundsTab` 静态导入，仅打开弹窗时才需要 |
| 7 | `UserDetailPage` | 90.78 kB | 24.09 kB | **可拆分**：静态导入了全部 4 个 Tab（含 `UserAccessLogTab`、`UserAccessRulesCard`、`UserPortalConfigCard`）与 `UserFormDialog` |
| 8 | `RoutingPage` | 67.80 kB | 18.72 kB | **可拆分**：静态导入了全部 4 个 Tab（`OutboundsTab`、`RouteSetsTab`、`GeoDataTab`、`ConfigHistoryPanel`） |
| 9 | `vendor-ui` | 65.76 kB | 19.22 kB | `sonner` + `cva` + `clsx` + `tailwind-merge`，保持现状 |
| 10 | `PortalPage` | 65.13 kB | 17.17 kB | **可拆分**：静态导入了 `PortalLoginPage` + 4 个 Tab，且直接拉入 `qr-code`（21.86 kB / gzip 8.11 kB） |

- **文件:行号**：`web/src/pages/NodeDetailPage.tsx:34-44`；`web/src/pages/AccessRulesPage.tsx:38-39`；`web/src/pages/UserDetailPage.tsx:28-38`；`web/src/pages/RoutingPage.tsx:7-10`；`web/src/pages/portal/PortalPage.tsx:7-12`
- **严重度**：**P2**
- **修法**：参照 `SettingsPage.tsx` 已采用的模式，对 `NodeDetailPage`、`AccessRulesPage`、`UserDetailPage`、`RoutingPage`、`PortalPage` 的非默认 Tab 与重型弹窗（`InboundFormDialog`、`QRCodeSvg`、`UserBatchDialog`）改为 `React.lazy` + `<Suspense>`，预计可将详情页与门户首屏 JS 降低 40–60%。

#### 12. `errorReporter.ts` 动静混用导致 Vite 构建告警
- **文件:行号**：`web/src/api/http.ts:242` vs `web/src/main.tsx:8`、`web/src/components/ErrorBoundary.tsx:3`
- **触发条件**：执行 `vite build`。
- **后果**：输出警告 `errorReporter.ts is dynamically imported by http.ts but also statically imported by ErrorBoundary.tsx, main.tsx, dynamic import will not move module into another chunk`，动态导入无任何分包收益且增加异步微任务开销。
- **严重度**：**P3**
- **修法**：`http.ts` 改为静态导入 `reportClientError`（`errorReporter.ts` 仅 ~3 KB 且已在首屏 `main.tsx` 加载）。

---

### C. 移动端布局（375px）与暗色模式

> **暗色模式检查结果**：`web/src/index.css` 中亮/暗色 token 完整，本次新增/修改页面（门户各页、日志中心各 Tab、批量操作弹窗、设置诊断卡、`ErrorBoundary`）均使用语义化 CSS 变量，**未发现硬编码浅/深色值或低对比度文本**；`QRCodeSvg` 也已显式设置白底+静区保证暗色模式可扫码。`BackgroundTasksTab.tsx:145` 使用 `bg-destructive/10` 而非统一的 `bg-destructive-soft`（对比度正常，仅视觉 token 轻微不统一）。

#### 13. `UsersPage` 与 `ConnectionsPage` 移动端（375px）卡片细节溢出/能力缺失
- **文件:行号**：`web/src/pages/UsersPage.tsx:503-507`；`web/src/pages/ConnectionsPage.tsx:447-460`
- **触发条件**：375px 宽度下查看 `UsersPage` 移动端卡片（当流量为 `123.45 GiB` 且最近活跃为 `23 小时前` 时），或查看 `ConnectionsPage` 移动端卡片（长节点名/长入站名，或希望在移动端批量断开连接）。
- **后果**：① `UsersPage.tsx:503` 的三列统计行 `flex items-center justify-between` 无 `flex-wrap gap-x-2 gap-y-1`，在 375px 宽度下可能相互挤压；② `ConnectionsPage.tsx:450-459` 的标题 `<strong className="text-[13px]">` 无 `min-w-0 truncate`，右侧入站 `Badge` 无 `shrink-0 max-w-[140px] truncate`，长名称会撑宽卡片；③ `ConnectionsPage` 移动端无多选模式（桌面端有批量断开，移动端只能逐条断开）。
- **严重度**：**P3**
- **修法**：`UsersPage.tsx:503` 加上 `flex-wrap gap-x-3 gap-y-1`；`ConnectionsPage.tsx:450-459` 为标题和徽章补 `min-w-0 truncate`，必要时参照 `UsersPage` 补充移动端多选开关。

---

### D. 错误处理（401 / 403 / 429 / 5xx 与 `request_id`）

#### 统一错误处理矩阵（当前现状）

| 场景 | Admin UI (`http.ts` + `router.tsx`) | Portal UI (`http.ts` + `PortalPage.tsx`) | 一致性评估 |
|---|---|---|---|
| **401 会话过期** | 跳 `/login`（但 `/api/auth/me` 非 401 错误也会误跳！） | 清缓存显示登录页（仅 401 才跳，非 401 显示 `ErrorState`） | ❌ **不一致（P1）** |
| **403 拒绝访问** | 无统一文案，透传后端 message 或 `HTTP 403` | `mapPortalApiError` 落入 `fallback`，`PortalSecurityTab` 吞掉错误 | ❌ **不一致（P2）** |
| **429 限流** | 仅 ~10 处手动判断 `status===429`，未解析 `Retry-After` | `PortalLoginPage`/`portalUtils` 有处理，其余页面/列表透传裸文案 | ❌ **不一致（P2）** |
| **5xx + `request_id`** | `http.ts` 自动拼 `（错误编号 xxx）`，但 XHR 上传(`backup.ts`)遗漏 | `mapPortalApiError` 与 `PortalSecurityTab` 会覆盖掉 `err.message`，丢失 `request_id` | ❌ **不一致（P1）** |

#### 14. `AuthenticatedShell` 将 `/api/auth/me` 的 5xx/429/网络异常当作 401 踢回登录页
- **文件:行号**：`web/src/router.tsx:214-219`
- **触发条件**：管理员已登录，刷新页面时恰逢主控重启（502/503）、服务端 500、触发 429 或短暂断网。
- **后果**：`meQuery.isError` 未区分 `status === 401` 与其他错误，直接调用 `navigate({ to: '/login', replace: true })`，用户既看不到 `ErrorState` 和 `request_id`，也无法原地重试，被迫重新登录（而 `PortalPage.tsx:96-109` 已正确区分 `401` 与非 `401`）。
- **严重度**：**P1**
- **修法**：参照 `PortalPage.tsx:96-109`，仅当 `meQuery.error instanceof ApiError && meQuery.error.status === 401` 时跳转 `/login`；其他错误渲染居中 `<ErrorState title="无法连接主控" message={...} onRetry={() => void meQuery.refetch()} />`。

#### 15. Portal 表单/会话操作与备份 XHR 上传丢失 5xx `request_id`
- **文件:行号**：`web/src/pages/portal/portalUtils.ts:445-476`；`web/src/pages/portal/PortalSecurityTab.tsx:376, 433, 478`；`web/src/api/backup.ts:136-154`
- **触发条件**：① 门户用户在改密码、重置订阅链接、配置 TOTP 时遇到 5xx 错误；② 门户用户在「登录会话」点击下线/退出其他全部时遇到任意 4xx/5xx；③ 管理员上传本地备份文件恢复时遇到 5xx 错误。
- **后果**：① `mapPortalApiError` 的 `default` 分支直接返回静态 `fallback`，吞掉 `ApiError.message` 中的 `（错误编号 xxx）`；② `PortalSecurityTab` 的 3 处 `.catch(() => toast.error('操作失败'))` 彻底丢弃错误对象与 `request_id`；③ `backup.ts` 的 `XMLHttpRequest` 分支未读取 `errObj?.request_id` 或 `xhr.getResponseHeader('X-Request-Id')`，构造 `new ApiError(...)` 时未传入第 5 参数 `requestId`。
- **严重度**：**P1**
- **修法**：
  1. `mapPortalApiError` 中在 `err.status >= 500` 时返回 `err.message`（或在 `fallback` 后追加 `err.requestId ? \`（错误编号 ${err.requestId}）\` : ''`）；
  2. `PortalSecurityTab.tsx:376,433,478` 改为 `.catch((err) => toast.error(mapPortalApiError(err, '操作失败，请稍后重试')))`；
  3. `backup.ts:137-152` 提取 `const reqId = errObj?.request_id || xhr.getResponseHeader('X-Request-Id') || undefined` 并传入 `new ApiError(..., reqId)`。

#### 16. `ErrorState` / `ErrorBoundary` / `IssuesTab` 直接调用 `navigator.clipboard`，非 HTTPS 面板复制静默失败
- **文件:行号**：`web/src/components/ui/error-state.tsx:5, 19-28`；`web/src/components/ErrorBoundary.tsx:64-70`；`web/src/components/logs/IssuesTab.tsx:108-117`
- **触发条件**：面板通过 `http://<IP>:<port>`（非 HTTPS 非 localhost）访问时，用户点击 `ErrorState` 的「复制错误编号」、`ErrorBoundary` 的「复制错误信息」或 `IssuesTab` 的「复制 / 复制编号」。
- **后果**：非安全上下文中 `navigator.clipboard` 为 `undefined`，`writeText` 抛异常被 `catch` 吞掉，点击按钮毫无反馈。此外 `error-state.tsx:5` 正则 `/错误编号\s+([a-fA-F0-9]{8,32})/` 仅匹配纯十六进制，若反代注入带连字符的 `X-Request-Id`（如 UUID）将无法识别并隐藏复制按钮。
- **严重度**：**P2**
- **修法**：统一复用 `@/lib/clipboard` 的 `copyText()`（自带 `execCommand('copy')` 降级）；并将 `REQ_ID_RE` 放宽为 `/错误编号\s+([A-Za-z0-9_-]{6,64})/`。

#### 17. `http.ts` 未对 429（含 `Retry-After`）与 403 提供统一中文兜底文案
- **文件:行号**：`web/src/api/http.ts:202-223`
- **触发条件**：任意普通业务接口（如用户/连接/规则/设置保存）返回 `429 Too Many Requests` 或 `403 Forbidden`（尤其是反代层返回的空/英文响应体）。
- **后果**：各页面各自零散处理 429/403，未覆盖的页面直接向用户展示英文 `Too Many Requests` / `Forbidden` 或 `HTTP 429`，且忽略服务端 `Retry-After` 响应头。
- **严重度**：**P2**
- **修法**：在 `http.ts:fetchParsed` 中统一规范默认消息：当 `!errObj?.message`（或为纯英文状态文本）时，429 结合 `res.headers.get('Retry-After')` 生成「请求过于频繁，请 X 秒后再试 / 请稍后再试」，403 生成「没有权限执行此操作或请求被安全策略拦截」。

---

## 三、优先修复建议（按投入产出比排序）

1. **立即修（P1，改动均 <20 行）**：
   - `web/src/pages/ConnectionsPage.tsx`：`validSelected` 改为基于 `filtered`，避免误断开隐藏连接。
   - `web/src/router.tsx`：`AuthenticatedShell` 仅 401 跳转 `/login`，非 401 展示 `<ErrorState onRetry>`。
   - `web/src/pages/UsersPage.tsx`：选中用户时增加底部 `pb-24 md:pb-16`，避免浮动栏遮挡分页与末行。
   - `web/src/pages/portal/portalUtils.ts`、`PortalSecurityTab.tsx`、`web/src/api/backup.ts`：补齐 5xx `request_id` 透传。
2. **近期修（P2）**：
   - `ConnectionsPage` / `UsersPage` 筛选变更重置 `page = 1`。
   - `IssuesTab`「全部已解决」加 `ConfirmDialog`；`IssuesTab`/`MasterLogsTab` 搜索加 300ms 防抖。
   - `error-state.tsx` / `ErrorBoundary.tsx` / `IssuesTab.tsx` 改用 `copyText()` 并放宽 `REQ_ID_RE`。
   - `http.ts` 统一 429（含 `Retry-After`）与 403 默认中文文案；`status/main.ts` 异常边界停止轮询并过滤外部脚本错误。
   - 对 Top-10 中的 5 个多标签大页（`NodeDetailPage`、`AccessRulesPage`、`UserDetailPage`、`RoutingPage`、`PortalPage`）及 `InboundFormDialog` 落地 `React.lazy` 拆分。
