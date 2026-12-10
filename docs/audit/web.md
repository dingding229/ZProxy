# ZProxy 前端（web）代码审查与优化清单

> 审查范围：`web/src/api/**`、`web/src/lib/**`、`web/src/pages/**`、`web/src/router.tsx`、`web/src/main.tsx`、`web/index.html`、`web/public/*`、`web/vite.config.ts`、`web/package.json`、`web/tsconfig*.json`、`web/eslint.config.js`。
> 本报告仅做问题审查，不修改源码。

## 概览

| 级别 | 数量 | 涵盖重点 |
|---|---:|---|
| P0 缺陷/安全 | 7 | 绕过 `http.ts` 丢失 401 处理、自定义管理路径误判与 `/login` 暴露、`ipgeo` 后台挂起与错误缓存、`localStorage` 未捕获异常、XHR 悬挂 Promise、Portal 401 未统一处理、定时器泄漏 |
| P1 性能/数据 | 9 | Dashboard N+1 轮询与 `useMemo` 失效、全局 `staleTime: 0` 与缺 `AbortSignal`、`UserDetailPage` 全量轮询 `useUsers()`、`SettingsPage`/`index` 大包体积、45+ 处未走 Zod 校验、非活跃 Tab 持续轮询、高频轮询治理、时间窗口冻结与缓存失效、时区与相对时间边界 |
| P2 可维护性/体验 | 7 | 重复批量升级 API、8+ 处重复剪贴板代码与非 HTTPS 降级缺失、3 处重复 QR SVG、重复格式化函数、每次导航重绑 401 处理器、600–1100 行超大文件拆分、`basepath` 读取策略不一致 |
| **合计** | **23** | — |

### 构建产物包体积基线（`scripts/dev/web.sh run build`，耗时 9.11s）

| Chunk | Raw | Gzip | 备注 |
|---|---:|---:|---|
| `vendor-react` | 223.25 kB | 69.25 kB | React / ReactDOM |
| `vendor-ui` | 141.11 kB | 40.25 kB | Radix / Lucide / Sonner 等 |
| `vendor-tanstack` | 125.77 kB | 41.74 kB | Router + Query |
| `SettingsPage` | 121.19 kB | 29.94 kB | **最大业务页 chunk**（见 WEB-11） |
| `index`（入口） | 113.43 kB | 30.17 kB | 含 `AppLayout`、`LoginPage`（见 WEB-11） |
| `vendor-zod` | 94.35 kB | 26.81 kB | Zod |
| `InboundFormDialog` | 91.49 kB | 23.88 kB | 协议表单集合 |
| `UserDetailPage` | 86.83 kB | 22.75 kB | — |
| `NodeDetailPage` | 83.30 kB | 23.10 kB | — |
| `RoutingPage` | 61.87 kB | 16.58 kB | — |
| `ForwardShared` | 39.57 kB | 11.82 kB | — |
| `TrafficPage` | 33.42 kB | 8.85 kB | — |
| `CertificatesPage` | 32.34 kB | 9.51 kB | — |

---

## P0 缺陷/安全

### WEB-01 `routing.ts` 与 `certificates.ts` 绕过 `http.ts` 直调 `fetch()`，丢失 401 统一处理
- 级别：P0 缺陷/安全
- 位置：`web/src/api/routing.ts:244-274`、`web/src/api/certificates.ts:180-215`
- 问题：`deleteWithConflict` 与 `useDeleteCertificate` 直接调用原生 `fetch()` 并手工解析错误响应，只为了在 409 冲突时拿到 `parsed.error`。但 `web/src/api/http.ts:87` 的 `ApiError` 构造函数已经保存了 `this.data = parsed`（包含完整响应体）。绕过 `request()` 后，当会话过期返回 `401` 时不会触发 `onUnauthorized?.()`，用户留在当前页面反复报错而不会跳转登录页；同时重复维护了 `X-ZProxy-Request` 头与 JSON 错误解析逻辑。
- 建议：改用 `request()` / `requestJSON()`，在 `catch (e)` 中判断 `e instanceof ApiError && e.status === 409` 并从 `e.data` 读取冲突详情（`used_by` / `code`），删除手写 `fetch()` 分支。
- 影响面/风险：仅涉及 `web/src/api/routing.ts`、`web/src/api/certificates.ts` 及对应删除冲突弹窗调用处；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-02 `detectCustomAdminSegment()` 误判未知路径为自定义管理路径，且 `admin_path` 自定义时根路径访问被重定向至 `/login`
- 级别：P0 缺陷/安全
- 位置：`web/src/api/http.ts:45-63`、`web/src/router.tsx:120-135`
- 问题：
  1. `detectCustomAdminSegment()` 将任何不在 `KNOWN_SPA_SEGMENTS` 白名单内且长度 4–64 的首段路径都视为自定义 `admin_path`（例如访问 `/unknown-page` 时，`apiURL('api/auth/me')` 会请求 `/unknown-page/api/auth/me`），导致 404 页面和 API 路径解析混乱。
  2. 当服务端开启自定义 `admin_path`（如 `/secret-panel`）后，访问根路径下的已知 SPA 段（如 `/nodes`）时，`hasCustomPrefix` 为 `false`、`isRootPath` 为 `false`，于是 `shouldCheckPortal` 为 `false`，`meQuery` 请求 `/api/auth/me`（被后端拒绝返回 404/401）后，路由守卫执行 `navigate({ to: '/login', replace: true })`，把管理端登录页暴露在 `/login` 下，违背自定义管理入口隐藏面板的意图。
- 建议：由后端在注入 `index.html` 时通过 `<meta name="zproxy-base" content="...">` 或全局变量显式提供当前生效的 `admin_base_path`（非管理入口则为空/门户标记），前端优先读取该声明而非用白名单反推；并在非管理入口下命中未知路径直接渲染 404 或跳转门户页，不再跳转到 `/login`。
- 影响面/风险：前端涉及 `web/src/api/http.ts`、`web/src/router.tsx`；需与 `master` 静态资源/SPA HTML 响应配合（见跨区问题）；不触及契约文件、迁移或 Agent。
- 工作量：M

### WEB-03 `ipgeo.ts` 用 `requestAnimationFrame` 批处理导致后台标签页挂起，且将临时错误缓存为 `null` 达 1 小时
- 级别：P0 缺陷/安全
- 位置：`web/src/lib/ipgeo.ts:215-222,240-243,259`
- 问题：
  1. `enqueueGeoLookup` 使用 `window.requestAnimationFrame` 触发 `flushPendingBatch`。浏览器在后台标签页会暂停 `rAF` 回调，导致后台打开页面或切出标签页时所有 `useIpGeo` 请求永久挂起，直到切回前台。
  2. `flushPendingBatch` 在捕获非 503 异常（如 500、瞬时网络抖动、超时）时，直接对队列中所有条目 `entry.resolve(null)` 而不 `reject`；配合 `useIpGeo` 的 `staleTime: 60 * 60_000`，TanStack Query 会把本次瞬时失败当作合法结果 `null` 缓存 1 小时，期间即使网络恢复也一直显示无归属地且不会重试。
- 建议：
  1. 将 `requestAnimationFrame` 改为 `queueMicrotask` 或 `setTimeout(..., 16)`（确保在后台标签页也能触发）。
  2. 仅在后端返回 `503`（IP 库未启用）或接口明确返回该 IP 无记录时 `resolve(null)`；对网络错误/5xx 执行 `entry.reject(err)`，交由 TanStack Query 的重试与错误态处理，避免污染 1 小时缓存。
- 影响面/风险：仅涉及 `web/src/lib/ipgeo.ts`；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-04 多处直接调用 `localStorage` 无 `try/catch`，隐私模式或受限环境会导致首屏/交互崩溃
- 级别：P0 缺陷/安全
- 位置：`web/public/theme-init.js:2`、`web/src/lib/theme.tsx:21,43`、`web/src/lib/protocols.ts:218`
- 问题：在禁用第三方存储的 iframe、Safari 严格隐私模式或配额已满（`QuotaExceededError`）的浏览器中，`localStorage.getItem` / `setItem` 会同步抛出 `SecurityError` 或 `QuotaExceededError`。`theme-init.js` 位于 `<head>` 阻塞执行，`ThemeProvider` 在应用根部初始化，未捕获异常会直接导致主题初始化失败甚至整个 React 树白屏。
- 建议：在 `web/src/lib/storage.ts` 封装带 `try/catch` 的 `safeGetItem` / `safeSetItem`，并在 `web/public/theme-init.js` 内部包一层 `try { ... } catch {}`。
- 影响面/风险：涉及 `web/public/theme-init.js`、`web/src/lib/theme.tsx`、`web/src/lib/protocols.ts` 及新增 `web/src/lib/storage.ts`；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-05 `restoreFromUploadedBackup` 的 `XMLHttpRequest` 未处理 `onabort`/`ontimeout` 且缺少 401 统一拦截
- 级别：P0 缺陷/安全
- 位置：`web/src/api/backup.ts:80-140`
- 问题：`restoreFromUploadedBackup` 使用 `new Promise` 包装 `XMLHttpRequest`，仅绑定了 `onerror` 与 `onload`。若上传被浏览器中止（`onabort`）或超时（`ontimeout`），Promise 将永远处于 pending 状态，调用方按钮永久卡在 loading 态；此外在 `xhr.status === 401` 时未触发 `http.ts` 的未授权回调（恢复接口虽传 `skipAuthRedirect` 给服务端恢复，但上传恢复路径未区分会话失效与密码错误），需统一处理并在支持取消时暴露 `AbortSignal`。
- 建议：补齐 `xhr.onabort`、`xhr.ontimeout`（均 `reject(new ApiError(...))`），并接收可选 `signal?: AbortSignal` 在 abort 时调用 `xhr.abort()`；对非密码校验类的 401 错误统一按 `http.ts` 约定处理。
- 影响面/风险：涉及 `web/src/api/backup.ts` 及上传恢复调用处；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-06 Portal 401 响应未集中处理，会话过期时页面停留在残缺/报错状态
- 级别：P0 缺陷/安全
- 位置：`web/src/api/http.ts:137`、`web/src/api/portal.ts:88-160`
- 问题：`http.ts:137` 明确在 `opts.portal === true` 时跳过 `onUnauthorized` 回调（`if (res.status === 401 && !opts.skipAuthRedirect && !opts.portal)`），而 `portal.ts` 中 `usePortalOverview`、`usePortalDevices`、`usePortalTraffic` 等查询均未单独处理 401。当门户用户会话在停留页面期间过期时，各子查询陆续报 401 错误，但 `portalKeys.me` 缓存未被清空，用户不会自动回到 `PortalLoginPage`。
- 建议：在 `http.ts` 增加 `setPortalUnauthorizedHandler`（与管理端 `setUnauthorizedHandler` 隔离），在 `PortalPage` 挂载时注册：收到非登录接口的 401 时清空 `portalKeys.me`（或 `qc.setQueryData(portalKeys.me, null)`）并重置门户查询，立即切回登录界面。
- 影响面/风险：涉及 `web/src/api/http.ts`、`web/src/pages/portal/PortalPage.tsx`；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-07 多处 `setTimeout` 未在组件卸载或重复点击时清理
- 级别：P0 缺陷/安全
- 位置：`web/src/pages/LoginPage.tsx:46`、`web/src/pages/UserDetailPage.tsx:72`、`web/src/pages/NodeDetailPage.tsx:81`
- 问题：
  1. `LoginPage.tsx:46` 在 `useEffect` 内调用 `setTimeout(...)` 但未返回 `() => clearTimeout(id)`。
  2. `UserDetailPage.tsx:72` 的 `CredentialField` 每次复制都开启新的 `window.setTimeout(() => setCopied(false), 1800)`，连续点击时前一个定时器会提前把第二次点击的 `copied` 置为 `false`，且卸载时未清理。
  3. `NodeDetailPage.tsx:81` 的 `switchTab` 使用 `window.setTimeout` 同样未保留 timer ref 并在卸载/重复切换时清理。
- 建议：统一用 `useRef<number | null>(null)` 保存 timer ID，在重新调度和 `useEffect` cleanup 中 `clearTimeout`；复制状态类场景可抽为公共 `useCopyFeedback` hook。
- 影响面/风险：涉及上述 3 个页面文件（注意当前有并行会话改节点页，实施阶段避开冲突）；不触及契约文件、迁移或 Agent。
- 工作量：S

---

## P1 性能/数据

### WEB-08 Dashboard 对所有在线节点发起 N+1 `metrics` 轮询，且 `useMemo` 因 `useQueries` 失效
- 级别：P1 性能/数据
- 位置：`web/src/pages/DashboardPage.tsx:47-67`
- 问题：
  1. `DashboardPage` 通过 `useQueries` 为每一个在线节点单独发起 `GET /api/nodes/{id}/metrics?minutes=15`（30s 轮询）。当集群有 20 个在线节点时，打开仪表盘每 30 秒额外并发 20 个 HTTP 请求，叠加同页其他 5s/15s 轮询极易造成浏览器 6 并发连接队头阻塞和 Master 压力。
  2. `nodeSparklineMap` 的 `useMemo` 依赖 `[onlineNodes, nodeMetricQueries]`，但 TanStack Query 的 `useQueries` 在不提供 `combine` 时每次渲染都返回全新的数组引用，导致 `useMemo` 每次渲染必定重算，失去缓存意义。
- 建议：
  - 短期（纯前端）：给 `useQueries` 传入稳定的 `combine` 函数直接产出 `sparklineMap`，修复无效 `useMemo`；将 `refetchInterval` 放宽至 `60_000` 并设 `staleTime: 30_000`。
  - 根本解决（跨区）：后端新增批量接口 `GET /api/nodes/metrics/batch?minutes=15` 或在 `/api/nodes` 中可选附带精简 sparkline 点列，将 N 次请求合并为 1 次。
- 影响面/风险：前端改 `web/src/pages/DashboardPage.tsx`、`web/src/api/nodes.ts`；批量接口需同步改 `master`（见跨区问题）；不触及契约文件、迁移或 Agent。
- 工作量：M

### WEB-09 全局 `QueryClient` `staleTime` 为 `0` 且 `http.ts` 未透传 `AbortSignal`
- 级别：P1 性能/数据
- 位置：`web/src/main.tsx:11-23`、`web/src/api/http.ts:113-135`
- 问题：
  1. `QueryClient` 未配置全局 `staleTime`（默认为 `0`），任何路由切换或组件重新挂载都会立即把所有已缓存查询重新请求一遍（例如在节点列表 ↔ 节点详情 ↔ 仪表盘间切换时，`/api/nodes`、`/api/users`、`/api/inbounds` 等在几秒内重复请求）。
  2. `request()` / `requestJSON()` 支持 `opts.signal`，但几乎所有 `useQuery` 的 `queryFn` 均未接收 `{ signal }` 并透传给 `request()`。当用户快速切换筛选条件（如流量页切换日期/Tab、日志页翻页）或离开页面时，已过期的慢请求仍会继续占用带宽与服务端 SQLite/聚合资源直至完成。
- 建议：
  1. 在 `main.tsx` 将默认 `staleTime` 设为合理值（如 `10_000` ms，对实时性要求高的查询单独覆写 `staleTime: 0`）。
  2. 逐步为重量级查询（`traffic.ts`、`stats.ts`、`audit.ts`、`conns.ts`、`nodes.ts`）的 `queryFn: ({ signal }) => requestJSON(..., { signal })` 透传 `signal`。
- 影响面/风险：涉及 `web/src/main.tsx` 及 `web/src/api/*.ts`；不触及契约文件、迁移或 Agent。
- 工作量：M

### WEB-10 `UserDetailPage` 为读取单用户汇总字段而 10s 全量轮询 `useUsers()`，且流量时间窗口被冻结
- 级别：P1 性能/数据
- 位置：`web/src/pages/UserDetailPage.tsx:130,143-149,263-264`
- 问题：
  1. `UserDetailPage` 在已调用 `useUser(userId)` 的情况下，又额外调用了 `useUsers()`（每 10s 拉取全量用户列表），仅为了在 L263 执行 `(usersListQ.data?.users ?? []).find((u) => u.id === userId)`。当用户数上百/上千时，在单个用户详情页停留会持续传输全量用户列表。
  2. L143 使用 `const [nowMin] = useState(() => Math.floor(Date.now() / 60_000) * 60)` 把查询窗口终点永久锁死在页面首次挂载的分钟，用户长时间停留在页面或手动刷新时，流量图永远不会推进到最新时间。
- 建议：
  1. 确认 `GET /api/users/:id` 与 `GET /api/users` 差异字段并补齐到单用户详情接口（见跨区问题），随后从 `UserDetailPage` 移除 `useUsers()`。
  2. 将 `nowMin` 改为随刷新或定时（如每分钟/切换 `range` 时）更新，或改为后端支持相对范围参数（`range=24h|30d`）。
- 影响面/风险：涉及 `web/src/pages/UserDetailPage.tsx`，补齐单用户字段需联动 `master`；不触及契约文件、迁移或 Agent。
- 工作量：M

### WEB-11 `SettingsPage` chunk 达 121 kB 且入口 `index.js` 同步打包 `AppLayout`/`LoginPage`（113 kB）
- 级别：P1 性能/数据
- 位置：`web/src/pages/SettingsPage.tsx:28-34`、`web/src/router.tsx:14,16`
- 问题：
  1. `SettingsPage.tsx` 同步静态导入了 `BackupSection`、`AlertsSection`、`AccountSecuritySection`、`SubSecuritySection`、`IpGeoSection`、`AgentReleaseSection`、`AboutSection` 等 7+ 个重型分区组件，使 `SettingsPage` 成为全站最大的业务 chunk（121.19 kB / 29.94 kB gz）。
  2. `router.tsx:14,16` 同步导入 `AppLayout`（含侧边栏、全局命令面板、通知/更新检查等）和 `LoginPage`，导致入口 chunk `index.js` 达 113.43 kB（30.17 kB gz）。即使用户只访问轻量级的 `/portal` 或 `/login`，首屏也必须下载整套管理后台壳代码。
- 建议：
  1. 将 `SettingsPage` 按分区（或分组 Tab）改为 `React.lazy` 懒加载，仅加载当前可见/展开的设置分区。
  2. 将 `AppLayout` 与 `LoginPage` 也改为 `React.lazy`，让 `/portal` 和 `/login` 的首屏入口包体积显著下降。
- 影响面/风险：涉及 `web/src/pages/SettingsPage.tsx`、`web/src/router.tsx`；需确认各路由过渡已有合适 `Suspense` fallback；不触及契约文件、迁移或 Agent。
- 工作量：M

### WEB-12 45+ 处 API 调用使用未校验的 `request<T>` 而非 Zod `requestJSON`
- 级别：P1 性能/数据
- 位置：`web/src/api/nodes.ts`（17 处）、`web/src/api/routing.ts`（16 处）、`web/src/api/traffic.ts`（7 处）、`web/src/api/auth.ts`（4 处）、`web/src/api/meta.ts`、`web/src/api/audit.ts`、`web/src/api/systemUpdate.ts`、`web/src/api/portal.ts`
- 问题：项目已经引入了 94 kB 的 `zod`（`vendor-zod`），并在部分接口使用 `requestJSON` 做运行时校验与空数组归一化；但仍有 45+ 处接口直接调用 `request<T>()` 仅做编译期类型断言。Go 后端未初始化的 `nil` 切片会序列化为 JSON `null`，一旦某个页面未写 `?? []` 就直接 `.map()` / `.filter()`，会在运行时抛出 `TypeError` 导致整页白屏。
- 建议：为高频与复杂嵌套响应（优先 `traffic.ts`、`routing.ts`、`nodes.ts`、`portal.ts`）补齐 Zod schema 并使用 `requestJSON`，对列表字段统一 `.nullable().transform((v) => v ?? [])` 或 `.default([])`。
- 影响面/风险：仅涉及 `web/src/api/*.ts`；不触及契约文件、迁移或 Agent。
- 工作量：L

### WEB-13 详情页切换至 `history` 等非概览标签页后，后台轮询与冗余查询仍持续运行
- 级别：P1 性能/数据
- 位置：`web/src/pages/NodeDetailPage.tsx:94-98`、`web/src/pages/ForwardDetailPage.tsx:71-82`、`web/src/pages/InboundDetailPage.tsx:63-69`、`web/src/pages/TrafficPage.tsx:135`
- 问题：
  1. `NodeDetailPage` 在任意 Tab（`inbounds`/`logs`/`settings`/`history`）下都持续请求 `useNodeMetrics`（15s 轮询）、`useNodeInbounds`、`useAgentReleases`。
  2. `ForwardDetailPage` 在 `detailTab === 'history'` 时仍继续 5s 轮询 `useAllConns({ node_id })` 并请求 `trafficQ`/`logsQ`。
  3. `InboundDetailPage` 同时拉取 `useInboundRelays(inboundId)` 与全集群中转列表 `useForwards({ kind: 'relay' })` 并在前端合并去重，且在 `history` Tab 下仍开启。
  4. `TrafficPage.tsx:135` 无条件调用 `useAllInbounds()`，尽管 `inboundNameMap` 仅在展示入站名称的 Tab（`inbounds`/`users`/`peaks`）中使用。
- 建议：按当前激活 Tab 传入 `enabled: detailTab === 'overview'`（或对应 Tab 条件），切换至非依赖 Tab 时自动暂停轮询与请求；`InboundDetailPage` 的双重中转拉取应由后端 `GET /api/inbounds/:id/relays` 返回完整关联列表后移除 `useForwards({ kind: 'relay' })`。
- 影响面/风险：涉及上述 4 个页面文件（实施 `NodeDetailPage` 时注意与并行节点页改动协调）；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-14 全站 15+ 查询采用 5s–15s 高频轮询，叠加页面请求密集
- 级别：P1 性能/数据
- 位置：`web/src/api/nodes.ts:461,496,530,538,551`、`web/src/api/conns.ts:61,74`、`web/src/api/users.ts:128`、`web/src/api/forwards.ts:169,181,215`、`web/src/api/routing.ts:401,410,494`、`web/src/api/stats.ts:55`、`web/src/api/accessRules.ts:38`
- 问题：管理端存在大量 5s–15s 固定轮询 Hook。虽然 TanStack Query 默认 `refetchIntervalInBackground: false` 会在后台页暂停，但在前台停留在 `DashboardPage` / `NodeDetailPage` / `ForwardDetailPage` 时，单页同时运行 4–6 个独立轮询器（5s + 10s + 15s + 30s），部分资源（如 `accessRules`、`routing` 规则、普通未升级状态下的 `useNodeUpgrade`）变更频率极低，却仍以 10s–15s 轮询。
- 建议：按数据实时性分级：
  - 配置类列表（`routing` 规则、`accessRules`、未升级状态的 `useNodeUpgrade`）取消无条件轮询或放宽至 60s+，依赖 mutation `invalidateQueries` 刷新；
  - 实时类（`conns`、`node status`）保持 5s–10s 并提供「暂停自动刷新」开关或仅在对应面板可见时开启。
- 影响面/风险：涉及 `web/src/api/*.ts`；不触及契约文件、迁移或 Agent。
- 工作量：M

### WEB-15 `ForwardDetailPage` 的 `trafficParams` 按秒级 `Date.now()` 计算，破坏缓存且停留不更新
- 级别：P1 性能/数据
- 位置：`web/src/pages/ForwardDetailPage.tsx:64-69`
- 问题：`useMemo(() => { const now = Math.floor(Date.now() / 1000); ... }, [range])` 每次切换 `range`（如 `24h` → `7d` → `24h`）都会生成精确到秒的新 `from`/`to`，导致 `queryKey` 每次都变化、永远无法命中 TanStack Query 缓存；同时在单一 `range` 下长时间停留页面时 `to` 永远不更新。
- 建议：将时间戳按粒度对齐（如小时粒度对齐到整分钟/5 分钟，天粒度对齐到整小时），并在手动刷新或定时刷新时更新对齐后的时间锚点，与 `DashboardPage` / `TrafficPage` 保持一致。
- 影响面/风险：仅涉及 `web/src/pages/ForwardDetailPage.tsx`；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-16 `fmtTime` 强制使用浏览器本地时区而非服务端配置时区，且 `relative` 误判未来时间
- 级别：P1 性能/数据
- 位置：`web/src/lib/format.ts:67-92`、`web/src/pages/TrafficPage.tsx:58-62`
- 问题：
  1. 后端支持在系统设置中配置全局 `timezone`（如 `Asia/Shanghai`），但 `fmtTime` 与 `TrafficPage` 的 `fmtDayTick` 直接调用 `d.getFullYear()` / `d.getHours()` 使用浏览器本地时区。当运维人员位于其他时区或浏览器时区与服务端设置不一致时，日志、流量按天分桶（`day`）与告警时间会出现跨天偏移。
  2. `fmtTime(..., 'relative')` 在 L77 写 `if (diff < 5) return '刚刚'`，当服务端时钟略快于浏览器导致 `diff < 0`（未来时间）时也被错误显示为「刚刚」（甚至未处理未来倒计时/时钟偏差提示）。
- 建议：从 `/api/meta` 或全局设置读取 `timezone`（缺省回退浏览器本地），在 `format.ts` 使用缓存的 `Intl.DateTimeFormat(locale, { timeZone })` 格式化时间；对 `diff < 0` 明确处理（如 `-5 <= diff < 5` 显示「刚刚」，`diff < -5` 显示绝对时间或「未来」）。
- 影响面/风险：涉及 `web/src/lib/format.ts`、`web/src/pages/TrafficPage.tsx` 及全局设置上下文；不触及契约文件、迁移或 Agent。
- 工作量：M

---

## P2 可维护性/体验

### WEB-17 批量升级节点存在两套并行 API 与 Hook
- 级别：P2 可维护性/体验
- 位置：`web/src/api/nodes.ts:435-440,514-524`、`web/src/api/systemUpdate.ts:75-88`、`web/src/pages/NodesPage.tsx:10,45`、`web/src/components/nodes/BatchUpgradeDialog.tsx:10,31`
- 问题：`nodes.ts` 定义了 `useBatchUpgradeNodes`（调用 `POST api/nodes/upgrade`），而 `systemUpdate.ts` 又定义了 `useBatchUpgradeNodesBatch`（调用 `POST api/nodes/upgrade-batch`），两个不同入口（`NodesPage` 与 `BatchUpgradeDialog`）分别调用了不同的后端接口和返回类型，增加维护成本且行为可能分叉。
- 建议：确认后端两个端点的定位与差异（见跨区问题），保留能力更完整的一个（`upgrade-batch` 返回 `skipped` 明细），统一收敛到一个 Hook 并废弃另一个。
- 影响面/风险：涉及 `web/src/api/nodes.ts`、`web/src/api/systemUpdate.ts`、`web/src/pages/NodesPage.tsx`、`web/src/components/nodes/BatchUpgradeDialog.tsx`；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-18 剪贴板复制逻辑在 8+ 文件重复实现，且缺少非 HTTPS 降级
- 级别：P2 可维护性/体验
- 位置：`web/src/pages/UserDetailPage.tsx`、`web/src/pages/portal/PortalPage.tsx`、`web/src/components/settings/AccountSecuritySection.tsx`、`web/src/components/nodes/NodeDetailHeader.tsx`、`web/src/components/nodes/NodeDiagDialog.tsx`、`web/src/components/users/UserAccessLogTab.tsx`、`web/src/components/ui/copy-button.tsx`、`web/src/components/ui/table.tsx`
- 问题：多处各自调用 `navigator.clipboard.writeText(...)`。ZProxy 常见通过内网 IP + HTTP 访问管理面板，在非安全上下文（非 `https://` 且非 `localhost`）下 `navigator.clipboard` 为 `undefined`，直接调用会报错导致复制功能失效；同时成功/失败提示和定时器清理逻辑在各处重复。
- 建议：在 `web/src/lib/clipboard.ts` 抽离统一的 `copyText(text): Promise<boolean>`（优先 `navigator.clipboard.writeText`，不可用时降级为临时 `textarea` + `document.execCommand('copy')`）及 `useCopyFeedback()` hook，替换各处手写实现。
- 影响面/风险：涉及 `web/src/lib/clipboard.ts`（新增）及上述页面/组件（跨 `ui` 区域）；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-19 二维码 SVG 生成逻辑在 3 个文件重复手写
- 级别：P2 可维护性/体验
- 位置：`web/src/pages/portal/PortalPage.tsx:41-73`、`web/src/components/settings/AccountSecuritySection.tsx`、`web/src/components/users/UserSubscriptionCard.tsx`
- 问题：三个位置分别导入 `qrcode-generator` 并手写相同的 `qr(0, 'M')` + 矩阵遍历拼 SVG `<rect>` 逻辑。
- 建议：抽离为共享组件 `web/src/components/ui/qr-code.tsx`（`<QRCodeSvg value={...} size={...} />`），统一错误级别、静区与无障碍 `role="img"` / `aria-label`。
- 影响面/风险：涉及上述 3 文件与新增 `qr-code.tsx`（跨 `ui` 区域）；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-20 `TrafficPage` 重复实现 `fmtGeo` 与 `fmtDayTick`
- 级别：P2 可维护性/体验
- 位置：`web/src/pages/TrafficPage.tsx:58-70`
- 问题：`TrafficPage.tsx` 自行定义了 `fmtDayTick`（与 `web/src/lib/format.ts` 的 `fmtTime(ts, 'md')` 重复）以及 `fmtGeo`（与 `web/src/lib/ipgeo.ts:152-169` 的 `formatGeoLocation` 重复），导致格式演进时容易不一致。
- 建议：删除 `TrafficPage.tsx` 中的重复函数，直接复用 `fmtTime` 与 `formatGeoLocation`。
- 影响面/风险：仅涉及 `web/src/pages/TrafficPage.tsx`；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-21 `RootComponent` 每次路由切换都重新注册全局 `setUnauthorizedHandler`
- 级别：P2 可维护性/体验
- 位置：`web/src/router.tsx:107-115`
- 问题：`useEffect` 依赖了 `[pathname]`，每次导航都会先注销再重新注册全局未授权回调。若在切换瞬间的微任务间隙有请求返回 401，存在极短的处理器空窗期。
- 建议：将 `useEffect` 依赖改为空数组 `[]`，在回调内部实时读取 `router.state.location.pathname`（或 `window.location.pathname`）。
- 影响面/风险：仅涉及 `web/src/router.tsx`；不触及契约文件、迁移或 Agent。
- 工作量：S

### WEB-22 多个核心页面与 API 文件体积过大（600–1100 行），维护与代码审查成本高
- 级别：P2 可维护性/体验
- 位置：`web/src/pages/TrafficPage.tsx`（1100 行）、`web/src/pages/SettingsPage.tsx`（1068 行）、`web/src/pages/UserDetailPage.tsx`（986 行）、`web/src/pages/ForwardDetailPage.tsx`（825 行）、`web/src/pages/PortalPage.tsx`（787 行）、`web/src/pages/InboundDetailPage.tsx`（761 行）、`web/src/api/nodes.ts`（679 行）、`web/src/pages/ForwardsPage.tsx`（665 行）、`web/src/pages/DashboardPage.tsx`（654 行）、`web/src/api/routing.ts`（602 行）
- 问题：单文件同时包含 7 个 Tab 的完整 JSX 表格与图表数据转换（如 `TrafficPage.tsx`）、或将节点 CRUD / 诊断 / 升级 / 指标 / 发布版本 5 个子域的 Schema + API + Hooks 混在同一文件（`api/nodes.ts`）。这既妨碍按 Tab 做路由/组件级懒加载，也容易在并行开发时引发高频合并冲突。
- 建议：
  - `TrafficPage` 按 7 个 Tab 拆分为 `pages/traffic/*.tsx` 子组件；
  - `SettingsPage` 拆出顶层导航壳 + 懒加载各 Section（与 WEB-11 合并实施）；
  - `api/nodes.ts` 按职责拆为 `nodes.ts`、`nodeUpgrade.ts`、`nodeDiag.ts`（通过 barrel 保持导入兼容）。
- 影响面/风险：纯结构重构，涉及拆分目标文件及相对导入；不触及契约文件、迁移或 Agent。
- 工作量：L

### WEB-23 `router.tsx` 模块加载期固化 `basepath`，与 `http.ts` 每次动态计算 `getAdminBasePath()` 不一致
- 级别：P2 可维护性/体验
- 位置：`web/src/router.tsx:404`、`web/src/api/http.ts:73`
- 问题：`router.tsx` 在模块顶层调用一次 `getAdminBasePath()` 传入 `createRouter({ basepath })`，而 `http.ts` 在每次调用 `apiURL()` 时重新解析 `window.location.pathname`。两者行为不一致，且在测试或动态导航场景下可能出现 Router 的 `basepath` 与 `apiURL` 前缀不同步。
- 建议：配合 WEB-02，在应用启动时从统一配置源解析并缓存 `ADMIN_BASE_PATH`，`router.tsx` 与 `http.ts` 共用同一只读值。
- 影响面/风险：涉及 `web/src/api/http.ts`、`web/src/router.tsx`；不触及契约文件、迁移或 Agent。
- 工作量：S

---

## 跨区问题

1. **自定义 `admin_path` 声明与 404/登录页隔离（`web` + `master`）**：关联 **WEB-02、WEB-23**。建议 `master` 在渲染 SPA `index.html` 时注入 `<meta name="zproxy-base" content="...">`（或在非管理入口下明确拒绝返回管理 SPA），彻底消除前端靠路径白名单猜 `admin_path` 的启发式逻辑。
2. **Dashboard 节点 Sparkline 批量接口（`web` + `master`）**：关联 **WEB-08**。建议 `master` 提供 `GET /api/nodes/metrics/batch?minutes=15` 或在 `/api/nodes` 响应中按参数附带近 15 分钟精简指标数组，消除前端 N+1 轮询。
3. **单用户详情接口补齐列表汇总字段（`web` + `master`）**：关联 **WEB-10**。建议检查 `GET /api/users/:id` 与 `GET /api/users` 字段差异，将缺失的实时/统计汇总字段合入单用户接口，使 `UserDetailPage` 不再轮询全量 `useUsers()`。
4. **节点批量升级接口收敛（`web` + `master`）**：关联 **WEB-17**。确认 `POST /api/nodes/upgrade` 与 `POST /api/nodes/upgrade-batch` 是否为历史遗留重复端点，若可合并则统一保留一个并在前端收敛。
5. **共享 `<QRCodeSvg>` 与剪贴板能力（`web` + `ui`）**：关联 **WEB-18、WEB-19**。抽离后的 `components/ui/qr-code.tsx` 与 `lib/clipboard.ts` 将同时被 `pages/` 与 `components/` 消费，实施时建议与 `ui` 区域批次对齐。

---

## 建议分批

| 批次 | 包含条目 | 说明与并行关系 |
|---|---|---|
| **Batch A（核心网络与安全稳定性，优先）** | WEB-01、WEB-03、WEB-04、WEB-05、WEB-06、WEB-07 | 纯前端改动、风险低、收益高；除 WEB-07 涉及 `NodeDetailPage.tsx` 需避开并行节点页改动外，其余均可单线快速落地 |
| **Batch B（`admin_path` 与路由一致性，需联调 Master）** | WEB-02、WEB-21、WEB-23 | **必须一起改**，且需与 `master` 的 HTML base 注入同步验收 |
| **Batch C（轮询、缓存与时间窗口优化）** | WEB-09、WEB-13、WEB-14、WEB-15、WEB-16 | 可与 Batch A 并行；其中 WEB-08、WEB-10 的前端短期缓解可先合入，后端批量/补齐接口就绪后再完成彻底清理 |
| **Batch D（包体积拆分与大文件重构）** | WEB-11、WEB-22 | **建议合并实施**（拆分 `SettingsPage` / `TrafficPage` 同时完成 `React.lazy` 懒加载），避免重复动同一批大文件 |
| **Batch E（类型安全与公共能力收敛）** | WEB-12、WEB-17、WEB-18、WEB-19、WEB-20 | 可拆为两条并行线：一条补齐 API Zod Schema（WEB-12、WEB-17），一条收口剪贴板/QR/格式化公共模块（WEB-18、WEB-19、WEB-20） |
