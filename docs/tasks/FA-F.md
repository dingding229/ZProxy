# ZProxy v1.0.0 发布前最终审核报告（FA-F：前端 `web/src`）

- **审核基线**：`.wt/w10`（`int19` `2b52c14`，`web/src` 共 288 个文件）
- **审核范围**：`web/src` 全部页面与用户门户、API 调用与错误处理、权限与路由隔离、表单校验、日志与错误上报、资源生命周期与构建产物体积
- **审核方式**：只读逐模块源码细读 + 全仓静态安全/并发/日志/资源泄漏扫描（未修改任何产品代码、未运行 `regress.sh`、未提交 git）
- **总体结论**：**高 0 项 | 中 2 项 | 低 4 项**（无发布阻断项，整体安全基线、错误处理、表单校验与产物体积均已达到 v1.0.0 发布标准）

---

## 一、发现汇总

| 编号 | 严重度 | 类别 | 文件:行号 | 一句话摘要 |
|---|---|---|---|---|
| **FA-F-01** | **中** | 日志泄露机密 | `web/src/components/inbounds/inboundFormSubmit.ts:153-155` | 开发协议模式下 `console.info` 打印未脱敏的入站完整 `payload`（含私钥/密码字段） |
| **FA-F-02** | **中** | 资源/生命周期 | `web/src/components/settings/BackupSection.tsx:226-233` | 备份上传恢复未向 `restoreFromUploadedBackup` 透传 `AbortSignal`，离开页面无法中止在途大文件上传 |
| **FA-F-03** | **低** | 日志/排障字段缺失 | `web/src/lib/errorReporter.ts:104-120` | 全局 `unhandledrejection` 上报 5xx `ApiError` 时未透传 `request_id`，运行问题库缺少关联请求号 |
| **FA-F-04** | **低** | 状态展示准确性 | `web/src/components/nodes/NodeOverviewTab.tsx:137-160` | 离线或从未上线节点的「访问控制模式」卡片未判在线态，默认显示「严格模式」 |
| **FA-F-05** | **低** | 错误提示误判 | `web/src/api/backup.ts:193-195`、`web/src/components/settings/BackupSection.tsx:243` | 任意 HTTP 403（含 WAF/CSRF/安全策略拦截）均被翻译为「当前管理员密码不正确」 |
| **FA-F-06** | **低** | 错误提示重复 | `web/src/pages/portal/PortalLoginPage.tsx:46` | 5xx 错误时 `ApiError` 已追加 `（错误编号 …）`，门户登录页未判重再次追加 `（请求 ID: …）` |

---

## 二、问题详情

### FA-F-01 [中] 开发协议模式下向浏览器控制台输出未脱敏入站 Payload
- **位置**：`web/src/components/inbounds/inboundFormSubmit.ts:153-155`
- **触发条件**：浏览器启用 `localStorage.zproxy_dev_protocols = '1'` 后，在入站表单提交一个未开放（`available=false`）的协议。
- **后果**：`console.info('[zproxy_dev_protocols] serialized payload:', payload)` 将完整 `payload` 直接打印到浏览器控制台，其中 `payload.settings` 包含明文凭据（如 REALITY `private_key`、TLS `key_pem`、SS2022 `server_key`、ShadowTLS `password`、Hysteria2 `obfs_password` 等），违反不得在日志中打印令牌/密码/密钥的要求。
- **建议修法**：删除该 `console.info`，或仅输出脱敏摘要（`tag`、`protocol`、`port` 及 `Object.keys(payload.settings)`）。

### FA-F-02 [中] 大文件备份上传恢复未透传 `AbortSignal`，卸载页面无法取消上传
- **位置**：`web/src/components/settings/BackupSection.tsx:226-233`（对应 API 定义 `web/src/api/backup.ts:80-103`）
- **触发条件**：管理员选择本地 `.db` / `.db.gz`（最大 512 MiB）执行上传恢复，上传尚未完成时切换路由离开设置页。
- **后果**：`restoreFromUploadedBackup` 已实现 `AbortSignal` 取消逻辑，但 `BackupSection.tsx:226` 未传入 `signal`。组件卸载后底层 `XMLHttpRequest` 仍在后台继续上传，并在结束后尝试更新状态与调用全局 `navigate({ to: '/login', replace: true })`。
- **建议修法**：在 `BackupSection` 使用 `uploadAbortRef` 管理 `AbortController`，组件卸载 `useEffect` 清理时自动调用 `abort()`，并在上传进度期间允许用户显式取消。

### FA-F-03 [低] 未捕获 5xx `ApiError` 上报 `error_logs` 时遗漏 `request_id`
- **位置**：`web/src/lib/errorReporter.ts:104-120`
- **触发条件**：前端发生未捕获的 5xx `ApiError` Promise rejection，经全局 `unhandledrejection` 监听器上报至 `/api/client-errors`。
- **后果**：调用 `reportClientError` 时未提取并传入 `(reason as ApiError).requestId`，导致后端运行问题库中该条前端错误记录的 `last_request_id` 为空，排障时无法直接关联主控对应 HTTP 日志。
- **建议修法**：若 `reason` 为带 `requestId` 的对象，透传 `request_id: reason.requestId`。

### FA-F-04 [低] 离线节点的「访问控制模式」卡片误显示「严格模式」
- **位置**：`web/src/components/nodes/NodeOverviewTab.tsx:137-160`
- **触发条件**：打开任意离线节点或刚创建从未上线节点的「节点详情 → 概览」页面。
- **后果**：同排的 CPU、活跃连接、访问日志占用卡片均在 `!node.online` 时展示 `—`，但「访问控制模式」卡片未检查 `node.online`；当 `access_control_effective_mode` 为空且 `access_control_degraded` 为 `false` 时直接落入 `else` 分支显示「严格模式」，可能误导管理员误判离线旧版节点的实际保护状态。
- **建议修法**：当 `!node.online && !node.access_control_effective_mode` 时展示 `—`（离线）。

### FA-F-05 [低] 备份接口任意 403 错误均被提示为「当前管理员密码不正确」
- **位置**：`web/src/api/backup.ts:193-195`、`web/src/components/settings/BackupSection.tsx:243`
- **触发条件**：备份保存、远程测试或恢复请求被外层反向代理、WAF 或后端安全策略返回 HTTP `403`（`err.code` 不是 `invalid_password` 或 `invalid_totp`）。
- **后果**：`err.status === 403 || err.code === 'invalid_password'` 会无条件返回“当前管理员密码不正确”，掩盖真实的权限/WAF 拦截原因。
- **建议修法**：仅在 `err.code === 'invalid_password'` 时提示密码错误；其他 `403` 保留后端或 `http.ts` 生成的权限/拦截提示（后端 `backup.go:208,284` 与 `backup_remote.go:334` 在密码错误时均明确返回 `code: "invalid_password"`）。

### FA-F-06 [低] 门户登录页 5xx 错误重复显示请求编号
- **位置**：`web/src/pages/portal/PortalLoginPage.tsx:46`（对比 `web/src/api/http.ts:131-134`、`web/src/pages/portal/portalUtils.ts:475`）
- **触发条件**：用户门户登录返回 HTTP `5xx` 且带 `X-Request-Id`。
- **后果**：`ApiError` 构造函数已自动向 `err.message` 追加 `（错误编号 ${requestId}）`，`PortalLoginPage.tsx:46` 未判重又追加 `（请求 ID: ${err.requestId}）`，导致界面出现两个重复编号。
- **建议修法**：仅在 `err.requestId && !err.message.includes(err.requestId)` 时追加编号。

---

## 三、已核验通过项与产物体积评估

### 1. 安全、权限与路由隔离
- **XSS 与链接安全**：全仓 288 文件无不安全 `dangerouslySetInnerHTML`；`web/src/status/main.ts` 全部动态字段均经 `esc()` 转义或走 `.textContent`；外部动态链接统一经 `safeHttpHref`（`web/src/lib/url.ts`）或 `safeReleaseHref`（`UpdateNoticeDialog.tsx`）白名单校验 `http:`/`https:`；二维码为纯 React SVG 渲染。
- **CSRF 与凭据存储**：全部管理/门户 API 统一 `credentials: 'include'` + `Content-Type: application/json`（上传恢复带 `X-ZProxy-Request: 1`）；`localStorage` 全部经 `safeGetItem`/`safeSetItem` 封装且不存放任何认证令牌或密码。
- **路由与会话边界**：`AuthenticatedShell` 与 `PortalPage` 仅在明确 `401` 时回退登录页，5xx/网络错误展示可重试错误态；自定义 `admin_path` 与 `portal_path` 隔离清晰；非会话 401 业务码（`invalid_credentials` / `invalid_password` / `invalid_totp` / `invalid_pending_token`）不会误触发全局登出。

### 2. 新增功能表单校验与并发一致性
- **SOCKS5 UDP 单端口与回退范围**（`Socks5Section.tsx`、`protocol/index.ts:98-184`）：`udp_port`（1–65535）、`udp_fallback_port_start/end`（1024–65535、同时填写、跨度 ≤ 256、不含主 UDP 端口）与后端 `inbound_validate_socks5.go` 完全一致。
- **访问控制模式**（`SettingsBasicFormCard.tsx`、`settingsFormSchema.ts`）：`access_control_remote_dns_compat` 正确映射 `strict` / `remote_dns_compat` 并接入脏表单保护。
- **批量操作与远程备份**（`UserBatchDialog.tsx`、`BackupRemoteCard.tsx`）：5xx/网络未知态锁定参数并仅允许只读查结果，防重复续期/加流量；远程备份表单加载态与脏表单保护完整。
- **资源与定时器清理**：全局 `QueryClient` 已配置 `refetchIntervalInBackground: false`；全部 `setInterval`、`addEventListener`、`EventSource`（`NodeLogsPanel.tsx` 含后台 30s 自动断开与 `pruneExpandedIds`）均在卸载时完整清理。

### 3. 构建产物体积评估（`web/vite.config.ts` & 近期 `vite build` 实测）
- **分包策略合理**：`vite.config.ts` 按 `vendor-react`、`vendor-tanstack`、`vendor-zod`、`vendor-forms`、`vendor-icons`、`vendor-ui` 稳定拆分长期缓存 vendor chunk；全部 20+ 页面、7 个设置分区、`InboundFormDialog`、`IPBlocksTab`、`qr-code` 均已按需懒加载。
- **关键产物体积（gzip）**：
  - 首屏核心：`vendor-react` 69.3 kB、`vendor-tanstack` 40.8 kB、`vendor-zod` 26.8 kB、`vendor-ui` 19.2 kB、`main.css` 13.8 kB、`main.js` 13.4 kB（合计约 ~183 kB gz）；
  - 独立状态页：`status.js` 7.7 kB + `status.css` 3.0 kB（轻量无 React 依赖）；
  - 按需重组件：`InboundFormDialog` 24.1 kB、`IPBlocksTab` 21.0 kB、`qr-code` 8.2 kB，均不阻塞首屏加载。
- **结论**：产物体积健康，无异常大依赖被错误打入首屏。
