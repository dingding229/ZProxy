# 预审报告：前端与部署（PREAUDIT-frontend）

- **审查对象**：`/Volumes/SSD/项目/ZProxy/.wt/w3`（`int19`，v0.0.19 集成分支）
- **审查范围**：`web/src/**`（全部管理端页面、用户门户、状态页、API 层、工具库、UI 组件）、`web/package.json`、`web/vite.config.ts`、`deploy/**`、`internal/master/install/**`、`scripts/fetch-*.sh`、`scripts/release/release.sh`、`.github/workflows/**`
- **审查方式**：全量只读代码审查 + 跨文件自反核验（未修改源码、未提交 git、未占用测试槽位）

## 统计总览

| 严重度 | 部署与 CI | 前端 | 合计 |
|---|---:|---:|---:|
| **高** | 5 | 7 | **12** |
| **中** | 3 | 16 | **19** |
| **低** | 2 | 16 | **18** |
| **合计** | **10** | **39** | **49** |
| **待确认** | 0 | 6 | **6** |

> 已核实无缺陷并排除的重点检查项：
> - **XSS**：全仓无 `dangerouslySetInnerHTML`；`web/src/status/main.ts` 对后端字段均经 `esc()` 或 `textContent` 输出；`UpdateNoticeDialog.tsx` 外链经 `safeReleaseHref()` 校验 `http:`/`https:` 协议。
> - **首包体积与代码拆分**：`web/src/router.tsx` 所有页面与 `AppLayout` 均已 `lazy()` 按需拆分；`web/vite.config.ts` 仅构建主应用与独立 `status` 入口，无明显首包臃肿缺陷。
> - **CSRF / TanStack Query 后台轮询**：写操作统一 `application/json`（`FormData` 附带 `X-ZProxy-Request: 1`）+ `credentials: 'include'`；TanStack Query v5 默认 `refetchIntervalInBackground: false`，仅手动 `setInterval` 变更 `queryKey` 的两处绕过了该保护（已分别报出）。

---

## 一、高严重度（12 条）

### DEP-01：`entrypoint.sh` 子进程监控依赖 `kill -0`，僵尸进程导致崩溃检测完全失效
- **文件:行号**：`deploy/docker/entrypoint.sh:194-197`
- **严重度**：高
- **触发条件**：Docker 容器正常运行期间，`zproxy-master` 或 `nginx` 任一子进程异常崩溃退出。
- **后果**：`zproxy-master` 与 `nginx` 均为 `entrypoint.sh` 的直接子进程（PID 1 是 `tini`，不收割 `entrypoint.sh` 的直接子进程）。监控循环仅 `wait` 了 `sleep 1`，从未收割业务子进程，崩溃的进程会长期处于僵尸态（`Z`）。Linux 上 `kill -0 <zombie_pid>` 仍返回 `0`，`while` 循环永不退出，容器停在半死状态，不会以非 0 退出触发 Docker `restart: unless-stopped` 重启。
- **建议修法**：循环中检查 `/proc/$pid/stat` 第 3 字段是否为 `Z`（或检测僵尸态），一旦发现任一子进程退出或变僵尸立即跳出循环，终止另一进程并以非 0 退出。

### DEP-02：非根 `ZPROXY_BASE_PATH` 下 `location ^~ ${BASE_PREFIX}/` 遮蔽自定义后台路径 API 正则
- **文件:行号**：`deploy/docker/entrypoint.sh:105`、`deploy/docker/nginx.conf.template:121`、`deploy/docker/docker-compose.yml:30`
- **严重度**：高
- **触发条件**：配置非根 `ZPROXY_BASE_PATH`（如 `/zp`）且配置了自定义 `admin_path`（或 `portal_path`），访问 `/zp/<admin_path>/api/...`（如备份上传、SSE 日志流、耗时诊断）。
- **后果**：Nginx 前缀修饰符 `^~` 命中后阻止后续正则匹配，导致 `nginx.conf.template:121` 的 `location ~ ^${BASE_PREFIX}/[A-Za-z0-9_-]+/api/` **完全失效**。请求落入 `entrypoint.sh:105` 的 `location ^~ /zp/`：
  1. 缺失 `proxy_request_buffering off`，大请求体落盘到 `/run/zproxy/client_body`，而 `docker-compose.yml:30` 为 `/run/zproxy` 仅分配 `tmpfs: size=32m`，上传 >32MB 备份直接 `500 No space left on device`（与 `ZPROXY_MAX_UPLOAD: 600m` 冲突）；
  2. 缺失 `proxy_buffering off` 与 `proxy_read_timeout 3600s`（回退 60s），破坏 SSE 实时流并截断超过 60s 的长请求；
  3. 缺失 `Upgrade` / `Connection` 转发头。
- **建议修法**：将 `deploy/docker/entrypoint.sh:105` 的 `location ^~ ${BASE_PREFIX}/` 改为普通前缀 `location ${BASE_PREFIX}/`（移除 `^~`）。

### DEP-03：容器内 Nginx 无条件覆盖 `X-Forwarded-Proto` 为 `$scheme`（恒为 `http`）
- **文件:行号**：`deploy/docker/nginx.conf.template:81,90,99,110,127,142,151,182,191`、`deploy/docker/entrypoint.sh:77,86,97,111`
- **严重度**：高
- **触发条件**：按 `docker-compose.yml` 推荐架构将容器置于外层 HTTPS 反代（Nginx/Caddy/Cloudflare）后，外层以 HTTP 转发至 8080 并传入 `X-Forwarded-Proto: https`。
- **后果**：容器内 Nginx 仅监听 HTTP，`$scheme` 恒为 `http`，`proxy_set_header X-Forwarded-Proto $scheme;` 覆盖掉外层的 `https`，导致主控 `auth.IsSecureRequest()` 恒为 `false`：
  1. 管理员与用户门户会话 Cookie 在 HTTPS 生产环境永远缺失 `Secure` 属性；
  2. 未配置 `public_url` 时自动生成的订阅链接与节点安装命令全部降级为 `http://`。
- **建议修法**：在 `nginx.conf.template` 的 `http` 块增加 `map $http_x_forwarded_proto $proxy_x_forwarded_proto { default $http_x_forwarded_proto; '' $scheme; }`，并将所有 `proxy_set_header X-Forwarded-Proto` 改为 `$proxy_x_forwarded_proto`。

### DEP-04：`scripts/release/release.sh` 编译 Agent 遗漏 `fetch-snell.sh` 与 `-tags snell_bundled` 并覆盖镜像内置 Agent
- **文件:行号**：`scripts/release/release.sh:104,148-165`
- **严重度**：高
- **触发条件**：使用 `scripts/release/release.sh <version>` 执行发版。
- **后果**：第 104 行编译 `./cmd/agent` 未运行 `scripts/fetch-snell.sh` 也未传 `-tags snell_bundled`（对比 `deploy/docker/Dockerfile:74,77` 与 `.github/workflows/release.yml:48,50`）；随后第 148-165 行又用该缺失 Snell 的产物覆盖 Docker 镜像内原本带 `snell_bundled` 的二进制，导致所有发版产物缺失内置 `snell-server`，Snell 协议不可用。
- **建议修法**：在步骤 `[2/5]` 编译前先执行 `bash scripts/fetch-snell.sh internal/agent/snell/bundled/bin`，并在第 104 行 `go build` 增加 `-tags snell_bundled`。

### DEP-05：OpenRC `supervise-daemon` 崩溃拉起时不执行 `start_pre()`，5 分钟自动回滚失效
- **文件:行号**：`deploy/agent/zproxy-agent.openrc:5,11,24-26`
- **严重度**：高
- **触发条件**：Alpine/OpenRC 节点执行在线升级后，新版本 `zproxy-agent` 在 5 分钟确认窗口内崩溃退出。
- **后果**：`switchoverOpenRC()` 退出前写入 `PhaseUnconfirmed`，`supervise-daemon` 崩溃重启时直接重跑 `command` 而不重新调用 `start_pre()`，导致 `-check-rollback` 永不触发，节点按 `respawn_delay=2` 无限崩溃循环；反之管理员在升级后 5 分钟内手动执行 `rc-service zproxy-agent restart` 却会触发 `start_pre()` 误回滚。
- **建议修法**：不要依赖 OpenRC `start_pre()` 执行 `-check-rollback`，改为由 `supervise-daemon` 每次拉起都会执行的包装脚本或进程启动早期逻辑判断回滚（区分「切换后首次启动」与「崩溃重启」）。

### FE-01：`useMe()` 参数语义错位，自定义 `admin_path` 下访问门户误发管理员认证并 401 跳 404
- **文件:行号**：`web/src/router.tsx:212`、`web/src/api/auth.ts:143-150`
- **严重度**：高
- **触发条件**：配置自定义 `admin_path` 后，未登录管理员的浏览器访问根路径 `/`（期望渲染用户门户），或在 `portalCfgQ` 尚未加载完成时访问未注入 `<meta name="zproxy-app" content="admin">` 的页面。
- **后果**：`AuthenticatedShell` 调用 `useMe(!isCustomPortal && !isCustomAdminHidden && !waitingPortalCfg)` 意图控制 `enabled`，但 `useMe` 签名实为 `useMe(skipAuthRedirect = true)`。当条件为 `false` 时，不仅**不会禁用查询**，反而以 `skipAuthRedirect = false` 立即发出 `GET api/auth/me`；收到 `401` 后 `http.ts:178-184` 触发 `onUnauthorized()`，`router.tsx:121-128` 见当前路径（如 `/`）非 `/login` 且非 `/portal*`，直接跳转 `/login` 并显示「页面不存在」。
- **建议修法**：调整 `useMe` 签名显式支持 `enabled` 与 `skipAuthRedirect`（如 `useMe(options?: { enabled?: boolean; skipAuthRedirect?: boolean })`），在 `router.tsx:212` 传入 `enabled: !isCustomPortal && !isCustomAdminHidden && !waitingPortalCfg` 与 `skipAuthRedirect: true`。

### FE-02：「流量明细 → 访问统计」完全忽略 DateRangePicker 预设时间范围（本月 / 近 30 天 / 上月）
- **文件:行号**：`web/src/pages/TrafficPage.tsx:174-184`、`web/src/components/common/dateRange.ts:18-36`、`web/src/api/accessStats.ts:15-26`
- **严重度**：高
- **触发条件**：在「流量明细」页切换到「访问统计」页签，并切换顶部时间范围预设（「本月」/「近 30 天」/「上月」）。
- **后果**：`dateRangeToQueryParams` 对非 `custom` 预设仅返回 `{ range }`、`from`/`to` 均为 `undefined`；`TrafficPage` 仅向 `AccessStatsPanel` 透传 `from`/`to` 且 `api/accessStats.ts` 不支持 `range`。结果切换三大常用预设时发出完全相同的无时间范围请求，数据永不随预设变化。
- **建议修法**：在 `dateRange.ts` 提供将预设解析为具体 Unix 秒 `[from, to]` 的函数（如 `resolveDateRangeTimestamps`），并在 `TrafficPage.tsx` 传给 `AccessStatsPanel`。

### FE-03：「编辑入站」按钮在「历史」Tab 下点击无反应，切回「概览」后意外弹出
- **文件:行号**：`web/src/pages/InboundDetailPage.tsx:254,279-281,412-418`
- **严重度**：高
- **触发条件**：在入站详情页切换到「历史」Tab（`detailTab === 'history'`），点击顶部「编辑入站」按钮。
- **后果**：`<InboundFormDialog open={editInboundOpen} ... />` 位于 `detailTab !== 'history'` 分支内，在「历史」Tab 下点击只将 `editInboundOpen` 设为 `true` 但弹窗未挂载、毫无反应；切回「概览」Tab 时编辑弹窗突然自动弹出。
- **建议修法**：将 `<InboundFormDialog>` 移出 `detailTab === 'history'` 条件分支，放到外层与其他弹窗同级。

### FE-04：带 `probe_target` 参数进入节点详情页后，延迟图表下拉框无法切换目标
- **文件:行号**：`web/src/components/nodes/NodeLatencySection.tsx:39-47`
- **严重度**：高
- **触发条件**：从线路质量矩阵跳转至 `/nodes/$nodeId?probe_target=X`，再在「延迟与丢包」卡片的下拉框中切换其他探测目标。
- **后果**：`useEffect` 依赖 `targetId` 且首行无条件执行 `if (initialTargetId && eligibleTargets.some(...)) { setTargetId(String(initialTargetId)); return }`，每次选择新目标都会立即被强制重置回 `initialTargetId`。
- **建议修法**：用 `useRef` 记录上次已应用的 `initialTargetId`，仅在 `initialTargetId` 变化且未应用过时初始化一次，移除对 `targetId` 的循环覆盖。

### FE-05：独立模式「新建转发」监听端口输入框无法清空或先删后输
- **文件:行号**：`web/src/components/forwards/AddRelayDialog.tsx:283-290,307`
- **严重度**：高
- **触发条件**：在 `/forwards` 点击「新建转发」（`isStandalone = true`），待端口建议接口自动填入建议端口后，用户清空端口框（期望「留空自动分配」）或全选退格准备输入新端口。
- **后果**：`useEffect` 依赖 `singlePort` 且在 `if (sug && !singlePort)` 时立即写回 `String(sug.port)`，导致无法留空自动分配，全选退格再输新端口会拼成错误数字（如 `184439000`）。
- **建议修法**：用 `useRef` 记录当前 `(relayNodeId, targetInboundId)` 是否已自动填充过建议端口，移除 `singlePort` 依赖，切换节点/目标时再重置 ref。

### FE-06：路由方案有未保存草稿时套用预设模板，新规则不显示且点保存会静默覆盖删除
- **文件:行号**：`web/src/components/routing/RouteSetsTab.tsx:98-117,251-270,472-481`
- **严重度**：高
- **触发条件**：在「路由方案」修改任意规则使 `dirty === true`，点击「快速套用模板」并在确认框点「继续」。
- **后果**：`executeApplyTemplate` 往服务端追加模板规则并刷新数据，但未重置 `dirty` / `dirtyRef.current`。服务端新数据回来后 `useEffect` 在第 104 行因 `dirtyRef.current === true` 直接跳过同步，模板规则在界面完全不可见；若随后点击「保存并热下发」，旧 `draftRules` 全量提交会静默覆盖删除刚追加的模板规则。
- **建议修法**：确认丢弃草稿套用模板（或 `executeApplyTemplate` 成功）时同步执行 `dirtyRef.current = false` 与 `setDirty(false)`。

### FE-07：出站连通性测试弹窗每 10 秒被 `useNodes()` 轮询清空结果与用户输入
- **文件:行号**：`web/src/components/routing/OutboundTestDialog.tsx:24,32-43`（关联 `web/src/api/nodes.ts:155-167`）
- **严重度**：高
- **触发条件**：打开任意出站的「出站连通性测试」弹窗并停留超过 10 秒（节点升级期间为 3 秒）。
- **后果**：`useNodes()` 每 10s 轮询返回新数组引用，触发 `useEffect(..., [outbound, nodes])` 重复执行，清空用户正在查看的 `result` / `errMsg`、清空正在输入的 `testUrl` 并重置 `nodeId`。
- **建议修法**：将表单重置 `useEffect` 改为仅依赖 `outbound?.id`，仅在 `nodeId` 为空时从 `nodes` 补全默认值。

---

## 二、中严重度（19 条）

### DEP-06：安装脚本升级/重装时扫描全量历史日志造成假阳性，且 `START_TS` 采样过晚
- **文件:行号**：`internal/master/install/install-agent.sh.tmpl:340,351`
- **严重度**：中
- **触发条件**：在已运行过 Agent 的节点上重新运行 `install-agent.sh` 升级或更换 `--token`。
- **后果**：第 351 行 `grep -q "connected to master" "${LOG_DIR}/agent.log"` 匹配整个历史日志，即便新进程崩溃或 token 鉴权失败也会在第 1 秒误报成功；第 340 行 `START_TS` 在服务重启之后采样，若 Agent 先写完 `connected` 文件则 `CONN_TS >= START_TS` 误判为未连接。
- **建议修法**：将 `START_TS="$(date +%s)"` 移到服务重启前；改为仅检查重启后新增的日志行或直接以 `connected` 文件时间戳为准。

### DEP-07：安装脚本更新 `--token` 缺失 `token:` 行时静默失败，且存在 `awk -v` 转义与未加引号 YAML 风险
- **文件:行号**：`internal/master/install/install-agent.sh.tmpl:291-302,308-319`
- **严重度**：中
- **触发条件**：已有 `/etc/zproxy-agent/config.yaml` 缺少顶层 `token:` 行，或 `--token` / `--data-dir` 含反斜杠 `\`、`: `、`#` 等字符。
- **后果**：缺 `token:` 行时 `awk` 无匹配导致新 token 未写入；`awk -v` 会转义反斜杠破坏令牌；未加引号的 YAML 值遇到特殊字符会破坏配置文件语法。
- **建议修法**：`awk` 通过 `ENVIRON["NEW_TOKEN"]` 读取令牌并在 `END` 块处理未匹配时追加；写入 YAML 字符串统一使用单引号安全转义。

### DEP-08：预发布 tag `master-vX.Y.Z-rc.1` 覆盖稳定版 `X.Y` Docker 镜像标签
- **文件:行号**：`.github/workflows/docker.yml:156`
- **严重度**：中
- **触发条件**：推送带预发布后缀的 tag（如 `master-v1.2.0-rc.1`）。
- **后果**：第 157 行用 `is_prerelease == 'false'` 保护了 `latest`，但第 156 行生成 `major_minor`（如 `1.2`）标签时遗漏该条件，预发布构建直接覆盖生产环境拉取的 `1.2` 标签。
- **建议修法**：第 156 行 `enable=` 补充 `&& steps.prep.outputs.is_prerelease == 'false'`。

### FE-08：`usePortalLogout` 仅在 `onSuccess` 清缓存且 `PortalPage` 静默吞错，失败时无法退出；正常退出误删 `portal/config`
- **文件:行号**：`web/src/api/portal.ts:207-221`、`web/src/pages/portal/PortalPage.tsx:69-76`
- **严重度**：中
- **触发条件**：(1) 门户会话已过期或网络/服务端 5xx 时用户点击「退出登录」；(2) 正常点击「退出登录」。
- **后果**：(1) `usePortalLogout` 设了 `skipAuthRedirect: true` 且仅在 `onSuccess` 清缓存，`PortalPage.tsx:73` 又 `catch {}` 静默吞错，导致登出失败时无任何提示且用户卡在已登录界面无法退出；(2) 正常退出时 `removeQueries({ queryKey: ['portal'] })` 会误删 `['portal', 'config']` 引起闪烁，并促使已挂载 `usePortalMe()` 立刻多发一次 401 请求。
- **建议修法**：改用 `onSettled` 执行 `qc.setQueryData(portalKeys.me, null)` 并仅移除非 `config`/非 `me` 的门户查询；失败时 `toast.error` 提示。

### FE-09：用户门户 5 个敏感操作硬编码 `skipAuthRedirect: true`，会话过期后不跳转登录页
- **文件:行号**：`web/src/api/portal.ts:247-289,333-375`、`web/src/api/http.ts:178-184`
- **严重度**：中
- **触发条件**：门户会话已过期或被踢出后，用户在「账号安全」提交改密/开启或关闭 TOTP，或在「订阅」页提交「更换订阅链接」。
- **后果**：后端 `withPortalAuth` 在会话失效时同样返回 HTTP 401，但 `skipAuthRedirect: true` 跳过了 `onPortalUnauthorized()`，用户停留在失效页面无法自动回登录页。
- **建议修法**：在 `http.ts` 解析 JSON 错误体后再判定 401：仅当 `code` 为 `invalid_credentials` / `invalid_totp` 时跳过登出重定向，会话失效类 401 照常触发 `onPortalUnauthorized()`。

### FE-10：「流量明细 → 连接 IP」切换预设时间范围不重置页码，可卡死在空页且无翻页按钮
- **文件:行号**：`web/src/pages/TrafficPage.tsx:165-170`、`web/src/pages/traffic/TrafficExtraTabs.tsx:115-137`
- **严重度**：中
- **触发条件**：在「连接 IP」翻到第 2 页及以上（`ipPage >= 1`），切顶部日期预设且新区间总条数 `<= 50`。
- **后果**：`key` 漏了 `baseParams.range`，`ipPage` 不重置导致请求空页；第 115 行仅在 `total > 50` 时渲染翻页栏，「上一页」消失导致卡死。
- **建议修法**：`key` 加入 `baseParams.range`，并将翻页栏显示条件改为 `(ipsQ.data?.total ?? 0) > 50 || ipPage > 0`。

### FE-11：实时连接页已关闭连接残留在 `selected` 中，批量操作栏卡死无响应
- **文件:行号**：`web/src/pages/ConnectionsPage.tsx:41,172-180,303-315`
- **严重度**：中
- **触发条件**：勾选若干连接后等待 5 秒刷新，这些连接自然断开消失。
- **后果**：`selected` Set 未清理，顶部蓝条仍显示「已选中 N 条连接」，点击「批量断开」因过滤后 `targets.length === 0` 直接 `return`，按钮无任何反应。
- **建议修法**：基于 `allConns` 派生 `validSelected` 用于计数展示与批量操作。

### FE-12：流量明细 6 张宽表格在 390px 移动端缺少横向滚动与移动端卡片，列挤压/文字重叠溢出
- **文件:行号**：`web/src/pages/traffic/TrafficUsersInboundsTabs.tsx:61,190`、`web/src/pages/traffic/TrafficExtraTabs.tsx:75,182,230,302,416`、`web/src/components/ui/table.tsx:8-9`
- **严重度**：中
- **触发条件**：在 390px 移动端打开「流量明细」的按用户 / 按入站 / 连接 IP / 网速峰值 / 转发 / 未归属页签。
- **后果**：`Table` 使用 `table-fixed` 且容器仅 `<div className="w-full">` 无 `overflow-x-auto` 也无移动端卡片视图，5–7 列在 390px 下被严重挤压，带 `whitespace-nowrap` 的日期/时间列溢出并与邻列文字重叠。
- **建议修法**：外层容器加 `overflow-x-auto` 并给 `<Table>` 加合理 `min-w-[640px]`，或参照 `TrafficServersTab` 补充移动端卡片视图。

### FE-13：实时连接与用户列表无分页/虚拟化且高频轮询
- **文件:行号**：`web/src/pages/ConnectionsPage.tsx:104,352,429`、`web/src/pages/UsersPage.tsx:38,174,345`、`web/src/pages/users/UserOnlineConnsCard.tsx:69,137,196`
- **严重度**：中
- **触发条件**：活跃连接数或用户数达到数百至上千条。
- **后果**：每 5 秒（连接）/ 10 秒（用户）全量重渲染全部 DOM 行（含 `IpWithGeo`、`Checkbox`、`QuotaProgressBar` 等子组件），主线程卡顿掉帧。
- **建议修法**：增加前端分页或虚拟滚动（如 `@tanstack/react-virtual`），或改为服务端分页。

### FE-14：`useKickUserOnlineIP` 缓存失效 queryKey 写错且未失效 `['conns']`
- **文件:行号**：`web/src/api/accessRules.ts:48-50`（对照 `web/src/api/users.ts:18-23`）
- **严重度**：中
- **触发条件**：在用户详情「限制与规则」页签点击「踢出 (10m)」。
- **后果**：失效了 `['users', userId]` 而非真实的 `['users', 'detail', userId]`，且未失效 `['conns']`，导致用户详情顶部在线连接数与概览在线连接卡片陈旧。
- **建议修法**：改为失效 `['users', 'detail', userId]`、`['users', 'list']` 与 `['conns']`。

### FE-15：修改/删除入站与删除节点后未失效 `['forwards']` 缓存
- **文件:行号**：`web/src/api/inbounds.ts:145-173`、`web/src/api/nodes.ts:336-347`
- **严重度**：中
- **触发条件**：停用/启用/修改入站端口、删除带级联转发的入站，或删除节点。
- **后果**：`useUpdateInbound`、`useDeleteInbound`、`useDeleteNode` 均未失效 `['forwards']`，`ForwardsPage` / `DashboardPage` 仍显示已级联删除或状态过时的转发（最长 30 秒）。
- **建议修法**：在上述 3 个 mutation 的 `onSuccess` 中补充 `void qc.invalidateQueries({ queryKey: ['forwards'] })`。

### FE-16：转发详情页后台标签页每分钟仍触发新请求，且前台每分钟图表闪烁骨架屏
- **文件:行号**：`web/src/pages/ForwardDetailPage.tsx:63-82,472-474`
- **严重度**：中
- **触发条件**：打开 `/forwards/$forwardId` 概览页保持打开或切至后台标签页超过 1 分钟。
- **后果**：`setInterval` 未检查 `document.visibilityState === 'visible'`，每 60s 更新 `nowMin` 生成新 `queryKey` 绕过 TanStack Query 后台暂停轮询保护；且 `useForwardTraffic` 未设 `placeholderData: keepPreviousData`，前台图表每分钟闪烁一次 `<Skeleton>`。
- **建议修法**：`setInterval` 中检查 `document.visibilityState === 'visible'`（配 `visibilitychange` 切回同步），并为 `useForwardTraffic` 增加 `placeholderData: keepPreviousData`。

### FE-17：同类型详情页切换实体 ID 时未重置局部状态
- **文件:行号**：`web/src/router.tsx:345,408,427`、`web/src/pages/ForwardDetailPage.tsx:54`、`web/src/components/nodes/NodeDiagDialog.tsx:148`、`web/src/components/nodes/NodeRoutingCard.tsx:19-29`
- **严重度**：中
- **触发条件**：在同一路由模板下直接切换不同实体（如 `/nodes/1` → `/nodes/2`、`/inbounds/1` → `/inbounds/2`、`/forwards/1` → `/forwards/2`）。
- **后果**：`ForwardDetailPage` 保留上一条转发的 `cursorStack` 导致连接日志错页；`NodeDiagDialog` 的 `runDiag.data` 显示上一台节点的自检报告；`NodeRoutingCard` 在两节点 `route_set_id` 相同时保留上一节点的未保存脏值。
- **建议修法**：在 `router.tsx` 渲染详情页时传 `key={id}`（或各组件监听 ID 变化重置 state / `runDiag.reset()`）。

### FE-18：多处启用/停用按钮缺少 `disabled={isPending}`，快速双击可重复提交
- **文件:行号**：`web/src/pages/InboundDetailPage.tsx:311`、`web/src/pages/forwards/ForwardsListSections.tsx:190,329`
- **严重度**：中
- **触发条件**：弱网下快速双击入站停用提示条中的「立即启用」，或移动端转发卡片的「启用/停用」按钮。
- **后果**：并发发出多次启停请求，产生重复审计日志或状态竞态（桌面端对应按钮均已有 `disabled` 防护）。
- **建议修法**：分别补充 `disabled={updateInboundMut.isPending}` 与 `disabled={isTogglePending}`。

### FE-19：`InboundFormDialog` 大量字段修改未传 `shouldDirty: true`，未保存拦截失效
- **文件:行号**：`web/src/components/inbounds/InboundFormDialog.tsx:230,275,291,365,379,395,468,509,516` 及协议/传输/安全子组件（`TlsSecuritySection.tsx:59,172,212,229`、`RealitySecuritySection.tsx:414,444` 等）
- **严重度**：中
- **触发条件**：打开新建或编辑入站弹窗，修改名称、端口、监听地址、访问日志开关或任意协议/传输/TLS 参数后按 `Esc` 或点遮罩。
- **后果**：React Hook Form 的 `setValue` 默认不标记 `isDirty`，`<Dialog dirty={form.formState.isDirty}>` 保持 `false`，弹窗直接关闭无提示，修改丢失。
- **建议修法**：所有用户交互调用的 `form.setValue(...)` 统一传入 `{ shouldDirty: true }`。

### FE-20：访问规则表单在 `plan` 与 `user` 作用域间切换时不重置 `scopeID`
- **文件:行号**：`web/src/pages/accessRules/AccessRuleFormDialog.tsx:155-159`
- **严重度**：中
- **触发条件**：编辑一条 `scope_type === 'plan'`（如 `scope_id = 2`）的规则，将作用域切为「指定用户」（或反向）。
- **后果**：仅在 `next === 'global'` 时调用 `onScopeIDChange(0)`，跨 `plan`/`user` 切换保留旧 `scopeID`，静默选中同 ID 的另一类实体（把套餐 #2 误绑为用户 #2）或提交不存在的 ID。
- **建议修法**：`next !== scopeType` 时统一调用 `onScopeIDChange(0)`。

### FE-21：IP 屏蔽「待确认」末页删空后未回退页码，被困空态页无法返回上一页
- **文件:行号**：`web/src/components/ipblocks/IPBlockCandidatesCard.tsx:42,54,174-184,380`
- **严重度**：中
- **触发条件**：待确认记录 >20 条，翻到末页并对该页最后一条点击「忽略」或「加入白名单」。
- **后果**：缺少类似 `IPBlocksTab.tsx:139-143` 的 `page > totalPages` 回退逻辑，删除后 `items` 为空直接进 `<EmptyState>` 且不渲染分页栏，用户卡在空页看不到前页记录也无法返回。
- **建议修法**：补充 `useEffect` 在 `candidatesQ.data && page > totalPages` 时调用 `setPage(totalPages)`。

### FE-22：IP 屏蔽列表切换搜索/筛选条件后未清空 `selectedIds`，批量删除会误删隐藏项
- **文件:行号**：`web/src/components/ipblocks/IPBlocksTab.tsx:99,192-202,289-342`
- **严重度**：中
- **触发条件**：勾选若干屏蔽规则后，修改搜索词、来源或状态筛选，再点「批量删除 (N)」。
- **后果**：`selectedIds` 未随筛选清空，会一并删除当前已不可见的屏蔽规则，造成误解封。
- **建议修法**：筛选条件变更时重置 `setSelectedIds([])`，或仅操作当前可见项。

### FE-23：系统设置 5 个数值字段未渲染校验错误且跨分组共用完整 Schema，清空点保存无任何反馈
- **文件:行号**：`web/src/pages/settings/SettingsBasicFormCard.tsx:62-63,392-437,495-525`
- **严重度**：中
- **触发条件**：清空 `sub_leak_window_hours` / `sub_leak_ip_threshold` / `sub_leak_country_threshold` / `config_history_max_per_object` / `config_history_max_days` 后点击「保存」；或任一隐藏分组字段值不合法。
- **后果**：原生校验放行、`valueAsNumber` 产生 `NaN` 导致 Zod 拦截提交，但页面无任何红字错误与 toast，表现为保存按钮无响应。
- **建议修法**：补齐 5 个字段的 `formState.errors.*` 展示，并按分组拆分 Zod 子 schema。

---

## 三、低严重度（18 条）

### DEP-09：`docker.yml` 手动 `workflow_dispatch` 开启 `push: true` 未生成 tag，非 `main` 分支必败
- **文件:行号**：`.github/workflows/docker.yml:152-158`
- **严重度**：低
- **触发条件**：在非 `main` 分支触发 `workflow_dispatch` 且 `push: true`；或在 `main` 分支自定义 `inputs.version` 并 `push: true`。
- **后果**：非 `main` 分支 5 条 tag 规则全为 `false` 导致 `build-push-action` 失败；`main` 分支自定义版本号不会生成对应 tag。
- **建议修法**：增加 `type=raw,value=${{ steps.prep.outputs.version }},enable=${{ github.event_name == 'workflow_dispatch' }}`。

### DEP-10：安装脚本跨分区 `mv -f` 非原子替换且未备份 `.prev`
- **文件:行号**：`internal/master/install/install-agent.sh.tmpl:285-286`
- **严重度**：低
- **触发条件**：`/tmp` 与 `/usr/local/bin` 位于不同文件系统，覆盖升级运行中的 Agent。
- **后果**：跨文件系统 `mv` 退化为拷贝+删除，中途失败残留损坏二进制；且未保留 `.prev` 备份无法手动回退。
- **建议修法**：先拷贝到同目录 `${BIN_PATH}.new`、`chmod 755`，备份旧文件至 `${BIN_PATH}.prev`，再同目录原子 `mv -f`。

### FE-24：重置用户协议凭据后未失效该用户的订阅预览缓存
- **文件:行号**：`web/src/api/users.ts:177-188`
- **严重度**：低
- **触发条件**：查看订阅预览后点「重置协议凭据」，10 秒内再次打开预览。
- **后果**：展示旧 UUID/密码/密钥。
- **建议修法**：`useResetUserCredentials` 的 `onSuccess` 补充 `qc.invalidateQueries({ queryKey: ['users', 'subscription', id] })`。

### FE-25：访问规则变更未失效用户维度的生效规则缓存
- **文件:行号**：`web/src/api/accessRules.ts:56-59,122-161`
- **严重度**：低
- **触发条件**：查看某用户生效规则后增删改排序访问规则，10 秒内返回该用户详情页。
- **后果**：`byUser` 的 key 前缀为 `['users', ...]`，4 个变更 hook 仅失效 `['access-rules']`，展示旧规则。
- **建议修法**：将 `accessRuleKeys.byUser` 统一到 `['access-rules', 'user', userId]`。

### FE-26：`AppLayout` 直接访问 `localStorage` 未使用安全封装
- **文件:行号**：`web/src/components/AppLayout.tsx:70,105`
- **严重度**：低
- **触发条件**：浏览器禁用站点存储（严格隐私模式/受限 iframe）或存储配额满时渲染管理端。
- **后果**：`useState` 初始化同步抛 `SecurityError` 且无 ErrorBoundary，管理端白屏。
- **建议修法**：改用 `@/lib/storage` 的 `safeGetItem` / `safeSetItem`。

### FE-27：「为用户开通套餐」弹窗打开即误判 `dirty=true`
- **文件:行号**：`web/src/components/users/UserPlanDialogs.tsx:116`、`web/src/components/users/UserPlansCard.tsx:92`
- **严重度**：低
- **触发条件**：打开「开通套餐」弹窗不做任何修改直接点取消或按 Esc。
- **后果**：初始优先级为 `String(userPlans.length)`（如 `'0'`），但判断写死 `grantPriority !== '100'`，总是误弹未保存确认框。
- **建议修法**：以初始优先级为基准或改用 `useModalDirty`。

### FE-28：用户详情「流量分布」卡片在后台标签页仍每 60 秒触发新网络请求
- **文件:行号**：`web/src/pages/users/UserTrafficAndInboundsGrid.tsx:43-55`
- **严重度**：低
- **触发条件**：打开用户详情概览后切到后台标签页。
- **后果**：`setInterval` 未检查 `document.hidden`，每 60s 改变 `queryKey` 持续发 `/api/stats/traffic`。
- **建议修法**：回调内判断 `if (document.hidden) return` 并监听 `visibilitychange` 切回同步。

### FE-29：`AccessStatsPanel`「按次数」柱状图 Tooltip 文案错误且单柱左偏
- **文件:行号**：`web/src/components/access/AccessStatsPanel.tsx:35-43,218-224`、`web/src/components/charts/BarChart.tsx:138-162,188-199`
- **严重度**：低
- **触发条件**：访问统计按天趋势选择「按次数」并悬停查看柱子。
- **后果**：将 `count` 塞入 `down` 且 `stacked={false}`，柱子半宽左偏且 Tooltip 显示「下行 N 次 / 上行 0 次 / 合计 N 次」。
- **建议修法**：为 `BarChart` 增加单序列模式与自定义标签。

### FE-30：`UserAccessLogTab` 在「统计」视图下计数陈旧且刷新无效
- **文件:行号**：`web/src/components/users/UserAccessLogTab.tsx:123,142-146,230-238,302-304`
- **严重度**：低
- **触发条件**：用户详情访问记录切换到「统计」视图并点击刷新。
- **后果**：右上角仍显示明细条数 `entries.length`；刷新调已禁用的 `accessQ.refetch()` 无法刷新统计面板（非 stats 视图同秒改 `anchorNowSec` 还会多发一次请求）。
- **建议修法**：`view === 'stats'` 时隐藏明细计数并交给 `AccessStatsPanel` 刷新；`handleRefresh` 仅在秒数未变时 `refetch()`。

### FE-31：移动端节点列表与入站列表在筛选结果为空时渲染空白区域
- **文件:行号**：`web/src/pages/nodes/NodesMobileList.tsx:23`、`web/src/pages/inbounds/InboundsTable.tsx:224`
- **严重度**：低
- **触发条件**：`< md` 移动端搜索或筛选结果为空。
- **后果**：移动端分支未判空直接渲染空 `div`，用户看到空白页。
- **建议修法**：补充空状态提示文案。

### FE-32：390px 移动端长节点名缺少 `min-w-0` / `truncate` 导致挤压溢出
- **文件:行号**：`web/src/pages/nodes/NodesMobileList.tsx:35-48`、`web/src/pages/dashboard/DashboardNodeHealthSection.tsx:141-144`
- **严重度**：低
- **触发条件**：390px 移动端展示超长无空格节点名。
- **后果**：右侧状态 Badge 被挤出卡片边界或水平溢出。
- **建议修法**：标题容器加 `min-w-0 flex-1`，节点名加 `truncate`，Badge 加 `shrink-0`。

### FE-33：节点实时日志终端最多渲染 1500 行 DOM 且无虚拟化
- **文件:行号**：`web/src/components/nodes/NodeLogsTerminal.tsx:81-142`、`web/src/components/nodes/nodeLogsParser.ts:14`
- **严重度**：低
- **触发条件**：开启高流量节点实时日志并达到 1500 行上限后持续刷新。
- **后果**：每批 SSE 写入全量 diff 1500 行未 memo 的 DOM，低端设备卡顿。
- **建议修法**：引入虚拟滚动或降低渲染窗口并对行组件 `React.memo`。

### FE-34：访问规则优先级填 `0` 被静默改为 `100`，且删除/开关缺并发防抖与二次确认
- **文件:行号**：`web/src/pages/AccessRulesPage.tsx:163,437-458,489-542`
- **严重度**：低
- **触发条件**：(1) 优先级输入 `0`；(2) 快速双击规则删除按钮或开关。
- **后果**：`Number('0') || 100` 将 `0` 改为 `100`；删除无确认框且未禁用 pending，双击触发重复 DELETE 报 404。
- **建议修法**：用 `Number.isNaN` 替代 `|| 100`；删除加 `ConfirmDialog` 并绑定 `disabled={isPending}`。

### FE-35：ACME 签发成功后的 700ms 定时跳转未清理且绕过表单重置
- **文件:行号**：`web/src/components/certificates/CreateCertDialog.tsx:226-239`
- **严重度**：低
- **触发条件**：ACME 签发成功 700ms 内用户手动关窗或切路由，或后续再次打开新建证书弹窗。
- **后果**：未清理的 `setTimeout` 强制跳转详情页；直接调 `onOpenChange(false)` 未调 `resetForm()` 导致上次域名/邮箱残留。
- **建议修法**：`useRef` 保存 timer ID 在关闭/卸载时 `clearTimeout`，回调改调 `handleClose(false)`。

### FE-36：线路质量矩阵桌面端 `table-fixed` 缺少横向滚动容器
- **文件:行号**：`web/src/pages/ProbeMatrixPage.tsx:220-238`
- **严重度**：低
- **触发条件**：启用 8 个以上探测目标在 768px–1200px 桌面屏宽查看。
- **后果**：`table-fixed` 无 `overflow-x-auto` 与 `min-w`，目标列被压扁截断。
- **建议修法**：外层加 `overflow-x-auto` 并为目标列设置 `min-w-[96px]`。

### FE-37：订阅封禁列表与踢出 IP 列表无分页/虚拟化
- **文件:行号**：`web/src/components/ipblocks/SubBansSubTab.tsx:82,159-216`、`web/src/components/ipblocks/KickedIPsSubTab.tsx:25,95-158`
- **严重度**：低
- **触发条件**：遭遇探测攻击累积数百上千条记录时打开对应页签（订阅封禁每 30s 全量轮询）。
- **后果**：全量渲染大量表格/卡片及 `<IpWithGeo>` 导致卡顿。
- **建议修法**：参照 `IPBlocksTab` 增加分页或虚拟滚动。

### FE-38：备份列表移动端卡片缺少「上传远程」操作按钮
- **文件:行号**：`web/src/components/settings/BackupListPanel.tsx:91-102` vs `156-183`
- **严重度**：低
- **触发条件**：配置远程存储后在移动端查看本地备份列表。
- **后果**：桌面端有「上传远程」按钮，移动端卡片遗漏，无法在手机上手动上传备份。
- **建议修法**：移动端操作栏补充 `hasRemoteEndpoint` 时的「上传远程」按钮。

### FE-39：状态页设置卡片中的「用户门户」预览链接使用未保存的草稿路径
- **文件:行号**：`web/src/components/settings/StatusPageSection.tsx:170,177-179,558-578`
- **严重度**：低
- **触发条件**：已启用首页伪装，修改 `portal_path` 但未保存时直接点击底部「用户门户」外链。
- **后果**：打开未生效的草稿路径返回 404。
- **建议修法**：底部已生效外链改为读取 `settingsQ.data?.portal_path`。

---

## 四、待确认（6 条）

1. **`web/src/components/nodes/NodeInboundsTab.tsx:101,146,196`**：证书过期高亮与 `summarizeInboundSettings` 未传 `ib.cert_ref`（`InboundsTable` 与 `InboundDetailPage` 均有传），需确认节点入站列表接口是否返回 `cert_ref`。
2. **`web/src/components/forwards/ForwardFormDialog.tsx:334-347`**：编辑中转切到「已有转发」但未选转发（`relayTargetForwardId === 0`）直接保存时 `targetChanged === false`，无提示并静默保留原入站目标，需确认是否应补必填校验。
3. **`web/src/components/CreateNodeDialog.tsx:64`、`EditNodeDialog.tsx:92`、`ChangePasswordDialog.tsx:44`**：提交按钮在 `<form>` 外通过 `form="..."` 关联，`onSubmit` 无 `if (mut.isPending) return` 保护，在按钮置 `disabled` 前的微任务窗口内快速连按 Enter 理论上可能重复提交。
4. **`web/src/components/ui/select.tsx:155-158`**：下拉菜单固定 `left-0 min-w-[180px]` + `whitespace-nowrap` 无右边界翻转，390px 窄屏放置在右侧列末尾时可能超出右边界。
5. **`web/src/components/routing/RouteRuleDialog.tsx:74-88,134-150`**：`RouteRulesCard.tsx:33` 支持展示 `conditions.domain_regexp`，但 `RouteRuleDialog` 无该输入框且保存时重建 `conditions` 未保留原 `domain_regexp`；若存在 API 导入的正则规则，经 UI 编辑保存会被静默丢弃。
6. **`web/src/components/history/ConfigHistoryPanel.tsx:341-359` vs `399-408`**：桌面端对仅有 `after` 的 `create` 记录提供恢复按钮，移动端仅 `Boolean(it.before)` 时显示回滚按钮（需点进差异弹窗才能恢复），待确认是否为有意精简。

---

## 五、完整已读文件清单（共 280+ 文件，覆盖审查范围 100%）

### 1. 部署、安装脚本、Docker、Nginx、CI/CD 与构建配置（23 个）
- `deploy/AGENT_VERSION`
- `deploy/embed.go`
- `deploy/agent/zproxy-agent.openrc`
- `deploy/agent/zproxy-agent.service`
- `deploy/dev/Dockerfile.agent`
- `deploy/dev/compose.yml`
- `deploy/dev/master.yaml`
- `deploy/dev/slow-upstream.mjs`
- `deploy/docker/Dockerfile`
- `deploy/docker/docker-compose.yml`
- `deploy/docker/entrypoint.sh`
- `deploy/docker/nginx.conf.template`
- `internal/master/install/install-agent.sh.tmpl`
- `internal/master/install/install.go`
- `internal/master/install/install_test.go`
- `.github/workflows/ci.yml`
- `.github/workflows/docker.yml`
- `.github/workflows/release.yml`
- `scripts/fetch-ipgeo.sh`
- `scripts/fetch-snell.sh`
- `scripts/release/release.sh`
- `web/package.json`
- `web/vite.config.ts`

### 2. 前端入口、路由、样式、状态页（6 个）
- `web/index.html`
- `web/src/main.tsx`
- `web/src/router.tsx`
- `web/src/index.css`
- `web/src/status/main.ts`
- `web/src/status/style.css`

### 3. API 层与类型定义（48 个）
- `web/src/api/accessRules.ts`, `accessStats.ts`, `alerts.ts`, `audit.ts`, `auth.ts`, `backup.ts`, `certificates.ts`, `configHistory.ts`, `conns.ts`, `forwards.ts`, `http.ts`, `inbounds.ts`, `ipBlocks.ts`, `ipLists.ts`, `meta.ts`, `nodes.ts`, `plans.ts`, `portGuard.ts`, `portal.ts`, `probes.ts`, `routing.ts`, `sessions.ts`, `settings.ts`, `stats.ts`, `subLeak.ts`, `subSecurity.ts`, `subscriptions.ts`, `systemUpdate.ts`, `traffic.ts`, `users.ts`
- `web/src/api/types/accessRules.ts`, `accessStats.ts`, `alerts.ts`, `backup.ts`, `certificates.ts`, `common.ts`, `conns.ts`, `forwards.ts`, `inbounds.ts`, `index.ts`, `nodes.ts`, `plans.ts`, `routing.ts`, `settings.ts`, `stats.ts`, `subSecurity.ts`, `subscriptions.ts`, `users.ts`

### 4. 工具库 `web/src/lib/`（17 个）
- `audit.ts`, `clipboard.ts`, `form.ts`, `format.ts`, `ipBlockUtils.ts`, `ipgeo.ts`, `nodeAddress.ts`, `plans.ts`, `protocolMeta.ts`, `protocols.ts`, `relays.ts`, `storage.ts`, `theme.tsx`, `ua.ts`, `useDirtyForm.ts`, `useUrlParams.ts`, `utils.ts`

### 5. 页面 `web/src/pages/`（49 个）
- 顶层页面：`AccessRulesPage.tsx`, `AuditLogsPage.tsx`, `CertificateDetailPage.tsx`, `CertificatesPage.tsx`, `ConfigHistoryPage.tsx`, `ConnectionsPage.tsx`, `DashboardPage.tsx`, `ForwardDetailPage.tsx`, `ForwardsPage.tsx`, `InboundDetailPage.tsx`, `InboundsPage.tsx`, `LoginPage.tsx`, `NodeDetailPage.tsx`, `NodesPage.tsx`, `PlansPage.tsx`, `ProbeMatrixPage.tsx`, `RoutingPage.tsx`, `SettingsPage.tsx`, `TrafficPage.tsx`, `UserDetailPage.tsx`, `UserFormDialog.tsx`, `UsersPage.tsx`
- 子目录页面：`accessRules/AccessRuleFormDialog.tsx`；`dashboard/DashboardAlertsAndTopUsers.tsx`, `DashboardNodeHealthSection.tsx`；`forwards/ForwardDetailSubCards.tsx`, `ForwardsListSections.tsx`；`inbounds/InboundDetailExtraCards.tsx`, `InboundsTable.tsx`；`nodes/NodesMobileList.tsx`；`portal/PortalLayout.tsx`, `PortalLoginPage.tsx`, `PortalOverviewTab.tsx`, `PortalPage.tsx`, `PortalSecurityTab.tsx`, `PortalSubscriptionTab.tsx`, `PortalUsageTab.tsx`, `portalUtils.ts`；`settings/SettingsBasicFormCard.tsx`, `SettingsPasswordSessionsPanel.tsx`, `SettingsTrustedProxiesField.tsx`, `settingsFormSchema.ts`；`traffic/TrafficExtraTabs.tsx`, `TrafficServersTab.tsx`, `TrafficUsersInboundsTabs.tsx`, `trafficHelpers.ts`；`users/UserCredentialsCard.tsx`, `UserOnlineConnsCard.tsx`, `UserTrafficAndInboundsGrid.tsx`, `useUserAssignedInbounds.ts`

### 6. 组件 `web/src/components/`（144 个）
- 顶层（9）：`AppLayout.tsx`, `ChangePasswordDialog.tsx`, `CommandPalette.tsx`, `CreateNodeDialog.tsx`, `EditNodeDialog.tsx`, `IpWithGeo.tsx`, `TokenReveal.tsx`, `UnsavedNavigationBlocker.tsx`, `UpdateNoticeDialog.tsx`
- `ui/`（23）：`badge.tsx`, `button.tsx`, `card.tsx`, `checkbox.tsx`, `confirm-dialog.tsx`, `copy-button.tsx`, `detail-page-header.tsx`, `dialog.tsx`, `drawer.tsx`, `empty-state.tsx`, `error-state.tsx`, `input.tsx`, `label.tsx`, `masked-secret.tsx`, `modal-shared.ts`, `progress.tsx`, `qr-code.tsx`, `select.tsx`, `skeleton.tsx`, `switch.tsx`, `table.tsx`, `tabs.tsx`, `tooltip.tsx`
- `access/`（1）：`AccessStatsPanel.tsx`
- `certificates/`（6）：`ACMESettingsSection.tsx`, `CertEditDialogs.tsx`, `CertShared.tsx`, `CreateCertDialog.tsx`, `DNSCredentialsSection.tsx`, `certUtils.ts`
- `charts/`（6）：`AreaChart.tsx`, `BarChart.tsx`, `LatencyChart.tsx`, `Sparkline.tsx`, `StackedSeriesChart.tsx`, `nice-ticks.ts`
- `common/`（3）：`DateRangePicker.tsx`, `QuotaProgressBar.tsx`, `dateRange.ts`
- `forwards/`（7）：`AddRelayDialog.tsx`, `AddRelayFormBody.tsx`, `ForwardFormDialog.tsx`, `ForwardGenericFormFields.tsx`, `ForwardRelayFormFields.tsx`, `ForwardShared.tsx`, `RelayNetworkPicker.tsx`
- `history/`（1）：`ConfigHistoryPanel.tsx`
- `inbounds/`（24）：`InboundFormDialog.tsx`, `SwitchRow.tsx`, `inboundFormSubmit.ts`, `types.ts`；`protocol/` 12 个文件；`security/` 4 个文件；`transport/` 4 个文件
- `ipblocks/`（10）：`IPBlockAddDialog.tsx`, `IPBlockAutoSettingsCard.tsx`, `IPBlockCandidatesCard.tsx`, `IPBlockEditDialog.tsx`, `IPBlockLookupCard.tsx`, `IPBlocksTab.tsx`, `IPListFormDialog.tsx`, `IPListsSubTab.tsx`, `KickedIPsSubTab.tsx`, `SubBansSubTab.tsx`
- `nodes/`（23）：`BatchUpgradeDialog.tsx`, `NodeDetailHeader.tsx`, `NodeDiagDialog.tsx`, `NodeForwardsCards.tsx`, `NodeInboundsTab.tsx`, `NodeInstallCard.tsx`, `NodeKpiRow.tsx`, `NodeLatencySection.tsx`, `NodeLogsPanel.tsx`, `NodeLogsTerminal.tsx`, `NodeOverviewTab.tsx`, `NodeQuotaCard.tsx`, `NodeQuotaFields.tsx`, `NodeRegionSelect.tsx`, `NodeRoutingCard.tsx`, `NodeSettingsTab.tsx`, `NodeUpgradeCard.tsx`, `PortGuardCard.tsx`, `PortGuardPendingBanner.tsx`, `PortGuardWizardDialog.tsx`, `nodeLogsParser.ts`, `nodeQuotaForm.ts`, `nodeRegions.ts`
- `plans/`（1）：`PlanFormDialog.tsx`
- `routing/`（11）：`GeoDataTab.tsx`, `OutboundFormDialog.tsx`, `OutboundModeFields.tsx`, `OutboundTestDialog.tsx`, `OutboundsTab.tsx`, `RouteRuleDialog.tsx`, `RouteRulesCard.tsx`, `RouteSetConfigCard.tsx`, `RouteSetDialogs.tsx`, `RouteSetsTab.tsx`, `outboundFormConfig.ts`
- `settings/`（17）：`AboutSection.tsx`, `AccountSecurityDialogs.tsx`, `AccountSecurityParts.tsx`, `AccountSecuritySection.tsx`, `AgentReleaseSection.tsx`, `AlertChannelDialog.tsx`, `AlertDeliveriesTab.tsx`, `AlertRuleRow.tsx`, `AlertsSection.tsx`, `BackupListPanel.tsx`, `BackupRemoteCard.tsx`, `BackupSection.tsx`, `IpGeoSection.tsx`, `ProbeSettingsSection.tsx`, `ProbeTargetDialog.tsx`, `StatusPageSection.tsx`, `SubSecuritySection.tsx`
- `traffic/`（1）：`DonutChart.tsx`
- `users/`（11）：`UserAccessLogTab.tsx`, `UserAccessLogTable.tsx`, `UserAccessRulesCard.tsx`, `UserOnlineIPsCard.tsx`, `UserPlanDialogs.tsx`, `UserPlansCard.tsx`, `UserPortalConfigCard.tsx`, `UserSubHistoryTabs.tsx`, `UserSubPreviewTab.tsx`, `UserSubscriptionCard.tsx`, `userAccessLogUtils.ts`

### 7. 后端交叉验证辅助读取（7 个）
- `internal/master/auth/auth.go`
- `internal/master/server/backup_remote.go`
- `internal/master/server/server.go`
- `internal/master/server/settings.go`
- `internal/master/server/status_page_html.go`
- `internal/agent/upgrade/upgrader.go`
- `internal/agent/upgrade/transaction.go`
