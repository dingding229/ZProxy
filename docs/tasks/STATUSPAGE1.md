# STATUSPAGE1：主控首页伪装为服务器探针（状态页）

## 背景与目标
主控域名的首页目前在自定义 `admin_path` 时显示用户门户登录页，其他路径返回本程序特有的 JSON 404，扫描器能据此识别「代理面板」。
目标：首页显示一个**原创设计**的服务器状态页（探针），用主控已有的节点指标做实时数据；面板、门户、API 都隐藏在不可猜路径之后，
所有其他请求得到与状态页同风格的 404。节点 Agent 与主控之间的长连接正好对应「探针客户端上报」，伪装自洽。

## 功能要求

### 1. 设置（新增 settings 键，经 store 访问；迁移如需新表用 00039）
- `status_page_enabled`（默认 false；关闭时行为与现在完全一致）
- `status_page_title`（默认「Server Status」）、`status_page_subtitle`（可空）
- `status_page_nodes`：显示哪些节点及别名、排序，形如 `[{node_id, alias, region_label?}]`；**未配置的节点不显示**
- `status_page_fields`：显示字段开关。默认开：在线状态、CPU、内存、磁盘、运行时长、系统负载；默认关：实时网速、累计流量、地区标签
- `portal_path`：用户门户路径，规则同 `admin_path`（`/[A-Za-z0-9_-]{4,64}`，不得与保留路径、`admin_path` 冲突）。
  启用状态页时**必须**设置自定义 `admin_path` 与 `portal_path`，否则保存时拒绝并提示。

### 2. 公开数据接口
- `GET /status.json`（不在 `/api` 下，不需要鉴权）：只返回勾选节点的别名、勾选字段、`updated_at`；**绝不包含** IP、真实节点名、node_id、Agent 版本、入站/用户信息。
- 主控侧缓存 5 秒（并发请求共享一次计算），按 IP 限频（如 30 次/分钟，超出返回 429 且无本程序特有字段）。
- 响应头与状态页一致；未启用时 `/status.json` 返回伪装 404。

### 3. 路由与隐藏（启用状态页时）
- `/`：状态页（独立的轻量页面，**不打包主面板 SPA**，单独 HTML + 少量 JS/CSS，避免暴露主面板资源指纹）。
- 后台：仅 `admin_path` 下可访问；门户：仅 `portal_path` 下可访问（门户 API 仍可走 `/api/portal/*`，但仅当请求来自门户页面所需时；最低要求：未登录访问 `/api/*` 返回伪装 404 而不是 JSON 401/404）。
- `/sub/<token>`：令牌错误返回伪装 404（不得暴露「token 无效」之类文字）。
- `/ws`：非 Agent 握手（缺少/错误的认证头、非 WebSocket 升级）返回伪装 404。
- `/dl/*`、`/healthz`：`/healthz` 启用时改为伪装 404（若 compose 健康检查依赖它，改用仅回环可访问或保留但不返回本程序特有内容，报告说明）；`/dl` 保持 Agent 安装/升级可用。
- `/assets/*`：主面板资源只在 `admin_path`/`portal_path` 页面引用；直接访问不存在的资源返回伪装 404。
- **伪装 404**：与状态页同风格的简单 HTML 页面，状态码 404；所有伪装响应统一响应头（与镜像内 nginx 一致：`Server: nginx`，不出现 `X-ZProxy-*` 等特有头，不带 JSON）。
- 注意 `withAdminPath`/`withAPIGuard` 现有逻辑与 `r.URL.Path` 未规范化的问题（审查 MASTER-09）：判断前先 `path.Clean`。

### 4. 状态页界面（前端线）
- **原创设计**：不得模仿哪吒、ServerStatus、Uptime Kuma 等现有探针的布局、配色、名称或图标。
- 卡片/表格展示每个节点：别名、在线灯、CPU/内存/磁盘条、运行时长、负载；可选网速/流量/地区。
- 每 5–10 秒轮询 `/status.json`；离线节点灰显；适配移动端与深浅色（跟随系统）。
- 页面标题、favicon 中性，不出现 ZProxy 字样；HTML 中不出现面板路由、API 路径、版本号。

### 5. 后台设置界面
- 设置页新增「首页伪装」分区：开关、标题/副标题、节点勾选 + 别名 + 排序、字段勾选、`portal_path` 设置、实时预览链接。
- 启用前提示：保存后首页变为状态页，请记住后台和门户的路径。

## 打包（必须）：仍是**一个 Docker 镜像**
- 不新增容器/服务/compose service；状态页随现有 `dingding229/zproxy` 镜像发布，`docker compose pull && up -d` 即可用。
- 现有镜像结构：`deploy/docker/Dockerfile` 的 web-builder 产出 `/usr/share/zproxy/web`，镜像内 nginx（`deploy/docker/nginx.conf.template`，由 `entrypoint.sh` 渲染）
  直接托管 SPA 静态文件并把 `/api`、`/sub`、`/ws`、`/dl`、`/healthz` 反代到主控。
- 状态页作为 vite 的**额外入口**一并构建进同一个 `dist`（独立 HTML/JS/CSS，不引用主面板 chunk），由同一个 web-builder 阶段产出。
- 是否启用是运行时设置，nginx 无法静态判断，因此调整 nginx 模板：`/`、`/status.json`、未匹配路径和 SPA 回退统一 `proxy_pass` 给主控，
  由主控根据设置决定返回状态页 HTML、后台/门户 SPA 的 `index.html` 或伪装 404；`/assets/*` 等带哈希的静态资源仍由 nginx 直接托管（不存在的资源也要回落到主控的伪装 404，`error_page 404` 处理）。
  主控需能读取镜像内的 web 目录（已有的 `/usr/share/zproxy/web`，通过配置项/环境变量传入，开发环境 compose 同步挂载）。
- nginx 自身产生的错误页（404/502 等）也替换为伪装 404 风格；`server_tokens off` 保持。
- 验收需用 `scripts/dev/image.sh` 构建完整镜像，在测试服务器以镜像方式（nginx + 主控，与生产一致）跑 e2e-sp1，而不只是裸主控二进制。

## 分线
| 线 | 范围 |
|---|---|
| A 后端 | `internal/master/server`（路由、中间件、`/status.json`、伪装 404、HTML 页面分发、设置校验）、`internal/master/store`（设置读写）、`deploy/docker/nginx.conf.template`、`entrypoint.sh`、`deploy/dev/compose.yml`、审计日志 `settings.status_page` |
| B 前端 | 状态页 vite 额外入口（同一 dist）、伪装 404 页面、后台「首页伪装」设置分区；Dockerfile web-builder 如需调整 |
A 先定 `/status.json` 结构并写进任务报告；B 按该结构实现，可先用假数据。

## 验收
- 单元测试：设置校验（冲突路径、未设 admin_path/portal_path 拒绝）、`/status.json` 字段过滤（断言不含 IP/真实名/node_id）、缓存与限频、各路径伪装 404（状态码、响应头、无 JSON）。
- 新 e2e `scripts/dev/e2e-sp1.sh`：启用后 curl `/`、`/status.json`、`/api/nodes`、`/api/auth/me`、`/sub/错误令牌`、`/ws`（普通 GET）、`/healthz`、随机路径，断言均符合预期；
  后台与门户在各自路径下可登录使用；Agent 仍能连接、上报、升级；关闭后行为恢复原样。
- UI 回归包含状态页（三视口截图）与设置分区。
- `CHANGELOG.md` `[Unreleased]` 记一条。
