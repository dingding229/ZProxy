# 任务单 D2：前后端分离 + 单镜像打包

## 背景（用户要求，2026-12-07）
「做成前后端分离，前端与后端仅通过接口交互，但是要放在同一个镜像中。」

现状：
- 主控用 `web/embed.go` 把 `web/dist` 编进二进制；
- `internal/master/server/server.go` 的 `spaHandler` 托管前端，并在服务端改写 `index.html` 里的 `%ZP_BASE%`。

目标：
- 主控（Go）只提供接口，不包含、也不知道任何前端文件；
- 前端是独立构建的静态站点；
- 一个 Docker 镜像里装两个进程：静态服务器（nginx）和主控。nginx 负责托管前端，并把接口路径反代给主控。

先读：`AGENTS.md`、`docs/DESIGN.md` §10–§11、`docs/ROADMAP.md`。
- **不改 `internal/wire/`。**
- `web/` 只允许改 §2 列出的几处（T2 正在做转发页面，别动页面和组件）。

## 1. 后端：只留接口
- 删除 `web/embed.go`，以及 `server.go` 里的 `spaHandler` 和对 `web` 包的引用。
- 主控只注册 `/api/`、`/sub/`、`/dl/` 和 `/healthz`（新增，返回 `{"ok":true}`，不需要登录）；其他路径返回 404 JSON。
- **`go build ./...` 不再依赖 `web/dist`**：检查 `scripts/dev/build.sh`、`go.sh` 等脚本里为了 embed 先构建前端或创建占位 dist 的步骤，一并去掉。
- `base_path` 处理：
  - 主控内部路由一律以 `/` 为根，由 nginx 去掉前缀后转发；
  - `base_path` 配置只用于主控生成的外部链接（订阅地址、安装命令等），与 `public_url` 拼接；
  - 在配置注释里写清楚。
- **真实来源 IP**：
  - 主控始终信任 `127.0.0.1/32` 和 `::1/128`（镜像内的 nginx），外层代理仍由 `trusted_proxies` 配置；
  - 解析 `X-Forwarded-For` 时从右往左跳过受信任地址，取第一个不受信任的地址；
  - 现有逻辑如果不是这样，就改成这样，并补单元测试。

## 2. 前端：纯静态站点
- `web/index.html` 的 `<base href="%ZP_BASE%">` 保留，改为由**镜像启动脚本**在容器启动时渲染（见 §3），不再由 Go 渲染。
- `web/src/api/http.ts` 现在基于 `document.baseURI` 拼接口地址。确认在 base_path=`/` 和 `/zp/` 时深层路由（例如 `/zp/users/1`）刷新后，资源和接口地址都正确，有问题就修。
- `vite.config.ts` 的开发代理补上 `/sub`、`/dl`。

## 3. 镜像：`deploy/docker/`
- **`Dockerfile`**（多阶段，以仓库根目录为 context）：
  1. `node:22` 构建 `web`（`npm ci && npm run build`）；
  2. `golang:1.26` 构建 `zproxy-master`（`CGO_ENABLED=0`，`-trimpath -ldflags "-s -w -X main.version=..."`）；
  3. 最终镜像基于 `nginx:<固定版本>-alpine`（写死版本），装 `tini`。复制：
     - 前端到 `/usr/share/zproxy/web`；
     - 主控到 `/usr/local/bin/zproxy-master`；
     - nginx 配置模板和启动脚本。
- **进程**：
  - `ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/zproxy-entrypoint"]`；
  - 启动脚本依次：
    1. 渲染 nginx 配置（base_path、监听端口、上传上限）；
    2. 把 `index.html` 渲染到可写的运行目录（替换 `%ZP_BASE%`），支持只读根文件系统，运行目录用 `/run/zproxy`（tmpfs）；
    3. 以非 root 用户 `zproxy`（uid 10001）后台启动主控，主控监听 `127.0.0.1:8081`；
    4. 前台启动 nginx；
    5. 任意一个进程退出，就结束另一个，容器以非 0 退出，交给 Docker 的重启策略重启。
  - 收到 SIGTERM 时两个进程都优雅退出。
- **环境变量**：

  | 变量 | 默认值 | 作用 |
  |---|---|---|
  | `ZPROXY_BASE_PATH` | `/` | 渲染 nginx 前缀和 `<base>` |
  | `ZPROXY_HTTP_PORT` | `8080` | nginx 监听端口 |
  | `ZPROXY_PUBLIC_URL` | 无 | 覆盖主控配置 |
  | `ZPROXY_TRUSTED_PROXIES` | 无 | 覆盖主控配置 |
  | `ZPROXY_MAX_UPLOAD` | `600m` | 上传上限，F3 恢复备份要 512 MiB |

  主控配置文件在 `/etc/zproxy/config.yaml`。不存在时由启动脚本生成默认配置；已存在时环境变量只覆盖对应项，不改写文件。
- **数据卷**：`/var/lib/zproxy`（数据库、备份、密钥）。
- **nginx 配置要求**：
  - **静态资源**：
    - `index.html` 设 `Cache-Control: no-cache`；
    - `assets/` 下带哈希的文件设 `public, max-age=31536000, immutable`；
    - 开启 gzip；
    - 未命中的路径回退到 `index.html`，但 `/api/`、`/sub/`、`/dl/` 下永远不回退。
  - **反代**：`{base}api/`、`{base}sub/`、`{base}dl/`、`{base}healthz` 去掉前缀后转给 `127.0.0.1:8081`：
    - 带 `X-Forwarded-For`（`$proxy_add_x_forwarded_for`）、`X-Forwarded-Proto`、`X-Forwarded-Host`；
    - `/api/agent/ws` 和其他 WebSocket 路径支持 Upgrade，读超时 1 小时；
    - 日志流类接口关闭缓冲；
    - `client_max_body_size` 取 `ZPROXY_MAX_UPLOAD`。
  - **安全头**：`X-Content-Type-Options nosniff`、`X-Frame-Options DENY`、`Referrer-Policy same-origin`，以及一条 CSP：`default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'`。确认前端在这条 CSP 下没有报错；如果有必须放开的项，在报告里说明。
  - nginx 访问日志输出到 stdout；主控日志按原有配置。
- **`deploy/docker/docker-compose.yml`**：
  - 单服务，`ports: ["127.0.0.1:8080:8080"]`（默认只给本机反代用）；
  - 挂载数据卷和配置；
  - `restart: unless-stopped`；
  - `healthcheck` 访问 `/healthz`。

## 4. 开发环境
- `deploy/dev/compose.yml` 新增 `zproxy-dev-web`：用同一份 nginx 模板（挂载 `web/dist` 和渲染后的配置），反代到 `zproxy-dev-master`，端口 `127.0.0.1:18081`。这样就能在开发时看到面板。
- 现有 e2e 只访问接口（18080），不受影响。确认 e2e-m1 不需要修改；如果需要修改，只改访问前端的部分。
- 新增 `scripts/dev/image.sh [tag]`：在测试服务器上构建完整镜像，标签为 `zproxy:dev`，镜像名带 `zproxy` 前缀。

## 5. 测试
- **单元测试**：
  - 主控对非接口路径返回 404；
  - `/healthz`；
  - XFF 解析（多级代理，受信任和不受信任交错）。
- **`scripts/dev/e2e-d2.sh`**（测试环境有锁；容器名 `zproxy-d2-*`）：
  1. 用 `image.sh` 构建镜像，以 base_path=`/` 运行：
     - 首页 200，`index.html` 的 `<base href="/">` 正确；
     - 深层路由 `/users/1` 返回 `index.html`；
     - `/assets/*` 的缓存头正确；
     - `/api/xxx-not-exist` 返回 JSON 404（不能回退到 HTML）；
     - 登录后能调用接口。
  2. 以 base_path=`/zp/` 再跑一遍（包括 `/zp/api/...`），并确认访问 `/api/...` 返回 404。
  3. 让 dev agent 通过镜像里的 nginx 连接主控（WebSocket），节点显示在线，下发配置成功。
  4. 外层再套一个 curl 模拟代理：带 `X-Forwarded-For: 203.0.113.9`，并配置 `ZPROXY_TRUSTED_PROXIES` 为测试网段，审计日志里的登录 IP 是 `203.0.113.9`。不配置时取不到伪造的 IP。
  5. 上传 100 MiB 的请求体，能通过 nginx 到达主控（可以用 F3 的恢复接口，F3 没合并就用任意接口，验证不会出现 413）。
  6. 在容器里 kill 主控进程，容器在几秒内退出。
  7. `docker stop` 能在 10 秒内优雅退出。
  8. 用 Chrome DevTools 或 headless 浏览器打开面板，CSP 下控制台没有报错（可以用 node + playwright 容器，镜像版本写死）。
- 报告里写镜像大小。

## 6. 交付
按 AGENTS.md §4 格式交付。另外附上：
- 镜像构建命令和运行示例；
- 环境变量表；
- nginx 配置渲染结果示例（base_path=`/zp/`）。
