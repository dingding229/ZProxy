# STATUSPAGE1 前后端接口与构建产物契约

本契约由 A 线（后端）确定，供 B 线（前端）对齐实现。

---

## 1. 公开数据接口：`GET /status.json`

- **路径**：`GET <base_path>/status.json`（不在 `/api` 下，无需鉴权）
- **未启用状态页时**：返回伪装 404 HTML（状态码 `404`，`Content-Type: text/html; charset=utf-8`，无 JSON）
- **启用状态页时**：
  - 响应头：`Content-Type: application/json; charset=utf-8`、`Cache-Control: public, max-age=5`
  - 缓存：主控内存缓存 5 秒，并发请求共享一次计算
  - 限频：按客户端 IP 30 次/分钟；超限返回 `429 Too Many Requests`，响应体为纯文本 `Too Many Requests\n`（`Content-Type: text/plain; charset=utf-8`，不含任何本程序特有字段或头）
- **安全约束**：响应中**绝不包含** IP、真实节点名、`node_id`、Agent 版本、入站或用户信息；未在 `status_page_nodes` 中勾选的节点不出现。

### 响应体结构

```json
{
  "title": "服务器状态",
  "subtitle": "实时运行监测",
  "updated_at": 1733850000,
  "poll_interval_sec": 5,
  "fields": {
    "online": true,
    "cpu": true,
    "mem": true,
    "disk": true,
    "uptime": true,
    "load": true,
    "net_speed": false,
    "traffic": false,
    "region": false
  },
  "servers": [
    {
      "alias": "HK-01",
      "region": "HK",
      "online": true,
      "cpu": 24.2,
      "mem": 54.8,
      "disk": 38.4,
      "load": [0.44, 0.39, 0.34],
      "uptime": 2841200,
      "net_in": 18400000,
      "net_out": 14200000,
      "traffic_in": 4120890123456,
      "traffic_out": 3891234567890
    }
  ]
}
```

### 字段说明

| 字段 | 类型 | 说明 |
|---|---|---|
| `title` | `string` | 页面标题（默认 `"Server Status"`，中文界面可设为 `"服务器状态"`） |
| `subtitle` | `string` | 副标题（可为空串，空时 `omitempty`） |
| `updated_at` | `int64` | Unix 秒时间戳 |
| `poll_interval_sec` | `int` | 建议轮询间隔（固定 `5`） |
| `fields` | `object` | 各显示字段当前开关状态，前端据此决定是否渲染可选列/第 4 联卡片 |
| `servers` | `array` | 按 `status_page_nodes` 顺序排列的主机列表（永远为数组，无节点时为 `[]`） |
| `servers[].alias` | `string` | 主机别名（始终存在） |
| `servers[].region` | `string?` | 仅当 `fields.region=true` 且有地区标签时出现（优先取 `region_label`，空则回退节点有效国家码） |
| `servers[].online` | `bool?` | 仅当 `fields.online=true` 时出现 |
| `servers[].cpu` | `number?` | CPU 使用率百分比（0–100，保留 1 位小数）；仅 `fields.cpu=true` 时出现；离线时为 `0` |
| `servers[].mem` | `number?` | 内存使用率百分比（0–100，保留 1 位小数）；仅 `fields.mem=true` 时出现；离线时为 `0` |
| `servers[].disk` | `number?` | 磁盘使用率百分比（0–100，保留 1 位小数）；仅 `fields.disk=true` 时出现；离线时为 `0` |
| `servers[].load` | `number[]?` | `[load1, load5, load15]`（保留 2 位小数）；仅 `fields.load=true` 时出现；离线时为 `[0, 0, 0]` |
| `servers[].uptime` | `int64?` | 运行时长（秒）；仅 `fields.uptime=true` 时出现；离线时为 `0` |
| `servers[].net_in` | `uint64?` | 下行实时速率（bytes/s）；仅 `fields.net_speed=true` 时出现；离线时为 `0` |
| `servers[].net_out` | `uint64?` | 上行实时速率（bytes/s）；仅 `fields.net_speed=true` 时出现；离线时为 `0` |
| `servers[].traffic_in` | `uint64?` | 累计下行流量（bytes）；仅 `fields.traffic=true` 时出现 |
| `servers[].traffic_out` | `uint64?` | 累计上行流量（bytes）；仅 `fields.traffic=true` 时出现 |

---

## 2. 后台设置接口扩展：`GET /api/settings` & `PUT /api/settings`

在既有 `/api/settings` DTO 中新增以下字段（`PUT` 时均为可选指针，仅提交需修改的字段）：

```json
{
  "portal_path": "/my-portal",
  "status_page_enabled": false,
  "status_page_title": "Server Status",
  "status_page_subtitle": "",
  "status_page_nodes": [
    { "node_id": 1, "alias": "HK-01", "region_label": "香港" }
  ],
  "status_page_fields": {
    "online": true,
    "cpu": true,
    "mem": true,
    "disk": true,
    "uptime": true,
    "load": true,
    "net_speed": false,
    "traffic": false,
    "region": false
  }
}
```

### 校验规则
- `portal_path`：允许 `""` / `"/"`（表示默认 `/portal`）或 `/[A-Za-z0-9_-]{4,64}`；不得与保留路径（`/api`、`/sub`、`/dl`、`/ws`、`/assets`、`/healthz`、`/portal`、`/login`、`/status.json`）冲突，且不得与生效的 `admin_path` 相同。
- 启用 `status_page_enabled: true` 时，生效的 `admin_path` 与 `portal_path` **必须均为非根自定义路径**（且互不相同），否则返回 `400 bad_request` 并提示先配置后台路径和门户路径。
- `status_page_title`：最长 64 字符（空串保存时回退默认 `"Server Status"`）；`status_page_subtitle`：最长 128 字符。
- `status_page_nodes`：最多 200 项，`node_id > 0` 去重，`alias` 必填且最长 64 字符，`region_label` 最长 32 字符。
- 当 `status_page_*` 或 `portal_path` 发生变更时，除常规 `settings.update` 外额外记录审计动作 `settings.status_page`。

### 门户配置接口扩展：`GET /api/portal/config`
返回：
```json
{
  "admin_path_custom": true,
  "portal_base": "/my-portal",
  "portal_path": "/my-portal",
  "status_page_enabled": true
}
```
- 启用状态页时，`portal_base` 为配置的 `portal_path`（例如 `"/my-portal"`），并允许门户前端通过 `<portal_path>/api/portal/*` 或 `/api/portal/*` 访问门户接口。
- 未启用状态页时，行为与现状完全一致（若 `portal_path` 为自定义路径则返回该路径，否则 `admin_path != "/"` 时为 `"/"`，`admin_path == "/"` 时为 `"/portal"`）。

---

## 3. 状态页 HTML 与构建产物分发约定

- **构建产物目录**：`web/dist` -> 镜像内 `/usr/share/zproxy/web`（主控通过环境变量 `ZPROXY_WEB_DIR` 或配置 `web_dir` 读取，默认 `/usr/share/zproxy/web`）。
- **文件名约定**（同一 `dist` 目录，Vite 多入口构建）：
  - 主面板 / 门户 SPA 入口：`/usr/share/zproxy/web/index.html`（含 `%ZP_BASE%` 占位符）
  - 状态页独立入口：`/usr/share/zproxy/web/status.html`（含 `%ZP_BASE%` 占位符，**严禁引用主面板 JS/CSS chunk**，仅引用独立构建出的状态页脚本/样式）
  - 静态资源：`/usr/share/zproxy/web/assets/*`（nginx 直接托管带哈希资源；不存在的资源由 nginx `error_page 404` 回落给主控伪装 404）
- **HTML 占位符**：主控读取 `index.html` / `status.html` 时会将 `%ZP_BASE%` 替换为规范化后的 `base_href`（`"/"` 或 `"/<base_path>/"`），并设置 `Cache-Control: no-cache`。
- **伪装 404 页面**：由主控内置返回（中文版 sp-console 风格单文件内联 `<style>` HTML，状态码 `404`，不依赖外部 CSS），nginx 自身 404/502 同样回落或提供同风格错误页。
- **路由分发规则（启用状态页时）**：
  - `GET /`、`GET /index.html` -> 返回 `status.html`（若磁盘上尚无 `status.html` 则返回主控内置最小兜底状态页 HTML）
  - `GET /status.json` -> 返回状态页 JSON 数据
  - `GET <admin_path>` 及 `<admin_path>/*`（非 `/api/`）-> 返回主面板 `index.html`
  - `GET <portal_path>` 及 `<portal_path>/*`（非 `/api/`）-> 返回主面板 `index.html`
  - `<admin_path>/api/*` -> 走现有管理 API 认证流程
  - `<portal_path>/api/portal/*` 与 `/api/portal/*` -> 门户 API（未登录访问 `/api/*` 其他管理路径返回伪装 404 而非 JSON 401/404）
  - `/sub/<token>` -> 令牌无效时返回伪装 404（不再返回 JSON/文本提示）
  - `/ws`（及 `/api/agent/ws`）-> 缺少/错误 Agent Bearer Token 或非 WebSocket 升级请求时返回伪装 404
  - `/healthz` -> 非本机回环请求返回伪装 404；容器内部 `127.0.0.1` 回环健康检查返回 `200 text/plain` `"ok"`（兼容 `docker-compose.yml` healthcheck）
  - `/dl/*` -> 保持 Agent 安装脚本与安装包下载可用
  - 其他任意未知路径 -> 返回伪装 404 HTML
- **关闭状态页时（默认 `false`）**：全部路由、API、404、`/healthz`、`/sub/*` 行为与现状完全一致。
