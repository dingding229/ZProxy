# 任务单 M8：日志、Agent 安装脚本、外层反代示例

执行会话：T5。先读：
- `docs/DESIGN.md` §7（日志）、§10（部署与反代）、§11（安装方案）；
- `docs/tasks/D2-frontend-backend-split.md`（已交付，主控只走接口）；
- `docs/tasks/F2-agent-upgrade.md`（T4 正在做）。

规则：
- **不改 `internal/wire/`**。`LogsTail` / `LogsChunk` 已有；确实缺字段的话，在报告里提具体建议。
- **不改 `web/`**，前端由 T2 接。
- **与 F2 的文件边界**：
  - `deploy/agent/zproxy-agent.service` 和 `deploy/agent/zproxy-agent.openrc` 归 F2（T4）所有，本单不要创建或修改；
  - 安装脚本在运行时由主控从这两个模板生成，用 `go:embed`，embed 的文件放 `deploy/agent/`；
  - F2 没交付时，在测试里用 `testdata` 下的临时模板，并在报告里写明需要合并。
  - `/dl/agent/<version>/` 下的二进制和清单也归 F2；本单的 `/dl/` 路由只处理安装脚本，以及 F2 的目录还不存在时的兜底。
  - 注册路由时如果两边会碰同一处，先读当时的 `server.go`，只追加自己的路由。

## 1. 日志
### 主控
- 按 `config.yaml` 的 `log` 段输出：
  - `output: stdout | file`，镜像里默认 stdout；
  - 选 file 时用 lumberjack 写 `/var/log/zproxy/master.log`，大小、份数、天数可配。
- 格式：`log.format: json | text`，默认 json。
- 主控的请求日志中间件：方法、路径、状态、耗时、客户端 IP（用 `ClientIP`）。
  - **`/sub/<token>` 和任何带令牌的路径一律脱敏为 `***`**，M7 同样要求，这里先实现公共函数 `redactPath`，M7 直接用；
  - nginx 访问日志同样脱敏：在 D2 的 nginx 模板里用 `map $request_uri` 把 `/sub/` 后面的段替换成 `***`，再用自定义 `log_format`。
- 日志里不得出现令牌、密码、私钥。为此加一个单元测试：跑一遍主要接口（登录、创建用户、重置订阅令牌、节点令牌），抓取日志输出，断言里面没有这些明文。

### Agent
- Agent 本地日志：lumberjack，路径和大小可配，默认 `/var/log/zproxy-agent/agent.log`。
- **访问日志**：按入站的 `access_log=true` 开启，写 `/var/log/zproxy-agent/access-YYYYMMDD.log`。
  - 字段：时间、入站 tag、用户 id、来源、目标、网络、上下行字节、时长；
  - 保留 `LogSpec.AccessLogKeepDays` 天（默认 7），每天清理一次；
  - 各引擎（自研、Xray、Hysteria2）的连接都要能记到。没法做到的引擎在报告里列出。
- **实时拉取**（`logs.tail`）：
  - Agent 收到 `LogsTail{Source, Lines, Follow:true}` 后，先回放最近 N 行（最多 1000），再持续推送新行（每 200ms 或 64 行合并成一个 `LogsChunk`）；
  - `Follow:false` 时停止推送；连接断开时自动停止；
  - 推送速率上限每秒 500 行，超过时丢弃，并在 chunk 里插一行 `[dropped N lines]`。
- 主控接口：`GET /api/nodes/{id}/logs?source=agent|access&lines=200`，以 SSE 推流：
  - 同一节点同一 source 有多个浏览器在看时，复用一路 Agent 推送；
  - 最后一个观看者断开后，向 Agent 发 `Follow:false`。
  - 写审计（谁看了哪个节点的什么日志），每次打开记一条。

## 2. Agent 安装脚本
- **`GET /dl/install-agent.sh`**：由主控用模板生成。
  - 主控地址取 `public_url + base_path`，没有配置 `public_url` 时返回 503 和中文说明；
  - 节点令牌**不嵌入脚本**，由用户通过 `--token` 传入。
- **脚本行为**（POSIX sh，兼容 bash / dash / ash）：
  1. 检查 root；识别架构（amd64 / arm64，其他报错）；识别服务管理器（systemd；Alpine 用 openrc；都没有就报错）；
  2. 从 `<主控>/dl/agent/latest/manifest.json` 读出版本、URL、sha256，用 curl 或 wget 下载并校验。F2 的签名校验由 Agent 自己在升级时做，安装时只校验 sha256；
  3. 写 `/etc/zproxy-agent/config.yaml`（主控地址、令牌、数据目录），权限 0600；
  4. 安装 systemd unit 或 openrc 脚本（内容来自 F2 的模板），启用并启动；
  5. 等最多 30 秒，确认 Agent 已连上主控（读本地状态文件或日志），给出明确结果；
  6. 打印需要放行的端口提示，**不改防火墙**。
- **参数**：`--token`（必填）、`--version`、`--data-dir`、`--insecure`（仅开发用，跳过 TLS 校验，并打印醒目警告）、`uninstall`、`--purge`（卸载时一并删除配置和数据）。
- **幂等**：重复安装就是升级或修复；已有配置时保留，`--token` 不同时提示后覆盖。
- **节点创建接口**的响应里返回完整安装命令：`curl -fsSL <url>/dl/install-agent.sh | sh -s -- --token <令牌>`。令牌只在创建和重置时返回一次，按现有逻辑处理。
- `snell-server` 由 M6 决定怎么分发；本单脚本里留一个钩子，M6 交付后再接上。

## 3. 外层反代示例
- `scripts/proxy/nginx.conf`、`scripts/proxy/Caddyfile`，以及 `scripts/proxy/README.md`：
  - 面板和订阅同域名；
  - 订阅用独立域名（只放行 `/sub/`）；
  - 子路径部署（`/zp/`），对应 `ZPROXY_BASE_PATH`；
  - WebSocket、上传大小、`trusted_proxies` 的配置说明。
- **e2e 验证**：至少 nginx 那份要跑通，Caddy 能跑就一起跑。

## 4. 测试
- 单元测试（`-race`）：
  - 脱敏函数；
  - 日志无明文；
  - 访问日志轮转和清理（注入时钟）；
  - tail 回放和合并；
  - 限速丢弃；
  - SSE 多观看者复用和最后一个断开后停止推送。
- **`scripts/dev/e2e-m8.sh`**（测试环境有锁，容器名 `zproxy-m8-*`）：
  1. 起一个 debian 容器（带 systemd）和一个 alpine 容器（带 openrc），分别用安装脚本安装，Agent 上线；再跑一次安装，验证幂等；卸载，`--purge` 后不残留文件；
  2. 开启一个入站的访问日志，产生连接，`/api/nodes/{id}/logs?source=access` 能看到记录；
  3. 两个 SSE 客户端同时看 agent 日志，都能收到新行，断开后 Agent 停止推送；
  4. 用 `scripts/proxy/nginx.conf` 套在 D2 镜像外面，验证面板、WebSocket、订阅独立域名、子路径；
  5. 抓取主控和 nginx 日志，断言里面没有订阅令牌和节点令牌。
- 只跑 e2e-m8，外加 e2e-d2。

## 5. 交付
按 AGENTS.md §4 格式交付。另外附上：
- 安装和卸载命令示例；
- 日志配置项表；
- 给前端的字段说明（交给 T2：节点日志页、访问日志开关、安装命令卡片）；
- 访问日志各引擎的覆盖情况。
