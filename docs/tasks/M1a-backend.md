# 任务单 M1a：主控 ↔ Agent 骨架（后端）

> 先读 `AGENTS.md`、`docs/DESIGN.md`。框架已搭好（契约、配置、存储、路由表、开发脚本），本任务在其上实现。
> 本任务**不做前端、不做入站/用户的增删改 API、不做任何代理协议**。

## 1. 管理员与认证（`internal/master/auth`、`store/admins.go`、`store/sessions.go`）

1. 首次启动且 `admins` 为空时创建用户 `admin`：
   - 若环境变量 `ZPROXY_INIT_ADMIN_PASSWORD` 非空则用它（仅供开发联调），否则随机生成 16 位密码；
   - 随机密码用 `WARN` 级别打印**一次**（这是唯一允许在日志里出现密码的地方）。
2. 子命令 `zproxy-master reset-admin -c <config>`：把 admin 密码重置为随机值，打印到 stdout，并清空该管理员的全部会话。
3. `POST /api/auth/login` `{"username","password"}`：
   - bcrypt 校验；成功后生成 32 字节随机令牌，数据库只存 sha256 hex；
   - 下发 Cookie `zp_session`：`HttpOnly`、`SameSite=Lax`、`Path=<base_path>`；请求为 HTTPS（`r.TLS != nil` 或可信反代给出的 `X-Forwarded-Proto: https`）时加 `Secure`；
   - 同一 IP 5 分钟内失败 5 次 → 返回 429，直到窗口过期。
4. `POST /api/auth/logout`、`GET /api/auth/me`、`PUT /api/auth/password`（需旧密码；成功后删除该管理员的其他会话）。
5. 认证中间件：`/api/*` 除 `/api/auth/login` 和 `/api/agent/ws` 外都需要有效会话，否则返回 401。
   改动类请求（POST/PUT/DELETE）要求 `Content-Type: application/json`，否则返回 415（用于防 CSRF）。
6. 过期会话每小时清理一次。

## 2. 节点管理（`store/nodes.go`、`server/nodes.go`）

1. `POST /api/nodes` `{"name","address"}`：生成节点令牌（32 字节 base64url），库里只存 sha256 hex。
   返回 `{node, token, install_command}`，令牌明文**只在这里返回一次**。
   `install_command` 格式：
   `curl -fsSL <public_url><base_path>/dl/install-agent.sh | bash -s -- --master <public_url><base_path> --token <token>`
   （`public_url` 为空时用请求的 scheme + Host 推断；安装脚本本身在 M8 实现。）
2. `GET /api/nodes`、`GET/PUT/DELETE /api/nodes/{id}`、`POST /api/nodes/{id}/token`（重置令牌，返回新令牌和安装命令，并踢掉该节点当前连接）。
   删除或停用节点时也要断开它的连接。
3. 节点列表和详情要包含：`online`、`agent_version`、`sysinfo`、`last_seen_at`、`revision`、`applied_rev`，以及最近一次心跳（`status` 字段，离线时为 null）。
4. `GET /api/nodes/{id}/status`：返回最近一次心跳和最近一次 `config.result`。

## 3. Agent Hub（`internal/master/hub`）

用 `github.com/coder/websocket`。

1. `GET /api/agent/ws`：
   - 从 `Authorization: Bearer <token>` 取令牌，比较哈希时用常量时间比较；令牌无效或节点已停用返回 401；
   - 同一节点只保留一个会话，新连接建立后踢掉旧连接。
2. 握手：
   - 10 秒内必须收到 `hello`，否则断开；
   - `protocol_version` 不一致时发送 `error{code:"protocol_mismatch"}` 后断开；
   - 收到后更新 `agent_version`、`sysinfo_json`、`last_seen_at`，回复 `welcome`（心跳间隔 15 秒，流量间隔 30 秒），然后立即下发一次 `config.apply`。
3. `config.apply` 由 `internal/master/configbuild` 根据数据库生成：
   - 读取该节点所有启用的入站及其用户（`all_users=1` 时取所有启用用户，否则取 `inbound_users`；Snell 的端口取自 `snell_ports`）；
   - 把 `users` 表的凭据映射到 `wire.UserCred`；
   - 这一步写成纯函数并配单元测试。即使目前还没有入站 API，也要通过直接往测试库插数据来覆盖。
4. 消息处理：
   - `heartbeat`：最新一条存在内存；`last_seen_at` 最多每 60 秒写一次库；
   - `config.result`：更新 `applied_rev`，最近一次结果存在内存；
   - `traffic.report`：M2 再实现，目前只记一条 debug 日志，**不回** ack；
   - 未知类型：记一条 warn 日志，忽略。
5. 在线判定：会话存在，并且 45 秒内收到过心跳。连接层每 30 秒发一次 ping。
6. 每个会话**单独一个写协程**，用带缓冲的发送队列；队列满时断开该会话，不能阻塞 Hub。消息大小上限 1 MiB。
7. 对外接口（后续里程碑会用到）：
   - `Online(nodeID) bool`
   - `Status(nodeID) (NodeStatus, bool)`
   - `Send(nodeID, type, payload) error`
   - `Request(ctx, nodeID, type, payload) (wire.Envelope, error)`：按 `Envelope.ID` 配对响应，超时由 ctx 控制
   - `Kick(nodeID)`
   - `NotifyConfigChanged(nodeID)`：重新生成配置；节点在线就下发
   - `revision` 的递增放在 store 里，入站或用户变更时调用（本任务只需提供这个函数）
8. 主控退出时优雅关闭所有会话。

## 4. 审计日志（`store/audit.go`、`server/audit.go`）

1. 记录以下事件：登录成功/失败（失败时记尝试的用户名，**不记密码**）、登出、修改密码、节点的创建/更新/删除/重置令牌、Agent 连接/断开（actor 为 `system`）。
2. `GET /api/audit-logs?limit=50&before_id=`：倒序分页。

## 5. Agent（`internal/agent/...`）

1. `internal/agent/client`：连接 `cfg.WSURL(wire.AgentWSPath)`，请求头带 `Authorization: Bearer`。
   - 断线后指数退避重连：从 1 秒到 60 秒，加 ±20% 抖动，连接成功后重置；
   - 收到 401 或 `protocol_mismatch` 时也要继续重试，但退避直接用 60 秒，并记 error 日志。
2. `internal/agent/sysinfo`（只需支持 Linux，从 `/proc` 和 `syscall` 读取）：
   - `SysInfo`：os-release 的 PRETTY_NAME、内核版本、架构、CPU 型号、核数、内存总量、`/` 的磁盘总量、开机时间；
   - 心跳指标：
     - CPU%：取 `/proc/stat` 两次采样的差值
     - 负载：loadavg
     - 内存：`MemTotal - MemAvailable`
     - 磁盘：对 `/` 调用 statfs
     - 网卡：读 `/proc/net/dev`，排除 `lo`、`docker*`、`veth*`、`br-*`、`virbr*`、`tun*`、`wg*`；速率由相邻两次采样的差值计算
     - 开机时长：`/proc/uptime`
     - `proxy_conns`：暂时为 0
3. 流程：发 `hello` → 等 `welcome` → 按 welcome 给的间隔发心跳。
4. 收到 `config.apply` 后（入站管理是 M2 的内容）：
   - 记录 revision；
   - 回 `config.result`：入站列表为空时 `ok=true`；不为空时 `ok=false`，每个入站的错误写 `"not implemented"`。
5. 收到 SIGTERM 时优雅退出：关闭 WebSocket（close code 1001）。

## 6. 测试与联调

1. 单元测试（`-race` 要通过）：
   - 认证：登录成功/失败、限流、会话过期、`Secure` 标志判断
   - XFF 解析
   - configbuild
   - Hub：踢旧会话、`Request` 的配对与超时、在线超时判定（用可注入的时钟）、发送队列满时断开
   - 用 httptest 起真实的 WebSocket，与 Agent client 做一次完整握手
2. 开发联调环境 `deploy/dev/compose.yml` + `scripts/dev/up.sh` / `scripts/dev/down.sh`：
   - 镜像基于 `debian:bookworm-slim`，直接使用 `scripts/dev/build.sh` 产出的 `bin/` 二进制；
   - 服务名分别为 `zproxy-dev-master`（发布到 `127.0.0.1:18080`）和 `zproxy-dev-agent`；网络名 `zproxy-dev`；
   - 主控数据目录挂载到远程 `.devdata/`（已在 sync 排除列表里）。
3. `scripts/dev/e2e-m1.sh`（本地执行，所有动作通过 ssh 在服务器上完成），依次：
   1. 构建，起 master；
   2. 用 `ZPROXY_INIT_ADMIN_PASSWORD` 登录，创建节点，拿到令牌；
   3. 生成 agent 配置，起 agent；
   4. 轮询直到节点 `online=true`，并且心跳里 `mem_total`、`cpu_cores` 都大于 0；
   5. 重置令牌，确认旧 agent 掉线（看到 401 重试日志）；
   6. 验证审计日志里有相应记录；
   7. 打印 PASS 或 FAIL。

   脚本必须可以重复运行，开始前先清理上一次的环境。

## 验收标准（Claude 会逐条核对）

- `scripts/dev/go.sh vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...` 全部通过
- `scripts/dev/e2e-m1.sh` 输出 PASS
- 日志和接口响应里不出现令牌或密码的明文（唯一例外：首次启动打印的随机密码，以及创建/重置节点时返回的令牌）
- 没有修改契约文件；新增依赖只有 `github.com/coder/websocket` 和 `golang.org/x/crypto`
- 结束时按 `AGENTS.md` §4 的格式交付报告
