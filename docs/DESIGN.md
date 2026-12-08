# ZProxy 设计文档

> 状态：方案已确认，待开发（2026-12-06）
> 定位：**个人自用**的多节点代理管理系统。一个主控（Master）管理多台被控端（Agent），Agent 运行自研代理内核。

## 1. 需求与范围

| # | 需求 | 落地方式 |
|---|---|---|
| 1 | 多用户 | 用户 ↔ 入站 多对多，凭据自动下发 |
| 2 | 协议：SS2022、Snell、AnyTLS、VLESS+Reality、Socks5 | 自研内核 + 成熟协议库，Snell 托管官方程序 |
| 3 | 订阅输出 | 每用户一个订阅令牌 |
| 4 | 流量统计 | 用户 × 入站 × 小时，汇总到天 |
| 5 | 在线状态 | 节点心跳 + 用户活跃连接 |
| 6 | 多订阅格式 | URI(Base64) / Clash Meta / sing-box / Surge，后续扩展 |
| 7 | 用户自己反代 | 主控只监听 127.0.0.1，信任代理头可配置 |
| 8 | 日志 | 系统日志 / 操作审计 / Agent 实时日志 / 可选访问日志 |
| 9 | 数据库 | SQLite（理由见 §8） |
| 10 | 前端 | React + Vite + shadcn/ui（理由见 §9） |

**不做**：套餐、限额、到期、续费、公开探针页、多主题、许可证、PostgreSQL（预留兼容）、多种通信模式、导入外部订阅。

**后续追加**（2026-12-06）：端口转发等 Forward-Go 功能（`docs/design/forward-merge.md`）；中转入口进订阅、出站与分流、两步验证、证书管理（含 ACME DNS-01，推翻原「不做 ACME」）、REALITY 目标检测、节点延迟探测（`docs/design/extensions.md`）。

## 2. 架构

```
            用户的 Nginx / Caddy（TLS 终止）
                        │
            ┌───────────▼────────────┐
            │  Master  127.0.0.1:8080 │  Go 单个二进制文件 + 嵌入前端 + SQLite
            │  API / 订阅 / 统计 / 审计 │
            └───────────▲────────────┘
                        │ WSS（Agent 主动连接，JSON 消息）
        ┌───────────────┼───────────────┐
   ┌────┴────┐     ┌────┴────┐     ┌────┴────┐
   │ Agent 1 │     │ Agent 2 │     │ Agent N │
   │ 自研内核 │     │ 自研内核 │     │ 自研内核 │
   │ + snell │     │ + snell │     │ + snell │
   └─────────┘     └─────────┘     └─────────┘
```

- 被控端不开放任何管理端口，NAT 机器也能用。
- 通信选 WebSocket 而不是 gRPC：用户自己反代，WebSocket 只需加 `Upgrade` 头，不需要配置 HTTP/2 反代。

## 3. 代理内核（Agent 内）

### 3.1 协议实现

| 协议 | 实现 | 许可证 | 多用户 |
|---|---|---|---|
| Socks5 | 自研（TCP CONNECT + UDP ASSOCIATE） | — | 用户名/密码 |
| VLESS | 自研（协议头 + TCP + UDP） | — | UUID |
| Reality | `github.com/xtls/reality` | MPL-2.0 | shortId + UUID |
| SS2022 | `github.com/sagernet/sing-shadowsocks`（`shadowaead_2022` 多用户服务） | GPL-3.0 | EIH 身份头，每个用户一个密钥 |
| AnyTLS | **按 `anytls/anytls-go` 的 `docs/protocol.md` 自研**（参考实现没有许可证，不能直接用）；用 `sing-anytls` 做互通测试 | — | 每个用户一个密码 |
| Snell | 官方 `snell-server` 子进程 | 闭源，可免费使用 | **不支持多用户**，每个用户一个端口和一个进程 |

> 只自用没有影响；以后对外分发二进制文件时，需遵守 GPL-3.0（sing-shadowsocks）的条款。

### 3.2 内核框架

```go
// 入站：每种协议一个实现
type Inbound interface {
    Tag() string
    Start(ctx context.Context) error
    Close() error
    UpdateUsers(users []User) error   // 热更新，不断开已有连接
}

// 所有入站解出目标地址后统一交给 Router
type Router interface {
    RouteTCP(ctx context.Context, meta Metadata, conn net.Conn)
    RoutePacket(ctx context.Context, meta Metadata, pc PacketConn)
}
```

- **用户表**：每个入站持有一个用 `atomic.Pointer` 保存的只读用户表，更新时整表替换，读取不加锁。
- **连接跟踪**：每条连接注册到 Tracker（记录用户、入站、来源 IP、目标、开始时间），可列出和强制断开。
- **流量计数**：连接被包一层计数器，按 (用户, 入站) 用原子变量累计上下行字节数。
- **出站**：第一版只做直连，带 DNS 缓存；可选关闭 IPv6，禁止访问内网地址（防止 SSRF）。
- **性能**：缓冲区复用（`sync.Pool`）；Linux 上两端都是 TCP 时尽量走 `splice` 零拷贝。

### 3.3 Snell 托管
- 官方 `snell-server` v5/v6 已通过构建标签 `snell_bundled` 直接内置于 Agent 发布二进制；启动时若未显式配置可执行路径，自动原子释放至 `/usr/local/lib/zproxy-agent/snell/<sha256>/` 并上报 `snell.v1` 能力，开箱可用。
- 每个 (Snell 入站, 用户) 分配一个端口，启动一个 `snell-server` 进程，Agent 负责拉起、守护和重启。
- 流量用 nftables 按端口计数（`table inet zproxy`），Agent 定时读取增量。

## 4. 主控 ↔ Agent 通信

- 地址：`wss://<主控域名>/api/agent/ws`，请求头带节点令牌。数据库里只存令牌的哈希。
- 消息格式：`{"type": "...", "id": "...", "data": {...}}`

| 方向 | type | 说明 |
|---|---|---|
| A→M | `hello` | 版本、架构、系统信息 |
| M→A | `config.apply` | **完整的期望状态 + revision**，Agent 自己计算差异：只有用户变化就热更新，入站参数变化才重建该入站 |
| A→M | `config.result` | 应用结果和错误 |
| A→M | `heartbeat` | 每 15 秒一次：CPU、内存、磁盘、网速、连接数 |
| A→M | `traffic.report` | 每 30 秒一次增量，带 `seq` |
| M→A | `traffic.ack` | 确认 `seq`；Agent 把未确认的增量写到磁盘，重启或断线不丢数据 |
| M→A | `logs.tail` / A→M `logs.chunk` | 面板打开时才实时拉取 |
| M→A | `conn.list` / `conn.kill` | 在线连接管理 |
| M→A | `upgrade` | 下载新版本 → 校验 sha256 → 替换 → 重启，失败则回滚 |

断线后指数退避重连（最长 60 秒），重连后主控重新下发一次 `config.apply`。

## 5. 数据模型（SQLite）

```
admins          (id, username, password_hash, created_at)
users           (id, name, enabled, sub_token, uuid, ss_key, anytls_pass,
                 socks_user, socks_pass, snell_psk, note, created_at)
nodes           (id, name, address, token_hash, enabled, agent_version,
                 last_seen_at, sysinfo_json, created_at)
inbounds        (id, node_id, tag, protocol, port, settings_json, enabled, sort)
inbound_users   (inbound_id, user_id)              -- 多对多
snell_ports     (inbound_id, user_id, port)        -- Snell 每个用户一个端口
traffic_hourly  (user_id, inbound_id, hour, up, down)   -- 保留 30 天
traffic_daily   (user_id, inbound_id, day, up, down)    -- 长期保留
node_traffic_daily (node_id, day, rx, tx)               -- 网卡维度
audit_logs      (id, actor, action, target, detail_json, ip, created_at)
settings        (key, value)
```

- 只写两种数据库都兼容的 SQL；迁移脚本用 `goose` 管理。

## 6. 订阅

- 地址：`/sub/<token>?target=uri|clash|singbox|surge`；不带 `target` 时按 `User-Agent` 自动识别。
- 响应头带 `subscription-userinfo`，内容是已用流量。
- 生成器内置「客户端 × 协议」支持表，自动过滤客户端不支持的节点：

| 协议 | URI | Clash Meta | sing-box | Surge |
|---|---|---|---|---|
| SS2022 | ✅ | ✅ | ✅ | ✅ |
| VLESS+Reality | ✅ | ✅ | ✅ | ❌ |
| AnyTLS | ✅ | ✅ | ✅（≥1.12） | 待核实 |
| Socks5 | ✅ | ✅ | ✅ | ✅ |
| Snell | — | 仅 v1–v3（待核实） | ❌ | ✅ v4/v5 |

> 表中「待核实」的项，开发时对照各客户端最新文档确认。

## 7. 日志

| 类别 | 位置 | 说明 |
|---|---|---|
| 系统日志 | `/var/log/zproxy/*.log` | `log/slog` 输出 JSON，按大小切分（lumberjack） |
| 操作审计 | 数据库 `audit_logs` | 记录谁在什么时间改了什么 |
| Agent 日志 | Agent 本地文件 | 面板上实时拉取，平时不上传 |
| 访问日志 | Agent 本地文件 | **默认关闭**，可按入站开启，设置保留天数 |

## 8. 数据库选型：SQLite

- 自用场景只有一个主控，写入很少（每台节点每 30 秒一批），SQLite 开启 WAL 后完全够用。
- 部署时只是一个文件，备份就是复制文件（用 `VACUUM INTO` 做在线备份）。
- 驱动用 `modernc.org/sqlite`，纯 Go 实现，不需要 CGO，交叉编译简单。
- 什么时候换 PostgreSQL：需要多个主控实例或高可用、节点数到上百台、需要复杂分析。届时只需新增驱动，SQL 和迁移脚本已保持兼容。

## 9. 前端选型：React + Vite + shadcn/ui

- 面板的主要内容是大量协议表单、数据表格、流量图表和实时状态，React 生态在这几方面最完整。
- 具体组合：TanStack Router（路由）、TanStack Query（请求和自动刷新）、react-hook-form + zod（表单）、Recharts（图表）。
- 构建产物通过 `go:embed` 嵌入主控，部署时不需要 Node。
- 支持配置 `base_path`，可以挂在反代的子路径下。

## 10. 部署形态与反代约定（2026-12-07 修订：前后端分离，单镜像）

- **前后端分离**：
  - 主控（Go）只提供接口：`/api/`、`/sub/`、`/dl/`、`/healthz`，不包含任何前端文件；
  - 前端是独立构建的静态站点，只通过这些接口和后端交互。
- **单镜像**：同一个 Docker 镜像里装两个进程，`tini` 托管，任意一个退出就整个容器退出：
  - nginx 托管前端，并把接口路径反代给主控；
  - 主控只监听容器内的 `127.0.0.1`。
  - 详见任务单 `docs/tasks/D2-frontend-backend-split.md`。
- **用户自己的反代**：
  - 只需要把整个站点（包括 WebSocket）转发到镜像的 HTTP 端口，默认绑定 `127.0.0.1:8080`；
  - `base_path` 通过环境变量 `ZPROXY_BASE_PATH` 设置；
  - 外层代理加进 `trusted_proxies`；镜像内的 nginx 默认受信任。
- 提供 Nginx 和 Caddy 外层反代示例：`scripts/proxy/nginx.conf`、`scripts/proxy/Caddyfile`。
- 订阅路径可以用单独的域名。

## 11. 安装方案

### 主控
- **Docker（唯一方式）**：提供镜像和 `docker-compose.yml`，数据目录挂卷。
  - 原「二进制 + systemd」方式取消：前端不再编进二进制，单独跑二进制没有面板。

### Agent
```bash
curl -fsSL https://<主控域名>/dl/install-agent.sh | bash -s -- --token <节点令牌>
```
1. 识别 CPU 架构（amd64/arm64）和服务管理方式（systemd，Alpine 用 openrc）。
2. 从主控的 `/dl/` 下载 `zproxy-agent`（已内置 `snell-server` v5/v6）并校验 sha256，不依赖 GitHub。
3. 写入 `/etc/zproxy-agent/config.yaml`，注册服务并启动。
4. 防火墙只提示需要放行哪些端口，不自动修改。
5. 卸载：`bash install-agent.sh uninstall`。

## 12. 目录结构

```
ZProxy/
├── cmd/master/         # 主控入口
├── cmd/agent/          # Agent 入口
├── internal/
│   ├── master/         # HTTP API、认证、订阅生成、统计汇总、审计
│   ├── agent/          # 与主控通信、配置差异计算、Snell 托管、nftables 计数、系统指标
│   ├── core/           # 自研内核：inbound/ router/ outbound/ tracker/ stats/
│   │   └── proto/      # socks5/ vless/ reality/ ss2022/ anytls/
│   └── wire/           # 主控与 Agent 共用的消息定义
├── migrations/         # goose SQL 迁移脚本
├── web/                # React 前端
├── scripts/            # 安装脚本、反代示例配置
└── docs/
```

## 13. 里程碑

> 原始里程碑见下表；追加的协议、转发、扩展功能之后，完整的任务总表、会话分工和进度以 `docs/ROADMAP.md` 为准。

| 阶段 | 内容 | 验收标准 |
|---|---|---|
| M1 骨架 | 主控、Agent、WebSocket 通信、节点注册、心跳、在线状态、管理员登录 | 面板上能看到 Agent 在线和系统指标 |
| M2 内核 + Socks5 | 内核框架、Tracker、流量计数、Socks5、流量上报和入库 | curl 通过 socks5 访问网页，面板能看到用户流量 |
| M3 SS2022 | TCP，然后 UDP | mihomo 和 sing-box 客户端实测连通 |
| M4 VLESS + Reality | 自研 VLESS + REALITY 库 | v2rayN 或 mihomo 实测连通，并且用浏览器直接访问端口时能正确回落到伪装网站 |
| M5 AnyTLS | 按规范实现 | 和 sing-anytls 客户端互通 |
| M6 Snell | 子进程托管、nftables 按端口计数 | Surge 实测连通 |
| M7 订阅 | 四种格式和协议支持表 | 各客户端都能成功导入 |
| M8 日志与安装 | 审计日志、实时日志、安装和升级脚本、反代示例 | 在一台全新 VPS 上从零装好并跑通 |
