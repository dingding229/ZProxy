# ZProxy 设计文档

> 状态：持续演进，已与当前实现对齐（Master 1.0.0 / Agent 1.0.0）
> 定位：**个人与小团队自用**的多节点代理与端口转发管理系统。一个主控（Master）管理多台被控端（Agent），Agent 运行自研代理内核与托管组件。

## 1. 需求与范围

| # | 需求 | 落地方式 |
|---|---|---|
| 1 | 多用户与批量管理 | 用户 ↔ 入站多对多，凭据自动下发；支持单人编辑与最多 500 人的统一批量操作 |
| 2 | 多协议入站 | VLESS（含 REALITY / XHTTP）、Trojan、VMess、SS2022、AnyTLS、Hysteria2、SOCKS5、Snell v5/v6（含 ShadowTLS） |
| 3 | 订阅输出与用户门户 | 每用户独立订阅令牌（URI / Clash Meta / sing-box / Surge / Shadowrocket）；可选用户自助门户（独立会话与 TOTP） |
| 4 | 套餐、限额与统计 | 套餐模板、到期/流量周期、单用户限速与并发上限、服务器月流量额度、六维流量明细与节点延迟探测 |
| 5 | 端口转发与路由分流 | TCP/UDP 端口转发与多层中转；直连/黑洞/SOCKS5/HTTP/WireGuard/WARP 出站与域名/IP/geosite/geoip/嗅探分流 |
| 6 | 安全与访问控制 | 节点来源 IP 屏蔽与名单屏蔽（nftables + 用户态双层）、节点端口防护（防锁死 120s 确认）、访问规则、在线 IP 限制、首页伪装状态页 |
| 7 | 用户自己反代 | 主控单镜像仅监听 `127.0.0.1:8080`，支持子路径、自定义后台路径与可信代理头配置 |
| 8 | 可观测与排障 | 持久化系统日志、运行问题库（主控/节点/网页）、后台任务看门狗、一键脱敏诊断包、操作审计、实时日志与可选访问日志 |
| 9 | 数据库 | SQLite + WAL（`modernc.org/sqlite`，纯 Go 无 CGO） |
| 10 | 前端 | React + Vite + shadcn/ui，单镜像内由 Nginx 托管静态资源并反代主控 API |

**不做**：商业化计费/支付网关、多主控集群高可用（SQLite 单主控定位，SQL 保持可迁移至 PostgreSQL）、许可证授权系统、导入外部机场订阅。

**扩展设计文档**：端口转发与中转见 `docs/design/forward-merge.md`；出站分流、两步验证、证书管理（含 ACME DNS-01）、REALITY 目标检测与延迟探测见 `docs/design/extensions.md`；套餐见 `docs/design/plans.md`；完整 API 与表结构见 `docs/API.md` 与 `docs/DB.md`。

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
| VLESS / Trojan / VMess | 嵌入 Xray-core 引擎（TCP / WS / gRPC / XHTTP、TLS / REALITY） | MPL-2.0 | UUID / 密码 |
| Reality | `github.com/xtls/reality`（独立公共封装，供 AnyTLS/Xray 共用） | MPL-2.0 | shortId + UUID |
| SS2022 | `github.com/sagernet/sing-shadowsocks`（AES-GCM 多用户 + ChaCha20 每用户端口） | GPL-3.0 | EIH 身份头 / 每用户端口 |
| AnyTLS | **按 `anytls/anytls-go` 的 `docs/protocol.md` 自研**（含 UoT v2 与 TLS/REALITY） | — | 每个用户一个密码 |
| Hysteria2 | 集成 Hysteria2 服务端（支持 UDP 端口跳跃与速率控制） | MIT | 每用户密码 |
| Snell | 官方 `snell-server` v5/v6 子进程（内置于 Agent，可选前置 ShadowTLS） | 闭源，可免费使用 | 每个用户一个端口和一个进程 |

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
- **连接跟踪（`internal/core/tracker`）**：拨号前登记为 pending（可被 Kill 取消拨号），激活后记录连接并采用惰性地址格式化与 `strconv` ID；`recentIPs` 设上限；批量 Kill 并发执行且总等待有上限。
- **流量计数与限速**：按 `(用户, 入站)` 原子累计上下行字节数（TCP 建连时获取 `GetCounter` 句柄复用，避免热路径查 `sync.Map`），峰值采样器事件驱动（空载休眠）；单用户单入站令牌桶限速复用计时器池，支持可取消预约退还与速率变更重算。
- **出站、分流与访问控制**：
  - 支持直连（按配置代次隔离的 DNS 缓存、有界批量淘汰、可选禁 IPv6 与私网拦截，并支持按目标地址族分别绑定本机 IPv4/IPv6 出口源地址 `send_through_v4`/`send_through_v6`，绑定失败显式报错不静默回退；Agent 通过心跳上报过滤后的本机网卡地址列表 `local_addrs` 并声明 `outbound.send_through_dual.v1` 能力）、黑洞、SOCKS5 / HTTP（同样支持连接上游时的 V4/V6 源地址绑定）/ WireGuard / Cloudflare WARP 及节点链式出站。
  - **代理出站与 `ip_cidr` 规则（访问控制模式与下一跳分离）**：严格区分直连出站与代理出站，绝不把代理服务器自身 IP（`dialed.RemoteAddr()`）用于 `ip_cidr` 校验或写入访问审计。直连出站本地解析并绑定已校验 IP（防 DNS rebinding）。访问控制默认采用**严格模式（`strict`）**，防止通过代理出站绕过 `ip_cidr`/私网等目的地址控制；若业务确需依赖远端代理节点解析域名，可在设置中显式开启**远端 DNS 兼容模式（`remote_dns_compat`）**（本地解析尽力判定规则、拨号仍透传原始域名，UDP 路径同理）。
  - **嗅探与原始域名**：独立保留原始协议声明目的地、嗅探身份与实际拨号目标；仅当目的地为 IP（无原始域名）且存在域名访问规则、或存在协议访问规则/开启路由嗅探时才执行有界超时的首包嗅探，原始目的地已是域名时直接用原始域名匹配、不触发嗅探；严格模式（`strict`）下对 IP 目标的域名规则嗅探优先于服务端先发端口启发式（21/22/25/110/143/587/3306/5432/6379 仅在不覆盖严格域名审查时作为提前放弃优化）。
  - **SOCKS5 建连与 UDP 中继**：CONNECT 默认在策略校验与目标拨号出结果后再回发 RFC 1928 应答码（策略拒绝回 `0x02`、连接拒绝回 `0x05`），写应答带握手写超时，完成后解包到底层 `*net.TCPConn` 保持零缓冲快路径；若当前连接因嗅探不得不通过 `OnBeforeSniff` 提前回成功，后续命中访问规则拒绝时立即关闭连接。UDP ASSOCIATE 采用**单端口复用 + 歧义独占回退**：每个启用 UDP 的 SOCKS5 入站绑定一个共享主 UDP 中继端口（默认与 TCP 端口相同，亦可配置 `udp_port`），PortGuard 仅放行主 UDP 端口及可选的小范围歧义回退端口池（`udp_fallback_port_start/end`，上限 256；未配置且 PortGuard 未开启时回退端口由内核分配 `:0`，PortGuard 开启且未配置回退范围时拒绝歧义关联并返回 RFC 1928 `0x01`，避免返回被 PortGuard 拦截的未放行端口）。单代进程内的归属隔离与防护规则：1) 共享端口上一个客户端 IP 至多对应一个关联，若该 IP 已有任何其他关联（`pinned`/`pending`/独占回退）则新关联一律分配独立临时 UDP 端口（或在 PortGuard 无回退范围时回 `0x01`）；2) 客户端在 `UDP ASSOCIATE` 中给出非零端口且该 IP 无其他关联、该端点不在冷却期内时，直接按 `IP:Port` 显式锁定（不进入 `pending`，且不清除冷却记录）；3) `pending` 超时 30s 未锁定自动关闭，每 IP 总 `pending` 上限 64；4) 近期关闭端点按原属 `UserID` 进入 30s 冷却表：同一用户的短连接复用内核临时端口时允许认领（不误伤高频短连接），不同用户若同 IP 存在未过期冷却端点则在 `register` 时直接走独占回退（或在 PortGuard 无回退范围时回 `0x01`），且 `readLoop` 亦丢弃跨用户冷却端点的迟到包；5) NAT 重绑定仅在该 IP 唯一关联（无其他 `pinned`/`pending`/独占回退关联）且原端点已静默 >= 2s 时允许迁移，否则丢弃；6) 平滑升级交接共享 UDP socket 时，父进程在 `PrepareSwitchover`（`ExportListeners` 之前）即暂停共享 UDP 读循环并结束共享端口关联（关闭对应 TCP 控制连接促客户端重建到子进程，消除共享端口双读窗口），子进程失败回退时由 `RecoverSwitchover` 恢复读取；跨代 FD 交接仅覆盖共享主 UDP 端口，独占回退端口按进程代次独立绑定并在父进程排空回收；7) 收包热路径先以 `RWMutex` 只读查表再解码，未匹配端点直接零分配丢弃并做速率受限调试计数，合法小包复用缓冲池与栈编码。
- **空载与内存优化**：
  - TCP 转发：真实 `*net.TCPConn` 通过 `SyscallConn().Read` 在读到 `EAGAIN` 时立即归还 32 KiB 缓冲再休眠（空载零缓冲）；协议包装连接 4 KiB 起步、连读满升 32 KiB、持续小包降回；每条连接 2 个协程（上行内联 + 下行 1 协程 + `context.AfterFunc`），保留双向空闲看门狗；半关闭透传 `CloseWrite`，不支持时进入空闲续期排空（活跃方向持续有数据流动自动续期，空闲 5 秒后强杀）。
  - **端口转发入口/出口 IP 绑定（FWDIP，需 Agent 1.0.3+）**：每条转发规则支持指定入口监听 IP（`listen`，默认 `"::"`）与出口源 IP（`send_through`，空串为系统默认路由）。Agent 侧 TCP/UDP 转发拨号及健康检查均按 `send_through` 绑定本机源地址并原地热更新（不影响监听 FD 继承与平滑升级）；目标多地址解析时跳过地址族不匹配的候选，全部不匹配或绑定失败时显式报错并经 `bindlog` 限流告警、绝不静默回退到默认源 IP。Agent 声明 `forward.send_through.v1` 能力，主控对旧 Agent 自动剥离 `SendThrough` 字段并在 DTO 中以 `send_through_status=stripped` 提示。
  - **中转专用地址自动识别（RELAYADDR，需 Agent 1.0.4+）**：沿用 `probe.run` / `probe.run.resp`，新增能力 `probe.relay_path.v1` 与两种 `kind`：`relay_listen`（落地节点在随机双栈 TCP 端口临时监听，入参含一次性随机 `nonce` 与存活秒数 ≤25s，同时最多 1 个监听、并发上限 128 超限关连接不退监听、累计上限 2048、单连接 3s 超时，端口防护生效时仅在内存态临时放行并在监听结束/断连/重启后撤回，采用 32 字节随机挑战 + `HMAC-SHA256(nonce, challenge)` 验证节点身份，错包/超时静默断开且到期/断连/退出自动关闭）与 `relay_dial`（转发节点直走本机网络并发 ≤8 实测 ≤16 个候选地址，监听端口与 ≤2 个业务回退端口并行探测，单候选最坏约 3s；挑战成功记 `verified` 并测 3 次取最小延迟，监听端口连接失败若回退端口可通记 `reachable`，公网自报地址通过业务端口可通视为已确认并可参与推荐，应答不符记 `mismatch` 绝不当成可用）。`nonce` 与 HMAC 严禁写入日志或审计。
  - **网络拓扑与链路实时 TCP 探测（TOPOLOGY，立即检测需支持 `probe.tcp_dial.v1` 的 Agent）**：
    - Agent 在 `probe.run` / `probe.run.resp` 新增 `kind=tcp_dial` 与能力 `probe.tcp_dial.v1`：支持 ≤8 个 `host:port` 目标、1～5 次建连、单次超时 ≤5s、可选源 IP（`send_through`，与转发规则行为一致，不回退默认网卡），仅完成 TCP 握手即关闭（0 字节发送），按 `timeout | refused | dns | unreachable | connect` 归类错误并受并发与会话取消约束；纯 UDP 不执行建连检测，旧 Agent 无该能力时主控不下发。
    - 主控新增仅管理员接口：`GET /api/topology`、`GET /api/topology/sources`、`GET /api/topology/destinations`、`GET /api/topology/links/{id}`、`POST /api/topology/links/{id}/probe`；已接入外部入口（`store.ListExtEntries`），返回 `ext_entries[]`、`links[]`（`id=ext:<id>`、`kind=ext_entry`，停用或下游停用为 `disabled`，否则 `status=unknown` / `reason=ext_no_agent` 且不计入 `summary.links_unknown`，不参与角色深度计算）与 `kind=external` 完整多跳路径（外部入口不重复加入中转候选，其订阅节点计入下游中转链路 `sub_node_ids` 与故障 `affected_sub_nodes`）。来源 IP 匹配外部入口（含已停用入口，同 IP 同时匹配启用与停用入口时优先仅取启用入口；来源取 `source_ips`、IP 字面量或域名 DNS 缓存——首次未缓存域名共用 500ms 等待上限、过期先返回旧值后台刷新、刷新失败保留旧值 1 分钟后重试、成功缓存 10 分钟）时归属为 `kind=hidden_ext`（`ip=null`，不把外部服务器 IP 当访客 IP 或查询 Geo）、`via=ext_entry`（与直连/中转并存时为 `mixed`），自有中转服务器判定优先于外部入口。
    - 主控侧对在线服务器 `conn.list` 聚合实施 4s 缓存 + singleflight 并发合并（避免多人打开成倍请求 Agent），每个连接计数器记录各自采集时间（节点超时 partial 后恢复时按真实时间差计算，不虚高速率；首次/重启/负差值返回 `null`）；链路状态按起点停用(`disabled`) → 出站 `needs_reentry`(`unknown`) → 规则停用(`disabled`) → 起点离线(`down`) → 目标与源 IP 一致的手动立即检测(`metric_source="manual"`) → 端口段无已分配端口(`unknown/no_assigned_ports`) → 健康检查（端口段展开合并同 `ForwardID` 的多条健康检查，超过 45s 视为过期按 `unknown`）→ 精确匹配的 TCPing（同起点且规范化 `host:port` 一致，端口段仅匹配已分配用户端口，阈值 `loss >= 5%` 或 `avg_ms >= 200ms` 为 `degraded`）→ `unknown` 判定；用户归属仅统计落地代理连接并排除链式出站服务器间转接连接（不重复计数），多跳候选路径基于各跳实时连接来源事实逐跳排除不可能候选，仍存在歧义时 `ambiguous=true` 且 `first_server_id` 为已确认的最后一跳中转服务器；每用户独占端口入站优先从第一跳实时连接 `fwd-<第一跳id>-<offset>` 取得 `kind=live` 真实访客 IP，其次回退第一跳 `forward_conn_logs` 换算 offset 取得 `kind=recent`，共用端口返回 `unknown_relay`；立即检测按链路 5 秒限频、写审计 `topology.probe`、结果仅更新展示内存态不污染健康检查告警。
    - 前端页面（`/topology`，仅管理员可见）：提供「拓扑图 / 链路表」双视图与异常链路速查，颜色仅表达状态（正常 / 质量下降 / 故障 / 未检测），支持服务器卡片完整展示 IPv4 地址、外部入口附属条与外网目标转发条、单向多规则合并与明细切换、订阅节点逐跳路径追踪、按需开启「访客来源（按用户/按地区）」与「目的服务」侧栏，以及右侧详情面板（立即检测、TCPing 1h/24h 走势、切换链路严格校验 `detail.link.id` 防 `keepPreviousData` 串数、脱敏诊断信息复制、5s 自动刷新与 URL 筛选/选中状态保持）。
  - UDP 转发与中继：64 KiB/16 KiB 缓冲均经 `sync.Pool` 按需借还（底层 socket 先等待可读再借用），空闲看门狗改 `time.AfterFunc`，不截断大包。
  - 后台维护循环（PortGuard 1s、IPBlock 60s、Forward UDP reaper 5s、流量峰值采样）均按需启动，空载零多余唤醒。
  - **运行时内存上限（`internal/runtimeutil/memlimit.go`）**：主控与 Agent 启动时自动读取 cgroup v2/v1 或 `/proc/meminfo`，未显式配置 `GOMEMLIMIT` 时按内存规模自动设置软上限（≤512 MB 取 75%、下限 64 MB；>512 MB 取 80%、上限 2 GB），并在大备份/下载后节流触发 `debug.FreeOSMemory()`。

### 3.3 Snell 托管
- 官方 `snell-server` v5/v6 已通过构建标签 `snell_bundled` 直接内置于 Agent 发布二进制；启动时若未显式配置可执行路径，自动原子释放至 `/usr/local/lib/zproxy-agent/snell/<sha256>/` 并上报 `snell.v1` 能力，开箱可用。
- 每个 (Snell 入站, 用户) 分配一个端口，启动一个 `snell-server` 进程，Agent 负责拉起、守护和重启。
- 流量用 nftables 按端口计数（`table inet zproxy`），Agent 定时读取增量。
- **Snell 透明协议识别（需 Agent 1.0.2+）**：与其他协议共用访问规则开关——当 Snell 入站启用访问日志且该用户存在启用中的 `protocol` 类访问规则（如默认 `protocol=bittorrent`）时，Agent 在 `table inet zproxy_audit` 中对对应 `meta skuid` 原子下发 TCP `REDIRECT`（豁免本机/回环/DNS 与 Agent 出站 bypass mark `0x5a500001`，通过 `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` 还原原目标，`PeekAndSniffTCP` 识别首包并跳过 server-first 端口，放行后保留 Linux `splice` 零拷贝转发）与 UDP `TPROXY`（`fwmark 0x5a500002` + 路由表 `158` + `IP_TRANSPARENT` 透明回包，支持 uTP/DHT 识别与空闲会话回收）；规则停用或移除后自动清理对应重定向与 TPROXY 规则。内核不支持 UDP TPROXY 时自动仅做 TCP 并记 Info 日志，通过能力 `snell.sniff.v1` / `snell.sniff_udp.v1` 上报主控。

## 4. 主控 ↔ Agent 通信

- 地址：`wss://<主控域名>/api/agent/ws`，请求头带节点令牌。数据库里只存令牌的哈希。
- 消息格式：`{"type": "...", "id": "...", "data": {...}}`

| 方向 | type | 说明 |
|---|---|---|
| A→M | `hello` | 版本、架构、系统信息 |
| M→A | `config.apply` | **完整的期望状态 + revision**，Agent 自己计算差异：只有用户变化就热更新，入站参数变化才重建该入站 |
| A→M | `config.result` | 应用结果和错误 |
| A→M | `heartbeat` | 每 15 秒一次：CPU、内存、磁盘、网速、连接数 |
| A→M | `traffic.report` | 每 30 秒一次增量，带 `seq` 与采样时间桶；Agent 进程级独立采样与持久化，按条数/字节数分批并携带网卡分时快照 |
| M→A | `traffic.ack` / `traffic.nack` | 全维度单事务入库后确认 `seq`；超限批次拒收并通知 Agent 拆分重发，Agent 离线/重启/平滑升级不丢数据 |
| M→A | `logs.tail` / A→M `logs.chunk` | 面板打开时才实时拉取 |
| A→M | `log.report`（能力 `log.report.v1`） | Agent 汇总上报 Warn/Error 级问题（同指纹合并，断线本地缓 200 条重连补发） |
| M→A | `conn.list` / `conn.kill` | 在线连接管理 |
| M→A | `online_ip.policy` / `online_ip.kick` / A→M `online_ip.report` | 在线 IP 上限策略与踢出 |
| M→A | `access_rule.apply` / A→M `access_rule.hits` | 节点访问控制规则下发与命中上报 |
| M→A | `ip_block.apply` / `ip_list.apply` / `port_guard.apply` 及对应 `*.report` | 来源 IP 屏蔽、名单屏蔽与端口防护下发与状态/拦截上报 |
| M→A | `upgrade` | 下载新版本 → 校验 Ed25519 签名与 sha256（安装脚本缺公钥默认失败关闭） → 写安装 journal 掉电恢复 → 零停机切换/重启，确认严格绑定新进程，失败则回滚 |

断线后指数退避重连（最长 60 秒），重连后主控重新下发一次 `config.apply`。

**流量报告时间桶、队列上限与历史补报策略**：
- Agent 本地离线补报窗口上限为 7 天（与主控 H13 8 天历史授权窗口对齐），超期离线批次在发送前淘汰并记入可观测统计；
- Agent 离线队列在保持在途队头 `batches[0]` 不可变的前提下，仅对尾部 `batches[1:]` 按**同 UTC 小时时间桶（`t / 3600`）**从最老桶起整桶聚合重切分（绝不跨小时或跨天合并，以保证按小时计费桶差分入账严格一致）；同小时聚合后仍超过内存批数上限（`maxQueuedBatches=512`）的尾部批次按 FIFO 溢写至磁盘分段文件，超 7 天补报窗口的批次按保留规则淘汰。典型稳态估算（2,000 活跃用户 × 7 天 = 168 小时、每小时聚合后 ≤ 2,048 条占 1 批）下约占 168 批、磁盘约 **28 MiB** / 内存约 **40 MiB**；注：该估算针对未触发大段溢写的稳态场景，当出现大规模按批切段溢写或全段读回时，会产生额外瞬时内存峰值。增量采用 `active-<gen>.wal` 追加写 + 周期 checkpoint 压缩，离线 7 天每日写入量较全量重写降低 **100×–200×**（200 用户约 285 MiB/天，2,000 用户约 1.1 GiB/天）；
- `reportTime` 处于 `[masterNow - 7d, masterNow + 5m]` 内时保留 Agent 原始采样时间桶，按该时刻对应的计费周期与当时有效套餐入账；若无对应历史套餐且早于当前套餐 `starts_at` 超过 5 分钟（如旧套餐被硬删除），保留流量明细但不误扣当前套餐；
- 异常未来时间（`> masterNow + 5m`）或缺失时间（`<= 0`）钳位至 `masterNow` 并记录警告，禁止写入未来账期；
- 过旧补报（`< masterNow - 7d`）记录告警并保留原始时间写入明细表，但不再对当前活跃套餐扣费，避免静默改账期污染当前用量；
- 网卡累计流量随 `traffic.report` 分时快照与主账单事务原子入库；存在待补报历史队列时心跳暂不上报网卡累计值防抢跑推进 `last_net_at`；缺乏历史快照且跨日断线超过 1 小时时，在 `node_traffic_daily` 标记 `unapportioned=1`。

## 5. 数据模型与核心主控能力（SQLite）

数据库采用 `goose` 管理表结构（完整字段与索引见 `docs/DB.md`），主要领域表包括：

- **基础核心**：`admins`、`users`、`nodes`、`inbounds`、`sub_nodes`、`user_ports`、`traffic_hourly`、`traffic_daily`、`node_traffic_daily`、`audit_logs`、`settings`。
- **SQLite 持久化模式与恢复屏障**：主控 SQLite 在 WAL 模式下统一启用 `synchronous(FULL)` 与 `busy_timeout(15000)`，每次事务提交均落盘 `fsync`；数据库在线恢复顺序进入各维护屏障（在途 HTTP 读/写请求、批量任务等），**每个屏障各自具备 30 秒排空上限**（非全流程单次总 30 秒），任一屏障超时即取消维护并恢复正常服务。
- **套餐与额度**：`plans`、`plan_sub_nodes`、`plan_inbounds_history`、`user_plans`、`user_plan_terms_history`、`user_plan_usage`（含 `reset_before_hour`）、`user_plan_usage_buckets`、`node_quota_periods`、`traffic_peak_hourly`、`user_ip_daily`。
  - **订阅节点与仅套餐授权**：每个入站自动生成 1 个 `direct` 订阅节点，每条中转转发（含多层中转）自动生成 1 个指向最终落地入站的 `relay` 订阅节点，随入站/转发级联删除；管理员可在订阅节点页统一控制全局显示/隐藏（`visible`）与输出排序（`sort`）。套餐通过 `plan_sub_nodes` 勾选具体订阅节点，彻底取消入站级 `all_users` 与 `inbound_users`；用户无 `active` 套餐时订阅为空且任何节点不下发其凭据；只要用户 `active` 套餐包含某入站的任一直连或中转订阅节点，落地节点及关联范围中转节点即同步下发该用户凭据。
  - **计费不变量与条款历史**：
    - 计费归属与按天周期展示/额度控制/加量/清零通过 `CalcPeriodWindow` 统一按**样本/操作所在 UTC 小时的起点**（`hourStart = HourStartUnix(t)`）判定，使整小时时区（如 `UTC`、`Asia/Shanghai`、`America/New_York` 等）下的在线逐批上报、Agent 离线按 UTC 小时压缩后补报、当前用量展示与超额状态机落在同一周期；**已知限制**：月结/日账边界目前仅保证整小时时区，非整小时时区（如 `UTC+05:30`、`UTC+05:45`）在跨本地午夜的单个 UTC 小时内月/日归属可能出现边界差异；
    - 套餐模板入站关联变更追加写入 `plan_inbounds_history`（同小时内新增授权的入站并入该 UTC 小时授权集合，避免即时下发后同小时流量无候选漏计费，且仅依赖 `hourStart` 保持离在线等价；**已知限制**：若已有高优先级套餐在同 UTC 小时中途新增原本仅由低优先级套餐覆盖的入站，该小时内后续迟报可能归属高优先级套餐），用户套餐实例条款与状态（`multiplier`、`count_mode`、`priority`、`period_kind`/`period_days`/`reset_day`、`plan_id`、`status`）创建/变更追加写入 `user_plan_terms_history`（查找使用索引点查 `LIMIT 1`，停用再启用不改写历史归属，同小时新建高优先级实例不回溯抢占已有活跃套餐流量）；每日清理分批压缩早于保留窗口的旧条款历史并保留每实例/模板截至截点的最新基准版本；
    - 以 `(user_plan_id, period_start, node_id, hour, terms_version)` 为最小计费单元持久化每桶累计 `up_bytes`/`down_bytes`，每次入账扣费为 `f(新累计) - f(旧累计)`（`f` 含 `count_mode` 与倍率四舍五入），条款切换后的流量进入新 `terms_version` 桶、不与旧桶差分；在整小时时区、无同小时中途扩权与无清零边界重叠的前提下，同一流量轨迹无论在线逐批、离线压缩还是任意拆分/乱序入账，扣费结果一致；
    - 单人与批量用量清零共用同一事务内的重置逻辑（`resetUserPlanUsageTx`），**仅清零当前已入账余额**（`user_plan_usage.used_bytes`）、删除当期 `user_plan_usage_buckets` 并写入 `reset_before_hour = HourStartUnix(resetTime)` 水位，阻断更早 UTC 小时的迟报重建已清桶；**同 UTC 小时内尚未送达的在途或迟报流量仍按原规则扣费**（离在线严格等价不涵盖清零边界上的同小时混合样本）。
  - **计费桶独立保留与分块清理**：`user_plan_usage_buckets` 与 `user_plan_usage`（730 天报表历史）保留期分离，仅保留 `BillingBucketRetentionDays = 14` 天（覆盖 Agent 最长 7 天离线补报与主控 8 天授权窗口并留足余量），每日清理按 `BillingBucketCleanupBatchSize = 5000` 行分批删除，避免长事务锁表。容量估算（500 活跃套餐实例 × 14 天 × 24 小时）：每实例平均覆盖 1 个活跃节点时上限约 **16.8 万行**（约 10–15 MiB），覆盖 5 个活跃节点时上限约 **84 万行**（约 55–75 MiB），较 730 天保留缩减约 **52×**。
  - **节点额度已归档周期对账**：迟到的网卡分时快照若落入已归档的 `node_quota_periods` 周期，在同一事务内按该周期归档时保留的 `quota_mode` 与 `calib_bytes` 重算 `rx_bytes`/`tx_bytes`/`used_bytes`，并写入 `node.quota_period_adjusted` 审计事件，保证日账与往期归档用量严格一致；`node_traffic_daily.unapportioned` 记录缺少分时快照时的未分摊流量。
- **转发、路由与证书**：`forwards`、`relay_entries`、`outbounds`、`route_sets`、`route_rules`、`certificates`、`dns_credentials`、`probes`、`probe_results`。
- **安全与防护**：`admin_totp`、`user_sessions`（用户门户会话）、`sub_ip_bans`、`sub_fetch_ips`、`access_rules`（支持 `domain` / `domain_suffix` / `domain_keyword` / `domain_regex`（Go RE2 不区分大小写，Agent 在 router 与 Snell DNS 两条路径预编译缓存，通过 `access_rule.domain_regex.v1` 能力标记对老版本 Agent 门控回退）/ `ip_cidr` / `port` / `protocol`，并内置 6 条默认全局审计规则）、`ip_blocks`、`ip_block_candidates`、`known_client_ips`、`ip_lists`、`node_port_guard`、`node_port_guard_drops`、`node_issued_user_scopes`、`node_issued_rule_scopes`、`node_scope_user_intervals`、`node_scope_rule_intervals`、`traffic_scope_reconciliations`。其中 `trusted_proxies_cloudflare` 与本机/网桥自动识别独立控制，`users.totp_last_step` 用于 TOTP 防重放，管理员与门户账号通过 `credential_version` 隔离凭据版本；节点授权生效区间表按 `(granted_at, revoked_at)` 严格分离「采样时实际获准（撤销后容忍 `scopeRevokeGraceSec = 300s` 排空/漂移）」与「报告到达时可查询历史（`NodeScopeRetentionWindow = 8 天`）」，将瞬时依赖失败（退避重试、不 ACK）与永久缺授权证据（同事务持久化至 `traffic_scope_reconciliations`，放行同帧确定条目并推进队列）分离，提供 `GET /api/traffic/reconciliations` 与 `POST /api/traffic/reconciliations/{id}/approve|reject` 受控补记/拒绝接口并全程审计；首次启动在容器日志中打印一次性注册 KEY，管理员在面板通过该 KEY 注册初始账号。
- **可观测与运维**：`events`、`alert_channels`、`alert_rules`、`alert_deliveries`、`config_history`、`agent_upgrades`（节点级活跃升级任务槽互斥唯一索引）、`error_logs`（运行问题库）。
- **离线 IP 归属地与 ASN（`internal/master/ipgeo`）**：按需懒加载、零第三方上报。国家归属以 **DB-IP Country Lite**（CC BY 4.0，紧凑平行数组存储合并后的 v4/v6 区间）为准，仅当 **ip2region**（Apache-2.0，含港澳台「特别行政区/台湾省」细分）的国家码与 DB-IP 一致时保留省/市/运营商，未命中 DB-IP 时回退 ip2region；ASN 来自 **DB-IP IP to ASN Lite**（与 Country 同仓库 commit 拉取）。`ExtractCountryRanges` 与逐 IP 查询保持完全一致（DB-IP 优先 + 未覆盖空洞回退 ip2region），旧版已下载目录缺失 country 文件时自动从镜像内置目录补齐。
- **用户批量操作（`POST /api/users/batch`）**：单次最多 500 人去重，支持 `enable` / `disable` / `delete` / `renew` / `add_traffic` / `reset_usage` / `assign_plan` / `change_plan`；`dry_run=true` 与执行共用逻辑；每用户独立事务，完成后合并触发一次套餐评估、配置下发与断连；幂等凭据持久化至 `user_batch_requests`（区分 `in_progress` / `completed` / `unknown`，跨重启防重复续期/加流量；数据库恢复维护期间返回 `503`）并与备份恢复共用全局维护屏障。
- **用户门户与首页伪装**：用户可使用独立会话与 TOTP 访问自助门户（查看套餐用量、设备、订阅并更换链接，开启 TOTP 须校验当前密码）；开启首页伪装（`status_page_enabled`）后 `/` 返回监控大屏状态页（`GET /status.json`，不暴露真实 IP/节点名），后台与门户仅在各自自定义路径（`admin_path`、`portal_path`）可访问，`/healthz` 须同时满足真实 TCP 对端与客户端 IP 均为回环才放行，其余未匹配路径统一返回伪装中文 404。
- 只写 SQLite/PostgreSQL 兼容的 SQL；所有迁移脚本用 `goose` 管理。

## 6. 订阅

- 地址：`/sub/<token>?target=uri|v2ray|shadowrocket|clash|mihomo|stash|singbox|surge|qx|loon|egern`；不带 `target` 时按 `User-Agent` 自动识别。已下线的旧参数（如 `target=meowx` / `target=hiddify`）自动回退通用 `uri` 不报错。
- 响应头带 `subscription-userinfo`（Quantumult X / Loon / Egern / Clash / Surge / Shadowrocket 等均按标准头读取）、`profile-update-interval`、`content-disposition`、`cache-control: no-store`。
- 生成器内置「客户端 × 协议」支持表（完整矩阵见 `docs/design/client-matrix.md`），自动过滤客户端不支持的协议或传输组合，并在管理端订阅预览中说明过滤原因：

| 协议 | URI / v2ray | Shadowrocket | Clash / mihomo | Stash | sing-box | Surge 6 | Quantumult X | Loon | Egern |
|---|---|---|---|---|---|---|---|---|---|
| SS AEAD / SS2022 AES | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| SS2022 ChaCha20 | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ |
| VLESS TCP (TLS/REALITY/Vision) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| VLESS WS / gRPC | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ | ✅ / ❌ | ✅ / ✅ | ✅ / ✅ |
| VLESS XHTTP / Split / Encryption | ✅ / ✅ / ✅ | ✅ / ❌ / ✅ | ✅ / ✅ / ✅ | ✅ / ✅ / ❌ | ❌ / ❌ / ❌ | ✅ / ❌ / ✅ | ❌ / ❌ / ❌ | ✅ / ✅ / ✅ | ❌ / ❌ / ❌ |
| Trojan TCP (TLS/REALITY) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ / ❌ | ✅ | ✅ | ✅ |
| Trojan gRPC | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ❌ |
| VMess (TCP/WS) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Hysteria2 (Salamander/PortHopping) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| AnyTLS (TLS / REALITY) | ✅ / ❌ | ✅ / ❌ | ✅ / ❌ | ✅ / ❌ | ✅ / ❌ | ✅ / ❌ | ✅ / ✅ | ✅ / ✅ | ✅ / ✅ |
| Snell (v4 / v5 / v6) | ❌ | ❌ | ✅ / ✅ / ✅ | ✅ / ❌ / ❌ | ✅ / ✅ / ✅ | ✅ / ✅ / ✅ | ❌ | ✅ / ✅ / ❌ | ✅ / ✅ / ❌ |
| ShadowTLS v3 (SS / Snell) | ❌ | ❌ | ✅ / ✅ | ❌ | ✅ / ✅ | ✅ / ✅ | ❌ | ✅ / ❌ | ✅ / ❌ |
| Socks5 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

- **入站 TLS 节点域名（`server_name`）**：所有走 TLS 证书的入站（VLESS / Trojan / VMess / AnyTLS / Hysteria2）均可在 `settings_json` TLS 段选填节点域名（无需改表结构，Agent 侧仍仅加载证书 PEM/私钥，节点链式出站自动复用该 `server_name`）。保存时按 RFC 6125 校验域名合法性与证书覆盖范围（通配符仅匹配一级子域）。填写后所有订阅格式的直连节点以该域名作为连接地址与 SNI（WS/XHTTP Host 同源回退），中转节点保留该域名作为 SNI/Host；留空时若节点地址本身被证书覆盖则优先作为 SNI，否则按证书域名自动选择。

## 7. 日志、问题库与看门狗

| 类别 | 位置 | 说明 |
|---|---|---|
| 主控运行日志 | stdout + `<data_dir>/logs/master.log` | `log/slog` JSON 输出，20 MB × 10 份 / 30 天压缩轮转；统一脱敏密码/令牌/私钥/UUID；支持设置页开启 30 分钟临时 Debug 级别 |
| 运行问题库 | 数据库 `error_logs`（保留 30 天 / 5000 条） | 自动汇总主控、节点（`log.report`）与前端（`POST /api/client-errors`）的 Warn/Error，按指纹合并计数，支持标记已解决、N 天（默认 7 天，可配置或关闭）未再出现自动解决、记录主控发生版本以标注旧版本历史问题，以及「系统错误」告警 |
| 请求编号与错误边界 | `X-Request-Id` / 前端 ErrorBoundary | 每次 HTTP 请求分配 12 位编号，5xx 错误透传至前端便于溯源；后台/门户/状态页均设错误边界防白屏 |
| 后台任务看门狗 | 主控与 Agent 内存 + `<data_dir>/logs/stall-*.txt` | 监控所有周期任务执行耗时，超时自动记入问题库并保存全部协程堆栈快照（最多保留 5 份） |
| 一键诊断包 | `GET /api/system/diagnostics.zip` | 管理员可导出 ≤20 MB 脱敏诊断包（版本、运行时统计、堆栈、主控日志、问题库、节点摘要、DB 检查与脱敏设置）；默认 `mode=redacted` 额外将完整 IP 脱敏为前缀，`mode=full` 保留完整 IP，两种模式均强制脱敏凭据与 `admin_path`/`portal_path` |
| 心跳与断线分级 | 主控 WS `25s` Ping / `15s` 写超时；Agent `30s` Ping / `15s` Pong 超时 | 适配 Cloudflare 100s 空闲断开；优雅关闭与 60s 内单次短断重连记 Info 不进问题库，持续离线 > 60s 或 1 小时内重连超过 6 次才升级为 Warn 进入运行问题库；过期 RPC 迟到响应按 Debug 丢弃 |
| 操作审计 | 数据库 `audit_logs` | 记录管理员操作详情与来源 IP（默认保留 180 天） |
| Agent 实时与访问日志 | Agent 本地文件（`/var/log/zproxy-agent/`） | 实时日志按需 SSE 拉取；访问日志默认关闭，可按入站开启并设保留天数 |

## 8. 数据库选型：SQLite

- 自用场景只有一个主控，写入很少（每台节点每 30 秒一批），SQLite 开启 WAL 后完全够用。
- 部署时只是一个文件，备份就是复制文件（用 `VACUUM INTO` 做在线备份）。
- 驱动用 `modernc.org/sqlite`，纯 Go 实现，不需要 CGO，交叉编译简单。
- 什么时候换 PostgreSQL：需要多个主控实例或高可用、节点数到上百台、需要复杂分析。届时只需新增驱动，SQL 和迁移脚本已保持兼容。

## 9. 前端选型：React + Vite + shadcn/ui

- 面板的主要内容是大量协议表单、数据表格、流量图表和实时状态，React 生态在这几方面最完整。
- 具体组合：TanStack Router（路由）、TanStack Query（请求和自动刷新，后台标签页暂停轮询）、react-hook-form + zod（表单）、Recharts（图表）；支持浅色/深色主题、未保存修改拦截与列表状态 URL 持久化。
- 构建产物打包在单镜像中由内置 Nginx 与主控动态路由分发，部署时不需要 Node。
- 支持配置 `base_path`、`admin_path`、`portal_path`，可以挂在反代的子路径下。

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
  - 外层代理加进 `trusted_proxies`；镜像内 nginx 与本机容器网桥默认由 `trusted_proxies_auto` 受信任，Cloudflare 回源段由独立的 `trusted_proxies_cloudflare` 开关控制（新装默认关闭），且主控内置 `cfips` 后台任务（接入 watchdog `cloudflare_ips_update`，默认每天更新、可配置每周或关闭；优先拉取 `https://www.cloudflare.com/ips-v4` + `/ips-v6`，失败自动回退至 `https://api.cloudflare.com/client/v4/ips`，复用 `agent_release_proxy` 代理设置），经严格 CIDR/掩码宽度（IPv4 ≥ /8、IPv6 ≥ /12）/私有保留段/条数范围校验后原子热替换并持久化到 `settings`（校验失败保留上一次有效列表并写入运行问题，内容有变化时记审计日志与系统事件，内置列表作为兜底）；内外 Nginx 访问日志默认仅记录规范化路径 `$uri`（脱敏 `/sub/***` 与 `/s/***`）与来源主机 Referer，不写原始查询串。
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

---

## 14. 外部代理来源与订阅合并（EXTSUB）

- **模块位置**：`internal/master/extsub`（自研实现，基于公开协议与客户端格式规范，未引入或改写任何 AGPL 代码）。
- **核心链路**：
  1. 门户用户提交外部订阅 URL 或手动节点，敏感内容经 `secret.key` 派生子密钥 AES-256-GCM 加密后落库（`user_ext_sources` / `user_ext_cache`）。
  2. 拉取与解析在后台受控执行（全局 4-worker 并发池、同一用户串行、watchdog 任务 `extsub_refresh` 定时巡检）；订阅请求 `/sub/<token>` 只读缓存，绝不触发实时拉取。
  3. 解析器自动识别 Base64/纯文本 URI、Clash/Mihomo YAML、sing-box JSON 与 Surge/Loon `[Proxy]`，映射为 `subscription.Node`（标记 `Source = external`）并执行固定流水线（正则过滤 → 重命名 → 前后缀 → UDP 覆盖 → 去重），复用全部 11 种客户端渲染器与能力矩阵。
  4. **订阅节点统一排序（SUBORDER）**：在名称去重与外部节点合并之后，按 `user_sub_order` 表（稳定键：ZProxy `zp:d:<inbID>` / `zp:r:<inbID>:<fwdID>`，外部 `ext:<srcID>:<connFingerprint>`）执行 `subscription.ApplyUserSubOrder` 混排；新节点按原默认顺序（沿用 `ext_merge_position`）追加至末尾，信息节点保持在末尾不参与排序，保证重名后缀跨拖拽稳定且各客户端能力过滤后相对顺序不变。
