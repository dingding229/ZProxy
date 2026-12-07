# Q1 安全与健壮性审查报告

- **审查日期**：2026-12-07
- **审查范围**：全仓库只读审查（认证与会话、敏感信息卫生、API 输入校验、Agent WS 通道、备份与恢复、Agent 侧安全、并发与竞态、资源上限与依赖漏洞）
- **自动化检查**：
  - `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./...`：全部通过（exit 0，无竞态）
  - `scripts/dev/go.sh vet ./...`：全部通过（exit 0，无告警）
  - `govulncheck ./...`：检出 3 个依赖模块已知漏洞（详见 §5 与 §10）

---

## 汇总统计

| 级别 | 数量 | 编号 |
|---|---|---|
| 高 | 1 | H-1 |
| 中 | 9 | M-1 ~ M-9 |
| 低 | 7 | L-1 ~ L-7 |
| 待确认 | 2 | Q-1 ~ Q-2 |

> 注：依赖漏洞（`govulncheck`）中 `GO-2026-6651`、`GO-2026-5288` 列入中危（受 ZProxy 实际配置路径缓解），`GO-2026-6278` 列入低危，完整输出附于文末 §10。

---

## 1. 高危问题

### [H-1] `IngestTrafficReport` 将 `uint64` 流量增量强转为 `int64` 存在符号溢出风险

- **位置**：`internal/master/store/traffic.go:230,240,244-245,261,265-266`
- **问题**：`wire.TrafficItem.Up/Down` 与 `wire.ForwardTraffic.Up/Down` 均为无符号 `uint64`，入库时直接强转为 `int64(it.Up)`、`int64(it.Down)` 并执行 `up = up + excluded.up` 与 `nodeUp += int64(it.Up)`，未检查是否大于 `math.MaxInt64` 或累加溢出。
- **复现 / 触发方式**：若某个节点被攻陷（或出现异常计数），向主控 WS 上报 `TrafficReport` 中任意 `Up`/`Down` 大于 `9223372036854775807`（`1<<63`），转换后变为负数，直接扣减 `traffic_hourly`、`traffic_daily`、`forward_traffic_hourly` 与 `node_traffic_daily` 中的已有统计值。
- **修复建议**：
  1. 在 `IngestTrafficReport` 入口校验每条 `it.Up`、`it.Down`、`ft.Up`、`ft.Down` 不超过合理单次上报上限（例如 `<= 1<<50`，且必须 `<= math.MaxInt64`），超限则拒绝该条并记录告警日志。
  2. 对 `nodeUp`、`nodeDown` 累加使用饱和加法或溢出检查，避免多条汇总后回绕为负。
- **建议负责会话**：T5（或主控 Store 维护会话）

---

## 2. 中危问题

### [M-1] `POST /api/backups/restore` multipart 上传免除 CSRF 校验且在密码校验前写入最多 512 MiB 磁盘

- **位置**：`internal/master/server/auth.go:52-56`、`internal/master/server/backup.go:249-320`
- **问题**：
  1. `withAPIGuard` 对 `POST /api/backups/restore` 的 `multipart/form-data` 请求放行，不再要求 `Content-Type: application/json`。`multipart/form-data` 属于浏览器原生 `<form>` 简单请求，在同站子域被攻陷场景下仍会携带 `SameSite=Lax` Cookie（无 `Origin` / `X-Requested-With` 校验）。
  2. `handleRestoreMultipart` 在第 256–305 行先将上传文件流式写入临时磁盘文件（上限 512 MiB），直到第 317 行才调用 `auth.VerifyPassword` 校验管理员密码。即使密码为空或错误，每次请求都会先落盘最多 512 MiB。
- **复现 / 触发方式**：
  - 持有有效会话（或同站 CSRF 表单）向 `POST /api/backups/restore` 发送 `multipart/form-data`，附带 512 MiB 文件和任意错误密码；并发数次即可写满磁盘或打满磁盘 I/O。
- **修复建议**：
  1. 对 `POST /api/backups/restore` 的 multipart 请求要求自定义请求头（如 `X-Requested-With: fetch`）或严格校验 `Origin`/`Referer` 与主控同源。
  2. 将 `password` 字段（或通过独立头/前置校验接口）强制要求在 `file` part 之前读取并先校验密码（以及 TOTP，见 M-2），校验不通过立即中止读取并拒绝落盘；或者在 multipart 解析循环中限制在未验证密码前不接受 `file` part。
- **建议负责会话**：T5（备份恢复）+ T6（认证中间件）

### [M-2] 已认证敏感端点缺少速率限制，且备份恢复未校验 TOTP

- **位置**：`internal/master/server/auth.go:199`（改密）、`internal/master/server/auth_totp.go:164,203`（关闭 TOTP / 重置恢复码）、`internal/master/server/backup.go:198,317`（备份恢复）
- **问题**：
  1. 上述 4 个高危操作均需二次校验管理员密码或 TOTP 码，但均未接入 `RateLimiter`。
  2. `handleRestoreBackup`（JSON 与 multipart 两条路径）在管理员已启用 TOTP 时仅校验密码，未要求提供 TOTP 验证码。
- **复现 / 触发方式**：攻击者窃取会话 Cookie 后，可对 `/api/auth/totp/disable` 高速在线爆破 6 位 TOTP 码或管理员密码，不受登录限流器约束；也可仅凭会话 + 密码直接执行数据库覆盖恢复，绕过 2FA。
- **修复建议**：
  1. 为敏感二次验证端点接入按会话/IP 的速率限制（例如 5 次/5 分钟）。
  2. 当管理员已启用 TOTP 时，`POST /api/backups/restore` 要求同时校验 TOTP 码。
- **建议负责会话**：T6（认证与 TOTP）+ T5（备份恢复）

### [M-3] 登录限流仅按 IP 维度且 TOTP `challenges` 内存表无条数上限

- **位置**：`internal/master/auth/ratelimit.go:9-47`、`internal/master/auth/totp_service.go:205-244`
- **问题**：
  1. `RateLimiter` 仅以客户端 IP 为键（`l.records[ip]`），缺少按用户名维度的失败计数与锁定策略；分布式 IP 可对单一管理员账号持续爆破密码或 TOTP。
  2. `Service.challenges` 仅在新增时清理已过期条目（`gcChallengesLocked`），未限制活跃条目总数；5 分钟有效期内高频调用 `LoginStep1`（账密正确时或分布式请求）可在内存中无限堆积 challenge。
- **复现 / 触发方式**：使用多出口 IP 轮询尝试 `POST /api/auth/login`，单 IP 保持在阈值以下即可绕过限流；或在凭证泄露/测试场景下并发触发 `LoginStep1` 令 `s.challenges` 持续增长。
- **修复建议**：
  1. 增加按 `username` 维度的失败计数与退避/临时锁定（如连续失败 10 次锁定 15 分钟，同时保留本地 CLI 解锁手段）。
  2. 为 `s.challenges` 设置硬上限（如 1024 条），同一管理员同时只保留最近 N 个（如 5 个）有效 challenge，超出时淘汰最旧条目。
- **建议负责会话**：T6

### [M-4] 全局 `decodeJSON` 未禁止未知字段，且多处 API 缺少字符串长度上限

- **位置**：`internal/master/server/auth.go:304-308`、`internal/master/server/nodes.go:134-147`、`internal/master/server/users.go:151-164`、`internal/master/server/routing.go:1257-1275`
- **问题**：
  1. 全局辅助函数 `decodeJSON` 虽然通过 `http.MaxBytesReader(..., 1<<20)` 限制了请求体大小，但未调用 `dec.DisallowUnknownFields()`，也未检查解码后是否存在尾随数据（仅 `settings.go:137` 与 `backup.go:349` 单独做了严格解码）。
  2. `POST/PUT /api/nodes`（`name`、`address`、`relay_address`）、`POST/PUT /api/users`（`name`、`note`）、`PUT /api/geodata/settings`（`geosite_source`、`geoip_source`、`warp_api_version`）均无长度校验；其中 `geosite_source` / `geoip_source` 亦未校验 URL scheme（`http`/`https`）。
- **复现 / 触发方式**：向 `POST /api/users` 提交近 1 MiB 的 `note` 字段，可直接写入数据库并在列表接口反复序列化下发；向任意 JSON 接口发送拼写错误字段会被静默忽略。
- **修复建议**：
  1. 在 `decodeJSON` 中统一启用 `dec.DisallowUnknownFields()` 并验证尾随 `io.EOF`（注意先确认前端无多余字段依赖）。
  2. 为 `name`（如 `<= 128`）、`address`（`<= 255`）、`note`（`<= 1024`）等字段补充统一长度上限；对 `geosite_source` / `geoip_source` 复用 `validateHTTPURL` 校验。
- **建议负责会话**：T6（`decodeJSON`）+ 各对应接口负责会话

### [M-5] 主控侧缺少 `TrafficReport` / `ProbeReport` 数组条数上限与 `reportTime` 时间窗校验

- **位置**：`internal/master/hub/hub.go:1104,1136`、`internal/master/store/traffic.go:142-144,282-297`
- **问题**：
  1. Agent 侧虽然将 `ConnEvents` 限制在 1000 条，但主控侧 `IngestTrafficReport` 未对 `connEvents`、`items`、`forwards` 做服务端条数截断；`ProbeReport.Results` 同样未在主控侧限长。在 1 MiB WS 帧内可构造数万条记录触发单事务大批量 SQLite 写入，阻塞写锁。
  2. `hub.go:1089-1092` 对 `TouchUsersLastActive` 的时间戳做了 `<= masterNow` 钳位，但传入 `IngestTrafficReport` 的 `rep.Time` 未做上下界校验，时钟异常或恶意 Agent 可写入极远未来/过去时间桶，使清理任务无法按 30 天保留期回收。
- **复现 / 触发方式**：失陷节点通过合法 WS 通道发送携带 10,000+ 条 `ConnEvents` 或 `Time: 4102444800`（2100 年）的 `TrafficReport`。
- **修复建议**：
  1. 在主控侧对 `ConnEvents`（如 `<= 1000`）、`Items`/`Forwards`（如 `<= 4096`）、`ProbeReport.Results`（如 `<= 64`）强制截断并记录告警。
  2. 将 `rep.Time` 钳位到合理时间窗（例如 `[masterNow - 7*24h, masterNow + 5m]`），超出则回退为 `masterNow`。
- **建议负责会话**：T4（转发连接日志）+ T7（探测上报）

### [M-6] 备份恢复校验上传的 SQLite 文件时未禁用 `trusted_schema`

- **位置**：`internal/master/store/backup.go:93-150`
- **问题**：`ValidateSQLiteFile` 打开外部上传的 SQLite 数据库后直接执行 `PRAGMA integrity_check` 及表查询，随后 `ReplaceDB` 用该文件替换运行库并执行迁移与业务查询。整个过程未执行 `PRAGMA trusted_schema = OFF`，也未检查 `sqlite_master` 中是否存在非预期的 `trigger` / `view`。
- **复现 / 触发方式**：恶意构造的备份 DB 中若嵌入针对 `admins`、`sessions`、`settings` 等表的自定义 `TRIGGER` 或 `VIEW`，在替换后主控执行正常读写时会自动触发非预期 SQL 逻辑（虽然 `modernc.org/sqlite` 默认未启用 `load_extension`，不会直接 RCE，但可实现持久化后门或逻辑破坏）。
- **修复建议**：
  1. 在 `ValidateSQLiteFile` 打开上传 DB 后先执行 `PRAGMA trusted_schema = OFF`。
  2. 查询 `sqlite_master WHERE type IN ('trigger', 'view')`，若存在非 ZProxy 迁移白名单内的触发器/视图则直接拒绝恢复。
- **建议负责会话**：T5

### [M-7] Agent 升级器在未注入发布公钥时静默跳过验签，且 HTTP 客户端允许跨源重定向

- **位置**：`internal/agent/upgrade/upgrader.go:67,120-132,392,418`
- **问题**：
  1. 当编译期 `release.PublicKeys` 为空时，`DownloadAndVerify` 仅打印 `Warn` 日志并继续下载执行未签名的二进制。若正式发布构建遗漏 `-ldflags "-X zproxy/internal/release.PublicKeys=..."`，则签名校验静默失效（fail-open），失陷主控可向所有 root 权限 Agent 下发任意恶意二进制。
  2. 默认 `http.Client` 未配置 `CheckRedirect`。尽管 `resolveSameOriginURL` 校验了初始 URL 与 `MasterURL` 同源，但若主控或反代返回 `302` 跨源重定向，Go 标准客户端会自动跟随并下载第三方地址的内容。
- **复现 / 触发方式**：使用未注入 `PublicKeys` 的构建触发升级，或使 `/dl/agent/...` 返回 302 指向外部主机。
- **修复建议**：
  1. 非开发版本（如 `CurrentVersion` 不是 `dev` 或非显式 dev 构建标签）在 `len(keys) == 0` 时直接返回错误（fail-closed）。
  2. 为 `Upgrader` 的 `http.Client` 设置 `CheckRedirect`，仅允许同源重定向（或直接禁止重定向 `http.ErrUseLastResponse`）。
- **建议负责会话**：T5

### [M-8] 代理入站缺少全局或单用户活跃连接数上限

- **位置**：`internal/core/router/router.go:163,357`、`internal/core/tracker/tracker.go:79-102`
- **问题**：端口转发模块（`internal/agent/forward/tcp.go:20`、`udp.go:19`）分别设置了 `defaultMaxTCPConns = 8192` 和 `defaultMaxUDPSessions = 4096`，但代理内核的 `Router.HandleTCP` / `HandlePacket` 与 `Tracker.Register` 均未限制最大并发连接数或单用户最大连接数。
- **复现 / 触发方式**：任意已授权代理用户通过脚本并发建立数万条慢速/空闲 TCP 连接或 UDP 会话，可耗尽 Agent 进程文件描述符（EMFILE）或内存，影响同节点所有其他用户与管理通道。
- **修复建议**：在 `Router` 或 `Tracker` 增加可配置的全局上限（如默认 16384）与单用户上限（如默认 4096），超限时直接拒绝新连接并记录限流计数/日志。
- **建议负责会话**：T1（或代理内核维护会话）

### [M-9] 依赖漏洞：`xray-core`（`GO-2026-6651`）与 `hysteria/core/v2`（`GO-2026-5288`）

- **位置**：`go.mod`（`github.com/xtls/xray-core@v1.260327.0`、`github.com/apernet/hysteria/core/v2@v2.14.0`）
- **问题**：
  1. `GO-2026-6651`：`xray-core` 在使用 `pinnedPeerCertSha256` 固定 CA 证书时可能导致 MITM 攻击；已有修复版本 `v1.260327.1-0.20260710210335-64fada32b5b9`。
  2. `GO-2026-5288`：`hysteria/core/v2` 在开启 sniff 时，特制 QUIC 包可触发服务端 OOM；上游尚无修复版本（Fixed in: N/A）。经核查，ZProxy 当前 Hysteria2 入站未启用 hysteria 内置 sniff，短期内不受直接触发，但仍在依赖符号图中。
- **复现 / 触发方式**：运行 `govulncheck ./...` 复现（详见 §10）。
- **修复建议**：
  1. 升级 `github.com/xtls/xray-core` 至包含 `GO-2026-6651` 修复的版本（优先检查后续正式 tag）。
  2. 持续跟踪 `github.com/apernet/hysteria/core/v2` 上游修复，并在发布前禁止在 Hysteria2 入站启用内置 sniff。
- **建议负责会话**：T1（xray-core）、T3（hysteria/core）

---

## 3. 低危问题

### [L-1] `LoginStep1` 存在用户名枚举时间侧信道

- **位置**：`internal/master/auth/totp_service.go:210-222`
- **问题**：当用户名不存在时，`GetAdminByUsername` 返回 `ErrNotFound` 后立即返回错误，跳过耗时的 `bcrypt.CompareHashAndPassword`（约 60–100 ms）；用户名存在但密码错误时会执行完整 bcrypt 校验。
- **复现 / 触发方式**：对比不存在用户名与真实管理员用户名的登录响应耗时即可区分账号是否存在。
- **修复建议**：用户名不存在时对一个预计算的虚拟 bcrypt hash 执行一次 `VerifyPassword`，拉平响应耗时。
- **建议负责会话**：T6

### [L-2] 修改密码未校验 bcrypt 72 字节上限导致返回 HTTP 500

- **位置**：`internal/master/server/auth.go:194-199`、`internal/master/auth/totp_service.go:563`
- **问题**：`handleChangePassword` 仅检查 `len([]rune(req.NewPassword)) < 8`，未检查 `len([]byte(req.NewPassword)) > 72`。`golang.org/x/crypto/bcrypt` 对超过 72 字节的密码返回 `bcrypt.ErrPasswordTooLong`，导致接口返回 `500 internal_error`。
- **复现 / 触发方式**：调用 `PUT /api/auth/password` 提交 73 字节以上的新密码（如 25 个中文字符）。
- **修复建议**：在 handler 层增加 `len(req.NewPassword) > 72` 检查并返回 `400 bad_request`（提示密码不得超过 72 字节）。
- **建议负责会话**：T6

### [L-3] `install-agent.sh` 写入 `config.yaml` 时存在短暂的 `0644` 权限窗口

- **位置**：`internal/master/install/install-agent.sh.tmpl:337-341,367-381`
- **问题**：首次安装（`cat > "$CONF_PATH"`）与更新令牌（`awk ... > "${CONF_PATH}.tmp"`）均在默认 `umask` 下创建包含明文节点令牌的配置文件，直到第 381 行才执行 `chmod 600 "$CONF_PATH"`，存在短暂的本地 TOCTOU 泄露窗口。
- **复现 / 触发方式**：本地低权限用户在安装脚本执行期间轮询读取 `/etc/zproxy-agent/config.yaml` 或 `.tmp`。
- **修复建议**：写入前设置 `umask 077`（或在子 shell 中 `(umask 077; cat > "$CONF_PATH" ...)` / `install -m 600 /dev/null "$CONF_PATH"`）。
- **建议负责会话**：T5

### [L-4] `GET /sub/{token}` 缺少按 IP 限流，`subRateLimiter` 可被随机无效 token 撑大内存

- **位置**：`internal/master/server/subscriptions.go:45-73,113-116`
- **问题**：公开订阅端点仅按 `sha256(token)` 做每分钟 30 次限流，`gcLocked` 仅清理超过 1 分钟窗口的过期项。攻击者若在 1 分钟内持续发送不同随机 token，每次都会绕过限流、落库查询并在 `l.hits` map 中新增一条记录，直到窗口过期。
- **复现 / 触发方式**：单 IP 1 分钟内使用数十万个随机字符串请求 `GET /sub/<rand>`，可造成内存飙升与 SQLite 读压力。
- **修复建议**：为 `GET /sub/{token}` 增加按客户端 IP 的速率限制（如 60 次/分钟），并为 `subRateLimiter.hits` 设置硬容量上限（如 16384，超限时拒绝或淘汰最旧项）。
- **建议负责会话**：T7

### [L-5] `install-agent.sh` 单引号内插 `MasterURL` 未禁止单引号字符

- **位置**：`internal/master/install/install-agent.sh.tmpl:6`、`internal/master/server/settings.go:293-306`
- **问题**：模板使用 `MASTER_URL='{{.MasterURL}}'`，而 `validateHTTPURL` 仅检查 `url.Parse` 及 `http`/`https` scheme，未拒绝 URL 中包含单引号 `'` 或换行符。若管理员误配或账号失陷后在 `panel_url` 写入单引号，会破坏安装脚本语法甚至注入 shell 命令。
- **复现 / 触发方式**：通过 `PUT /api/settings` 将 `panel_url` 设为含 `'` 的 URL，再请求 `GET /dl/install-agent.sh`。
- **修复建议**：在 `validateHTTPURL` 中拒绝包含单引号、双引号、空白及控制字符的 URL，同时在 `RenderAgentScript` 中对 `MasterURL` 做防御性校验或 shell 转义。
- **建议负责会话**：T5

### [L-6] Agent 侧 `nft` 注释转义与 `snell` 配置路径缺少纵深防御校验

- **位置**：`internal/agent/nft/nft.go:346-351`、`internal/agent/snell/manager.go:201`
- **问题**：
  1. `sanitizeComment` 移除了 `"`、`\n`、`\r`，但未移除反斜杠 `\`；若 `h.Tag` 以 `\` 结尾，在 `comment "..."` 中会转义闭合引号，破坏 nft 脚本语法。
  2. `snell/manager.go:201` 直接用 `filepath.Join(m.dataDir, "snell", spec.Tag, ...)` 拼接配置路径，未在 Agent 侧再次校验 `spec.Tag` 不含 `..` 或路径分隔符。
  （注：主控侧已强制校验 `tag` 匹配 `^[a-z0-9-]{1,32}$`，正常路径不可触发，仅在主控失陷时作为纵深防御。）
- **复现 / 触发方式**：失陷主控下发异常 `Tag`（如 `foo\` 或 `../../tmp/x`）。
- **修复建议**：`sanitizeComment` 同步剔除 `\`（或仅保留 `[a-zA-Z0-9._-]`）；`snell/manager.go` 对 `spec.Tag` 做 `^[a-z0-9-]{1,32}$` 校验。
- **建议负责会话**：T3

### [L-7] 间接依赖漏洞：`github.com/gorilla/websocket@v1.5.3`（`GO-2026-6278`）

- **位置**：`go.mod`（由 `github.com/xtls/xray-core` 间接引入）
- **问题**：`gorilla/websocket@v1.5.3` 使用非加密级 PRNG 生成客户端 WebSocket Mask Key；ZProxy 自身 WS 通道使用的是 `github.com/coder/websocket`，仅在 Xray 相关链路中引用到 `gorilla/websocket`。
- **复现 / 触发方式**：运行 `govulncheck ./...` 复现（详见 §10）。
- **修复建议**：跟随 `xray-core` 升级或在 `go.mod` 中将 `github.com/gorilla/websocket` 升级至已修复版本。
- **建议负责会话**：T1

---

## 4. 已核查通过的安全控制（摘要）

- **认证与会话**：会话 Cookie 正确设置 `HttpOnly`、`SameSite=Lax`，HTTPS/可信反代下设置 `Secure`；登录密码与节点令牌均采用安全哈希与常量时间比对（`subtle.ConstantTimeCompare`）；TOTP 防重放与单次恢复码逻辑完整；`admin reset-totp` 仅作为本地 CLI 提供，未暴露 HTTP 接口。
- **敏感信息卫生**：证书私钥、DNS 令牌、出站密钥、REALITY/VLESS/AnyTLS/Hysteria2 私钥与密码、Snell PSK 在列表 DTO、审计日志与子进程日志中均已脱敏（`***`）；公开订阅错误日志不打印明文 `sub_token`。
- **路径穿越防护**：`/dl/geodata/{filename}`、`/dl/agent/latest/{file}`、`/api/backups/{filename}` 均严格过滤 `..`/`/`/`\` 或仅按数据库已登记 SHA-256 定位文件，无路径穿越。
- **Agent 通道与权限**：主控与 Agent 双方均对 WS 设置 1 MiB 帧上限（`SetReadLimit`）；重置节点令牌或禁用节点会立即 `hub.Kick(id)`；所有 Agent 上报消息严格绑定认证会话的 `node_id`，不信任消息体伪造；`nft` 严格限定在 `table inet zproxy` 内操作；`snell` 使用 `exec.Command` 传参无 shell 注入，配置文件权限 `0600`；`install-agent.sh` 对 `zproxy-agent` 与 `snell-server` 均执行 SHA-256 校验。
- **并发与资源**：全仓库 `-race` 测试全部通过；`Hub`、`LogBroker`、`Tracker`、`Router`、`forward`、`probe.Scheduler`、`snell.Manager` 均未在持锁期间执行网络/磁盘 I/O；HTTP 服务已设置 `ReadHeaderTimeout: 10s` 与 `IdleTimeout: 120s`；转发模块已限制 TCP（8192）与 UDP 会话（4096 + 空闲回收）；日志环形缓冲（1000 行）与探测目标数量均已有上限。

---

## 5. 待确认事项

### [Q-1] 公开订阅 `GET /sub/{token}` 的令牌存储与比对方式

- **位置**：`internal/master/server/subscriptions.go:119`
- **说明**：`sub_token` 为 32 字节随机值，因面板需向管理员展示完整订阅 URL，目前以明文存库并通过 SQLite 索引等值查询（非常量时间比对）。考虑到 256-bit 随机熵与数据库查询抖动，实际时间侧信道利用门槛极高；是否需要改用 `secret.key` 加密存储（类似证书私钥）需结合备份恢复后 `needs_reentry` 体验由架构层面权衡。

### [Q-2] Agent `data_dir` 目录权限是否收紧为 `0700`

- **位置**：`cmd/agent/main.go:100`、`internal/agent/traffic/reporter.go:310`、`internal/agent/upgrade/upgrader.go:154`、`internal/master/install/install-agent.sh.tmpl:320`
- **说明**：当前 `/etc/zproxy-agent`、`/var/lib/zproxy-agent`、`/var/log/zproxy-agent` 均使用 `0750`（root:root 下其他非 root 用户无权限，与 `0700` 等效，但若后续出现同组用户则可能暴露）。建议确认是否统一收紧为 `0700`。

---

## 10. 自动化检查原始结果

### 10.1 `CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./...`

- **结果**：退出码 `0`，全仓库 30+ 个包单元测试在 `-race` 下全部通过，未发现数据竞态。

### 10.2 `scripts/dev/go.sh vet ./...`

- **结果**：退出码 `0`，无任何输出与告警。

### 10.3 `govulncheck ./...`

在测试服务器 Go 容器中执行 `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`（未修改 `go.mod`），输出摘要如下（exit status 3，共 3 个模块 3 条漏洞）：

1. **`GO-2026-6651`** — `github.com/xtls/xray-core`
   - 描述：Pinning a CA certificate via `pinnedPeerCertSha256` can lead to the success of MITM attacks in `github.com/xtls/xray-core`
   - 当前版本：`v1.260327.0`
   - 修复版本：`v1.260327.1-0.20260710210335-64fada32b5b9`
   - 链接：https://pkg.go.dev/vuln/GO-2026-6651
2. **`GO-2026-6278`** — `github.com/gorilla/websocket`
   - 描述：Gorilla WebSocket Uses Cryptographically Weak PRNG for WebSocket Mask Key in `github.com/gorilla/websocket`
   - 当前版本：`v1.5.3`
   - 修复版本：`v1.5.4-0.20240701034025-d67f41855da4`
   - 链接：https://pkg.go.dev/vuln/GO-2026-6278
3. **`GO-2026-5288`** — `github.com/apernet/hysteria/core/v2`
   - 描述：Hysteria: A specially constructed quic package can crash the server OOM when the sniff is enabled in `github.com/apernet/hysteria/core`
   - 当前版本：`v2.14.0`
   - 修复版本：`N/A`
   - 链接：https://pkg.go.dev/vuln/GO-2026-5288

---

## 11. 修复复核（Q2）

- **复核日期**：2026-12-07
- **复核方式**：只读源码核查 + 回归单测实跑（`-race`）+ `go vet` + `govulncheck` + 新增模块（E2/M7/M8/F2/X2b）安全要点复查。

### 11.1 Q1 逐条修复状态表

| 编号 | 状态 | 证据（代码位置与回归单测） |
|---|---|---|
| **H-1** | 已修复 | `internal/master/store/traffic.go:230-235,263-264,271-276,290-291` 校验 `MaxSingleTrafficDelta` 并使用 `saturatingAddInt64`；`TestQ1_H1_TrafficUpperBoundAndSaturatingAdd` (`internal/master/store/q1_security_test.go`) `-race` 通过。 |
| **M-1** | 已修复 | `internal/master/server/auth.go:53-58` 强制 multipart 恢复携带 `X-ZProxy-Request: 1`；`internal/master/server/backup.go:338-343` 在落盘前调用 `verifyAuth()`；`TestBackupRestoreMultipartCSRFAndPreAuthCheck` (`internal/master/server/q1a_test.go`) 通过。 |
| **M-2** | 已修复 | `internal/master/server/auth.go:202`、`auth_totp.go:153,196`、`backup.go:186` 均接入 `allowSensitiveOp` 速率限制；`backup.go:210-228,286-301` 启用 TOTP 时强制校验验证码；`TestBackupRestoreRequiresTOTPWhenEnabled` 与 `TestSensitiveEndpointsRateLimitAndPasswordMaxLen` 通过。 |
| **M-3** | 已修复 | `internal/master/auth/totp_service.go:218-259,280-290` 新增按用户名失败计数与 15 分钟锁定（配套 CLI `admin unlock`），`totp_service.go:299-300` 调用 `enforceChallengeLimitsLocked` 限制 challenge 数量；`TestUserLockoutAndCLIUnlock`、`TestTOTPChallengePerAdminCap` (`internal/master/auth/q1a_test.go`) 通过。 |
| **M-4** | 已修复 | `internal/master/server/auth.go:333-344` 全局 `decodeJSON` 已启用 `DisallowUnknownFields()` 并校验尾随 `io.EOF`；`nodes.go:176-183,320-331`、`users.go:168-175`、`routing.go:1359-1381`（含 `validateHTTPURL`）均补齐长度与格式校验；`TestStrictDecodeJSONAndNodeFieldLimits`、`TestSubscriptionIPRateLimitCapacityAndUserFieldLimits` 通过。 |
| **M-5** | 已修复 | `internal/master/hub/hub.go:1074-1086,1146-1153` 对 `TrafficReport`、`ProbeReport.Results` 强制截断并将 `rep.Time` 与 `ConnEvents[i].Time` 钳位到合理时间窗；`TestQ1_M5_TruncateAndClampReportTime` (`internal/master/hub/q1_security_test.go`) 通过。 |
| **M-6** | 已修复 | `internal/master/store/backup.go:102,110,115-138` 设置 `PRAGMA trusted_schema = OFF` 并拒绝 `sqlite_master` 中非白名单的 `trigger`/`view`；`TestValidateSQLiteFileRejectsTriggersAndViews` (`internal/master/store/q1a_backup_test.go`) 通过。 |
| **M-7** | 已修复 | `internal/agent/upgrade/upgrader.go:75-90` 配置 `CheckRedirect` 拒绝跨源重定向，`upgrader.go:142-156` 对非 `dev` 构建缺少公钥时直接 fail-closed 返回错误；`TestUnsignedFailClosed`、`TestCrossOriginRedirectRejected` (`internal/agent/upgrade/upgrade_test.go`) 通过。 |
| **M-8** | 已修复 | `internal/core/router/router.go:120-161` 与 `internal/agent/config/config.go:38-40,51-52` 新增全局（默认 16384）与单用户（默认 4096）TCP/UDP 连接上限；`TestQ1_M8_RouterConnLimits` (`internal/core/router/e2_router_test.go`) 通过。 |
| **M-9** | 部分修复 | `go.mod:13` 已将 `github.com/xtls/xray-core` 升级至 `v1.260327.1-0.20260728075948-5ca6f4b7d4dc`，`GO-2026-6651` 已消除；`github.com/apernet/hysteria/core/v2@v2.14.0` 的 `GO-2026-5288` 上游仍无修复版本（`Fixed in: N/A`），ZProxy 未启用 hysteria 内置 sniff，风险受缓解。 |
| **L-1** | 已修复 | `internal/master/auth/totp_service.go:269-275` 对不存在用户名执行预计算虚拟 `dummyHash` 的 `VerifyPassword`，消除用户名枚举时间侧信道。 |
| **L-2** | 已修复 | `internal/master/server/auth.go:223-226` 校验 `len(req.NewPassword) > 72` 返回 `400 password_too_long`；`TestSensitiveEndpointsRateLimitAndPasswordMaxLen` 通过。 |
| **L-3** | 已修复 | `internal/master/install/install-agent.sh.tmpl:5` 在脚本开头设置 `umask 077`，确保 `config.yaml` 与 `.tmp` 创建即为 `0600`；`TestRenderAgentScript` (`internal/master/install/install_test.go`) 通过。 |
| **L-4** | 已修复 | `internal/master/server/subscriptions.go:40-91,146-159` 新增按 IP（60 次/分）与按 token（30 次/分）双重限流，且设置 `maxEntries` 硬容量上限；`TestSubscriptionIPRateLimitCapacityAndUserFieldLimits` (`internal/master/server/m7_test.go`) 通过。 |
| **L-5** | 已修复 | `internal/master/server/settings.go:299-303` 与 `internal/master/install/install.go:35-50` 均拒绝引号、空白与控制字符；`internal/master/server/install.go:44-49` 渲染失败返回 HTTP 500；`TestRenderAgentScript` 覆盖单/双引号、空格、换行均报错通过。 |
| **L-6** | 已修复 | `internal/agent/nft/nft.go:346-353` 的 `sanitizeComment` 已过滤 `\` 与 `;`；`internal/agent/snell/manager.go:176-182` 已用 `validSnellTagRegexp` 校验 `spec.Tag`；`TestSanitizeCommentStripsBackslashAndSemicolon`、`TestApplyRejectsInvalidTagPathTraversal` 通过。 |
| **L-7** | 已修复 | `go.mod:28` 已将 `github.com/gorilla/websocket` 升级至 `v1.5.4-0.20240701034025-d67f41855da4`，`govulncheck` 中 `GO-2026-6278` 已消除。 |
| **Q-1** | 不适用（按设计保留） | `internal/master/store/subscriptions.go:36-45` 与 `server/subscriptions.go:162-177` 保持 256-bit 随机 `sub_token` 索引查询，禁用用户与不存在令牌返回完全一致的 404，且已配合 L-4 的 IP+token 双重限流与日志 `/sub/***` 脱敏。 |
| **Q-2** | 部分修复 | `internal/master/install/install-agent.sh.tmpl:321` 已统一将 `/etc/zproxy-agent`、`/var/lib/zproxy-agent`、`/var/log/zproxy-agent` 设为 `0700`；Agent Go 运行时兜底建目录（`cmd/agent/main.go:101`、`internal/agent/traffic/reporter.go:310`、`internal/agent/upgrade/upgrader.go:178`）仍为 `0o750`（经安装脚本部署时目录已存在，权限仍为 `0700`）。 |

### 11.2 本批新增代码安全要点复查（E2 / M7 / M8 / F2 / X2b）

- **E2（路由与出站）**：
  - **WARP 私钥与 Token 加密存储与脱敏**：已确认安全。`internal/master/routing/warp_manager.go:142-165` 落库前调用 `EncryptOutboundSettings`（AES-GCM，子密钥 `zproxy-wg-key-v1`）加密 WireGuard `SecretKey` 并调用 `EncryptString` 加密 WARP `Token`；`crypto.go:277` 对外 DTO 仅返回 `has_secret_key` 不回传明文私钥。
  - **`/dl/geodata/{filename}` 路径穿越**：已确认安全。`internal/master/server/routing.go:1500-1520` 严格校验 `.dat` 后缀、`kind ∈ {geosite, geoip}`、64 字符 SHA-256 与数据库记录完全一致后再按 `rec.SHA256` 拼路径，无路径穿越。
  - **`POST /api/outbounds/{id}/test` URL 校验**：见下方新发现 `[Q2-L1]`（仅管理员可调用，记录供参考）。
- **M7（订阅）**：
  - `GET /sub/{token}` 双重限流（IP 60/min + token 30/min + map 容量上限）、禁用用户与无效令牌返回一致 404、错误日志不打印明文令牌、主控与内外层 Nginx 均将 `/sub/<token>` 脱敏为 `/sub/***`。
- **M8（日志与安装脚本）**：
  - `GET /api/nodes/{id}/logs` 位于 `/api/` 下，受 `withAPIGuard` 会话鉴权保护，`source` 仅允许 `agent|access`，`lines` 上限 1000，每次查看写审计 `node.logs_view`；主控请求日志与 Nginx 日志均通过 `RedactPath` / `map` 脱敏。
- **F2 / REL1（Agent 升级与签名）**：
  - 非 `dev` 构建强制要求 Ed25519 公钥（fail-closed），校验 `manifest.json.sig`、SHA-256、文件大小，并禁止跨源 HTTP 重定向。
- **X2b（VLESS Fallback / XHTTP 分离）**：
  - `internal/master/server/xhttp_split.go:64-76` 的 `validateVLESSFallbacks` 通过 `net.SplitHostPort` + `netip.ParseAddr` 强制校验 `addr.IsLoopback()`（仅允许 `127.0.0.1` 或 `::1`）且端口在 `1..65535`，无法配置非回环 fallback 目标。

### 11.3 新发现的问题

#### [Q2-L1] `POST /api/outbounds/{id}/test` 未校验自定义 `url` 的协议与内网地址（低危 / 信息级）

- **严重度**：低（仅已认证管理员可调用）
- **位置**：`internal/master/server/routing.go:520-562`、`internal/core/outbound/manager/manager.go:387-405`
- **触发方式**：管理员调用 `POST /api/outbounds/{id}/test` 时，请求体中的 `url` 字段未做 scheme（`http`/`https`）或内网/云元数据地址（如 `http://169.254.169.254/...`）校验，原样下发给 Agent 通过目标出站发起 HTTP 请求。
- **修复建议**：鉴于仅管理员可调用（管理员本身即可配置任意代理入站与端口转发），属低风险面；若需进一步收紧，可在 `handleTestOutbound` 对非空 `req.URL` 复用 `validateHTTPURL` 校验仅允许 `http`/`https` 协议，或在默认场景限制为预设测速 URL 白名单。
- **建议负责会话**：T7（`internal/master/server/routing.go`）

### 11.4 Q2 自动化检查结果

- **`scripts/dev/go.sh vet ./...`**：退出码 `0`，无告警。
- **`CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./...`**：退出码 `0`，全仓库 30+ 个包（含所有 Q1 回归单测）在 `-race` 下全部通过，无数据竞态。
- **`go run golang.org/x/vuln/cmd/govulncheck@latest ./...`**（未修改 `go.mod`）：
  - 结果：从 Q1 的 3 条漏洞降至 **1 条**（exit status 3）：
    - `GO-2026-6651`（`xray-core`）：**已消除**；
    - `GO-2026-6278`（`gorilla/websocket`）：**已消除**；
    - `GO-2026-5288`（`github.com/apernet/hysteria/core/v2@v2.14.0`，`Fixed in: N/A`）：上游尚无修复版本，ZProxy 未启用 hysteria 内置 sniff，保持关注上游更新即可。
