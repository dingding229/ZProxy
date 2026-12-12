# 更新日志（Changelog）

本文件记录 ZProxy 的版本变更。主控（`master-v*`）与被控端 Agent（`agent-v*`）采用独立版本号，首个正式发布版本均为 `0.0.1`。

---

## [Unreleased]

## [1.0.0] - 2026-12-13

Master `1.0.0` / Agent `1.0.0`（主控镜像内置 Agent 1.0.0）。首个正式版本，功能与 `0.0.19` / Agent `0.0.16` 一致，并包含以下修复。

### 修复
- **无 nft 权限的节点配置一直显示应用失败（FR10）**：在装有 `nft` 但没有 `CAP_NET_ADMIN` 的节点上（如非特权容器、LXC），未配置端口跳跃或 Snell 在线 IP 限制时，清理旧规则因权限不足失败不再计为配置应用错误，也不再阻断策略版本确认；仍记录 WARN 并后台重试。实际配置了端口跳跃或 Snell IP 限制时，失败照常上报。

### 升级注意
- 从 `0.0.19` 升级无数据库迁移；从更早版本升级请先阅读 `0.0.19` 的升级注意与已知限制，这些内容同样适用于 `1.0.0`。
- 建议在面板将节点 Agent 升级至 `1.0.0`；旧版 Agent（`0.0.15` 及更早）仍可连接，并通过兼容模式在线升级。

## [0.0.19] - 2026-12-13

Master `0.0.19` / Agent `0.0.16`（主控镜像内置 Agent 0.0.16）。

### 新增
- **用户批量操作**：用户列表支持桌面复选框与移动端多选模式，可一次对最多 500 名用户执行批量启用、停用、续期、追加流量、重置用量、开通套餐、换套餐与删除。所有操作均支持先预览每位用户的前后变化与跳过原因再执行；批量删除需输入人数二次确认；网络异常或结果未知时锁定参数并复用同一请求 ID 重试，避免重复续期或重复加流量；部分失败支持仅重试失败项。
- **日志中心、问题库与后台任务看门狗**：
  - 主控运行日志默认同时持久化至 `<data_dir>/logs/master.log`（按 20 MB × 10 份 / 30 天压缩轮转，敏感字段与令牌自动脱敏），容器默认配置 20 MB × 5 份日志上限，重建容器不丢日志。
  - 所有 HTTP 请求分配唯一 `X-Request-Id`，服务端 5xx 错误在前端提示中附带可复制的错误编号，方便与日志一一对应。
  - 新增「运行问题」库，自动归并主控、节点与网页端的警告和错误，支持按筛选条件批量标记已解决、查看堆栈详情以及「系统错误」告警；节点离线后仍可在面板查看此前上报的错误。
  - 主控与节点内置后台周期任务看门狗，任务卡死超时后自动记录问题并导出协程堆栈快照。
  - 支持在面板一键导出流式脱敏诊断包（`diagnostics.zip`），以及一键开启临时调试日志（30 分钟后自动恢复信息级别）。
  - 后台、用户门户与状态页根部接入前端错误边界，异常时不再整页白屏并支持复制错误信息。

### 变更
- **界面视觉与操作体验统一**：统一全站按钮层级、详情页头部、表格行操作与移动端横滑标签；为全部表单弹窗和设置卡片接入未保存修改防丢保护与页面/页签切换拦截；列表页搜索、筛选、页签与页码同步写入 URL，返回可恢复；补全操作审计日志的全部中文动作名称。
- **用户门户改版**：采用与管理后台一致的导航与布局，支持页签 URL 持久化、移动端零横向溢出、会话过期自动回退登录页，以及更清晰的两步验证与订阅链接更换交互。
- **小内存机器自适应**：主控与 Agent 启动时自动读取容器 cgroup 或宿主机内存设置 Go 运行时软内存上限（`GOMEMLIMIT`，≤512 MiB 取 75%、下限 **64 MiB**；>512 MiB 取 80%、上限 2 GiB），大备份、规则更新或下载完成后节流归还空闲内存，128 MiB / 256 MiB / 512 MiB VPS 运行更平稳。
- **主控 HTTP 接口资源与输入边界加固**：
  - 统一写请求体上限为 1 MiB（备份恢复上传独立 512 MiB），超限返回 `413 Request Entity Too Large` 并关闭连接；
  - 列表接口增加深分页上限（`offset ≤ 50000` / `page ≤ 500`）、关键字长度上限（128 字节）与时间跨度上限（访问统计/明细 90 天且 `from ≤ to`）；
  - 诊断包改为流式写出 ZIP（并发上限 1，消除额外 STW）；SSE 实时日志增加全局（64）/单流（16）/单 IP（8）订阅上限与单次写 15s 超时；CSV 导出、主控日志下载与备份下载共享并发上限 3（超出返回 429）；
  - 流量配额/加量/节点配额设 1 EiB 上限、节点校准设 `±1 EiB`、续期到期时间设 2100-12-31 上限并同步前端表单校验；
  - `releasesync`（含 30s 手动冷却 429）、`geodata`（5 分钟超时）、`ipgeo` 与远程备份手动上传均改为非阻塞并发保护（冲突返回 409）。
- **发布工具链升级就绪**：`releasesync` 跳过 prerelease / draft 并正确解析预发布 SemVer；发布工作流将 `master-v*` 设为 Latest、`agent-v*` 设为 `make_latest=false`；Dockerfile 构建内置 Agent 时按清单校验 SHA-256 与 Ed25519 签名；`install-agent.sh` 兼容带或不带 `v` 的版本号。

### 修复
- **节点在线升级与运行可靠性**：
  - 修复 systemd 节点连续第二次在线升级时覆盖自身启动路径导致重启后退回旧版本的问题；重装脚本在替换二进制前自动清理未确认的升级状态，避免触发误回滚。
  - 修复磁盘满或 I/O 失败时流量统计回滚导致该周期流量永久丢失的问题。
  - 修复 Snell 审计在热更新/停机时的持锁死锁、审计降级后配置下发误杀存活进程、Snell + ShadowTLS 修改外部端口后端口防护漏放新端口以及平滑升级重置回环端口导致断流的问题。
  - 修复系统墙钟回拨导致端口防护、IP 屏蔽与 IP 名单的内核租约静默过期失效的问题，以及磁盘满时端口防护删表遗漏。
- **代理内核与连接稳定性**：
  - 修复长连接单向有流量时被双向空闲看门狗误断、连接接受循环异常空转、以及拨号阶段停用用户无法及时取消拨号的问题。
  - 修复 VLESS / SOCKS5 入站在关闭或热更新时可能永久阻塞的问题；修复 UDP 转发中单个出站异常关闭后未清理会话并连带中断其他健康目的地的问题。
  - 修复 SS2022（含 ChaCha20）在 ShadowTLS 模式下握手读超时被清零及多用户 UDP 会话缓存无上限的问题；修复 AnyTLS 握手缺少写超时与单连接会话总缓冲无上限的问题；补齐 Xray REALITY 时间差重放校验。
  - 修复 IPv4-mapped IPv6 CIDR 规则触发崩溃、域名解析后未二次校验 IP 访问规则、非直连 UDP 域名解析缺少超时以及 HTTP/SOCKS5 出站握手未响应取消的问题。
- **主控、备份恢复、缓存一致性与前端可靠性**：
  - **备份恢复原子性与校验（H02/H03/H04/M17/M18/M31）**：引入可持久化恢复日志与逐步骤精确回滚（未暂存原库前绝不删除目标），在候选库尚未对外开放前完成管理/门户会话清理与表结构/外键完整性校验；恢复与用户批量操作共用维护屏障（等待在途批次退出再换库，期间拒收新批次返回 503）；创建与上传备份按恢复端上限预检可恢复性。
  - **S3 远端列表分页与保留清理保护（L09 / cross1 X08）**：S3 分页上限由 50 页扩展至 1000 页并补齐 `delimiter` 处理，达到上限或截断时返回显式 `incomplete` 状态，保留清理遇到不完整列表严禁删除并触发告警。
  - **套餐实例与批量操作一致性（H01/H12/M04/M05/M07/M10/M11/M12/M13 / cross1 X04–X06）**：拒绝预约未来 `starts_at`；批量操作幂等状态持久化至 `user_batch_requests`（迁移 `00051`），主控重启后仍可防重复续期/加流量；修复套餐实例续期、切换、重置、用量扣减与并发缓存失效边界。
  - **缓存一致性与并发安全**：管理员会话 30s 缓存增加失效代数防登出/撤销后并发回填复活，CLI 跨进程 `reset-admin`/`reset-totp` 通过 `auth_epoch` 使运行中主控感知；单人及批量续期同步失效在线 IP 限额缓存；批量套餐操作合并去重不再重复递增节点配置 revision（N21）；`ip_block` 到期监视器修复与 `ResetState` 的重置代数竞态、查库失败增加退避并响应 `Stop()`；修复 `config_history` `has_more` 误判与 429 审计限频表满容量 O(1) 预算淘汰（L02 / cross1 X09）。
  - **订阅、CLI 与部署脚本加固（cross3）**：
    - 修复仅中转订阅（`sub_entries="relay"`）通过默认回退 `SNI`、`WS/XHTTP Host`、`XHTTP Split` 下载地址与 `ShadowTLS SNI` 泄露落地机真实 IP/域名的问题（URI / Clash / sing-box / Surge 四格式全字段扫描兜底）。
    - 修复订阅节点名与内置策略组/出站 tag（`Proxy`/`Auto`/`direct`/`block` 及 `<name>-shadowtls`）重名导致客户端配置失效的问题，自动避让去重为 `名称 #2`；Surge 节点名同步过滤前导 `#`/`;`/`[`/`]` 注释与节头字符。
    - `zproxy-master` 应急子命令在检测到以 root 运行且数据目录/数据库属主非 root 时拒绝打开 SQLite 并提示使用 `docker exec -u 10001:10001`；只读单镜像容器下自动回退 `/run/zproxy/config.yaml`，`--help` 正常返回退出码 `0` 并拒绝多余位置参数；Agent `-check-rollback` 异常返回非 0 退出码（systemd/OpenRC 单元已加启动容错）。
    - `deploy/docker/entrypoint.sh` 增加环境变量白名单校验防止非法字符破坏 `nginx.conf` 或注入错误页 HTML；`scripts/fetch-ipgeo.sh` 改为临时文件校验后原子 `mv` 替换。
  - **前端与状态页健壮性**：管理员退出遇到网络/5xx 错误不再误清本地会话提示退出（M33）；状态页轮询接入每轮带超时的 `AbortController`，挂起超时/手动重试/切回标签页均可恢复（L04）；节点日志面板淘汰旧行时同步裁剪已展开行 ID（L05）；`AuthenticatedShell` 仅在明确 401 时回退登录页；单个入站证书异常不再连带影响同节点健康入站；修复远程备份设置表单加载态、移动端图表横向溢出、门户裸 `localStorage` 隐私模式崩溃、IPGeo 外链协议校验（仅允许 `http:`/`https:`）与门户登录 5xx `requestId`/账号长度提示。
- **Agent 升级可靠性与端口/转发修复（H10/M19/M27/M28/M35/M36/L06/L07 / cross2）**：
  - 升级状态机引入 `upgrade_id` 任务 ID 与 `phase` 阶段上报，规范升级中止条件与旧 Agent 兼容；统一 SemVer `v` 前缀版本解析（L07）；加固 `.prev` 二进制恢复与自愈。
  - 安装脚本新增 `openssl` Ed25519 签名验证（兼容旧版 OpenSSL 与 `--skip-sig-verify` 显式跳过路径）并修复 JSON 数字字段解析问题（M36 / cross2 B-01..B-04）。
  - 端口防护引入 `safe-off` 持久化标记，重启后按标记文件决定恢复语义而不再仅凭内核表存在与否判断（M27）；补齐端口跳跃规则对账（M28）、重定向同源校验（M35）与 Snell 槽位回收（L06）。
- **节点鉴权与配置同步（H08/H09/H13/M08/M09/M20/L08 / N12/N22 / R5-04）**：
  - 持久化各节点已成功应用过的入站/用户与分流规则授权生效区间（迁移 `00052`、`00055_node_report_scope_intervals.sql`、`00058_r5_billing_and_reconciliation.sql`）：当前有效授权永不因久无配置变更而自然过期，撤销后 **8 天尾账保留窗口** 自 `revoked_at` 起算并按样本采样时刻判定；瞬时依赖失败退避重试、不 ACK；永久缺历史授权证据的旧库样本同事务落盘至 `traffic_scope_reconciliations` 待对账表并推进队列（同帧确定条目正常入账并 ACK），提供查询与受控补记/拒绝 API 及全程审计。
  - 加固节点配置同步、IP 屏蔽/名单下发与在线 IP 策略的状态收敛及鉴权边界。
- **代理内核、SOCKS5 UDP 单端口复用与访问控制（CORE-01..11 / R2-11 / R2-25 / N11/N14/N25）**：
  - **SOCKS5 UDP 单端口复用、用户级冷却隔离与零双读切换**：每个开启 UDP 的 SOCKS5 入站默认复用单 UDP 端口（默认同 TCP 端口，支持自定义 `udp_port`，共享端口每 IP 单关联），按源端点复用、零分配丢包与 NAT 重绑定；同 IP 多客户端出现源端点歧义时，可通过 `udp_fallback_port_start` / `udp_fallback_port_end` 分配受控独占回退端口并与端口防护（PortGuard）联动放行（PortGuard 开启且未配置回退范围时明确返回 `0x01` 错误而非黑洞丢包）；端点冷却表按用户隔离（仅防跨用户串包），平滑升级切换前暂停共享 UDP 读取以保证单一分发者、彻底消除双读窗口。
  - **严格访问控制默认开启（N14）**：默认采用严格模式（`strict`），直连与代理出站均严格按目的地址与解析结果执行访问规则防绕过，严格模式下嗅探优先于端口启发式，并新增访问控制能力协商与降级节点界面展示；确需远端代理节点解析域名的场景，可在设置中显式切换为「远端 DNS 兼容模式」（`remote_dns_compat`）。
  - 修复限速器分片公平性、嗅探触发范围与超时控制、代理出站保留域名、半关闭连接排空续期以及静默连接缓冲释放，恢复加密协议多流高吞吐。
- **流量计费链路重做、条款历史与崩溃幂等（TRAFFIC-V1 / T-01..T-05 / R2-01..03 / N01..N05/N13/N15/N17/N23/N24）**：
  - 节点与主控间流量上报升级为单调递增分批 `seq` 与显式 `traffic.nack` 协议，断网或主控瞬时故障时本地安全暂存并支持最长 **7 天离线补报**；新增显式 `TrafficReport.online_snapshot` 区分在线实时快照与离线补报（N13），并独立修正网卡计数器复位/回退边界处理（N05）；引入按代管理的 spool 目录、`flock` 互斥、WAL 崩溃幂等、流量硬队列上限与 FIFO 溢写落盘、Envelope 硬预算、同 UTC 小时桶内压缩（不跨小时）、目录同步错误上抛、OpenRC 冻结发送与在途队头身份保留及旧版积压导出，上报协程写失败自动放回增量并重连。
  - **按小时计费桶差分入账与套餐条款历史（`00053_billing_buckets.sql`、`00054_plan_terms_history.sql`）**：按样本 UTC 小时起点（hour-floor）归属并查询当时生效的套餐入站与条款历史，以 `(user_plan_id, period_start, node_id, hour, terms_version)` 持久化每小时桶累计字节并以差分扣费，确保整小时时区下（无同小时扩权或清零边界重叠）在线逐批、离线压缩、条款切换或乱序拆分后的计费结果一致；批量与单人清零共用重置逻辑（**仅清零当前已入账余额**，阻断更早 UTC 小时迟报，同 UTC 小时内后续到达的迟报仍按原规则扣费）、计费桶分离保留与分块清理；迟到网卡快照自动重算已归档节点额度周期（含 `node_traffic_daily.unapportioned`，迁移 `00050`）。
  - **SQLite 持久化与并发加固（N24）**：启用 `PRAGMA synchronous=FULL` 提升崩溃/掉电落盘可靠性，并将 `busy_timeout` 调整为 `15000` ms。
- **数据库恢复锁、升级事务与终审加固（R2-04..08 / R2-12..28 / N06..N10/N16..N20/N26 / A01..A13 / W-01..W-10）**：
  - **跨进程 `flock` 恢复锁、`db_instance_id` 绑定与分屏障 30s 排空**：引入跨进程 `flock` 恢复锁（含 CLI 应急命令全程持锁）、HTTP 请求/后台作业/GET 副作用绑定 `db_instance_id`、恢复前每个维护屏障（在途 HTTP 读/写请求、批量任务等）各自设置 **30 秒**排空上限（顺序进入，任一屏障超时即取消维护并恢复服务）、先完成旧备份补验证、结构预检加强与双目录 `fsync` 后再原子提交对外开放，并补齐备份保留校验与首装密码生成幂等。
  - **升级安装日志、持续运行确认与结果发件箱（`upgrade.v2`）**：升级安装引入持久化 journal 掉电恢复与回滚幂等；启动检查不再提前确认，须新进程持续运行并绑定进程实例后才确认升级成功；新增升级终态持久化结果发件箱（outbox）与主控 ACK（能力 `upgrade.v2`），nft 残留链对账交由维护循环持续重试；`install-agent.sh` 缺少发布公钥时默认失败关闭（需显式 `--skip-sig-verify` 才跳过）。
  - **Agent 与主控终审修复**：修复 Snell、logtail、accesslog、ShadowTLS 并发与边界问题（A01..A13）及主控节点授权三态等细节。
  - **前端终审修复（W-01..W-10）**：修复登录/TOTP 后 `me` 缓存缺 `totp_enabled`、首页伪装提示与确认框显示旧门户路径、流量访问统计 query key 抖动、REALITY 探测弹窗被轮询冲掉输入、跨节点批量断连部分失败不刷新、访问规则纯十六进制域名误判 IP 与列表加载/错误态、节点多选批量升级二次确认、状态页退避单调递增、TOTP 粘贴防重入与恢复码下载延迟回收、DNS 凭据验证并发响应竞态。

- **Agent 在线升级任务一致性与旧版兼容（R5–R9）**：
  - 同一节点同时只允许一个未结束的升级任务（迁移 `00059`），重复派发返回 `409`；派发失败立即标记失败，不预占离线节点。
  - 新 Agent 升级结果与主控任务强绑定（任务 UID、数据库实例 ID、期望 SHA256、代际），重连后按 `hello` 对账，迟到的结果不会误改其他任务。
  - 旧版 Agent（`0.0.15` 及更早）走兼容模式升级，结果按节点与目标版本唯一匹配；超过 30 分钟无回报的兼容任务自动标记失败并释放槽位；升级任务新增「标记失败并释放」手动操作。
  - Agent 升级状态文件损坏或不可读时，失败结果仍可从发件箱投递并立即直发，主控任务不再卡在「就绪」。
  - 新增真实跨版本升级联调（`0.0.15` → 新版，systemd 与 OpenRC），覆盖成功升级、断连、崩溃回滚重试与手动取消后迟到回报。

### 安全
- **可信代理拆分与 Cloudflare 回源开关（`00047`）**：将自动信任本机/Docker 网桥（`trusted_proxies_auto`，默认开启）与信任 Cloudflare 回源 IP 段（`trusted_proxies_cloudflare`，**新装默认关闭**）拆分为独立开关，避免未接入 Cloudflare 的站点被伪造 `CF-Connecting-IP` / `X-Forwarded-For` 绕过来源 IP 识别。**已有安装升级后为保持兼容默认开启 Cloudflare 开关，如实际部署不在 Cloudflare 后面，请在「系统设置」中手动关闭。**
- **单镜像 `/healthz` 双重回环校验**：开启首页伪装时，`/healthz` 须同时满足真实 TCP 对端与解析后的客户端 IP 均为回环地址，防止外部请求经单镜像内置 Nginx（`127.0.0.1`）转发或伪造 `X-Forwarded-For: 127.0.0.1` 绕过伪装 404。
- **SSRF 统一防护与 `allow_private_ip`**：Webhook 告警、外部 IP 名单、GeoData、远端备份与测试连接统一走 `safehttp` 连接期地址校验与严格重定向限制，默认拒绝私网/回环/链路本地地址；远程备份等确需连内网的场景提供显式 `allow_private_ip` 开关。
- **登录防枚举、并发与门户用户名上限（H14/L10）**：登录与门户认证统一恒定时间校验、并发登录限流与失败计数；门户失败登录在查库、哈希与审计前强制用户名长度上限，避免超长用户名放大内存与审计写入；数据库短时故障返回服务错误而不再误扣用户失败次数。
- **TOTP 防重放、setup 需密与跨密钥不降级（M03/`00047`）**：持久化记录用户门户 TOTP 已验证步长（`users.totp_last_step`），主控重启后 30 秒窗口内亦不可重放；开启 TOTP（setup）须验证当前密码；`secret.key` 丢失或指纹不匹配时默认保留管理员 TOTP 要求，不再自动降级关闭（确需解除须显式执行 CLI `admin reset-totp`）。
- **恢复码 HMAC v2**：管理员与门户 TOTP 一次性恢复码升级为带主密钥的 HMAC-SHA256 v2 校验，兼容存量恢复码平滑迁移。
- **账号凭据版本（M02/`00049`）**：为管理员与用户门户账号新增 `credential_version`，密码校验与签发挑战/会话绑定同一凭据版本，改密或启用/变更 TOTP 后并发在途旧登录无法继续签发新会话。
- **首装初始密码改为一次性文件（M32）**：首次启动自动生成的随机 `admin` 密码不再明文输出到日志（日志始终脱敏），改为写入 `<data_dir>/initial-admin-password`（权限 `0600`，仅 root 可读），首次登录或改密后自动删除。
- **内外 Nginx 访问日志脱敏（M34 / cross1 X03）**：容器内置 `nginx.conf.template` 与外层示例 `scripts/proxy/nginx.conf` 默认仅记录规范化路径 `$uri`（精确锚定脱敏 `/sub/***` 与 `/s/***`），不再记录原始查询串 `$request_uri`、并剥离 Referer 中的 userinfo 与路径仅保留来源主机，避免绕过应用层脱敏泄露令牌或密钥。

### 性能
- **节点（Agent）零缓冲读、自适应拷贝与空载大幅减负（PERF-v1-recheck / 终审复测）**：
  - **1000 条静默 TCP 连接**：RSS 由 **129.8 MB 降至 60.5 MB（-53%）**，堆内存降低约 **80%**，每连接协程数减半（4 → 2）；真实 TCP 连接零缓冲等待、协议包装连接 4 KiB ↔ 32 KiB 按流量自适应升降档并在静默期释放缓冲。
  - **200 个 UDP 会话**：RSS 由 **124.0 MB 降至 55.7 MB（-55%）**，CPU 占用下降约 **43%**；路由与转发 UDP 缓冲池化，SOCKS5 UDP 单端口复用并实现原地零分配。
  - **空载唤醒显著降低**：空载上下文切换由 **11.6 次/秒降至 4.2 次/秒（-64%）**；端口防护轮询、IP 屏蔽维护循环、UDP 转发清理器与流量峰值采样器均改为按需触发，空载跳过空包与无变化网卡快照，GeoData 与 conntrack 审计路径减负。
  - **数据面吞吐**：AnyTLS 写帧接入零分配分级缓冲池与批量写，吞吐提升 **+57%–78%**；SOCKS5 32 流由 **1,756 MB/s 提升至 1,871 MB/s（+6.5%）**，SS2022 / VLESS REALITY 多流吞吐同步保持高位。
- **主控查库热点优化（PERF1 / PERF-v1-recheck）**：
  - 20 节点 + 500 用户持续上报场景下，主控 CPU 占用下降 **77.5%**（20.3% → 4.6%），SQLite QPS 下降 **34.9%**，`/api/nodes` P95 延迟下降 **89.6%**（77.6 → 8.1 ms），概览统计与审计日志延迟显著降低（SQLite 窄复合索引、流量分块批量入账、管理员会话 30s 带代数缓存实现 2s 窗口 0 SQL 命中、离线 IP 库按需懒加载、用户活跃时间 60s 节流、`error_logs` 覆盖索引 `00048`）。
  - 429 审计限频表满容量命中 **63.8 ns/op（0 allocs）**，淘汰 **79.7 ns/op（0 allocs）**。
  - 前端后台标签页自动暂停轮询，用户与实时连接列表每页 50 条分页渲染，高频详情页弹窗与 Tab 按需懒加载。
- **小内存端到端回归（`lowmem1`）**：
  - 50 用户 × 6 协议 / 60 条并发长连接 / ≥5 MB/s 持续吞吐，穿插热更新、备份恢复、10k CIDR 国家 IP 名单下发与 Agent 在线无缝升级：主控 + Agent 同机 **256 MiB**（峰值 RSS 128 MiB / 50%）与 **128 MiB** 及独立 Agent **128 MiB** 容器均实现 **0 OOM、0 非预期断连**。

### 升级注意
- **节点建议先升 Agent `0.0.16` 再重启**：若 systemd 节点此前通过面板执行过在线升级，请先在面板将 Agent 升级至 `0.0.16` 再重启宿主机或服务，新版本会自动修正升级后的二进制路径并完成自愈。
- **自动数据库迁移（`00043`–`00059`）**：主控升级启动后自动执行增量迁移——告警去重索引（`00043`）、运行问题库 `error_logs`（`00044`）、流量维度窄复合索引（`00045`）、事件/告警/屏蔽覆盖索引（`00046`）、可信 Cloudflare 回源开关与门户 TOTP 防重放步长（`00047`）、未解决运行问题覆盖索引（`00048`）、管理员与门户凭据版本（`00049`）、节点未分摊流量列（`00050`）、用户批量操作持久化幂等表（`00051`）、节点配置授权表（`00052`）、按小时计费桶表（`00053`）、套餐入站与条款历史表（`00054` `plan_terms_history`）、节点授权生效区间表（`00055` `node_report_scope_intervals`）、计费桶节点索引/套餐状态历史与清零水位（`00056`）、升级任务绑定字段（`00057` `agent_upgrades_binding`）、流量授权待对账表与历史区间修正（`00058` `traffic_scope_reconciliations`）、节点级活跃升级任务槽互斥唯一索引（`00059` `upgrade_slot_and_reconcile`）；均向后兼容，无需手工执行 SQL。
- **可信代理 Cloudflare 开关复核**：已有安装升级后 `trusted_proxies_cloudflare` 默认自动置为开启以兼容既有部署；若你的主控**不在** Cloudflare 后面，升级后请到「系统设置」关闭该开关。
- **重要行为变化**：
  - **TOTP 开启（setup）须验证密码**：管理员与用户门户调用 TOTP 开启流程需提供当前登录密码。
  - **拒绝预约未来 `starts_at`**：不支持预约未来生效的套餐，API 将直接拒绝未来 `starts_at`。
  - **批量操作维护与幂等满载返回 `503`**：数据库恢复维护期间或批量幂等记录不可用时，新批量请求返回 `503 Service Unavailable`（不再覆盖或淘汰有效幂等凭据），请稍后重试。
  - **订阅重名节点命名变化**：为避免与内置策略组/出站名（`Proxy`/`Auto`/`direct`/`block`）或同订阅内其他节点重名导致客户端报错，重名节点将自动重命名为 `名称 #2`、`名称 #3`；若客户端自定义分流规则按节点名称匹配，升级后请核对。
  - **Docker 应急命令须指定 `-u 10001:10001`**：执行 `reset-admin` / `reset-admin-path` / `admin unlock` / `admin reset-totp` 等应急命令时，须使用 `docker exec -u 10001:10001 zproxy zproxy-master ...`；若直接以 `root` 执行且数据库属主非 `root`，程序将拒绝打开 SQLite 并输出正确命令提示，避免 WAL/SHM 属主变为 `root` 导致运行中的主控报 `SQLITE_READONLY`。
  - **SOCKS5 UDP 单端口复用与防火墙放行**：开启 UDP 的 SOCKS5 入站默认复用与 TCP 入站同号的单个 UDP 端口（可配置 `udp_port`），PortGuard 自动放行该 UDP 端口；若存在同 IP 多客户端同时 `UDP ASSOCIATE 0.0.0.0:0` 歧义场景，请在入站配置 `udp_fallback_port_start` / `udp_fallback_port_end`（`1024..65535`）受控小范围，PortGuard 与外部防火墙需同步放行该 UDP 范围（PortGuard 开启且未配置回退范围时，歧义关联会返回 `0x01` 错误）。
  - **访问控制默认严格模式**：未显式配置时默认使用严格模式（`strict`）；若业务依赖远端代理出站解析域名并希望兼容旧行为，可在访问控制设置中切换为「远端 DNS 兼容模式」（`remote_dns_compat`）。
  - **安装脚本默认强校验签名**：`install-agent.sh` 缺少发布公钥时默认失败关闭；仅在自建/测试环境确需跳过验签时，显式传入 `--skip-sig-verify`。
  - **首装初始密码位置变更**：新安装不再从 `docker logs` 读取明文密码，请执行 `docker exec zproxy cat /var/lib/zproxy/initial-admin-password` 获取（权限 `0600`，首次登录或改密后自动删除）。
  - **首页伪装下的 `/healthz` 判定**：须同时满足真实 TCP 对端与解析后的客户端 IP 均为回环地址才返回 `200 ok`，外网或经反代转发的 `/healthz` 统一返回伪装 404（容器内本机 `curl http://127.0.0.1:8080/healthz` 健康检查不受影响）。
- **新旧版本兼容与降级注意**：
  - **新 Agent（`0.0.16`）兼容 `0.0.18` 主控**，**旧 Agent（`0.0.15` 及更早）亦可继续连接 `0.0.19` 主控**：错误自动汇总、TRAFFIC-V1 离线 7 天补报、升级阶段上报与节点侧低内存优化需主控与 Agent 均升级后完整生效。
  - **降级回旧版时的流量处理与拒绝条件**：旧版 Agent（`0.0.15` 及更早）不识别 `traffic-spool/` 与 `handoff-*.json`，5 分钟自动回滚仅回退二进制、不转换队列格式；**禁止带未排空积压直接降级**。如需手动降级，请先保持节点在线排空队列并备份数据库，或停止服务后显式执行 `zproxy-agent --export-legacy-pending` 导出（若积压超出旧版单批无损上限，导出会拒绝执行，须保持新版在线排空后再降级）。

### 已知限制
- **分段写入中途失败可能重复计数（R5-02）**：节点长期离线触发多分段溢写时，若写入第 2 个及以上分段中途遭遇磁盘满或 I/O 失败，旧分段与内存尾短时并存可能导致后续重复入账；可通过 Agent 持久化告警、`error_logs` 与用户日账核对发现。
- **同小时新增授权的迟报归属（R5-05）**：在同一 UTC 小时内新增套餐入站或节点授权时，该小时内早于授权时刻的离线迟报流量会按整小时桶归入新授权；可通过配置变更历史与小时流量明细比对确认。
- **仅保证整小时时区的周期边界（R5-06）**：套餐按日/月周期边界仅保证在整小时偏移的标准 IANA 时区（如 `UTC`、`Asia/Shanghai`）精确对齐，半小时或 45 分钟偏移时区可能存在边界偏差；可在系统设置核对时区。
- **升级原子写 `rename` 后目录同步失败的歧义（R5-09）**：升级二进制或状态文件完成原子 `rename` 后，若紧接着发生目录 `fsync` 失败或宿主机掉电，重启后可能出现状态文件与磁盘版本短暂歧义；可通过 Agent 启动日志与面板版本号核对发现。
- **数据库恢复期间并发导出诊断包（R5-10）**：在线执行数据库恢复切库瞬间并发导出 `diagnostics.zip`，诊断包内部分快照可能混杂恢复前后状态或读取报错；建议在恢复完成并重新登录后再导出。
- **Agent 升级瞬间 SOCKS5 UDP 回退端口跨代（R5-12）**：平滑升级后新进程不继承旧进程的独占回退端口租约表；在升级保护期内、回退端口范围较小且同一公网 IP 有多个用户时，旧关联的迟到 UDP 包可能被新分配的关联当成首包，造成个别报文错投与流量归属偏差；可通过 Agent 日志中的 `socks5 cross-generation udp fallback port allocated` ERROR 发现，建议给 SOCKS5 回退端口配置足够大的范围。
- **磁盘故障时升级交接末批流量（R5-13）**：平滑升级交接末批排空流量（drain handoff）时若磁盘满或写盘失败，末批未落盘增量可能无法交给新进程；可通过 Agent 升级日志与 `error_logs` 交接错误告警发现。
- **策略事件队列极端溢出后不自动断开既有长连接（R5-14）**：单节点策略 worker 卡顿且短时间涌入超过 4096 条 `online_ip.kick` 等事件触发队列溢出重同步时，重连后的全量 `online_ip.policy` 会阻止被踢 IP 的新连接，但不会自动断开溢出前已建立的存量长连接；可通过 Agent 错误日志 `policy event queue overflow, triggering session resync` 及面板连接列表发现，人工点击断开或再次踢出即可清理。
- **访问控制状态为「已下发」而非「已生效」（R5-15）**：节点详情页的访问控制 rev 仅反映主控已下发并与主配置版本对齐，不代表独立 `access_rules.apply` 已在内核实时生效；可通过访问规则命中日志与测试匹配核实。
- **长期离线大积压的流量分段内存峰值（R5-17）**：节点长时间离线产生大规模按批溢写分段后，全段读回检查或执行 `--export-legacy-pending` 时会产生高于稳态估算的瞬时内存峰值；小内存节点可通过容器内存监控与 Agent 队列指标观测。
- **超旧版本迁移与降级限制（R5-19）**：旧版 Agent（`0.0.15` 及更早）离线积压出单批超限（`> 4096` 条或超 1 MiB 帧限）时无法靠 `traffic.nack` 自动拆分，须先升级至新版接管；降级时若未排空且超旧版单批无损上限，导出会被拒绝，可通过 `--inspect-spool` 与主控节点错误日志发现。
- **用量清零仅清已入账余额**：手动或批量「重置用量」仅清零当前周期已入账余额并记录截止水位，清零前已在节点产生但尚未上报的同小时在途/离线流量仍可能受时间桶边界影响；可通过用户用量明细与审计日志核对。

---

## [0.0.18] - 2026-12-12

Master `0.0.18` / Agent `0.0.15`（主控镜像内置 Agent 0.0.15）。

### 新增功能（PORTGUARD1 节点端口防护）
- **只放行使用中的端口**：按节点开启，默认关闭。自动放行 ZProxy 入站/转发与 SSH 端口，其余端口拒绝外部新连接；增删入站自动跟随，已建立的连接不断。可手动放行端口、范围或限定来源 CIDR。
- **开启向导**：先扫描节点对外监听的端口，列出将被关闭的端口再下发；节点列表与详情显示防护状态和最近拦截记录。
- **防锁死**：下发后 120 秒内需确认，超时由节点自行恢复，主控断连也有效；识别不到 SSH 端口时不会开启。节点本机执行 `zproxy-agent -portguard-off` 可立即解除，之后不会自动重新开启。
- 只增加放行端口时立即生效；节点离线时也可关闭，重连后执行。恢复旧备份后不会自动收紧。
- 新增能力 `port.guard.v1`、独立 nftables 表 `inet zproxy_portguard` 与迁移 `00042_port_guard.sql`，节点需升级 Agent 后可用；卸载 Agent 时清理规则。

### 修复
- IP 名单版本号未能保存到数据库，主控重启且系统时钟回拨时名单可能推送失败。
- 主控读取套餐出错或请求中途取消时可能死锁，导致主控停止处理流量上报、套餐不再更新，需重启才能恢复。

---

## [0.0.17] - 2026-12-11

Master `0.0.17` / Agent `0.0.14`（主控镜像内置 Agent 0.0.14）。

### 新增功能（IPLIST1 IP 名单屏蔽与封禁合并管理）
- **名单屏蔽**：按国家/地区、ASN/运营商或外部黑名单链接成批屏蔽来源 IP，可选拦截或只统计、指定节点；ASN 支持直接粘贴编号；外部名单按周期自动更新，拉取失败或内容异常时保留旧名单。保存前预览条数与受影响用户。
- **节点拦截**：独立 nftables 表 `inet zproxy_iplist` + Agent 内置拦截；更新名单无空窗，主控断连时照常生效，Agent 停止后 15 分钟内自动失效；白名单、节点 IP 与私网永不拦截。
- **合并管理**：「访问规则 → IP 屏蔽」集中管理节点屏蔽、名单、订阅封禁、踢出的 IP、待确认与设置；顶部可查单个 IP 在各处的状态并直接解除，或屏蔽其所属 ASN；踢出的 IP 可提前取消。
- 新增能力 `ip.list.v1` 与迁移 `00041_ip_lists.sql`，节点需升级 Agent 后生效。

### 修复
- 用户门户路径与后台页面同名（如 `/users`）时打开显示「页面不存在」；admin_path 为 `/` 时拒绝会冲突的门户路径。
- 出站类型卡片「推荐」标签被挤成竖排。
- 只读文件系统的容器中，内置 IP 归属地库无法加载。
- 用户流量统计在并发回收时可能漏记少量流量。
- IP 屏蔽条目的生效节点全部被删除后，误变为对全部节点生效。

---

## [0.0.16] - 2026-12-11

Master `0.0.16` / Agent `0.0.13`（主控镜像内置 Agent 0.0.13）。

### 优化（IPBLOCK2 IP 屏蔽优化）
- **自动屏蔽三档**：关闭 / 试运行 / 启用。试运行只把触发阈值的 IP 记入「待确认」列表，不拦截、不发告警，可逐条屏蔽、加白名单或忽略。
- **老用户保护**：最近 30 天（可调，0 为关闭）有用户成功使用过的 IP 不自动屏蔽，改记入「待确认」；查询出错时同样不封。
- **IPv6 按 /64 屏蔽**（可改单个地址），段内有在线或老用户时整段保护。
- **拦截失效保护**：内核屏蔽规则改为 15 分钟租约、每 5 分钟续租，Agent 停止后自动失效；回滚或降级到旧版本时直接清表。
- **拦截次数**改为统计连接尝试，另记丢弃包数；列表不再显示 `/32`、`/128`，文档/保留地址不再误标「内网」。
- 新增迁移 `00040_ip_block_v2.sql`。

### 修复
- 零停机升级切换时，SS2022 UDP 在途回包偶发丢失。

### 新增功能（IPBLOCK1 节点来源 IP 屏蔽）
- **手动屏蔽**：「访问控制」页新增「IP 屏蔽」，支持批量添加 IP/网段、指定节点、到期时间；连接页、在线 IP、访问记录来源 IP 可一键屏蔽。
- **节点拦截**：屏蔽的来源 IP 无法连接全部代理入站、Snell 与端口转发，已有连接立即断开；用户态检查 + 独立 nftables 表 `inet zproxy_ipblock` 双层生效，仅匹配 ZProxy 监听端口。名单落盘，主控断连与 Agent 重启后仍生效，到期本地自动解除。
- **自动屏蔽（默认关闭）**：按滑动窗口内认证失败次数或失败涉及端口数自动封禁；跳过私网、节点、白名单、当前在线及 24 小时内成功认证过的 IP。
- 新增能力 `ip.block.v1` 与迁移 `00039_ip_blocks.sql`，节点需升级 Agent 后生效。

---

## [0.0.15] - 2026-12-11

Master `0.0.15` / Agent `0.0.12`（主控镜像内置 Agent 0.0.12）。

### 重构与优化（REFAC1 / NOCFGVER1）
- **行为不变的结构重构**：主控、存储层、Agent、协议内核与前端的超长文件按职责拆分，删除无调用的死代码，二维码、开关、复制等重复组件统一为公共实现。
- **批量接口**：新增 `GET /api/nodes/metrics?ids=…`，仪表盘一次请求取回全部节点指标；`GET /api/users/{id}` 返回今日/本月流量汇总。
- **零停机升级修复**：`PrepareSwitchover` 不再提前停止 `SO_REUSEPORT` 入站（Xray），仅 ShadowTLS 显式提前释放端口，消除切换窗口内的连接失败。
- **取消节点配置版本显示**：节点列表、详情与仪表盘不再显示配置版本号，仅在同步失败、告警或同步中时提示。
- **测试稳定性**：修复 LogBroker、NS1、Snell 接管三处偶发失败的测试。

### 新增功能（STATUSPAGE1 首页伪装：服务器状态页）
- **状态页公开接口与伪装路由**：新增 `GET /status.json`（5 秒共享缓存、单 IP 30 次/分限频，严格按配置白名单输出节点别名与选定监控字段，不暴露 IP/真实节点名/`node_id`/版本号）；启用首页伪装时须先配置互不冲突的自定义 `admin_path` 与 `portal_path`，开启后 `/` 返回状态页 HTML，后台与用户门户仅在各自路径下可访问，`/api/*`、`/sub/错误令牌`、`/ws`、未认证 `/api/agent/ws`、外部 `/healthz` 与任意不存在路径统一返回与状态页同风格的中文 404 HTML 页面（无 JSON、无特有响应头）。
- **单镜像动态分发与审计**：调整单镜像 `nginx.conf.template` 与 `entrypoint.sh`，将页面与未匹配路由统一反代至主控动态分发（`ZPROXY_WEB_DIR`），缺失静态资源与 nginx 自身错误页回落至中文伪装 404；设置变更写入 `settings.status_page` 审计日志。

### 审查修复（L4 数据库与存储）
- **索引与迁移（`00038_audit_indexes.sql`）**：为 `audit_logs`、`probe_results`、`sub_fetch_ips`、`traffic_hourly`、`alert_deliveries`、`user_plans` 补充热点查询组合索引，清理 4 个冗余索引，并一次性清理历史孤立 `access_rules`。
- **数据完整性与自动清理**：`DeleteUser` / `DeletePlan` 事务内同步清理对应 `access_rules`；新增 `user_sessions` 过期会话每小时/每日清理与启动延迟 1 分钟首次执行每日清理；新增 `audit_logs`（默认 180 天）、`agent_upgrades`（180 天）、`node_quota_periods` 与 `user_plan_usage`（730 天）保留期清理；`AddUserPlanTraffic` / `ResetUserPlanUsage` / `DeleteCertificate` 收敛至单事务避免竞态与吞错。
- **热点 SQL 与 N+1 优化**：优化 `CheckAdminLoginIPHistory`（`EXISTS`）、`QueryProbeMatrix`（移除相关子查询）、`NodeTodayTraffic`（合并为两次 `GROUP BY`）、`QueryUserIPDaily`（前缀范围查询替代 `LIKE`）；批量化 `attachCurrentUsage`、`EvaluateAllNodeQuotas`（只读预判跳过未变更写事务）、`handleListNodes`、`handleListAllInbounds`/`handleListNodeInbounds`、`handleListRouteSets`、`applyChange`、`plans.Service` 与 `configbuild.BuildNodeRouting`；启用 SQLite `temp_store=MEMORY`、`cache_size=-16000` 与 `MaxIdleConns(4)`。

### 审查修复（L3 Master）
- **用户门户与认证安全**：补齐用户门户登录/TOTP 校验的 IP 限流失败记录、pending_token 尝试次数上限、账号锁定检查、恒定时间 bcrypt 防用户名枚举、已启用 TOTP 禁止覆盖（409）、登录 TOTP 步骤防重放、敏感操作限流、`IsSecureRequest` Cookie 安全标志及管理员账号锁定期满自动清零；补齐 `withAdminPath`/`withAPIGuard` 路径穿越段拦截。
- **备份恢复与密钥热重载**：恢复数据库时同步清理用户门户会话（`user_sessions`）；支持多恢复回调钩子，恢复后自动刷新服务端内存态（`admin_path`、门户、订阅安全/泄露缓存、诊断缓存、可信反代）与证书/告警/路由/远程备份派生密钥缓存；修复自动备份持锁远程上传阻塞问题。
- **并发与生命周期收敛**：修复 `LogBroker.Subscribe` 与断连关闭并发 panic；`Hub.Kick`/`Forget`/`KickAll` 同步清理日志订阅与在线 IP 状态，受控追踪后台异步协程并并发关闭会话；`plans.Service` 释放锁后再触发外部回调与告警，避免与 `Hub` 互锁；`alerts.Service` 补齐 SSRF/重定向防护、错误 URL 脱敏、重试循环可立即取消、规则内存缓存与 Telegram 多 chat 部分失败不重复推送；`cmd/master/main.go` 统一等待后台协程退出后再关闭 DB/IPGeo。
- **稳定性与边界加固**：`ipgeo` 校验 ASN CSV 哈希后再合并、修复错误路径文件句柄泄漏与并发更新序列化；`routing/geodata` 与 `releasesync` 流式限长下载落盘并释放临时 Transport 连接；`updatecheck` 修复 UTF-8 截断；修复 `user_access` CSV 公式注入与 Surge 订阅参数/换行注入；收敛并发 fan-out 信号量与探测时间跨度上限，统一可选 JSON 解析支持 chunked 请求。

### 审查修复（L1 Agent）
- **Snell 审计与 NFT 加固**：`snell` 审计 nft 脚本补充端口格式校验与 CIDR/端口去重；串行化 `syncAuditNFT`/`cleanupAuditNFT`；DNS 钩子改为启动前注入；`DNSCache` 与 `FlowTracker` 改为 `container/list` O(1) 淘汰；`conntrackMonitor` 设置 `SO_RCVTIMEO` 避免 `Close()` 死锁；`userProc.spec` 加锁消除 `fallbackToNonAudit` 数据竞态；子进程日志迁至 root 0700 目录并以 `O_NOFOLLOW` 打开且重启时截断大文件；`cleanupOrphanPIDsAll` 全目录扫描孤儿 PID；`nft.DeletePortCounters` 保留剩余端口限速与最大连接数规则。
- **流量上报、平滑升级与客户端并发**：`traffic.Reporter` 拆分不可变 `inFlight` 与可合并 `buffered` 避免重发重复计费，`traffic-pending.json` 损坏时备份重命名并保留持久化路径；`Upgrader.Switchover` 早期失败自动调用 `RecoverSwitchover` 且 `drainConnections` 响应 `ctx.Done()`；`Client` 修复 `drainWG.Add(1)` 竞态、收敛 `access_rule.hits` 为单次注册有界异步批发送，策略下发串行化并在断连等待协程退出后再执行 `ClearOnlineIPPolicy`。
- **GeoData、ShadowTLS、诱饵站点与自检**：`geodata.Cache` 校验 64 位 hex SHA-256、同源/重定向限制、64 MiB 上限并修复空 URL 永久锁死；`Manager.PrepareSwitchover` 提前停止非 `fdpass.Exporter`（含 ShadowTLS）监听；`shadowtls.Server.Close` 通过 `context.AfterFunc` 关闭后端 `targetConn` 防挂起，`UpdateShadowTLSUsers` 启动失败时回滚孤儿回环端口；`decoy` 静态目录重定向改用规范化路径防开放重定向；`diag` 支持字符串类型 `security` 提取 AnyTLS 证书并复用 `sysinfo.ParseMemInfo`；`Manager` 的 `accessLog`/`geoCache` 改用 `atomic.Pointer` 消除热路径锁竞争。
- **访问日志与 UDP 转发**：`accesslog.LogRecord` 历史日期写入不再切换当天文件句柄并丢弃超保留期记录；`accesslog.QueryDir` 明细查询改用有界 Top-K 最小堆、域名聚合加 100,000 上限；`forward` UDP 会话读缓冲缩至 16 KiB 并将新会话 DNS/拨号异步化避免阻塞读包主循环。

### 审查修复（L2 Core & Release）
- **SS2022 安全与协议健壮性（AGT-01 / AGT-07 / AGT-16 / AGT-30）**：校验多用户 UDP 包 `paddingLen` 防止越界 panic 并在错误路径释放 buffer；限制 PROXY Protocol 仅信任回环来源防 IP 伪造；串行化 ChaCha20 每用户端口热更新防监听器泄漏；修复首包超 65535 字节 `uint16` 截断并确保 `Flush` 成功后才清除 `requestSalt`。
- **AnyTLS 会话与流并发安全（AGT-13 / AGT-14 / AGT-31）**：`UpdateUsers` 撤销会话改为带 2s 写超时的异步告警并跟踪 `serveStream` 退出；区分帧首字节空闲超时与半帧超时防帧错位；隔离单流 `SetWriteDeadline` 避免污染共享连接；为 `deliver` 满缓冲等待增加超时避免单流卡死整个会话；回收 `SetReadDeadline` 定时器防泄漏。
- **Xray 与 Hysteria2 生命周期与并发安全（AGT-16 / AGT-31）**：`xray.Dispatcher` 加锁保护 `wg.Add`/`Wait` 并覆盖 `DispatchLink`；`xray.Inbound.UpdateUsers` 预构建全部用户后再原子替换；`externalRejectProxyProtoConn` 窥探前缀加 5s 读超时；修复 Hysteria2 用户撤销与连接建立 TOCTOU；`bridge` UDP 通道满时非阻塞丢包防死锁。
- **出站安全与性能（AGT-06 / AGT-15 / AGT-20 / AGT-26 / AGT-28 / AGT-35 / AGT-36）**：`httpproxy` 拒绝目标主机中的 CRLF/控制字符防请求走私并为 `bufferedConn` 透传 `CloseWrite`；`socks5` UDP 封装缓冲改用 `sync.Pool`；`direct` 修复 `dialer` 并发读写竞态并清洗自定义 DNS 中的 IPv6 方括号与空项；`xout` 修复健康检查假阳性（对 `node`/`wireguard` 做真实 TLS 握手探测）、UDP >2048 字节截断与 `Close`/`ensureStarted` 竞态；`outbound/manager` 锁外构建出站、补齐 `DisableIPv6` 重建键、修复 `HealthSnapshot` 与 `Close`/`pool` 竞态。
- **路由、访问控制与统计热路径（AGT-03 / AGT-04 / AGT-15 / AGT-23 / AGT-28 / AGT-29 / AGT-35）**：修复 `HandleTCP`/`HandlePacket` 对 IP 目标漏读 `Destination.Addr` 导致 IP 规则与审计嗅探失效；在 `HandlePacket` 中接入 V9C 访问控制规则（含 UDP 嗅探、拦截丢包与去重告警/日志）；`Tracker.UpdateMeta` 持锁更新元信息消除竞态；缓存 `*outboundCounter` 消除热路径 `statsMu` 锁竞争并回收零值历史统计项；区分 `copyDirection` EOF 与异常错误并及时拆毁不支持半关闭的连接；域名型访问规则在目标已是域名时跳过 150ms 嗅探、首包 EOF 立即中止、代理 UDP 出站域名解析增加 TTL 缓存；合并端口范围解析逻辑。

### 审查修复（L5 Web）
- **认证与网络健壮性**：`routing.ts` / `certificates.ts` 删除冲突接口改走统一 `http.ts`（恢复 401 统一拦截）；新增 Portal 专属 401 处理器并在会话过期时自动回退门户登录页；`restoreFromUploadedBackup` 补齐 `onabort` / `ontimeout` / `AbortSignal` 及 401 处理；自定义 `admin_path` 启用时，根路径访问管理端路由与 `/login` 统一显示 404 不再泄露登录页；缓存 `getAdminBasePath()` 并修复 `RootComponent` 每次导航重绑 401 处理器。
- **稳定性与边界修复**：`ipgeo.ts` 批量查询改用 `setTimeout` 避免后台标签页挂起，且非 503 临时错误改为 reject 防止错误缓存 1 小时；新增安全 `localStorage` 封装并保护 `theme-init.js` / `theme.tsx` / `protocols.ts`；清理 `LoginPage` / `UserDetailPage` / `NodeDetailPage` 定时器残留。
- **性能与包体积优化**：`SettingsPage` 7 个设置分区与 `router.tsx` 中的 `AppLayout` / `LoginPage` 改为按需懒加载；全局 `QueryClient` 默认 `staleTime` 设为 10s 并为高频只读接口透传 `AbortSignal`；Dashboard 节点 Sparkline 改用 `useQueries` `combine` 并放宽轮询；非概览 Tab 暂停不必要轮询并降低低频配置接口轮询频率；修复 `UserDetailPage` / `ForwardDetailPage` 流量时间窗口冻结问题；`fmtTime` 支持按服务端配置时区格式化并修正相对时间对未来时间的误判；收敛重复批量升级 Hook 与 `TrafficPage` 重复格式化函数。

### 审查修复（L6 UI）
- 修复 `text-warning-ink` 未定义语义 token 导致的 6 处告警文案失色问题，统一为 `text-warning`；补齐 `--terminal-bg` / `--terminal-fg` / `--terminal-muted` 终端语义变量并将配置变更差异视图切换为语义颜色 token（UI-01、UI-12）。
- `RouteSetsTab` 移除原生 `window.confirm`，改为受控 `<ConfirmDialog>`（UI-02）。
- 加固基础交互原语：`Dialog` / `Drawer` 改用 Portal 渲染并抽取共享 `useModalBehavior`（焦点陷阱、焦点还原、嵌套计数滚动锁定）；`ConfirmDialog` 提交中禁止 Esc/遮罩关闭；`Select` 增加最大高度滚动、完整键盘导航与 `id` 透传；`Tooltip` 支持键盘聚焦并防长文本裁切；`Tabs` 补齐 roving `tabIndex` 与方向键导航；`EmptyState` 新增紧凑形态（UI-03、UI-04、UI-05、UI-09、UI-10、UI-14、UI-15）。
- 新增共享 `ui/switch.tsx` 与 `lib/clipboard.ts`（含非 HTTPS 降级与定时器清理），收敛组件内重复的剪贴板与开关实现（UI-11、UI-13、WEB-18）。
- 修复 `SubSecuritySection` 封禁表窄屏溢出、`CommandPalette` 补齐方向键/回车导航与「变更历史」入口、`DonutChart` 半径按尺寸等比缩放及图表 tooltip 边界钳位与 SVG 无障碍标注（UI-06、UI-07、UI-08、UI-18）。

---

## [0.0.14] - 2026-12-10

Master `0.0.14` / Agent `0.0.11`（主控镜像内置 Agent 0.0.11）。

### Agent
- **节点一键自检（DIAG1）**：新增 `internal/agent/diag` 只读自检包与 `diag.run`/`diag.run.resp` 协议消息（Hello 声明 `diag.v1`），覆盖运行环境、磁盘/inode 与内存、入站端口与子进程、Snell 审计（nft 表、sysctl、二进制与目录安全、孤儿进程、当天日志）、访问日志目录、GeoData 与入站证书到期；支持单项 5 秒/整体 20 秒超时与 panic 隔离。
- **访问记录统计与磁盘占用上报（ALS1）**：声明能力 `access.stats.v1`；`accesslog.query` 新增 `group_by=day` 流式按天聚合，支持在 `group_by` 为 `day`/`domain` 时以 `user_id=0` 聚合全部用户；心跳每 10 分钟缓存统计并上报本地访问日志占用字节数（`access_log_bytes`）与天数（`access_log_days`）。
- **偷自己诱饵站点伪装改进（DCY1）**：内置回环诱饵站点改为伪装 Caddy v2（`Server: Caddy`，接受 TLS 1.2 + 1.3 与 `h2` / `http/1.1`、不发 `Alt-Svc: h3`、开启会话票据并周期轮换密钥、移除 `nginx` 字样）；新增 `decoy.v2` 能力，按 SNI 支持 `default`（Caddy 空站点）、`static`（`os.Root` 只读静态目录，关闭目录列表并防路径/符号链接逃逸）、`proxy`（反向代理本机服务或镜像外部站点，改写 `Host`/SNI、不发代理头、10s 超时返回 502）三种内容模式。

### 主控
- **节点一键自检（DIAG1）**：新增 `POST/GET /api/nodes/{id}/diag`（同步 25 秒超时、内存缓存最近一次结果并记 `node.diag` 审计日志，不支持或离线返回明确错误码）；节点详情页头部新增「诊断」入口，按分类展示检测状态、汇总、操作建议与「重新检测」「复制报告」。
- **新版本提示与批量升级（UPD1）**：
  - `master-v*` 发布流程额外创建非 Latest GitHub Release（`Master vX.Y.Z`），正文自动提取 `CHANGELOG.md` 对应版本段。
  - 新增 `internal/master/updatecheck` 每 6 小时（启动延迟 1 分钟）检查 `master-v*` 新版本并复用 `agent_release_proxy`；新增 `GET /api/system/update`、`POST /api/system/update/check`（限流）、`PUT /api/system/update/ignore` 与设置项 `master_update_check_enabled`；每个新版本触发一次 `master_update_available` 告警。
  - 顶栏有新版本时展示不打扰提示点，点开查看更新日志、Docker Compose 升级命令并支持忽略此版本；仪表盘新增「版本与升级」小卡片。
  - 新增 `POST /api/nodes/upgrade-batch`（自动跳过离线节点并说明原因，支持留空取最新兼容版本）；节点列表落后节点标记「可升级」并新增「全部升级」批量确认与实时进度弹窗。
- **订阅泄露检测（SUBL1）**：新增迁移 `00037_sub_fetch_ips.sql`，订阅拉取时按 `(user_id, ip)` 聚合记录来源 IP、国家码、次数、首次/最近时间、UA 及是否经节点出口（自动排除各节点 `address` / `reported_ipv4` / `reported_ipv6` / `relay_address` 及其解析结果），保留 30 天并每日自动清理；支持在设置页配置统计窗口、独立 IP 数与国家数阈值，超阈时触发 `subscription_leak` 告警（同一用户 24 小时内仅发一次）；新增 `GET /api/users/{id}/sub-ips` 与 `POST /api/users/{id}/subscription/reset`，用户列表返回 `sub_risk` 警示标记，用户详情订阅卡片新增「拉取来源」页签与风险提示条。
- **访问记录统计视图（ALS1）**：新增 `GET /api/access-stats` 并发聚合多节点按天趋势、Top 20 注册域（次数/流量双排序）与按节点分布，部分失败返回已有结果，旧版 Agent 标注需升级；`GET /api/settings` 新增全部节点访问日志总占用。
- **访问统计界面（ALS1）**：用户详情「访问记录」新增「统计」子视图；流量页新增全局「访问统计」标签页（支持全部用户或指定用户）；节点详情显示访问日志占用空间与天数；设置页保留天数旁显示全部节点总占用。
- **备份异地存放（BKR1）**：支持将本地 SQLite 备份流式加密（AES-256-GCM + scrypt，带魔数/版本/salt/nonce/分块防截断校验）后自动上传至 S3 兼容对象存储（手写 AWS SigV4，支持 AWS S3 / Cloudflare R2 / MinIO 与 path-style）或 WebDAV；失败指数退避重试 3 次并触发 `backup_upload_failed` 告警；按远程保留份数（默认 14）自动清理远程旧备份；支持测试连接、手动上传、浏览远程备份列表与二次确认从远程解密恢复；API 返回凭据与口令一律脱敏为 `***`。
- **偷自己诱饵内容配置（DCY1）**：REALITY 偷自己入站新增 `decoy_mode` / `decoy_static_dir` / `decoy_upstream` 校验与前端表单配置，对未声明 `decoy.v2` 能力的旧 Agent 提示升级；非偷自己模式明确支持填写本机回环 `dest`（如 `127.0.0.1:8443`）并给出提示。

---

## [0.0.13] - 2026-12-10

Master `0.0.13` / Agent `0.0.10`（主控镜像内置 Agent 0.0.10）。

### Agent
- **Snell 访问审计来源地址修正（ALV1）**：`snell` 审计控制器写入访问日志时不再将 conntrack 出站连接的节点本地出口地址记入 `Source`，改为写入空串，避免把节点自身公网 IP 误标为客户端来源。

### 主控
- **修复编辑节点重复写变更历史（NH1）**：`PUT /api/nodes/{id}` 将基础属性、地区、分流方案与流量额度合并至单事务更新，一次保存仅记录一条完整前后快照的 `node` 变更历史；前后快照完全一致时不写历史也不触发无意义下发。
- **访问记录明细展示优化与 Snell 来源兜底（ALV1）**：
  - 用户访问记录查询与 CSV 导出在组装明细时兜底检查：若入站为 `snell` 且 `source` IP 等于节点 `address` / `reported_ipv4` / `reported_ipv6` 或环回/私网地址，则将 `source` 置空（兼容旧版 Agent 与历史日志）。
  - 用户详情「访问记录」的域名展开明细与明细表格复用统一行组件：来源与目标完整换行显示不再截断，IPv6 来源去除方括号并拆分端口展示，支持点击单元格复制，空来源显示「—」并对 Snell 入站提示原因；重分配列宽并支持窄屏横向滚动。

---

## [0.0.12] - 2026-12-10

Master `0.0.12`（Agent 无改动，仍为 `0.0.9`）。

### 主控
- **手动设置节点所在地区（NR1）**：节点支持手动指定两位 ISO 3166-1 alpha-2 地区码 `country_code`（空串按 IP 归属地自动识别），节点列表/详情展示只读 `effective_country_code` 对应国旗；修改或回滚节点地区/名称时在同一事务内自动同步该节点下自动格式的入站名称并记录配置历史（自定义名称不变），新增迁移 `00036_node_region.sql`。

---

## [0.0.11] - 2026-12-10

Master `0.0.11` / Agent `0.0.9`（主控镜像内置 Agent 0.0.9）。

### Agent
- **访问记录明细排序修复（ACS1）**：`accesslog.query`（`group_by=none`）按日收集匹配记录后先按 `Time` 升序稳定排序再倒序遍历，修复 Snell 等连接结束写入场景下明细乱序问题，并保证同秒多条记录的游标分页确定无重漏。

### 主控
- **访问记录单节点明细兜底排序（ACS1）**：用户访问记录单节点明细路径补充与多节点一致的稳定倒序排序作为兼容旧版 Agent 的兜底，保持原有分页游标语义不变。

---

## [0.0.10] - 2026-12-10

Master `0.0.10` / Agent `0.0.8`（主控镜像内置 Agent 0.0.8）。

### Agent
- **Snell 审计模式权限与运行期告警修复（SNA1）**：
  - 启动审计模式 `snell-server` 前校验二进制路径对审计 UID 是否可执行（逐级目录 other `+x`、文件 other `+rx`），不可执行时原子复制到自管目录 `snell-audit/<sha256>/snell-v{5,6}`（`0755`，不修改用户原路径权限）并按 sha 清理旧副本；
  - 审计用户配置与工作目录移出 `0700` 的 `data_dir` 至同级可穿越自管目录 `<data_dir>-audit`（`0711`，用户子目录 `0700` 属主审计 UID），避免子进程 `chdir`/读配置报 `permission denied`；
  - 切换审计开关或配置变更前自动清理该用户在非审计/新审计/旧审计路径及同 tag 下的遗留孤儿进程；
  - 审计启动遇权限错误或 2 秒内连续快速退出 ≥2 次时自动降级为非审计模式保证不断服；连续启动失败（≥3 次）或审计降级时通过 `config.result` 上报运行期 `warning`，恢复后自动清除。

### 主控
- **前端**：节点详情在配置成功但存在告警时显示「配置存在告警」徽标与告警横幅。

---

## [0.0.9] - 2026-12-10

Master `0.0.9` / Agent `0.0.7`（主控镜像内置 Agent 0.0.7）。

### 主控
- **移除订阅短链接（V9F）**：短链接（`/s/{code}`、`POST /api/users/{id}/sub-short-code`、`sub_short_codes` 表及前端相关入口与「禁用长链」开关）已移除，统一使用 `/sub/{token}`；原有暴力防护、限流、IP 封禁与仅代理客户端策略保留并作用于 `/sub/{token}`。新增迁移 `00029_drop_sub_short_codes`。
- **管理后台路径自定义（V9H）**：系统设置新增 `admin_path`（默认 `/`；可设为 `/[A-Za-z0-9_-]{4,64}`），启用后管理页面与管理 API 仅在 `<admin_path>/` 下可用，根路径与旧路径返回 404 不重定向；会话 Cookie Path 动态跟随；订阅 `/sub/*`、下载 `/dl/*`、健康检查 `/healthz`、Agent `/api/agent/ws` 与用户门户 `/api/portal/*` 不受影响；新增应急命令 `zproxy-master reset-admin-path`。
- **用户登录门户（V9G）**：新增面向终端用户的独立自助门户（`admin_path="/"` 时位于 `/portal`，`admin_path!="/"` 时位于 `/`），采用独立会话 Cookie（`zproxy_portal_session`），与管理员权限彻底隔离（用户会话访问任意管理 API 含访问记录均返回 404）。支持概览与套餐剩余/到期、近 30 天用量趋势、订阅链接/二维码/客户端导入与密码确认重置令牌、在线设备卡片（已接入 V9B 在线 IP 数据）、改密码、会话管理、可选 TOTP 两步验证与暴力锁定防护；门户不提供任何访问记录。新增迁移 `00030_user_portal`。
- **告警通知（V9A）**：新增 Telegram Bot 与通用 Webhook（支持 `X-ZProxy-Signature` HMAC-SHA256 签名）告警通知渠道（凭据加密存储、日志与 API 脱敏），支持 15 类事件（含 V9B `online_ip_exceeded` 与 V9C `access_rule_hit` 默认关闭）按事件开关、阈值与冷却期去重（恢复类免冷却）、失败指数退避重试 3 次及 30 天发送历史；设置页新增「通知」模块（渠道配置、测试发送、事件矩阵、发送历史）；新增迁移 `00031_alerts.sql`。
- **配置变更历史与回滚（V9D）**：入站、转发、出站、分流规则、套餐、访问规则、节点与系统设置的创建/修改/删除在同一事务内记录 `config_history`（迁移 `00032_config_history`），敏感字段以哈希占位符存储且回滚时保留当前值；支持按对象/类型/时间筛选、JSON 字段级 diff、安全回滚（含完整校验、已删除对象重建与自动下发 Agent）及可插拔对象类型注册；新增全局「变更历史」页、对象详情「历史」页签与保留策略设置（默认单对象 100 条 / 180 天）。

### Agent & 主控
- **在线 IP / 设备数限制（V9B）**：支持套餐与用户级最大在线 IP 上限及超限动作（仅告警 / 拒绝新 IP），主控跨节点按滑动窗口聚合活跃来源 IP、触发超限告警、下发允许/拒绝策略并支持手动踢出（10 分钟临时封禁）；新增迁移 `00033_online_ip_limit.sql`。
- **访问控制规则（V9C）**：支持全局 / 套餐 / 用户作用域的域名、IP/CIDR、端口与协议嗅探访问控制规则（拦截 / 仅记录），优先于用户分流规则执行并覆盖 Snell 审计模式；新增迁移 `00034_access_rules.sql`。
- **ShadowTLS v3 外层封装（V9E）**：基于 `github.com/sagernet/sing-shadowtls` 为 SS2022（含 ChaCha20 按用户端口）、Shadowsocks 与 Snell 入站新增可选的 ShadowTLS v3 外层封装（握手服务器默认 `www.microsoft.com:443`，可选 `strict_mode`）；采用每用户独立密码（新增迁移 `00035_shadowtls.sql`，`users.shadowtls_pass`），错误密码与普通 TLS 探测透明转发至握手服务器；支持 Surge（`shadow-tls-password`/`shadow-tls-sni`/`shadow-tls-version=3`）、mihomo（`plugin: shadow-tls` / Snell `obfs-opts: {mode: shadow-tls}`）与 sing-box（`shadowtls` detour）订阅输出，不支持的格式跳过并在订阅预览诊断中说明；流量统计、实时连接与访问日志继续可用。新增 Agent 能力标识 `shadowtls.v1`。

---

## [0.0.8] - 2026-12-10

Master `0.0.8` / Agent `0.0.6`（主控镜像内置 Agent 0.0.6）。

### 主控
- **入站名称（NF1）**：入站新增显示名称，自动生成「国旗 节点名称 | 协议」（如 `🇯🇵 V.PS JP | Snell`），国旗按节点公网 IP 归属地；存量入站在归属地可查询后自动补全。订阅默认节点名改用 `{name}`（中转 `{relay} → {name}`），新增占位符 `{name}`；XHTTP 上下行分离节点自动追加「· XHTTP 分离」。新增迁移 `00027_inbound_name`。
- **转发只保留「转发到入站」（NF1）**：转发页合并为单一列表与「新建转发」；协议可选 TCP（默认）/ TCP+UDP，Hysteria2 固定 UDP，重建时保留所选协议；存量通用转发收入「旧版通用转发」折叠区。
- **多层转发（NF2）**：转发目标可以是另一条转发（A → B → 入站，最多 5 跳），校验同节点相邻、成环、协议子集与端口段对应；上游变化自动级联，被引用的转发不可删除（409 `forward_in_use`）；订阅为每一层输出入口，名称显示完整链路。新增迁移 `00028_forward_chain`。
- **按用户访问审计（NF3）**：用户详情新增「访问记录」（按域名 / 明细、筛选、CSV 导出），跨节点汇总，查询与导出写审计日志；访问日志保留天数可设（1–90）。
- **前端**：实时连接页流量列与时长列不再重叠。

### Agent
- **Snell 访问审计（NF3）**：开启访问日志的 Snell 入站，用户进程以独立 UID 降权运行，经每用户本地 DNS 与 conntrack 记录目标域名/IP、字节与时长；未开启访问日志的 Snell 入站行为不变。
- **其他协议**：目标为 IP 时按 TLS SNI / HTTP Host 补全域名；新增 `accesslog.query` 本地查询。

---

## [0.0.7] - 2026-12-09

Master `0.0.7` / Agent `0.0.5`（主控镜像内置 Agent 0.0.5）。

### Agent
- **Snell 实时连接（SNC1）**：Snell 由外部 snell-server 进程承载，此前连接不进入 Agent 的连接跟踪，「实时连接」看不到。现在 Agent 通过 NETLINK_SOCK_DIAG（不可用时回退 `/proc/net`）枚举 Snell 用户端口上的 TCP/UDP 连接，显示来源地址、上下行字节（来自 tcp_info）与持续时间；目标地址因协议加密不可见。断开连接优先使用 SOCK_DESTROY，不支持时重启该用户的 snell-server 进程；按用户断开会处理该用户全部 Snell 进程。断开仅作用于 Snell 自有端口。

### 主控
- **前端**：实时连接中目标为空的连接显示「—」并附说明；断开确认文案修正。

---

## [0.0.6] - 2026-12-09

Master `0.0.6`（Agent 无改动，仍为 `0.0.4`）。

### 主控
- **端口范围类入站支持中转入口（RL2）**：Snell、SS2022 ChaCha20 等按用户分配独立端口的入站现在可以添加中转入口。中转节点占用一段与落地范围等长的连续端口，用户的中转端口 = 中转起点 +（用户落地端口 − 落地起点）；只为落地实际在监听的用户生成转发，用户增删、启停、套餐与节点额度变化时自动跟随。修改落地端口范围导致中转端口段冲突时返回 409 `relay_port_conflict`。订阅各格式按用户输出对应的中转端口。新增迁移 `00026_relay_port_span`，接口新增 `port_end` 字段。
- **前端**：去掉「端口范围类入站不支持中转」限制；添加/编辑中转时显示并可调整端口段起点；入站、转发、节点、用户详情中以「起点–终点」显示中转端口段，用户详情显示该用户的中转端口。

---

## [0.0.5] - 2026-12-09

Master `0.0.5`（Agent 无改动，仍为 `0.0.4`）。

### 主控
- **表格文字不再重叠（UX5）**：节点列表、概览「节点健康状况」中的系统 / Agent、CPU / 内存、上下行速率改为两行或截断显示；入站、转发、流量明细、线路质量、出站与分流、设置页的同类单元格溢出一并修复。UI 回归在三种宽度下新增「单元格不溢出」检查。
- **「偷自己」SNI 联动（UX5）**：切到偷自己时清空默认 SNI，选证书后自动填入证书域名，切回偷别人时恢复回落目标域名；SNI 未被证书覆盖时表单内即时提示；编辑已有入站不改动已保存的 SNI。
- **线路质量页去掉重复入口（UX5）**：没有探测目标时，「常用目标」快捷按钮只在空状态卡片中出现一次。

---

## [0.0.4] - 2026-12-09

Master `0.0.4` / Agent `0.0.4`。

### Agent
- **Reality「偷自己」（RS1）**：Reality 入站可选择「偷自己」，Agent 用证书管理中的证书在本机回环地址起一个 TLS 1.3 + H2 诱饵站点作为 Reality 目标，握手证书与节点同 IP、同 ASN；证书续签后自动重新下发（`wire.RealitySettings` 新增 `self_cert_pem` / `self_key_pem`）。

### 主控
- **Reality「偷自己」设置（RS1）**：入站表单新增「偷别人 / 偷自己」切换与证书选择，自动按证书域名填入 SNI；校验证书有效且覆盖所选域名，私钥不出现在任何对外响应中。
- **入站标识自动生成（RS1）**：默认按「节点-协议-端口」生成（如 `vpsjp-reality-443`），手动修改后不再覆盖；留空时后端自动生成并处理重名。
- **卸载命令补 `--purge`（RS1）**：节点页显示的卸载命令会同时清理数据目录。
- **节点详情页重排（UX3）**：头部精简为名称、同步状态、地址与版本，次要操作收进「更多」；指标条显示速率、CPU、内存与磁盘、本周期流量；内容分为「概览 / 入站与转发 / 日志 / 设置」四个标签页，去掉无用说明与空表格。「配置版本」改为头部的同步状态标记。
- **线路质量页直接配置探测目标（UX3）**：探测目标与参数的管理从设置页搬到线路质量页，并提供常用目标一键添加。
- **用户凭据按钮对齐（UX3）**：每格右侧两个垂直居中的图标按钮（显示、复制）。
- **所有页面不再出现左右拖动（UX4）**：通用表格改为固定列宽、内容换行；IP 与归属地两行显示；长命令与链接自动换行；手机宽度下表格改为卡片；UI 回归在 1280 / 1440 / 390 三种宽度下自动检查。

## [0.0.3] - 2026-12-08

Master `0.0.3` / Agent `0.0.3`。

### Agent
- **自动上报公网 IP（NS1）**：Agent 启动后及每 30 分钟分别经 IPv4 / IPv6 探测本机公网地址，随心跳上报（`wire.Heartbeat` 新增 `public_ipv4` / `public_ipv6`）。

### 主控
- **节点地址自动填入（NS1）**：新建节点时地址可留空；节点地址为空或无效时，自动填入 Agent 上报的公网 IPv4（无则 IPv6）并记审计日志，已有合法地址不覆盖。节点详情页与编辑对话框展示上报的 IPv4/IPv6，可一键填入。
- **可信反代自动识别（NS1）**：新增 `trusted_proxies_auto`（默认开启），自动信任容器所在 Docker 网段与内置 Cloudflare 官方 IP 段；可信反代设置改为即时生效，无需重启主控。
- **安装 / 卸载命令常驻显示令牌（NS1）**：节点令牌以 `secret.key` 派生子密钥加密保存，节点详情页随时显示含真实令牌的安装与卸载命令；老节点在 Agent 下次连接时自动回填。
- **Agent 发布源仅保留 GitHub（NS1 / UX2）**：移除自定义发布源与关闭选项，保留下载代理。
- **节点编辑对话框重新布局（NS1）**：分为基本信息、连接地址、流量额度与计费三组。
- **Agent 升级卡片精简（UX2）**：只显示当前版本与最新版本，保留一个「升级到 x.y.z」按钮。
- **延迟探测易用性（UX2）**：节点详情页可就地添加探测目标并一键添加常用目标；只有一台节点时提示节点目标会被跳过；设置页链接直达延迟探测卡片。
- **入站页空态文案更新（UX2）**。

---

## [0.0.2] - 2026-12-08

Master `0.0.2` / Agent `0.0.2`。

### Agent
- **Snell 开箱可用（SN1）**：官方 `snell-server` v5.0.1 / v6.0.0 直接打包内置于 Agent 发布二进制（`-tags snell_bundled`，构建时按固定 SHA-256 校验下载，仓库不存放二进制），启动时原子释放至 `/usr/local/lib/zproxy-agent/snell/<sha256>/` 并自动清理旧版本；握手上报 `snell.v1` 能力。安装命令不再需要 `--with-snell`（参数仍兼容保留）。

### 主控
- **Snell 入站开放**：前端直接可选 Snell；在未上报 `snell.v1` 的旧 Agent 节点上创建 Snell 入站时返回警告。
- **节点地址校验（FIX1）**：后端拒绝非法地址（`400 invalid_address`）；新建/编辑表单严格要求完整域名或 IP，并阻止密码管理器自动填充；节点详情页对无效或不完整地址给出提示。
- **反代真实 IP 引导（FIX1）**：设置页新增「添加 Docker 网段」「添加 Cloudflare IP 段」快捷按钮；当前会话来自内网 IP 且未配置可信反代时显示说明。
- **部署**：`docker-compose.yml` 直接写配置，不再依赖 `.env` 变量插值；默认镜像 `dingding229/zproxy:latest`。主控镜像内置 Agent 升级为 `0.0.2`。

---

## [0.0.1] - 2026-12-08

ZProxy 首个可用版本（Master `0.0.1` / Agent `0.0.1`）。

### 核心架构与部署
- **前后端一体单镜像（D2）**：内置 Nginx、React/Vite 前端静态资源、Go 主控服务、离线 IP 地理库与默认内置 Agent 发布包；支持 `linux/amd64` / `linux/arm64`、只读根文件系统（`read_only: true`）、子路径部署（`ZPROXY_BASE_PATH`）与 `trusted_proxies` 真实 IP 识别。
- **Agent 一键安装与管理（M8 / F2）**：自动识别 `amd64`/`arm64` 及 `systemd` / Alpine `OpenRC`，支持 SHA-256 校验、幂等重装、`--with-snell` 按需安装 `snell-server` v5/v6、`uninstall --purge` 彻底清理。
- **双线独立发布与签名升级（REL1 / REL2 / CI1）**：
  - GitHub Actions 自动化 CI（`go vet`、`-race` 单测、前端构建）、`master-v*` 多架构 Docker Hub 镜像发布与 `agent-v*` Ed25519 签名 GitHub Release；
  - 主控运行时每 6 小时自动（及手动）检查并拉取新版本 Agent，严格验签（fail-closed）与协议/最低主控版本兼容性校验，支持金丝雀灰度升级、连接平滑排空与 5 分钟崩溃自动回滚。
- **外层反代示例**：提供 Nginx、Caddy v2（同域名 / 独立订阅域名 / `/zp/` 子路径）及 XHTTP 上下行分离反代配置模板（`scripts/proxy/`）。

### 代理协议与端口转发
- **入站协议**：支持 VLESS（TCP / WS / gRPC / XHTTP、TLS / REALITY、VLESS Encryption、Fallback 回落、XHTTP 上下行分离）、Shadowsocks-2022（含 `chacha20-poly1305` 按用户独立端口）、AnyTLS（TLS / REALITY）、Hysteria2（含 UDP 端口跳跃）、Snell v5/v6（nftables 流量计数）、Trojan、VMess、SOCKS5（含 UDP）。
- **端口转发与中转（F1 / F1b）**：支持 TCP/UDP 转发规则与中转入口管理、连接上限保护与转发流量统计。

### 出站分流与路由（E2）
- 支持直连、黑洞、SOCKS5、HTTP、WireGuard 与 Cloudflare WARP（自动注册与凭据 AES-GCM 加密存储）出站。
- 支持基于域名、IP CIDR、`geosite` / `geoip` 与流量嗅探（TLS / HTTP / BitTorrent）的路由方案与常用模板（屏蔽 BT、屏蔽私有地址、屏蔽回国、流媒体/AI 解锁），支持在线更新 GeoData 并分发到节点。

### 套餐、限速、服务器额度与流量明细（PK / SQ / TD）
- **套餐与限速**：支持套餐模板、单用户多套餐实例、按月/按天/一次性周期与倍率折算、Agent 侧按「用户 × 入站」速率限制与并发连接上限，超额或到期自动下线并断开活跃连接。
- **服务器流量额度**：基于心跳网卡累计差值（防重启回绕、防重复计费）统计月周期用量，支持校准偏移、往期结余归档、近 7 天日均用完日期预测与超额自动暂停入站（`disable_inbounds`）。
- **多维度流量明细与探测**：提供按服务器（含未归属流量）、按用户、按节点/入站、连接来源 IP（离线归属地与运营商）、网速峰值、转发六维统计与可调数据保留期；内置节点延迟探测矩阵。

### 订阅与安全（M7 / SEC1 / E3 / E4 / F3 / Q1 / Q2）
- **多客户端订阅与安全防护**：支持 Clash / Mihomo、Sing-box、Surge、Shadowrocket、URI 导出与自定义命名模板；支持短链接 `/s/<code>`、可关闭长链接、暴力试探自动封禁、IP 限频、内网豁免与「仅限代理客户端 UA」拦截。
- **认证与加密**：管理员 TOTP 两步验证、恢复码、按 IP 与用户名双维度登录限流/锁定（配套 `admin unlock` / `admin reset-totp` / `reset-admin` CLI）、`secret.key` 派生子密钥加密敏感凭据。
- **证书、日志与备份**：Cloudflare DNS-01 ACME 自动签发续期与自定义/自签证书管理；主控/内外层 Nginx 日志零明文令牌脱敏、节点实时 SSE 日志流；SQLite 在线热备、定时备份与 512 MiB 在线恢复（含 CSRF、密码+TOTP 前置校验与 `trusted_schema=OFF` 安全校验）。
