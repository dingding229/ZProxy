# v0.0.14 批次任务单（DIAG1 / UPD1 / SUBL1 / ALS1 / BKR1 / DCY1）

目标版本：Master `0.0.14`、Agent `0.0.11`。并行约定见 `docs/tasks/V14-parallel.md`。

通用要求（每个任务都适用）：
- 先读 `docs/DESIGN.md`、`AGENTS.md`，以及本任务涉及的现有代码，复用已有模式（路由注册、设置项、告警 `alerts.Emit`、审计日志、配置历史、i18n 文案风格、表格/卡片组件）。
- 契约文件 `internal/wire/wire.go` **只允许追加**（新类型、新常量、新字段带 `omitempty`），不得改动或删除已有定义；新能力用新的 `Cap*` 常量，主控只对声明了能力的 Agent 调用，否则界面提示「需升级 Agent」。
- 新增 API 写进 `docs/API.md`；新功能写进 `CHANGELOG.md` 的 `[Unreleased]` 段（没有就在最上方新建，**不要写进已发布版本段**）。
- 令牌、密码、密钥、口令在日志和 API 响应里一律显示为 `***`。
- 单测覆盖核心逻辑；涉及并发的结构通过 `-race`。为新功能补一个 e2e 脚本 `scripts/dev/e2e-<任务小写>.sh` 并在 `scripts/dev/regress.sh` 注册；UI 交互在 `scripts/dev/ui-smoke/smoke.mjs` 里加独立函数。
- 前端遵守现有设计风格（不得出现横向滚动条、窄屏可用、暗色模式正常）。

---

## DIAG1 节点一键自检（w1）

**背景**：排查 Snell 审计问题时，用户需要登录节点手动执行多轮诊断命令。希望在面板上一键完成。

**Agent**
1. wire 追加：`TypeDiagRun = "diag.run"`（M→A，按 `Envelope.ID` 对应响应）、`TypeDiagRunResp = "diag.run.resp"`、`CapDiag = "diag.v1"`，以及
   `DiagRun{}`（可留空，预留 `Checks []string` 只跑指定项）、
   `DiagRunResp{Items []DiagItem; Error string}`、
   `DiagItem{ID, Category, Name, Status("ok"|"warn"|"fail"|"skip"), Detail, Hint string; DurationMs int64}`。
2. 新包 `internal/agent/diag`：每个检查项独立函数、可注入依赖以便单测；整体超时 20 秒，单项超时 5 秒，单项 panic 不影响其他项。只读，不做任何修改。至少包含：
   - 运行环境：Agent 版本、运行用户是否 root、系统/内核版本、时钟与主控时间差（用 welcome/心跳里能拿到的主控时间，拿不到就 skip）。
   - 资源：数据目录所在分区剩余空间与 inode、内存。
   - 入站：当前配置里每个入站端口是否在监听（TCP/UDP，读 `/proc/net/*`），内核子进程（xray / snell / shadow-tls 等）是否存活。
   - Snell 审计（仅在启用审计时）：`inet zproxy_audit` nft 表存在、依赖的 sysctl 值、snell 二进制对审计 UID 可执行（复用 `canAuditUIDExec`）、审计工作目录安全检查（复用 `ensureSafeRootDir`）、孤儿 snell 进程、当天访问日志文件存在且最近写入时间。
   - 访问日志：目录大小、保留天数、最近一次写入时间。
   - GeoData 文件存在与更新时间；入站证书到期时间（< 14 天 warn，已过期 fail）。
   - 每个 fail/warn 项给出一句可操作的 `Hint`（中文）。
3. Agent 在 Hello 里声明 `CapDiag`。

**主控**
4. `POST /api/nodes/{id}/diag`：同步向 Agent 请求（超时 25 秒），返回结果并记审计日志；节点离线或不支持时返回明确错误码。不持久化结果（可在内存缓存最近一次，`GET /api/nodes/{id}/diag` 读取，带时间）。
5. UI：节点详情页头部加「诊断」按钮 → 抽屉/对话框，按分类分组展示，状态色标、汇总（n 项正常 / n 警告 / n 失败）、「重新检测」「复制报告」（纯文本，适合贴给别人看）。不支持时提示升级 Agent。

---

## UPD1 新版本提示与批量升级（w2）

1. **主控新版本检查**：
   - 修改 `.github/workflows/` 中 `master-v*` 标签触发的发布流程：额外创建 GitHub Release「Master vX.Y.Z」，正文取 `CHANGELOG.md` 对应版本段，`--latest=false`（不能抢 Agent 的 Latest 标记）。
   - 主控新增 `internal/master/updatecheck`：每 6 小时（启动后延迟 1 分钟）查询 GitHub Releases API，筛 `master-v*`，取语义化版本最高者与当前版本比较；复用 `agent_release_proxy` 代理设置；设置项「检查主控新版本」默认开启；自定义发布源时只查 GitHub，失败只记日志不报错给用户。
   - `GET /api/system/update`：返回当前版本、最新版本、是否有更新、更新日志摘要（Markdown）、发布链接、上次检查时间；`POST /api/system/update/check` 立即检查（限流）。
   - UI：有新版本时侧边栏/顶栏出现不打扰的提示点，点开显示更新日志和升级命令（`docker compose pull && docker compose up -d`），可「忽略此版本」（存设置）。
   - 告警事件 `master_update_available`（每个新版本只发一次）。
2. **Agent 落后提示与批量升级**：
   - 节点列表中 Agent 版本低于主控可用最新 Agent 版本（内置或已同步）的节点显示「可升级」标记。
   - 节点列表加「全部升级」入口：列出待升级节点（可勾选），确认后逐个触发现有升级流程（并发不超过 2，离线节点跳过并说明），实时显示每个节点状态。后端如需批量接口，新增 `POST /api/nodes/upgrade-batch`，复用现有单节点升级逻辑。
   - 仪表盘加一张小卡片：主控版本状态 + 待升级节点数。

---

## SUBL1 订阅泄露检测（w3）

1. 迁移 `00037_sub_fetch_ips.sql`：新表 `sub_fetch_ips(user_id, ip, country_code, first_seen, last_seen, count, last_ua, via_node)`，`UNIQUE(user_id, ip)`；保留 30 天，由现有清理任务删除过期行。
2. 订阅拉取时（`RecordSubFetch` 同处）upsert 该表；国家码用现有 `ipgeo`（查不到为空）。
3. **排除节点出口**：来源 IP 等于任一节点 `address`/`reported_ipv4`/`reported_ipv6`/`relay_address` 解析结果时标记 `via_node=1`（客户端经代理更新订阅），不计入风险判断。
4. 风险规则（全局设置，可在设置页调整）：统计窗口默认 24 小时；不同 IP 数阈值默认 5；不同国家数阈值默认 3；任一超阈即「疑似泄露」。
5. 告警事件 `subscription_leak`：同一用户 24 小时内只发一次，内容含用户名、IP 数、国家列表、建议操作。
6. API：`GET /api/users/{id}/sub-ips?window=24h|7d|30d` 返回列表与风险汇总；用户列表接口返回 `sub_risk`（none/warn）字段。如果管理端还没有「重置用户订阅链接」接口，新增 `POST /api/users/{id}/subscription/reset`（记审计日志与配置历史）。
7. UI：用户详情订阅区新增「拉取来源」表（IP、国旗、次数、首次/最近、UA、经节点标记）和风险提示条 + 「重置订阅链接」按钮（二次确认）；用户列表风险用户显示小警示图标；设置页加阈值配置。

---

## ALS1 访问记录统计视图（w4）

1. wire 追加：
   - `CapAccessStats = "access.stats.v1"`；
   - `AccessLogQuery.GroupBy` 新增取值 `"day"`，并约定 `UserID == 0` 仅在 `GroupBy` 为 `"day"`/`"domain"` 时表示全部用户；
   - `AccessLogQueryResp.Days []AccessLogDayAgg`（`Day "YYYY-MM-DD"`、`Count`、`Up`、`Down`、`Domains`（去重注册域数））；
   - `Heartbeat.AccessLogBytes uint64`、`Heartbeat.AccessLogDays int`（`omitempty`）。
2. Agent：实现上述聚合（流式，不把整天文件读进内存），心跳带上访问日志目录大小与天数（每 10 分钟重新统计一次，别每次心跳都扫目录）。
3. 主控：`GET /api/access-stats?user_id=&node_id=&from=&to=` 并发查询相关节点并合并：按天趋势、Top 20 注册域（次数与流量两种排序）、按节点分布；部分节点失败时返回已有结果并列出失败节点。旧 Agent（无能力）在结果中标注「需升级」。
4. UI：
   - 用户详情「访问记录」加「统计」子视图：按天趋势图（次数/流量切换）、Top 域名榜、按节点分布。项目若无图表库，沿用流量页现有的图表实现方式，**不要新增依赖**。
   - 新增全局「访问统计」入口（流量页的一个标签页即可），可选全部用户或指定用户。
   - 节点详情显示访问日志占用空间与天数；设置页保留天数旁显示全部节点总占用。

---

## BKR1 备份异地存放（w5）

1. 远程目标：WebDAV 与 S3 兼容存储（AWS S3、Cloudflare R2、MinIO；支持 path-style 与自定义 endpoint/region）。S3 用标准库手写 SigV4，**不引入 AWS SDK**；WebDAV 用标准 HTTP（PUT/PROPFIND/DELETE/GET/MKCOL）。
2. 加密：远程上传强制加密。AES-256-GCM，密钥用 `scrypt` 从用户设置的口令派生（`golang.org/x/crypto/scrypt`），文件格式带魔数、版本、salt、nonce，分块流式加解密（不把整个备份读进内存）。UI 明确提示「口令丢失将无法恢复远程备份，请另行保存」。
3. 设置（存 settings 表，迁移 `00038_*` 仅在需要时使用）：启用开关、类型、endpoint、bucket/路径、访问凭据、口令、远程保留份数（默认 14）。API 返回时凭据与口令显示为 `***`，提交 `***` 表示不修改。
4. 流程：每次本地备份成功后自动上传（失败重试 3 次，指数退避）；按保留份数清理远程旧备份；备份状态里显示最近一次上传结果；失败发告警事件 `backup_upload_failed`。
5. API：测试连接（写入并删除一个探测文件）、列出远程备份、手动上传某个本地备份、从远程恢复（下载→解密→走现有恢复流程，需要二次确认）。
6. UI：备份设置页加「远程存储」卡片（表单、测试连接、状态），备份列表区分本地/远程，远程项可恢复。
7. 测试：SigV4 用 AWS 官方文档的测试向量做单测；加解密单测含篡改检测；e2e 在测试服务器起一个 `zproxy-minio-e2e` 容器（结束后删除）验证 S3 上传/列出/恢复，WebDAV 用 Go httptest 假服务器单测即可。

---

## DCY1 偷自己诱饵站点伪装改进（w6）

**背景**：REALITY「偷自己」时，非代理连接（含主动探测）会被原样转给 Agent 内置的回环诱饵站点（`internal/agent/decoy`），探测者看到的就是它的 TLS 与 HTTP 行为。现状有四个破绽：
1. 响应头宣称 `nginx/1.26.2`，但 TLS/HTTP2 行为是 Go 的，身份自相矛盾；
2. 只接受 TLS 1.3 + h2，只发 TLS 1.2 或只要 HTTP/1.1 的探测会直接失败，正常网站不会；
3. 错误页、畸形请求处理不像任何真实服务器；
4. 只有固定首页，没有真实内容。

决定：**不安装 nginx**，改为伪装 **Caddy v2**（Caddy 本身用 Go 的 TLS 栈，指纹天然一致），并支持挂真实内容。

**Agent**
1. 身份与行为向 Caddy v2 默认行为看齐（先阅读 Caddy 源码/文档确认，不要凭印象）：`Server: Caddy` 头、无内容站点和错误状态的响应方式（状态码、是否有响应体、`Content-Type`/`Content-Length` 等头）、HTTP/1.1 与 h2 的 ALPN 顺序、TLS 1.2 + 1.3 都接受（TLS 1.2 用 Caddy 默认的套件列表）、会话票据开启且密钥周期轮换。**不要**发 `Alt-Svc: h3`（我们不监听 UDP 443，宣称 h3 反而是破绽）。去掉一切 nginx 字样。
2. 内容模式（每个偷自己入站可选，按 SNI 匹配）：
   - `default`：Caddy 风格的默认表现（同 Caddy 未配置站点时的行为）；
   - `static`：服务节点上一个静态目录（必须是绝对路径；用 `os.Root` 或等价方式防止 `..`/符号链接逃逸；只读；目录列表关闭；`index.html` 优先；正确的 `Content-Type`、`Last-Modified`、`ETag`、Range）；
   - `proxy`：反向代理到上游（`http://127.0.0.1:<port>` 之类的本机服务，或 `https://外部站点` 做内容镜像）。外部镜像时改写 `Host`/SNI 为上游域名，**不得**附加 `X-Forwarded-For`/`Via` 等暴露代理的头，并去掉上游可能泄露真实身份的响应头（如 `Server` 统一为 Caddy、`Alt-Svc`）；上游超时 10 秒，失败返回 Caddy 风格的 502。
3. 内容模式参数通过 wire 追加字段下发（`RealitySettings` 追加 `omitempty` 字段，如 `DecoyMode`、`DecoyStaticDir`、`DecoyUpstream`），旧 Agent 忽略即可（行为回退为默认）；新增能力 `CapDecoyV2 = "decoy.v2"`，主控对旧 Agent 在界面提示升级。
4. 诱饵站点仍只监听 `127.0.0.1` 随机端口，仍是单实例按 SNI 选证书；证书热更新不中断现有连接。

**主控与 UI**
5. 入站编辑（REALITY + 偷自己）里新增「诱饵站点内容」：默认 / 静态目录 / 反向代理，带说明文字；校验静态目录为绝对路径、上游为合法 URL。
6. 确认并在文档里写明：非偷自己模式下，`dest` 能否填本机地址（如 `127.0.0.1:8443`）指向用户自装的 nginx；若当前校验不允许而技术上可行，放开回环地址并在 UI 提示「需自行在本机运行 TLS 1.3 + h2 网站」。

**测试**
7. 单测：TLS 1.2-only 客户端、HTTP/1.1-only 客户端、h2 客户端均能正常握手；响应头无 nginx 字样且含 `Server: Caddy`；static 模式的路径逃逸（`..`、符号链接）被拒绝；proxy 模式不泄露 `X-Forwarded-For`/`Via`。
8. e2e：在测试服务器起偷自己入站，分别用 `curl --tlsv1.2 --tls-max 1.2`、`curl --http1.1`、`curl --http2` 经 REALITY 端口访问，验证三种内容模式；REALITY 代理连通性不受影响（复用现有 e2e 的客户端）。
