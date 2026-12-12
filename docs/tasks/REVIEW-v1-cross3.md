# ZProxy v1.0.0 独立全审报告（三：前端/门户、订阅生成、CLI、脚本与数据库迁移）

- **审查基线**：`int19`（`0597a4c` / worktree `perf1` `9b7743c`，已确认 `git merge int19` 为最新）
- **审查方式**：全量静态代码审查 + 测试服务器容器内实测（SQLite 0.0.15 `v38` → `v49` 真实数据升级、完整性校验与 `Down` 回滚验证）
- **范围**：
  1. `web/` 前端全部页面、用户门户（`web/src/pages/portal`）与状态页（`web/src/status`）
  2. 订阅生成（`internal/master/subscription`）
  3. `cmd/master`、`cmd/agent` CLI 子命令与启动/退出流程
  4. `deploy/` 与 `scripts/` 面向用户的脚本
  5. `migrations/sqlite` 全部 49 个迁移（从 0.0.15 / `v38` 升级至最新 `v49`）

---

## 总览

本次审查共发现 **11 项问题**（**P1: 2 项、P2: 6 项、P3: 3 项**），无 P0 级立即崩溃/远程代码执行漏洞；数据库迁移从 0.0.15（`v38`）到 `v49` 的升级、外键/完整性校验及全量 `Down` 回滚（含 `v49 -> v0`）实测全部通过。

| 编号 | 严重度 | 区域 | 位置 | 摘要 |
|---|---|---|---|---|
| **S-01** | **P1** | 订阅生成 | `internal/master/subscription/build.go:178,184-188,229-233` | 仅中转订阅（`sub_entries="relay"`）泄露隐藏落地节点真实 IP（`SNI` 与 `XHTTP Split` 下载地址未替换为中转节点） |
| **D-01** | **P1** | Docker / CLI | `deploy/docker/entrypoint.sh:155-157,187`、`docs/DEPLOY.md:259-268` | `docker exec zproxy zproxy-master ...` 应急命令默认以 `root` 执行，与主进程 `uid=10001` 冲突，可导致 SQLite WAL/SHM 属主变 `root` 后主控报 `SQLITE_READONLY` |
| **W-01** | **P2** | 前端门户 | `web/src/pages/portal/PortalLayout.tsx:50,61` | 直接调用裸 `localStorage.getItem/setItem` 而非 `safeGetStorage/safeSetStorage`，隐私模式或禁用存储浏览器中门户直接白屏崩溃 |
| **W-02** | **P2** | 前端设置 | `web/src/components/settings/IpGeoSection.tsx:153` | `<a href={src.url}>` 直接渲染远端 `metadata.json` 中的 URL，未校验 `http:`/`https:` 协议（存在 `javascript:` XSS 风险） |
| **S-02** | **P2** | 订阅生成 | `render_clash.go:69-83`、`render_surge.go:75-86`、`render_singbox.go:46,76-87` | 节点名与内置策略组/出站名（`Proxy`/`Auto`/`proxy`/`auto`/`direct`/`block` 或 `<name>-shadowtls`）重名时导致客户端配置解析失败或循环引用 |
| **S-03** | **P2** | 订阅生成 | `internal/master/subscription/render_surge.go:92-95` | `sanitizeSurgeName` 未过滤开头的 `#` / `;`（Surge INI 注释符），导致节点在 `[Proxy]` 被注释掉但 `[Proxy Group]` 仍引用它，配置失效 |
| **D-02** | **P2** | Docker 脚本 | `deploy/docker/entrypoint.sh:15,63,92,101-106,121` | `ZPROXY_BASE_PATH`、`ZPROXY_HTTP_PORT`、`ZPROXY_MAX_UPLOAD`、`MASTER_UPSTREAM` 未校验直接代入 `nginx.conf` 与错误页 HTML，特殊字符会导致 Nginx 启动失败或配置/HTML 注入 |
| **C-01** | **P2** | Master CLI | `cmd/master/main.go:53-73,121-133` | 应急子命令默认 `-c /etc/zproxy/config.yaml`，在 `read_only: true` 单镜像容器（实际配置在 `/run/zproxy/config.yaml`）下直接找不到配置文件；且 `--help` 退出码为 1 |
| **W-03** | **P3** | 前端门户 | `web/src/pages/portal/PortalLoginPage.tsx:34-48` | 门户登录错误提示未在 5xx 时附带 `requestId`，且用户名输入框缺少与后端 H14 上限一致的 `maxLength` |
| **C-02** | **P3** | Agent CLI | `cmd/agent/main.go:64-69` | `-check-rollback` 失败时仅打 stderr 但返回退出码 `0`（虽为配合 systemd `ExecStartPre`，但会掩盖磁盘/权限 I/O 异常） |
| **D-03** | **P3** | 辅助脚本 | `scripts/fetch-ipgeo.sh:31` | 直接向 `$OUT_DIR/${name}.gz` 写入下载内容，未走临时文件 + 原子 `mv`，中途中断会留下损坏文件 |

---

## 一、`web/` 前端全部页面、用户门户与状态页

### W-01 [P2] 门户主题初始化直接调用裸 `localStorage`，存储受限时整页崩溃
- **位置**：`web/src/pages/portal/PortalLayout.tsx:50, 61`
- **触发条件**：用户在禁用第三方存储/严格隐私模式浏览器、或内嵌 WebView（Safari 隐私模式、部分企业浏览器策略）中访问 `/portal/`。
- **后果**：`PortalLayout` 在渲染期直接调用 `localStorage.getItem(PORTAL_THEME_KEY)` 抛出 `DOMException: SecurityError`，且未包裹 `try/catch`（管理端 `theme.tsx` 与 `protocols.ts` 已在前期修复中统一改用 `web/src/lib/storage.ts` 的 `safeGetStorage`/`safeSetStorage`，仅门户遗漏）。结果导致整个用户门户白屏崩溃。
- **修法**：改为调用 `safeGetStorage(PORTAL_THEME_KEY)` 与 `safeSetStorage(PORTAL_THEME_KEY, ...)`。

### W-02 [P2] IPGeo 数据源链接未校验 URL 协议，存在 `javascript:` XSS 风险
- **位置**：`web/src/components/settings/IpGeoSection.tsx:153`
- **触发条件**：IPGeo 数据集随附的 `metadata.json`（或管理员使用自定义 IPGeo 镜像源时被篡改的元数据）中 `sources[].url` 为 `javascript:...` 或 `data:...`。
- **后果**：`<a href={src.url} target="_blank" rel="noreferrer">` 直接渲染未校验协议的 `href`（对比 `UpdateNoticeDialog.tsx:116` 已使用 `safeReleaseHref` 仅放行 `http:`/`https:`），管理员点击即可在后台上下文执行脚本。
- **修法**：抽取公共 `safeHttpHref(url)`（仅允许 `http:`/`https:`，否则退化为纯文本或隐藏链接），在 `IpGeoSection.tsx:153` 中复用。

### W-03 [P3] 门户登录页 5xx 错误未展示 `requestId`，且用户名缺少前端长度提示
- **位置**：`web/src/pages/portal/PortalLoginPage.tsx:34-48`、`PortalLoginPage.tsx:100-112`
- **触发条件**：门户登录遇到后端 5xx/网关异常，或用户输入超过后端上限的用户名。
- **后果**：`mapError` 直接返回 `err.message`，未像管理端错误提示一样附带 `requestId` 便于排障；输入框未设置 `maxLength`（后端 H14 已限制用户名长度）。
- **修法**：对非 401/429 的 `ApiError` 在存在 `err.requestId` 时拼接 `(请求 ID: ...)`；给用户名输入框补齐与后端一致的 `maxLength`。

### 已核验无问题项（区域一）
- **XSS / DOM 注入**：全仓扫描 `dangerouslySetInnerHTML`、`innerHTML`、`outerHTML`、`document.write`、`eval`、`new Function`。
  - `web/src/status/main.ts` 虽使用 `innerHTML` 渲染状态卡片与错误条幅，但所有动态值（`s.alias`、`s.region`、`peakHost.alias`、`errId`、`msg`、`title`、`subtitle`）均经过 `esc()` 转义或使用 `.textContent`，未发现 XSS 路径。
  - 二维码组件通过 Canvas/SVG 数据渲染，无 `href` 拼接漏洞。
- **401 / 403 / 429 / 网络错误分支**：`PortalPage.tsx` 正确区分 `401`（跳转登录）与 `5xx`/网络错误（保留页面并展示错误重试态），卸载时正确清理 `setPortalUnauthorizedHandler`。
- **定时器 / SSE / 内存泄漏**：`web/src/api/portGuard.ts:179` 卸载时正确 `clearInterval` 且在 `document.hidden` 时跳过；`NodeLogsPanel.tsx` 正确关闭 `EventSource` 并在淘汰行时同步清理 `expandedIds`；状态页轮询已使用带超时的 `AbortController`。
- **敏感信息存储**：会话凭证仅存 `HttpOnly` Cookie，`localStorage`/`sessionStorage` 仅存放主题、折叠状态、表格偏好等非敏感 UI 状态；订阅链接令牌不在管理端 `localStorage` 持久化。

---

## 二、订阅生成（`internal/master/subscription`）

### S-01 [P1] 仅中转订阅（`sub_entries="relay"`）泄露隐藏落地节点真实 IP
- **位置**：
  - `internal/master/subscription/build.go:178, 184-188`（`ExpandNodes` 复制 `base` 生成中转节点时仅覆盖 `Server`/`Port`）
  - `internal/master/subscription/build.go:229-233`（`resolveTLSMeta` 无 DNS SAN 时将 `node.Address` 作为默认 `SNI`）
  - `internal/master/subscription/proto_vless.go:99`、`proto_vmess.go:49`（`applyXHTTPSplit` 下载主机回退使用落地 `node.Address`）
- **触发条件**：
  1. 落地节点 `node.Address` 为公网 IP（如 `203.0.113.10`），入站启用了自签 TLS（证书无 DNS SAN，常见于 VLESS+TLS / Trojan / Hysteria2 / AnyTLS）或 XHTTP Split 下载分离；
  2. 为该落地节点配置了中转转发规则，并将入站或订阅设置为仅下发中转（`sub_entries="relay"`）以隐藏落地机真实 IP；
  3. 用户拉取任意格式（URI / Clash / sing-box / Surge）订阅。
- **后果**：`ExpandNodes` 中 `relay := base; relay.Server = re.RelayNodeAddress; relay.Port = re.ListenPort`，**未清理或替换 `relay.SNI` 与 `relay.XHTTPDownloadAddress`**。导致下发给用户的中转配置中仍然明文包含落地机的真实 IP（`sni=203.0.113.10` 或 `downloadSettings.address=203.0.113.10`），直接破坏中转隐藏落地 IP 的核心安全目标。
- **修法**：
  1. 若 `base.SNI` 是由落地 `node.Address` 回退而来且本身是 IP 字面量（`net.ParseIP(base.SNI) != nil` 且 `base.SNI == landingNode.Address`），构造中转节点时不得沿用落地 IP：若 TLS 明确跳过校验（`Insecure=true`）则清空或替换为 `re.RelayNodeAddress`，否则仅在 `SNI` 为真实域名时保留；
  2. 对 XHTTP Split：若 `download_address` 未显式配置且回退到了落地 `node.Address`，在 `sub_entries="relay"` 下应拒绝回退到落地 IP（或使用中转入口地址），并记录警告。

### S-02 [P2] 节点名与内置策略组 / 出站 Tag 重名导致订阅配置失效
- **位置**：
  - `internal/master/subscription/render_clash.go:69-83`（硬编码 `Proxy`、`Auto`）
  - `internal/master/subscription/render_surge.go:75-86`（硬编码 `Proxy`、`Auto`）
  - `internal/master/subscription/render_singbox.go:46, 76-87`（硬编码 `proxy`、`auto`、`direct`、`block`，以及 `<name>-shadowtls`）
- **触发条件**：管理员将节点或入站命名为 `Proxy`、`Auto`（Clash/Surge）或 `proxy`/`auto`/`direct`/`block`（sing-box），或同时存在名为 `HK`（启用 ShadowTLS）与 `HK-shadowtls` 的两个节点。
- **后果**：
  - Clash/Surge：`[Proxy Group]` 中 `Proxy = select, Auto, Proxy` 出现自身循环引用或与 `[Proxy]` 重名，客户端拒绝加载整份订阅；
  - sing-box：`outbounds` 出现重复 `tag`（如两个 `direct` 或两个 `HK-shadowtls`），sing-box 启动校验直接报错 `duplicate outbound tag`。
- **修法**：在各渲染器生成最终节点名列表前增加去重与保留字避让（保留字集合如 `proxy`/`auto`/`direct`/`block`/`reject`，大小写不敏感匹配命中或与已有 tag 冲突时追加后缀 `#2` / `-node`）。

### S-03 [P2] Surge 节点名未过滤 INI 注释前缀 `#` / `;`
- **位置**：`internal/master/subscription/render_surge.go:92-95`
- **触发条件**：节点名以 `#` 或 `;` 开头（例如 `#1 香港节点` 或 `;备用节点`）。
- **后果**：`sanitizeSurgeName` 仅替换 `,`、`=`、`\r`、`\n`，未处理前导 `#`/`;`。在 Surge INI 格式中，`[Proxy]` 段内 `#1 香港节点 = trojan, ...` 会被整行当成注释忽略，而 `[Proxy Group]` 中 `Proxy = select, Auto, #1 香港节点` 又引用了不存在的代理名，导致整个 Surge 配置解析失败。
- **修法**：在 `sanitizeSurgeName` 中对 `strings.TrimLeft(name, "#; \t")` 做清理（若清理后为空则回退为 `node`），并对可能出现在 `[Proxy Group]` 逗号列表中的特殊字符做统一转义/替换。

### 已核验无问题项（区域二）
- **YAML / JSON 注入**：`render_clash.go` 全程使用 `gopkg.in/yaml.v3` 结构体序列化，`render_singbox.go` 使用 `encoding/json` 序列化，节点名/密码含引号、换行、冒号不会破坏格式或注入额外字段。
- **URI 转义**：`render_uri.go` 与各协议渲染器（`proto_vless.go`、`proto_vmess.go`、`proto_trojan.go`、`proto_hysteria2.go`、`proto_anytls.go`、`proto_socks5.go`）统一使用 `url.UserPassword`、`url.QueryEscape`、`url.PathEscape` / fragment 编码，无换行注入。
- **Surge 参数值注入**：`sanitizeSurgeValue` 已剥离 `\r`、`\n`、`,`，防止单行参数注入新配置项。

---

## 三、`cmd/master` 与 `cmd/agent` CLI 子命令及启动流程

### C-01 [P2] Master 应急子命令在只读单镜像容器下默认配置路径失效，且 `--help` 返回非 0 退出码
- **位置**：`cmd/master/main.go:53-73, 121-133`；对比 `deploy/docker/entrypoint.sh:148`
- **触发条件**：
  1. 用户按 `docs/DEPLOY.md` 使用只读根文件系统（`read_only: true`）运行单镜像容器，`entrypoint.sh` 自动将配置生成到 `/run/zproxy/config.yaml`（因为 `/etc/zproxy` 只读不可写）；
  2. 用户执行 `docker exec zproxy zproxy-master reset-admin` / `admin unlock` / `admin reset-totp` / `reset-admin-path`（不传 `-c`）；
  3. 或用户执行 `zproxy-master admin reset-totp --help`。
- **后果**：
  1. 子命令默认 `-c /etc/zproxy/config.yaml` 不存在，直接报错退出，管理员在应急恢复时受阻；
  2. `flag.ContinueOnError` 下 `--help` 返回 `flag.ErrHelp` 被当作普通错误走 `os.Exit(1)`；且 `reset-admin` 对多余位置参数静默忽略。
- **修法**：
  1. 默认配置路径若 `/etc/zproxy/config.yaml` 不存在但 `/run/zproxy/config.yaml` 存在（或读取环境变量 `ZPROXY_CONFIG`），自动回退到 `/run/zproxy/config.yaml`；
  2. 捕获 `errors.Is(err, flag.ErrHelp)` 时正常 `os.Exit(0)`；对多余位置参数显式报错退出。

### C-02 [P3] Agent `-check-rollback` 异常时退出码固定为 0
- **位置**：`cmd/agent/main.go:64-69`
- **触发条件**：`zproxy-agent -check-rollback` 执行期间发生磁盘只读、状态文件损坏或权限不足。
- **后果**：仅打印到 stderr 但以 `0` 退出。虽然在 systemd `ExecStartPre` 中避免阻塞启动有其合理性，但手工排障或脚本调用时无法通过退出码感知回滚检查本身失败。
- **修法**：保持 systemd unit 中使用 `ExecStartPre=-/usr/local/bin/zproxy-agent -check-rollback`（前缀 `-` 允许失败不阻塞启动），同时让 `-check-rollback` 在发生真实 I/O 失败时返回非 0 退出码。

### 已核验无问题项（区域三）
- **优雅退出与信号处理**：`cmd/master/main.go` 与 `cmd/agent/main.go` 均通过 `signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)` 捕获信号，超时内关闭 HTTP/WS/代理监听并 flush 流量与日志。
- **内存与日志初始化顺序**：`ConfigureMemoryLimit` 在 `logx` 初始化之后执行，看门狗与 OpenRC 回滚检查顺序正确。

---

## 四、`deploy/` 与 `scripts/` 面向用户的脚本

### D-01 [P1] Docker 应急 CLI 命令以 `root` 运行，与主进程 `uid=10001` 冲突可致 SQLite 只读故障
- **位置**：
  - `deploy/docker/entrypoint.sh:155-157, 187`（启动时 `chown -R 10001:10001 /var/lib/zproxy`，并以 `su-exec 10001:10001` 运行主控）
  - `docs/DEPLOY.md:259-268`、`README.md:47`（文档示例为 `docker exec -it zproxy zproxy-master reset-admin` 等，未指定 `-u 10001`）
- **触发条件**：容器以非 root 用户 `10001:10001` 运行 `zproxy-master` 时（或容器停机维护后），管理员按文档执行 `docker exec zproxy zproxy-master reset-admin` / `admin unlock` / `admin reset-totp`。
- **后果**：`docker exec` 默认以 `uid=0 (root)` 执行。该子命令打开 `/var/lib/zproxy/zproxy.db` 写入时，若恰好新建或重建了 `zproxy.db-wal` / `zproxy.db-shm`（例如在 checkpoint 后或主进程刚启动前），新文件属主为 `root:root`（权限 `0644`），运行中的 `uid=10001` 主控进程随后写入即触发 `SQLITE_READONLY`，导致整站无法登录和上报流量，只能重启容器靠 `entrypoint.sh` 重新 `chown` 恢复。
- **修法**：
  1. 文档与命令提示统一改为 `docker exec -u 10001:10001 zproxy zproxy-master ...`；
  2. 更好的是在 `Dockerfile` 或 `zproxy-master` 应急子命令中检测：若当前 `euid == 0` 且目标数据库文件属主非 `0`，先给出明确警告或通过 `syscall.Setuid/Setgid` 降权到数据库文件属主再打开 SQLite（或在容器内提供包装脚本自动 `su-exec 10001:10001`）。

### D-02 [P2] `entrypoint.sh` 未校验环境变量直接拼入 `nginx.conf` 与错误页 HTML
- **位置**：`deploy/docker/entrypoint.sh:15, 63, 92, 101-106, 121`
- **触发条件**：用户通过 `.env` 或 `docker-compose.yml` 传入包含空白、`;`、`{`、`}`、`"`、正则元字符（如 `(`、`)`、`$`）的 `ZPROXY_BASE_PATH`、`ZPROXY_HTTP_PORT`、`ZPROXY_MAX_UPLOAD` 或 `MASTER_UPSTREAM`。
- **后果**：
  - `ZPROXY_BASE_PATH` 直接拼入 `rewrite ^${BASE_PREFIX}(/.*)$ $1 break;` 与错误页 `<a href="${BASE_HREF}">`，含正则字符或引号会破坏 Nginx 路由或导致错误页 HTML 属性注入；
  - `ZPROXY_HTTP_PORT` / `ZPROXY_MAX_UPLOAD` 未校验格式，非法值直接导致 Nginx 配置语法错误反复崩溃重启，且错误定位不直观。
- **修法**：在 `entrypoint.sh` 渲染模板前对各环境变量做严格白名单正则校验（如 `ZPROXY_HTTP_PORT` 仅允许 `^[0-9]+$` 且 `1..65535`；`ZPROXY_BASE_PATH` 仅允许 `^/[A-Za-z0-9._/-]*$` 且不含 `..`；`ZPROXY_MAX_UPLOAD` 仅允许 `^[0-9]+[kKmMgG]?$`），不合法时立即输出清晰中文报错并 `exit 1`。

### D-03 [P3] `scripts/fetch-ipgeo.sh` 下载目标文件未做原子替换
- **位置**：`scripts/fetch-ipgeo.sh:31`
- **触发条件**：执行 `scripts/fetch-ipgeo.sh` 更新本地 IPGeo 数据集时网络中断或进程被终止。
- **后果**：`curl ... -o "$OUT_DIR/${name}.gz"` 直接覆盖原文件（对比同仓库的 `scripts/fetch-snell.sh` 使用了临时目录 + SHA-256 校验 + 原子 `mv`），中断后 `$OUT_DIR/${name}.gz` 变为半截损坏文件。
- **修法**：下载到 `$OUT_DIR/.${name}.gz.tmp.$$` 并用 `gzip -t` 校验完整后再 `mv -f` 覆盖目标文件，同时在 `trap` 中清理残留临时文件。

### 已核验无问题项（区域四）
- `scripts/fetch-snell.sh`：`set -eu`，`mktemp -d` + `trap` 清理，SHA-256 校验与原子 `mv`，规范。
- `deploy/agent/zproxy-agent.service` / `zproxy-agent.openrc`：权限、重启策略、路径引用完整。
- `install-agent.sh.tmpl` 已在 `REVIEW-v1-cross2.md`（B-01/B-02 等）详细审查并交付修复，本轮未发现新增脚本安全问题。

---

## 五、`migrations/sqlite` 迁移升级与回滚实测

在测试服务器 Go 1.26 容器（`modernc.org/sqlite` + `goose/v3`）中执行了端到端迁移实测：
1. 在空库上按顺序迁移至 **0.0.15（`v38`）**；
2. 写入真实形态业务数据（总计约 **120,561 行**，数据库体积 **11.7 MB**）：
   - `admins` 1 行、`nodes` 20 行、`inbounds` 40 行、`users` 500 行
   - `traffic_daily` 50,000 行（100 天 × 500 用户）、`traffic_hourly` 50,000 行（100 小时 × 500 用户）
   - `events` 10,000 行、`sub_fetch_ips` 10,000 行
3. 从 `v38` 逐版本升级到最新 `v49`，记录每个迁移耗时、完整性与外键校验、语义数据校验；
4. 在同一含 12 万行数据的库上执行 **`v49` → `v38` 逐版本回滚**，再重新 `Up` 回 `v49`；
5. 在全新库上执行 **`v0` → `v49` → `v0` 全量回滚**。

### 实测结果

| 阶段 | 结果 | 耗时 / 详情 |
|---|---|---|
| `v0 → v38`（建 0.0.15 基线） | **通过** | — |
| 写入 12 万行真实形态数据 | **通过** | 11.7 MB，耗时 `2.11s` |
| `v38 → v49` 逐版本升级（总计） | **通过** | **238.9 ms**（其中 `00045_perf_indexes` 建 4 个流量复合索引 `167.6 ms`，`00046_audit_indexes2` 重建事件/订阅索引 `38.1 ms`，其余均 `< 9 ms`） |
| `PRAGMA integrity_check` | **通过** | `ok` |
| `PRAGMA foreign_key_check` | **通过** | `0` 违例 |
| 升级语义验证（`00047`/`00049`） | **通过** | 已有管理员的升级库 `trusted_proxies_cloudflare="true"`；`admins.credential_version=1`、`users.credential_version=1` |
| 含数据库 `v49 → v38` 回滚 + 重升 `v49` | **通过** | 全部 11 个 `Down` 无报错，重升 `v49` 成功 |
| 全新库 `v49 → v0` 全量 `Down` | **通过** | 49 个迁移全部可干净回滚至 `v0` |

### 迁移细节核对结论
- **索引与去重**：`00045` 已删除被新复合索引前缀覆盖的 4 个旧单列索引；`00046` 已清理冗余的 `idx_alert_deliveries_created_at` 并修正混向排序；`00048` 两个 `error_logs` 索引与 `00044` 原索引前导列不同，无冗余。
- **约束与默认值**：`00039`–`00042` 关联表均正确声明 `REFERENCES ... ON DELETE CASCADE`；`00047`、`00049` 新增列均带安全 `NOT NULL DEFAULT`，大表无重写阻塞。
- **性能**：12 万行真实数据量下全套 11 个迁移总耗时仅 **239 ms**，预计百万行级别亦可在数秒内完成，不会触发容器健康检查超时。

---

## 附录：可复现失败测试用例

### 附录 A：复现 S-01（仅中转订阅泄露落地节点真实 IP）

放在 `internal/master/subscription/` 下运行 `go test -run TestAuditS01_RelayDoesNotLeakLandingIP`（当前代码下**失败**）：

```go
package subscription

import (
	"strings"
	"testing"

	"zproxy/internal/master/store"
)

func TestAuditS01_RelayDoesNotLeakLandingIP(t *testing.T) {
	landingIP := "203.0.113.10"
	relayIP := "198.51.100.20"

	inb := store.Inbound{
		ID:           1,
		NodeID:       1,
		Tag:          "vless-tls",
		Protocol:     "vless",
		Port:         443,
		SettingsJSON: `{"tls":{"enabled":true,"insecure":true}}`,
	}
	node := store.Node{
		ID:      1,
		Name:    "landing-hk",
		Address: landingIP,
	}
	user := store.User{
		ID:   1,
		Name: "alice",
		UUID: "11111111-1111-1111-1111-111111111111",
	}
	relays := []RelayEntry{
		{
			RelayNodeName:    "relay-cn",
			RelayNodeAddress: relayIP,
			ListenPort:       10443,
			SubEntries:       "relay",
		},
	}

	nodes := ExpandNodes(user, inb, node, relays, nil)
	if len(nodes) == 0 {
		t.Fatal("expected relay nodes")
	}
	for _, n := range nodes {
		if n.Server == landingIP || n.SNI == landingIP || strings.Contains(n.XHTTPDownloadAddress, landingIP) {
			t.Fatalf("relay-only subscription leaked landing IP %s: %+v", landingIP, n)
		}
	}
}
```

### 附录 B：复现 S-02 与 S-03（内置策略组重名 & Surge `#` 注释前缀）

放在 `internal/master/subscription/` 下运行（当前代码下**失败**）：

```go
package subscription

import (
	"strings"
	"testing"
)

func TestAuditS03_SurgeCommentPrefixName(t *testing.T) {
	nodes := []Node{
		{
			Name:     "#1-HK",
			Protocol: "trojan",
			Server:   "198.51.100.1",
			Port:     443,
			Password: "secret",
			SNI:      "example.com",
		},
	}
	out := RenderSurge(nodes, "")
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#1-HK =") {
			t.Fatalf("Surge [Proxy] line starts with INI comment '#', breaking config: %q", line)
		}
	}
}

func TestAuditS02_SingboxReservedOutboundTagCollision(t *testing.T) {
	nodes := []Node{
		{
			Name:     "direct",
			Protocol: "trojan",
			Server:   "198.51.100.1",
			Port:     443,
			Password: "secret",
			SNI:      "example.com",
		},
	}
	out, err := RenderSingbox(nodes)
	if err != nil {
		t.Fatalf("RenderSingbox: %v", err)
	}
	if strings.Count(out, `"tag": "direct"`) > 1 {
		t.Fatalf("duplicate sing-box outbound tag \"direct\" in output:\n%s", out)
	}
}
```

### 附录 C：SQLite 0.0.15（`v38`）→ `v49` 实测原始输出

```text
Step 1: Migrated empty DB to v38
Step 2: Seeded realistic v38 DB (11.7 MB, ~120k rows) in 2.114078053s
  Up -> v39: 8.02841ms
  Up -> v40: 4.410487ms
  Up -> v41: 1.80747ms
  Up -> v42: 2.275404ms
  Up -> v43: 1.13424ms
  Up -> v44: 1.369514ms
  Up -> v45: 167.551297ms
  Up -> v46: 38.065547ms
  Up -> v47: 5.320131ms
  Up -> v48: 1.969552ms
  Up -> v49: 6.760163ms
Step 3: Total upgrade v38 -> v49 took 238.90145ms
Step 4: PRAGMA integrity_check = ok
Step 4: PRAGMA foreign_key_check violations = 0
Step 5: trusted_proxies_cloudflare="true", admin.credential_version=1, user.credential_version=1
Step 6: Testing Down rollback v49 -> v38:
  Down -> v48: 21.5301ms
  Down -> v47: 1.356249ms
  Down -> v46: 12.608405ms
  Down -> v45: 29.061582ms
  Down -> v44: 75.893355ms
  Down -> v43: 2.286174ms
  Down -> v42: 1.750229ms
  Down -> v41: 1.219184ms
  Down -> v40: 1.288258ms
  Down -> v39: 10.538016ms
  Down -> v38: 5.219698ms
  Version after Down: v38
  Re-Up succeeded -> v49
Step 7: Full Down test (v49 -> v0) on fresh DB:
  Full Down to v0: OK
```
