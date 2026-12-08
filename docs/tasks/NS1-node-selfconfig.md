# NS1：可信反代自动识别 / Agent 上报公网 IP / 安装命令显示令牌 / 发布源仅 GitHub（后端）/ 节点编辑布局

执行者：T3。开始前先读 `AGENTS.md`。T2 同时在做 UX2（见文末文件边界），不要碰它的文件。

**本任务明确允许修改契约**：`internal/wire/wire.go`（仅按第 2 节新增 Heartbeat 字段）。新迁移文件编号从 `00025_` 开始。

## 1. 可信反代自动识别（Docker 网段 + Cloudflare）

线上部署链路：客户端 → Cloudflare → 宿主机反代 → `127.0.0.1:8080`（docker-proxy，容器内看到的来源是 Docker 网关）→ 容器内 Nginx → 主控。现在需要用户手动点按钮、保存、再重启主控才能拿到真实 IP。

要求：
- 新增设置 `trusted_proxies_auto`（bool，**默认 true**）。开启时，主控在原有 `trusted_proxies` 之外自动信任：
  - **Docker/容器网段**：启动时枚举本进程所在网络命名空间的非回环网卡地址，取其所在子网（仅限私有地址段 10/8、172.16/12、192.168/16、fc00::/7），例如 `192.168.144.0/20`。不要无脑加整个 `172.16.0.0/12`。
  - **Cloudflare**：内置官方公布的 IPv4/IPv6 段（常量放在 Go 里，注明来源 https://www.cloudflare.com/ips/ 与日期；前端 FIX1 里的同一份常量可删掉，改为后端提供）。
- **热生效**：保存 `trusted_proxies` / `trusted_proxies_auto` 后立即生效，不再需要重启。`config.Config` 的可信列表改为并发安全（`atomic.Pointer` 或 RWMutex），`withRealIP` 读快照。去掉 `restartRequired` 对这两项的标记。
- `GET /api/settings` 返回 `trusted_proxies_auto` 和只读的 `trusted_proxies_detected`：`[{cidr, source: "docker"|"cloudflare"}]`，供前端展示。
- 设置页（`SettingsPage.tsx`）：「可信反代」区改为：
  - 开关「自动识别 Docker 网段与 Cloudflare IP 段」（默认开），下方折叠列表展示自动识别到的网段（Docker 网段逐条列出，Cloudflare 显示「内置 N 段」可展开）。
  - 「额外可信地址」输入保留，用于手填其它反代。
  - 删掉 FIX1 加的两个快捷按钮；内网 IP 提示改为仅在「自动识别关闭且手填为空」时显示。
- 单元测试：子网探测（注入网卡列表的纯函数）、热更新并发（`-race`）、`TestWithRealIPCloudflareAndDockerChain` 改为在 auto 模式下不手填也能通过。

## 2. Agent 自动上报公网 IP 并填入节点地址

- **契约**：`wire.Heartbeat` 新增 `PublicIPv4 string \`json:"public_ipv4,omitempty"\``、`PublicIPv6 string \`json:"public_ipv6,omitempty"\``。
- **Agent**：后台探测公网 IP，分别强制 `tcp4` / `tcp6` 拨号请求 `https://cloudflare.com/cdn-cgi/trace`（复用已有出口 IP 探测代码），超时 5 秒；启动后立即探测一次，之后每 30 分钟一次；结果放进下一次心跳（值不变也可以每次都带，体积很小）。探测失败不影响心跳。只接受合法的全局单播地址。
- **主控**：
  - 新迁移给 `nodes` 加 `reported_ipv4`、`reported_ipv6`（TEXT NOT NULL DEFAULT ''）、`reported_ip_at`（INTEGER NOT NULL DEFAULT 0）；心跳中值变化时写库（不要每次心跳都写）。
  - 主控同时记录 Agent WebSocket 连接的真实来源 IP（经 `withRealIP`），作为兜底参考显示，不自动采用。
  - **自动填入**：节点 `address` 为空，或不是合法地址（`isValidNodeAddress` 为假）时，自动设为上报的 IPv4（没有则 IPv6），写审计日志「节点地址已由 Agent 上报自动填入」。已有合法地址时**不覆盖**。
  - **新建节点允许地址留空**（后端与 `CreateNodeDialog.tsx` 都放开；占位文字「留空则由 Agent 上报公网 IP 后自动填入」）。确认订阅生成、configbuild、转发中转等读取节点地址的地方对空地址安全跳过，补测试。
  - 节点 API 返回 `reported_ipv4`、`reported_ipv6`、`reported_ip_at`、`agent_remote_ip`。
- **节点详情页**：头部地址旁展示上报的 IPv4/IPv6；地址为空时显示「等待 Agent 上报」。

## 3. 安装 / 卸载命令直接显示令牌

现在数据库只存令牌哈希，详情页无法再显示安装命令里的令牌。
- 新迁移给 `nodes` 加 `token_enc TEXT NOT NULL DEFAULT ''`，用 `auth.DeriveSubKey(secretKey, "node-token")` + `auth.EncryptSecret` 加密保存。新建节点、重置令牌时写入。
- **老节点回填**：Agent 用明文令牌认证成功时，若 `token_enc` 为空则加密回填（这样线上已有节点下次连接后就能显示）。
- `GET /api/nodes/{id}` 返回 `token`、`install_command`、`install_command_insecure`、`uninstall_command`（已登录管理员可见；列表接口不返回）。令牌不得出现在日志里。
- 节点详情页增加常驻「安装 / 卸载」卡片（复用 `NodeInstallCommandContent`），命令里直接是真实令牌，带复制按钮；卸载命令直接展示，不再折叠。去掉「只显示这一次」的警告（新建节点对话框里的也改为普通说明）。`token_enc` 为空时显示「Agent 下次连接后自动显示，或点击重置令牌」。
- 报告里写明安全取舍：数据库与 `secret.key` 同时泄露时令牌可被还原。

## 4. Agent 发布源只保留 GitHub（后端部分）

- `PUT /api/settings` 不再接受 `agent_release_source`（传了返回 400 `bad_request`，说明已移除），`GET` 不再返回它；`settings.ts` 类型同步删除。
- `releasesync` 固定用 GitHub；数据库里已有的自定义值/`off` 一律忽略。
- 为测试保留隐藏的环境变量 `ZPROXY_AGENT_RELEASE_SOURCE`（只在 `docs/DEV.md` 或测试脚本注释里说明，不写进用户文档和 compose），改 `scripts/dev/e2e-rel2.sh` 用该环境变量启动主控；更新 `rel2_test.go`、`releasesync/sync_test.go`。
- 下载代理 `agent_release_proxy` 保留。

## 5. 节点编辑对话框布局优化（`EditNodeDialog.tsx`）

当前问题：对话框窄、字段平铺、额度区块与基本信息挤在一起、标签与输入对齐不一致。改为：
- 宽度约 640px，分 3 个带小标题的分组，组间用分隔线：
  1. **基本信息**：节点名称。
  2. **连接地址**：公网地址（下方给出 Agent 上报的 IPv4/IPv6 小标签，点击即填入）；中转专用地址（可选）及说明。
  3. **流量额度与计费**：两列网格——月流量上限 / 计量方式、每月重置日 / 超额动作、本周期校准值（独占一行，附说明）、续费价格 / 下次续费日期。
- 每个字段说明统一用 11–12px 灰字放在输入框下方；错误提示红字放同一位置。
- 内容超出视口高度时对话框内部滚动，底部按钮栏固定。
- 风格沿用现有组件（`Input`、`Select`、`Label` 等），不引入新依赖。

## 约束与文件边界

- 本任务改：Go 后端（config、server、store、hub、agent、releasesync、wire 仅 Heartbeat 字段）、新迁移、`SettingsPage.tsx`、`NodeDetailPage.tsx`、`NodeInstallCard.tsx`、`CreateNodeDialog.tsx`、`EditNodeDialog.tsx`、`TokenReveal.tsx`、`web/src/api/types/settings.ts`、`web/src/api/nodes.ts` 及节点类型、`web/src/lib/nodeAddress.ts`、`scripts/dev/e2e-rel2.sh`、相关文档。
- **不要碰**（T2 在改）：`InboundsPage.tsx`、`AgentReleaseSection.tsx`、`ProbeSettingsSection.tsx`、`NodeLatencySection.tsx`、`NodeUpgradeCard.tsx`、`web/src/api/probes.ts`。
- 不改 `package.json`、`go.mod`；只用测试服务器构建/测试；不得 commit。
- 验证：`go vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race ./...`、`web.sh run lint`、`web.sh run build`、`scripts/dev/regress.sh ui m1 rel2 e2 pk1` 全部通过。
- 交付报告按 `AGENTS.md` 格式。
