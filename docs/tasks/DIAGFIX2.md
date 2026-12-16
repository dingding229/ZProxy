# DIAGFIX2：缺少 nftables 时的计量缺口，以及诊断日志误报与脱敏遗漏

## 工作区与约束
- 只在 `/Volumes/SSD/项目/ZProxy/.wt/w70`（分支 diagfix2）里改。先读该目录 AGENTS.md。
- 本地禁止编译、构建、测试，一律用该目录的 `scripts/dev/*.sh` 在测试服务器执行；只动 `zproxy-` 前缀资源；nft 测试只能在 `zproxy-` 网络的容器内做，禁止 `--network host`。禁止 git commit。
- 不改 `internal/wire/` 和其他契约文件，不加迁移、不加依赖。若必须改契约，停在该条并在报告里说明理由，其余继续。
- 仓库公开，只用 Demo 名称和示例地址。
- 其他会话正在改概览、入站表单、用户订阅和全站文案。前端改动尽量放进新文件，`DashboardPage.tsx` 只加最少的接入代码。新文案里机器一律叫「服务器」。

## A. 缺少 nftables（最重要）
现象：服务器没装 nftables 时，Snell 入站能连，但流量不计入用户，逐用户限速、连接数限制和来源 IP 屏蔽对 Snell 也不生效。面板上没有明显提示。管理员事后装上 nftables 也不恢复：`internal/agent/snell` 的 `nftBroken` 只在下一次下发配置时才清除。
1. 安装脚本 `internal/master/install/install-agent.sh.tmpl`：普通 Linux（非 OpenWrt）没有 `nft` 时，用系统包管理器（apt-get / dnf / yum / apk / zypper / pacman）安装 `nftables`。失败只警告并给出手动命令，不中断安装。不要启用或启动发行版的 nftables 服务，不能清空或改动已有防火墙规则。OpenWrt 保持现状，但提示中补充 Snell 流量统计需要它。
2. Agent 自动恢复：nft 不可用时按退避（起始 30 秒，上限 5 分钟）重新检查，可用后无需下发配置或重启就恢复端口计数规则、审计表和嗅探，并立即采集基线，恢复前的字节不补记、不重复计。Close 时必须退出，无 goroutine 泄漏。恢复后清除已上报的警告。
3. 面板：利用 Agent 已上报的警告，在概览「待处理事项」和服务器详情页给出醒目提示：「缺少 nftables，Snell 流量未计入用户」，附安装命令。只在该服务器有启用的 Snell 入站时提示。旧 Agent 上报的相同警告也要能识别。

## B. 日志误报
1. `retry pending nft port hops failed`：没有任何端口跳跃规则且 nft 未安装时，不应进入待重试状态，也不应反复告警。有跳跃规则时保留重试，但相同错误只在首次和恢复时各记一次，其余降为 debug。
2. `conn.list rpc failed` 与 `accesslog.query rpc failed`：请求方离开页面导致的取消（`r.Context()` 已取消）不记 WARN，也不进入错误日志；真正的超时仍然记录。两处都改，再搜一遍其他 fan-out 接口有没有同样问题。
3. `auto backup failed … no admin accounts`：尚未创建管理员（首次安装）时跳过自动备份，用 info 说明，不报 ERROR。
4. `nf_conntrack_acct unavailable`：内核模块未加载时 /proc 项不存在。nft 的 ct 规则装载后模块会被加载，所以应在规则就绪后重试开启；只有仍然失败才告警。

## C. 诊断包
1. 脱敏遗漏：`error_logs.json` 的 detail 是嵌套 JSON 字符串，`->` 变成 `-\\u003e`，后面的 `IP:端口` 没有脱敏（`redactIPsInText` 先吃掉 `\\`，剩下的 `u003e203.0.113.9:443` 被当成一个普通词）。支持任意层数的反斜杠转义。
2. `mode=redacted` 时，把面板自己的域名（panel_url、sub_url、PublicURL、各设置中的主机名）替换为 `<panel-host>`，包括 Agent 日志里的 `wss://…`。`mode=full` 不变。
3. `cert_renew` 启动 2 分钟后的首次检查没有计入看门狗，任务列表显示从未运行。补上。

## 测试
- 单元测试覆盖以上每一条；并发部分通过 `-race`。脱敏测试包含一层、两层转义以及 IPv4/IPv6。
- 端到端：新增 `scripts/dev/e2e-nftmiss1.sh`，在没有 nft 的 Agent 容器里启动 Snell 入站并跑流量，断言面板接口有警告且没有端口跳跃重复告警；随后在容器内放入 nft，不重启、不下发配置，断言自动恢复并且之后的流量计入对应用户、恢复前的不计。
- 安装脚本：沿用现有安装脚本测试方式，模拟 apt 有无、安装成功和失败。
- docs/DEPLOY.md 补充 nftables 说明；CHANGELOG `[Unreleased]` 的「修复」各补一条；不改版本号。

## 验收命令（在 w70 下，报告贴关键输出）
- `scripts/dev/go.sh vet ./...`
- `CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/agent/... ./internal/master/...`
- `scripts/dev/web.sh install`、`run lint`、`run build`，前端 node 测试
- `scripts/dev/image.sh w70 e2e-ui`，再 `UI_SMOKE_IMAGE=zproxy:w70 scripts/dev/regress.sh ui nftmiss1`，以及涉及 Snell、端口跳跃、安装脚本、备份的现有套件（自行列出并说明选择理由）。确认每个日志结尾完整

没跑完或失败就如实写明。按 AGENTS.md 第 4 节交付，并单独列出哪些修复需要升级 Agent 才生效。
