# SRVNAME：界面用词统一，把指服务器的「节点」改成「服务器」

## 背景
导航栏已把「节点」改名为「服务器」，但各页面仍混用「节点」。用户要求统一成「服务器」，「订阅节点」保持不变。
这是**纯文案**任务：不改逻辑、接口路径、JSON 字段、错误码、变量名、类型名、元素 id、data-*、URL 参数、数据库。

## 工作区与约束
- 只在 `/Volumes/SSD/项目/ZProxy/.wt/w68`（分支 srvname）里改。先读该目录 AGENTS.md。
- 本地禁止编译、构建、测试，一律用该目录的 `scripts/dev/*.sh` 在测试服务器执行。禁止 git commit。
- 仓库公开，只用示例名称和示例地址。
- 另外两个会话正在改下列文件，**本轮不要碰**，合并后会另发补充任务：
  `web/src/components/inbounds/InboundFormDialog.tsx`、`web/src/components/inbounds/protocol/`、`web/src/components/inbounds/transport/`、安全层 Section、
  `web/src/components/users/UserSubscriptionCard.tsx`、`UserSubPreviewTab.tsx`、`internal/master/subscription/`、`internal/master/server/subscriptions.go`。

## 判断规则（逐处看上下文，禁止全局替换）
**改为「服务器」**：指安装了 Agent 的机器（`nodes` 表、`/nodes` 页、node_id、node_name）。
例：在线节点→在线服务器；新建节点→新建服务器；全部节点→全部服务器；所属节点→所属服务器；选择节点→选择服务器；转发节点→转发服务器；中转节点→中转服务器；落地节点→落地服务器；节点离线→服务器离线；节点名称（服务器列表里的）→服务器名称；「20 台节点」→「20 台服务器」；「N 个节点」指机器时→「N 台服务器」。表格列头、占位符、提示、确认框、toast、空状态、aria-label、title 都要改。

**保持「节点」**：指用户订阅里的一条线路：订阅节点、外部节点、节点排序（用户订阅顺序）、节点命名模板、节点链接、客户端节点数、Clash/Surge 配置里的节点、外部来源解析出的节点，以及用户门户里用户看到的节点。概览「协议用量占比」的「N 个节点」是订阅节点，保留，并改写为「N 个订阅节点」以免混淆。

**拿不准的**不要猜，保持原样，在报告里列出文件、行号、原文。

后端：主控返回给面板的中文提示、告警通知标题和正文按同样规则改。
- 不改 `internal/agent/`、`cmd/agent/` 和 `internal/wire/`（否则要重新发布 Agent）；如果前端直接显示 Agent 返回的诊断文字，保持原样并在报告里说明。
- 若有代码、测试或前端用中文文案做**匹配判断**（contains、正则、strings.Contains 等），先找出来，同步修改两端，并在报告里列出。匹配 Agent 返回文案的不能改。
- 告警规则存在数据库里的名称、用户自定义内容不动，不写迁移。

日志（slog）和代码注释不用改。改完后语句要通顺，避免「该服务器的服务器」这类重复；按钮和表头变长后，390 宽不能溢出或换行变形，必要时用更短的说法。

## 测试与文档
- 同步修改依赖旧文案的 UI smoke、web/tests、Go 测试和 `scripts/dev/*.sh` 断言。不能靠放宽断言通过。
- 新增一个前端测试 `web/tests/srvname.test.mjs`：扫描 web/src，禁止出现一组明确的旧词：在线节点、离线节点、新建节点、所属节点、转发节点、中转节点、落地节点、台节点。本轮不能碰的文件先放进明确的豁免列表并注明原因。
- README.md、docs/DEPLOY.md 里指导用户操作面板的文字同步。docs/DESIGN.md、docs/tasks、CHANGELOG 历史版本不改。
- CHANGELOG `[Unreleased]` 的「改进」里，把已有的「导航栏的「节点」改名为「服务器」…」那条改写成覆盖全部界面的说明，不另加一条。不改版本号。

## 验收命令（在 w68 下，报告贴关键输出）
- `scripts/dev/go.sh vet ./...`
- `CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/master/...`
- `scripts/dev/web.sh install`、`run lint`、`run build`，前端 node 测试
- `scripts/dev/image.sh w68 e2e-ui`，再 `UI_SMOKE_IMAGE=zproxy:w68 scripts/dev/regress.sh ui`；另外跑所有断言文案被你改动过的 e2e 套件。确认每个日志结尾完整（ui 有 SUMMARY，其他有最终 PASS 行）

没跑完或失败就如实写明。按 AGENTS.md 第 4 节交付，另附：保留「节点」的位置分类说明、拿不准的清单。
