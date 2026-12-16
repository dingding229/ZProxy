# NODELINK：后台查看每个用户的专属节点链接

## 目标
管理员在「用户详情 → 订阅与凭据 → 订阅分发与预览」里，能逐个节点看到并复制该用户专属的一行节点配置。例如 Surge 格式（示例数据）：

    🇭🇰 Demo HK -> Demo Landing | Snell = snell, 203.0.113.10, 50004, psk = example-psk, version = 5

现在只有整份订阅的「查看原始内容」，没有单个节点的链接。

## 工作区与约束
- 只在 `/Volumes/SSD/项目/ZProxy/.wt/w66`（分支 nodelink）里改。先读该目录的 AGENTS.md。
- 本地禁止编译、构建、测试；一律从该目录用 `scripts/dev/*.sh` 在测试服务器上执行。禁止 git commit。
- 不改契约文件，不加迁移，不加依赖。
- 仓库是公开的：代码、测试、文档、报告里只用示例名称（Demo HK）和文档地址（203.0.113.x / example.com），不得出现真实节点名、IP、密码。

## 后端（internal/master/subscription、internal/master/server/subscriptions.go）
1. `PreviewNode` 增加 `Link string`，JSON 为 `link,omitempty`：该节点在当前 target 下实际输出的那一行，不带 Base64、不带结尾换行。
2. 支持的 target：`uri`、`v2ray`、`shadowrocket`、`surge`、`loon`、`qx`、`clash`/`mihomo`/`stash`。
   - 行格式类（uri/v2ray/shadowrocket/surge/loon/qx）：必须与该 target 整份输出里对应的行**逐字节一致**，包括名称去重和清洗之后的结果。
   - clash 系：输出一行 flow 写法 `- {"name": ..., ...}`（JSON 是合法 YAML），字段与整份配置里该节点一致，可直接粘贴到 `proxies:` 下面。
   - sing-box、egern 不提供 link，留空。
3. 不要复制一套渲染逻辑。把现有 render 函数改成先得到「节点 → 行」，整份内容和 link 共用同一结果。**重构后整份订阅输出必须与现在逐字节相同**，公开订阅 `/sub/{token}` 的行为不得变化。
   注意按节点下标对应，不能按名称匹配（名称会去重、清洗）。渲染器返回 false 的节点 link 为空，不能错位到下一个节点。
4. link 含凭据：只通过管理端 `GET /api/users/{id}/subscription?preview=1` 返回；确认该响应带 `Cache-Control: no-store`（没有就加）；不得写日志。公开订阅和用户门户接口不增加该字段。
5. 套餐信息这类 InfoOnly 节点（若出现在 nodes 里）不返回 link。

## 前端（web/src/components/users）
1. 订阅卡片页签在「订阅链接」后面新增「节点链接」。内容放进新组件 `UserNodeLinksTab.tsx`，不要继续加长 UserSubscriptionCard。
2. 顶部格式选择，顺序：Surge（默认）、通用链接（uri）、Shadowrocket、Loon、Quantumult X、Clash / mihomo。切换时用现有的 `useUserSubscription(preview, target)`；切换期间不能短暂显示上一种格式的链接。
3. 搜索框按节点名称过滤；右侧「复制全部」复制当前过滤结果中有 link 的行，每行一个，按钮上显示条数，0 条时禁用。
4. 每个节点一块：名称、直连/中转标记、协议标记、完整链接（等宽字体，自动换行、不截断、不横向溢出）、「复制」按钮；`uri` 和 `shadowrocket` 格式再加「二维码」按钮，复用现有二维码弹窗。
5. 当前格式不支持的节点排在最后，显示后端给出的 reason，不给复制按钮。
6. 空状态、加载骨架、加载失败可重试；用户已停用时沿用卡片现有提示。顶部加一行说明：「链接包含该用户的专属凭据，请勿公开；重置凭据后需重新复制。仅包含 ZProxy 自身节点，不含用户自己添加的外部节点。」
7. 现有的 query 缓存：重置凭据、修改套餐、切换入口范围之后，节点链接必须刷新。检查现有失效逻辑能否覆盖 `['users','subscription',id,'preview',target]`，不能就补上。
8. 亮色/暗色、1440 和 390 宽都要正常；卡片页签在 390 宽下变成 5 个，不能溢出或被裁掉。复用现有组件和设计变量，不引入新的视觉风格。

## 测试
- Go：构造覆盖 snell、ss2022、vless reality、hysteria2、socks5、trojan 的节点，含同名节点和某 target 不支持的节点。断言：每个行格式 target 的全部 link 依次等于整份内容解析出的节点行；clash 的 link 能解析成 YAML 且字段与整份一致；不支持的节点 link 为空且不错位。再加一个测试证明公开订阅输出没有变化（现有 testdata 快照若已覆盖，说明是哪一个）。
- 接口测试：两个用户访问同一入站，返回的凭据各不相同。
- 前端：过滤、排序、复制全部的逻辑提成纯函数，补 `web/tests/*.test.mjs`。
- UI smoke（scripts/dev/ui-smoke/smoke.mjs）新增一个 interaction：打开节点链接页签、切换格式、核对链接内容随格式变化、复制全部的条数、390 宽无横向溢出；截图 `nodelink-1440-light.png`、`nodelink-1440-dark.png`、`nodelink-390-light.png`。
- docs/API.md 和 CHANGELOG.md 的 `[Unreleased]` 下「新增」各补一条，不改版本号。

## 验收命令（在 w66 下执行，报告贴关键输出）
- `scripts/dev/go.sh vet ./...`
- `CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/master/subscription ./internal/master/server`
- `scripts/dev/web.sh install`、`scripts/dev/web.sh run lint`、`scripts/dev/web.sh run build`，以及前端 node 测试
- `scripts/dev/image.sh w66 e2e-ui`，再 `UI_SMOKE_IMAGE=zproxy:w66 scripts/dev/regress.sh ui`

`regress.sh` 的 PASS 不够，要确认日志结尾有完整的 SUMMARY。没跑完或失败就如实写明，不要报成通过。按 AGENTS.md 第 4 节格式交付。
