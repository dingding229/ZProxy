# RS1：Reality「偷自己」/ 入站标识自动生成 / 卸载命令补 --purge

执行者：T3。开始前先读 `AGENTS.md`。T2 同时在做 UX3（见文末文件边界）。

**本任务明确允许修改契约**：`internal/wire/wire.go` 的 `RealitySettings`（仅按第 1 节新增字段）。新迁移文件编号从 `00026_` 开始（如需要）。

## 1. Reality「偷自己」

背景：Reality 默认「偷」别人的网站（dest 指向第三方站点）。用户希望像一些面板那样支持「偷自己」：用自己的域名和真实证书，在节点本机起一个 TLS 1.3 + H2 网站作为 Reality 的目标。这样握手证书与节点同 IP、同 ASN，符合 Xray 官方「偷同 ASN 证书」的建议，也不依赖第三方站点的可用性。

### 设计
- **主控 / 入站表单**：Reality 安全设置里，「目标网站」增加模式选择：
  - 「偷别人（默认）」：现有 dest + server_names。
  - 「偷自己」：从「证书管理」里选择一张证书（ACME 或自定义证书均可）；`server_names` 自动取证书里的域名（可勾选）；dest 不需要填。提示用户：域名需解析到本节点，证书到期续签后自动重新下发。
- **契约**：`RealitySettings` 新增
  - `SelfCertPEM string \`json:"self_cert_pem,omitempty"\``
  - `SelfKeyPEM string \`json:"self_key_pem,omitempty"\``（主控任何对外响应都不返回，与 TLS KeyPEM 同等对待）
  - 非空即为「偷自己」模式，此时 `Dest` 由 Agent 忽略。
  - 数据库里入站只保存证书引用（cert_id），configbuild 下发时用现有 CertResolver 解析为 PEM；证书续签后触发相关节点重新下发（复用现有 TLS 证书续签联动逻辑）。
- **Agent**：遇到「偷自己」的 Reality 入站时，在 `127.0.0.1` 随机端口起一个内置诱饵站点：
  - TLS 1.3 only、ALPN `h2,http/1.1`，使用下发的证书；
  - 返回一个普通的静态页面（简洁的个人主页风格，内容固定在 Agent 里，不要写「代理」「ZProxy」等字样）；对任意路径返回该页面或 404，带常见响应头；
  - 将该入站的 Reality dest 设为这个本地地址；多个「偷自己」入站可共用一个诱饵站点（按证书分组，SNI 选证书）；
  - 入站删除或改回「偷别人」时关闭诱饵站点；配置热更新不泄漏 goroutine / 端口；
  - 诱饵站点只监听回环地址，不对外暴露。
- **校验**：选「偷自己」时证书必须存在且未过期，且所选 server_names 必须被证书覆盖（含通配符）；否则 400，中文错误。证书即将过期时入站详情页给出提示。
- **订阅**：客户端 SNI 取第一个 server_name，其余逻辑不变。
- **Reality 探测**（`RealityProbeDialog` 的「检测目标」）在偷自己模式下隐藏或改为「检测域名解析是否指向本节点」（解析结果与节点地址 / 上报 IP 比对）。

### 测试
- Go 单测：configbuild 下发 Self PEM、对外 API 不泄露 SelfKeyPEM、校验规则、诱饵站点启停（`-race`）。
- 新增 e2e `scripts/dev/e2e-rs1.sh`：在测试服务器用自签 CA 生成证书导入为自定义证书，创建「偷自己」的 VLESS + Reality + Vision 入站，用 xray 或 sing-box 客户端连通（流量往返校验）；再用普通 TLS 客户端（`openssl s_client` 或 curl `--resolve`）直连该端口，确认拿到的是本域名证书和诱饵页面，而不是错误。加入 `regress.sh` 可发现的命名。

## 2. 入站标识自动生成

- 新建入站表单（`InboundFormDialog.tsx`）：「入站标识」默认自动生成并随节点、协议、端口变化而更新，格式 `<节点简写>-<协议简写>-<端口>`，例如 `vpsjp-reality-443`、`vpsjp-ss-8388`、`vpsjp-hy2-443`（节点名转小写，去掉非 `[a-z0-9]` 字符，截取前 8 位；协议简写用一张对照表）。用户手动改过之后不再自动覆盖；旁边一个小「重新生成」按钮。标识字段改为可选。
- 后端：创建入站时 tag 为空则按同一规则生成；与已有 tag 冲突时追加 `-2`、`-3`。前后端规则一致，补单测。

## 3. 卸载命令补 `--purge`

节点详情页显示的卸载命令现在是 `... | sh -s -- uninstall`，不会清理数据目录。改为 `... | sh -s -- uninstall --purge`（后端 `uninstallCommand` 与前端兜底推导保持一致），更新 `install_test.go`。

## 约束与文件边界

- 本任务改：Go 后端与 Agent、`internal/wire/wire.go`（仅 RealitySettings）、迁移（如需）、`web/src/components/inbounds/**`、`InboundsPage.tsx`、`InboundDetailPage.tsx`、`web/src/lib/protocols.ts`、`web/src/api/inbounds.ts` 及入站类型、`scripts/dev/e2e-rs1.sh`、文档（`docs/API.md`、`docs/DEPLOY.md` 或协议说明）。
- **不要碰**（T2 在改）：`NodeDetailPage.tsx`、`web/src/components/nodes/**`、`ProbeMatrixPage.tsx`、`ProbeSettingsSection.tsx`、`SettingsPage.tsx`、`UserDetailPage.tsx`、`web/src/api/probes.ts`。卸载命令前端兜底推导在 `NodeInstallCard.tsx`（属于 nodes 目录）——这一处只改后端，前端兜底由 T2 顺带改，不要碰该文件。
- 不改 `package.json`、`go.mod`（如确需新依赖先在报告中说明）；只用测试服务器构建/测试；不得 commit。
- 验证：`go vet ./...`、`CGO_ENABLED=1 scripts/dev/go.sh test -race -count=1 ./...`、`web.sh run lint`、`web.sh run build`、`scripts/dev/regress.sh rs1 m4 x1 ui` 全部通过。
- 交付报告按 `AGENTS.md` 格式。
