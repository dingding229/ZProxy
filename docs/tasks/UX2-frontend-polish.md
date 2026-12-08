# UX2：入站空态文案 / Agent 发布源精简 / 延迟探测易用性 / 升级卡片精简

执行者：T2。开始前先读 `AGENTS.md`。T3 同时在做 NS1（见文末文件边界），不要碰它的文件。

## 1. 入站页空态文案（`web/src/pages/InboundsPage.tsx`）

当前「支持 VLESS + Reality、SS2022 与 Socks5，创建后自动下发至对应节点。」已过时。改为不列举具体协议的说法，例如：
「支持 VLESS、Shadowsocks-2022、Trojan、VMess、Hysteria2、AnyTLS、Snell、SOCKS5 等协议，创建后自动下发至对应节点。」
顺带全局 grep 一下 `web/src` 里其它写死的过时协议列表（只改文案）。

## 2. Agent 发布源只保留 GitHub（前端部分，`web/src/components/settings/AgentReleaseSection.tsx`）

- 去掉「默认 GitHub / 自定义 / 关闭」模式切换与自定义 URL 输入框。
- 卡片只展示：发布源（只读文本 `github.com/dingding229/ZProxy/releases`）、可选下载代理（保留 `agent_release_proxy` 输入与保存）、「立即检查更新」按钮。
- 保存时**不再发送** `agent_release_source` 字段（后端由 T3 改为忽略/拒绝该字段）。不要改 `web/src/api/types/settings.ts`（T3 在改），只是不再使用该字段。

## 3. 延迟探测「无法添加」（`ProbeSettingsSection.tsx`、`NodeLatencySection.tsx`）

线上复现结论：设置页能添加成功，但只有一台节点时，用户添加的「节点目标」指向节点自身，按设计会被跳过，节点详情页继续显示「暂未配置可用的延迟探测目标」，看起来就像加不上。另外「前往系统设置」链接跳到设置页顶部，延迟探测卡片埋在中间很难找到。

要求：
- 节点详情页 `NodeLatencySection` 空态：
  - 直接提供「添加探测目标」按钮，就地打开同一个添加对话框（把 `ProbeTargetDialog` 导出复用，不要复制一份）。
  - 提供 3 个一键常用目标（自定义类型，点击即创建并启用）：`Cloudflare 1.1.1.1:443`、`Google 8.8.8.8:443`、`阿里 DNS 223.5.5.5:443`；已存在相同 addr 的不重复创建。
  - 当存在目标但全部是「本节点自身」时，空态文案改为说明「节点目标指向本节点会被跳过，请添加其它节点或自定义目标」。
  - 「前往系统设置」链接跳到 `/settings#probe`，并让设置页滚动到延迟探测卡片：在 `ProbeSettingsSection` 的 Card 上加 `id="probe"`，在该组件内处理 hash 滚动（不要改 `SettingsPage.tsx`，T3 在改）。
- 设置页添加对话框：
  - 节点类型下，如果所选节点就是唯一节点，给出黄色提示「只有一台节点时，节点目标不会被探测（节点不探测自己），建议添加自定义目标」。
  - 对话框里同样提供上面 3 个常用目标的快捷填充（填入表单，不直接保存）。
  - 端口为空时的错误提示要清晰（当前节点没有入站时端口框为空）。

## 4. Agent 版本与在线升级卡片精简（`web/src/components/nodes/NodeUpgradeCard.tsx`）

当前卡片有：检查更新、刷新、版本列表表格、版本下拉、安装按钮、升级记录。改为：
- 一行展示「当前版本 x.y.z」→「最新版本 a.b.c」（最新版本 = 主控已下载且验签通过、兼容的最高版本）。
- **只保留一个按钮**：有更新时显示「升级到 a.b.c」（主按钮）；已是最新时按钮禁用并显示「已是最新」。去掉检查更新、刷新、版本列表、版本下拉。
- 升级进行中/最近一次结果保留为一行小字状态（进行中带 spinner，失败显示原因），不要表格。
- 节点离线时按钮禁用并说明原因。
- 后端接口不改，只改这个组件（必要时可删掉不再用的 hook 引用）。

## 约束与文件边界

- 只改：`InboundsPage.tsx`（及其它文件中纯文案）、`AgentReleaseSection.tsx`、`ProbeSettingsSection.tsx`、`NodeLatencySection.tsx`、`NodeUpgradeCard.tsx`、`web/src/api/probes.ts`（如需）。
- **不要碰**（T3 在改）：`SettingsPage.tsx`、`NodeDetailPage.tsx`、`NodeInstallCard.tsx`、`CreateNodeDialog.tsx`、`EditNodeDialog.tsx`、`web/src/api/types/settings.ts`、`web/src/api/nodes.ts`、`web/src/lib/nodeAddress.ts`、所有 Go 代码。
- 不改 `package.json`；只用测试服务器构建/测试；不得 commit。
- 验证：`scripts/dev/web.sh run lint`、`scripts/dev/web.sh run build` 通过；`scripts/dev/regress.sh ui` 通过（如 ui 用例因 T3 的并行改动失败，在报告中说明并贴日志）。
- 交付报告按 `AGENTS.md` 格式。
