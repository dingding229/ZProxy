# UX5：表格文字重叠、偷自己 SNI 联动、线路质量重复入口

v0.0.4 线上巡检（1440px 宽，单节点）发现的前端问题。只改前端，不改后端和契约。

## 1. 节点列表页单元格溢出重叠（src/pages/NodesPage.tsx）

现象：「系统 / Agent」「本周期额度」「CPU / 内存」「实时速率」四列内容超出列宽，压到相邻列上叠字。
例：`Debian GNU/Linux 12 (bookworm)` 压到额度列；`0.3% · 414 MiB / 1.92 GiB` 与 `↑ 4.7 KiB/s · ↓ 4.6 KiB/s` 叠在一起。
DOM 实测：这些 td 的 scrollWidth≈200，clientWidth≈133，overflow=visible。

要求：
- 不得出现任何单元格内容溢出到相邻列（scrollWidth > clientWidth 且 overflow 可见）。
- 用 UX4 已有的 `TruncateCell` / `TwoLineCell` 或换行：系统名过长截断加 title；CPU / 内存、上行 / 下行拆成两行显示。
- 必要时重新分配列宽，节点名称列和操作列不要过宽浪费空间。
- 仍然不允许出现横向滚动条。

## 2. 概览页「节点健康状况」表格（src/pages/DashboardPage.tsx）

现象：「↑/↓ 速率」列的 sparkline + `1.9 KiB/s / 2.7 KiB/s` 溢出，盖住「连接」列，连接数看不到。

要求：同第 1 条，速率改为两行（上行 / 下行）或缩小 sparkline，保证「连接」「配置」列完整可见。

## 3. Reality「偷自己」时 SNI 不联动（src/components/inbounds/security/RealitySecuritySection.tsx）

现象：从「偷别人」切到「偷自己」后，「允许的 SNI」仍保留 `www.microsoft.com`。

要求：
- 切到偷自己：清空偷别人带来的默认 SNI；选择证书后，自动把 SNI 填为证书覆盖的域名（多个域名逗号分隔，通配符证书留给用户填写并给出提示）。
- 用户手动改过的 SNI 不要被再次覆盖（切换证书时除外，可询问或直接替换，选一种并在报告说明）。
- 切回偷别人：恢复回落目标对应的默认 SNI（若用户未手动修改）。
- 前端校验：偷自己模式下 SNI 不被证书覆盖时，表单内即时提示，而不是等提交后端报错。
- 编辑已有入站时不得改动已保存的 SNI。

## 4. 线路质量页重复入口（src/pages/ProbeMatrixPage.tsx / ProbeSettingsSection 相关）

现象：探测目标为空时，上方空状态卡片和下方「探测目标与参数」区块各有一套「添加探测目标 + 一键添加常用目标」，重复。

要求：只保留一处。建议：空状态卡片保留「添加探测目标」+ 常用目标；下方区块在目标为空时隐藏常用目标那一行（有目标后再显示，便于追加）。页面顶部右上角按钮可以保留。

## 5. 测试

- 扩展 `smoke.mjs`（或对应 e2e）：在 1280 / 1440 / 390 宽度下，除横向滚动断言外，新增「表格单元格不溢出」断言：所有可见 `td` 满足 `scrollWidth <= clientWidth + 2`，或其 overflow 为 hidden（截断）。至少覆盖 `/`、`/nodes`。
- 偷自己 SNI 联动加一个前端单测或在 e2e 里断言。
- 跑 `scripts/dev/web.sh run build`，以及 ui 相关回归脚本。

## 交付

按 AGENTS.md 格式报告，附关键截图描述或断言输出。不得 commit。
