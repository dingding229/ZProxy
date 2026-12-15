# NODEWAIT：新建节点的凭据弹窗在 Agent 连上后自动更新并关闭

工作区：/Volumes/SSD/项目/ZProxy/.wt/w46（分支 nodewait，基于 main 40e89e0）。首次先 `scripts/dev/web.sh install`。只改前端。

## 问题
`web/src/components/CreateNodeDialog.tsx` 给 TokenReveal 传的 `nodeOnline={created.node.online}` 是创建接口返回的快照，之后不再刷新。
Agent 装好并上线后，弹窗仍一直显示「等待节点执行安装命令并连入主控…」，也不会消失。

## 要求
1. 凭据弹窗打开且节点未上线时，每 3 秒查询该节点状态（复用 `web/src/api/nodes.ts` 的 useNode / 查询键，可加 enabled、refetchInterval 选项，默认行为不变）。弹窗关闭或已上线后停止轮询；未创建时不得请求 `/nodes/0`。
2. 检测到上线：状态条变为绿色「已上线」，约 2 秒后自动关闭弹窗，并 toast「节点「xxx」已上线」。节点列表同时刷新为在线。
3. 自动关闭只触发一次；定时器在手动关闭、卸载时清理；关闭后马上新建另一个节点，不受上一个节点的查询或定时器影响。
4. 查询失败时保持等待状态并继续轮询，不关闭弹窗，不反复弹错误。
5. 检查其他使用 TokenReveal 的地方（如重置令牌）：在线状态也要实时。重置令牌时节点可能本来就在线，或旧连接尚未断开，不能因此把刚生成的令牌弹窗立刻关掉；这类弹窗不自动关闭。
6. 测试：在 `web/tests/` 加单测，覆盖「未上线不关闭、上线后只触发一次关闭、手动关闭后不再触发」。在 UI 冒烟 smoke.mjs 加用例：新建节点后模拟上线（拦截节点查询返回 online=true），断言出现「已上线」随后弹窗消失；并断言未上线时弹窗保持打开。
7. CHANGELOG `## [Unreleased]` 下「### 修复」加一条。不写版本号，不改 package.json。

## 验收（都在测试服务器上通过脚本执行）
- `scripts/dev/web.sh run lint`、`run build`、`node --test tests/*.test.mjs`
- 构建 e2e-ui 镜像后 `UI_SMOKE_IMAGE=... scripts/dev/regress.sh ui` 通过
- 「已上线」状态的亮色截图一张，报告里给出路径（截图里令牌保持打码）

不要提交 git。按 AGENTS.md 格式交付报告。
