# INBLAYOUT：入站表单布局，消除端口旁的大块空白

## 问题
`web/src/components/inbounds/InboundFormDialog.tsx` 的表单是两列网格。Socks5 的半宽字段依次是：所属节点、名称、协议、监听地址、端口，共 5 个，端口独占左半行，右边空了一大段。其他协议字段数为单数时也会这样（例如同时有传输层和安全层的 VLESS）。

## 工作区与约束
- 只在 `/Volumes/SSD/项目/ZProxy/.wt/w67`（分支 inblayout）里改。先读该目录 AGENTS.md。
- 本地禁止编译、构建、测试，一律用该目录的 `scripts/dev/*.sh` 在测试服务器执行。禁止 git commit。
- 只改前端布局：不改字段含义、校验、默认值、提交内容、元素 id。不改后端。
- 仓库公开，只用示例名称和示例地址。
- 另一个会话正在改 `web/src/components/users/` 和订阅渲染，不要碰那些文件；smoke.mjs 里只新增自己的函数和一行调用，减少合并冲突。

## 布局规则（桌面宽度，sm 及以上）
第 1 行：所属节点 | 名称。

第 2 行按协议可选的层决定：
- 没有传输层和安全层选择：协议独占整行；
- 只有其中一个：协议 | 该选择器；
- 两个都有：协议 | 传输层 | 安全层，三等分一行。

第 3 行：监听地址 | 端口，始终在同一行，两个输入框顶部对齐。

使用端口段的协议（`usesPortRange`，没有单端口字段）：没有层选择时，协议 | 监听地址同一行；否则监听地址独占整行。端口段字段保持现有位置。

再检查 `protocol/`、`transport/`、安全层各 Section：半宽字段落单时改成整行，或与相邻相关字段成对。Socks5 的「UDP 端口」已是整行，保持不变。带条件显示的字段（例如 UDP 开关、ShadowTLS、Hysteria2 端口跳跃、XHTTP 分离）开和关两种状态都要检查。

390 宽仍为单列，顺序：节点、名称、协议、传输层、安全层、监听地址、端口。Tab 键顺序与视觉顺序一致。切换协议时已填的值不能丢失或重置（除现有逻辑外）。

## 测试
UI smoke 新增一个 interaction，1440 宽，新建入站弹窗中依次切换**全部协议**，有层选择的再遍历每个可用的传输层和安全层组合，并检查条件开关的开、关两态。对每个状态用实际坐标断言：
- 表单网格中每一行的直接子元素从左边缘铺到右边缘（容差 2px），没有落单的半宽字段；
- 监听地址与端口输入框 top 差不超过 1px；
- 弹窗无横向溢出。
失败信息要写明协议、层组合和落单的字段。

新增编辑 Socks5 入站的同样断言。390 宽再检查一次无横向溢出。截图：`inblayout-socks5-edit-1440.png`、`inblayout-vless-1440.png`、`inblayout-snell-1440.png`、`inblayout-socks5-390.png`。
先确认这个断言在改布局之前会失败，在报告里写明失败输出。

CHANGELOG `[Unreleased]` 的「修复」补一条，不改版本号。

## 验收命令（在 w67 下，报告贴关键输出）
- `scripts/dev/web.sh install`、`run lint`、`run build`，前端 node 测试
- `scripts/dev/image.sh w67 e2e-ui`，再 `UI_SMOKE_IMAGE=zproxy:w67 scripts/dev/regress.sh ui`，确认日志结尾有完整 SUMMARY

没跑完或失败就如实写明。按 AGENTS.md 第 4 节交付。
