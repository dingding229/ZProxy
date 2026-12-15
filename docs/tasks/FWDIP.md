# FWDIP：转发的入口 IP 和出口 IP 可选择；节点「出口 IP」改为可选择

工作树：`/Volumes/SSD/项目/ZProxy/.wt/w44`（分支 fwdip，基于 main 1.0.8）。不要提交 git。
目标版本：主控 1.0.9 + Agent 1.0.3。

## 用户需求
1. 转发规则可以设置**入口 IP**，即在入口节点上监听哪个本机 IP；也可以设置**出口 IP**，即连接目标时使用哪个本机源 IP。
2. 节点编辑里的「出口 IP（可选）」现在是自由文本框，要改成**可以选择**。截图：`docs/tasks/node-egress-textarea.png`。

## 现状（先核实）
- 转发已经有 `listen` 字段：数据库 forwards.listen 和 wire.ForwardSpec.Listen 都有。前端表单里是自由文本的「监听 IP」。
- 转发没有源 IP（出口 IP）字段。
- 节点已经有 Agent 上报的本机地址 `local_addrs`（EGRESSIP 功能，node.local_addrs_json，以及 `local_addrs_stale`），还有 reported_ipv4/ipv6。出站的 send_through 已经用同一份地址做过选择器，见 `web/src/components/routing/SendThroughFields.tsx`。请复用这个模式。
- 节点 `egress_ips` 是字符串，多个 IP 用逗号或换行分隔。

## 后端（含 Agent）
1. **迁移 `00012_forward_send_through.sql`**：forwards 表增加 `send_through TEXT NOT NULL DEFAULT ''`，不修改旧迁移。store、API、DTO 全部打通。中转（relay）类转发如果有独立的数据路径，也要同步。
2. **wire**：在 `ForwardSpec` 中只新增字段 `SendThrough string json:"send_through,omitempty"`，另外新增能力常量 `forward.send_through.v1`。
3. **Agent forward manager**：
   - TCP 拨号目标时，使用 `net.Dialer{LocalAddr}` 绑定源 IP。
   - UDP 按地址族绑定源 IP。
   - 目标地址族和源 IP 地址族不一致时，例如源 IP 是 IPv4、目标只有 IPv6：跳过不匹配的候选地址；全部不匹配时报错，并按现有限频方式记录。可以复用 `internal/core/outbound/bindlog` 的多候选拨号逻辑。
   - 健康检查也使用同一个源 IP。
   - 绑定失败不能静默回退到默认源地址。
   - 平滑升级和 ExportListeners 不受影响。
   - 启动时上报 `forward.send_through.v1` 能力。
4. **主控下发**：节点没有这个能力（旧 Agent）时，不下发 send_through，并在转发详情 DTO 里标记 `send_through_status: stripped`，参考 routing.go 中 stripped/applied 的做法。
5. **校验**：
   - listen 和 send_through 必须是合法 IP，或者为空。listen 为空表示 `::`，也就是全部地址。
   - IP 不在该节点 local_addrs 里时，允许保存，但返回 warning，因为本机地址可能还没上报。
   - IP 不能是组播、广播之类的非法地址。
6. **节点 egress_ips**：数据格式不变。API 校验每一项都是合法 IP，并在保存时规范化（去重、排序）。

## 前端
1. **转发表单**（通用转发 ForwardGenericFormFields 和中转转发 ForwardRelayFormFields 两套）：
   - **入口 IP**：把「监听 IP」改名为「入口 IP（监听）」，做成下拉。选项依次为：
     - 「全部地址（::，默认）」
     - 「仅 IPv4 全部（0.0.0.0）」
     - 入口节点 local_addrs 中的各个 IP，标注 IPv4/IPv6、网卡名（如果有）、是否公网
     - 「自定义…」：选中后出现输入框
   - **出口 IP**：新增，放在目标地址附近，下拉。选项为：
     - 「自动（系统默认）」
     - 出口节点 local_addrs 中的各个 IP，规则同上
     - 「自定义…」
   - 中转转发的入口节点和出口节点不是同一个时，入口 IP 取入口节点的地址，出口 IP 取实际发起目标连接那个节点的地址。请先核实中转转发的数据路径，再确定字段属于哪一跳，并在报告里说明。
   - 节点不支持能力时（旧 Agent），出口 IP 下拉禁用，并提示「需 Agent 1.0.3+」。
   - 切换节点时，清掉不适用的已选值，参考 OutboundFormDialog 的 B13 做法。
   - 地址快照过期（local_addrs_stale）时，显示「上次上报于…」。
   - 转发列表和详情显示入口 IP、出口 IP；没有设置的不显示。
2. **节点编辑「出口 IP」**：改成多选。
   - 候选项来自检测到的公网 IPv4/IPv6（reported）和 local_addrs，以 chip 形式勾选。
   - 可以「添加自定义 IP」，也就是输入后回车生成 chip。
   - 已选中、但不在候选项里的值，也显示为 chip，并标注「手动」。
   - 保存时按原来的格式拼接。
   - 保留原有的说明文字。
3. 要求：
   - 弹窗里的下拉使用 Portal Select；
   - 亮色和暗色都正常；
   - 宽度 390px 时可用；
   - 不出现截断、溢出或遮挡。

## 测试与验收
- Go 单测：
  - 迁移；
  - store 和 API 的校验与 warning；
  - 下发时能力裁剪；
  - Agent 在 TCP/UDP 下的源 IP 绑定，包括地址族不匹配和绑定失败不回退。
  - 在 zproxy- 网络里用多 IP 容器，或在容器内加 dummy 地址来测。
- e2e：新建 `scripts/dev/e2e-fwdip1.sh`。
  - 在 zproxy- 网络中给 Agent 容器配置第二个 IP，比如用 `ip addr add` 或第二个网络。
  - 转发分别 listen 在 IP-A 和 IP-B，只有被监听的地址能连通。
  - send_through 设为 IP-B 后，目标服务看到的来源是 IP-B；TCP 和 UDP 都要测。
  - 测旧 Agent 裁剪：可以用能力缺失的模拟方式，并在报告里说明。
  - nft 和网络操作只能在 zproxy- 网络内进行，不要使用 --network host。
- UI 冒烟（smoke.mjs）：
  - 转发表单选择入口 IP 和出口 IP，保存后回显正确；
  - 节点编辑中勾选出口 IP、添加自定义 IP，保存后回显正确；
  - 截亮色图：转发表单、节点编辑。
- 命令：
  - vet；
  - `CGO_ENABLED=1 scripts/dev/go.sh test -race ./internal/...`；
  - web 的 lint、build 和前端单测（命令见下）；
  - `scripts/dev/image.sh w44 e2e-ui && UI_SMOKE_IMAGE=zproxy:w44 scripts/dev/regress.sh fwdip1 e2 e4 nf2 upd1 ui`，最多 3 个并发。
- 前端单测命令：`bash -c 'source scripts/dev/env.sh; remote "cd \$REMOTE_DIR && docker run --rm -v \\\$PWD:/r -w /r/web \$NODE_IMAGE sh -c \"node --test tests/*.test.mjs\""'`。新工作树要先执行 `scripts/dev/web.sh install`。
- 文档：更新 API.md、DB.md、DESIGN.md、CHANGELOG 的 [Unreleased]，这些属于后端会话。

## 分工（两个 agy 会话同时在 w44 工作）
- **后端会话**：internal/、cmd/、migrations/、docs/、e2e 脚本。
  - 接口有调整时，写入 `docs/tasks/FWDIP-API-NOTES.md`。
- **前端会话**：web/ 和 smoke.mjs。
  - 先按本任务单约定的字段名写：forward 的 `listen` 和 `send_through`，以及 `send_through_status`。
  - 等后端可用后跑 UI 冒烟。
  - 镜像标签用 zproxy:w44-fe。

交付：AGENTS.md 格式的报告。继续当前任务直到完成。
