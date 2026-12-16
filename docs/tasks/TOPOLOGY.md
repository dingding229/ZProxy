# 任务单 TOPOLOGY：网络拓扑正式页面（主控 + Agent）

用户已确认原型：`docs/design/proposals/topology-ops/`（在 worktree w66，只读参考：/Volumes/SSD/项目/ZProxy/.wt/w66/docs/design/proposals/topology-ops/）。
要求主控与 Agent 同版一起更新，「立即检测」包含在内。所有数据必须真实，拿不到就返回空并说明原因，**不得估算或编造**。

- **A 部分（后端 + Agent）**：worktree w68，分支 topo-api。
- **B 部分（前端）**：worktree w66，按本文第 2 节的接口格式开发，界面测试用固定的模拟响应；合并后再联调。
- 「外部入口」正在另一分支（w67）开发，表为 `ext_entries`。A 先把 `ext_entries` 字段返回空数组并留好清晰的接入点，合并后补上；B 按格式完整实现。

## 1. Agent（A）

- 允许改 `internal/wire/`，只能追加：`probe.run` 新增 kind `tcp_dial`，能力 `probe.tcp_dial.v1`。
- 请求：目标列表（host:port，最多 8 个）、次数 1～5、单次超时不超过 5 秒、可选源 IP（与转发规则的出口 IP 行为一致）。响应逐目标：成功次数、失败次数、最小/平均/最大延迟、错误类型（沿用 TargetHealth 的 timeout|refused|dns|unreachable|connect）、检测时间。
- 只做 TCP 建连即断开，不发送数据。并发和总时长受限，连接断开要取消。旧 Agent 没有该能力时主控不下发。
- UDP 转发无法用建连判断：只检测 TCP，纯 UDP 规则返回「不支持检测」。
- `deploy/AGENT_VERSION` 等版本号不要改，由 Claude 发布时处理。

## 2. 主控接口（A 实现，B 使用；仅管理员）

### GET /api/topology
```
{ collected_at, stale: bool,
  partial_nodes: [{node_id, name, reason}],            // 未返回实时数据的服务器
  servers: [{ id, name, country_code, address, online, last_seen, agent_version,
              cpu_percent|null, mem_percent|null, up_bps|null, down_bps|null, connections|null,
              role: entry|relay|landing|standalone, depth, alerts:[{code,text}], can_probe: bool }],
  links: [{ id: "fwd:12" | "out:5" | "ext:3", kind: relay|forward|chain_outbound|ext_entry,
            name, enabled,
            from: {server_id|null, ext_entry_id|null, port|null, outbound_name|null},
            to:   {server_id|null, host, port|null, inbound_id|null, forward_id|null},
            network: tcp|udp|tcp_udp, balance|null, listen_ip|null, egress_ip|null,
            status: ok|degraded|down|unknown|disabled, reason|null, reason_text|null,
            latency_ms|null, loss_percent|null, jitter_ms|null, metric_source: health|probe|manual|null,
            up_bps|null, down_bps|null, connections|null, checked_at|null,
            targets:[{addr, ok|null, error|null, latency_ms|null, checked_at|null}],
            sub_node_ids:[], user_count }],
  paths: [{ sub_node_id, name, kind, hops:[{server_id|null, ext_entry_id|null, link_id|null, port|null}] }],
  ext_entries: [{ id, name, host, port, target_server_id, target_link_id|null, target_port }],
  summary: { servers_online, servers_total, links_ok, links_degraded, links_down, links_unknown,
             affected_sub_nodes, landing_bps, connections } }
```
### GET /api/topology/sources
```
{ collected_at, partial_nodes:[...], total_connections, total_bps,
  users: [{ user_id, username, connections, bps, 
            via: direct|relay|ext_entry|mixed,
            sources:[{ip|null, country_code, region, isp, connections|null, bps|null, first_start|null,
                       last_seen_at|null, kind: live|recent|unknown_relay|hidden_ext, sub_node_ids:[]}],
            routes:[{first_server_id, landing_server_id, link_ids:[], ambiguous: bool, connections, bps}] }] }
```
按地区归类由前端用同一份数据计算。
### GET /api/topology/destinations
`{ collected_at, partial_nodes, items:[{host, connections, bps, landing_server_ids:[]}], other:{connections,bps} }`，前 50 项。
### GET /api/topology/links/{id}
链路完整信息 + 合并所需的同向规则、TCPing 走势（1h/24h，无探测返回空）、当前连接前 10 条、受影响的订阅节点和用户名单。
### POST /api/topology/links/{id}/probe
立即检测。离线、旧 Agent、纯 UDP、外部入口分别返回明确错误码和中文说明。同一链路 5 秒内限一次；写审计日志；结果只返回给本次请求，同时更新当前显示所用的内存状态，不写入健康检查的告警判定。

### 规则
- 实时连接：一次刷新向在线服务器并发拉取，服务器端缓存 3～5 秒并合并并发请求，多个管理员同时打开不得成倍请求 Agent。复用 stats.go 现有的 conn.list 聚合、超时和部分失败处理。
- 速率：优先用现有实时速率来源；没有时用两次连接快照的差值，第一次返回 null。负差值、连接重建、Agent 重启要正确处理。转发没有实时数据来源的字段返回 null，不要用日累计除时间代替。
- 状态判定：停用 → disabled；起点离线 → down（上游服务器离线）；全部目标失败 → down；部分失败、延迟或丢包超出现有线路质量页阈值 → degraded；没开健康检查也没有 TCPing → unknown，不能显示正常。健康结果过期（超过 3 个检查周期）按 unknown。
- TCPing 与链路的匹配要求起点服务器相同且目标地址端口完全一致，不能模糊匹配。
- 用户归属：落地 ConnInfo 带 user_id。来源 IP 属于中转服务器时归为经该中转；能唯一确定转发才给 link_ids，否则 ambiguous=true。只有每用户独立端口的入站可由中转 ConnEvent 的目标端口反查来源 IP（kind=recent）。共用端口为 unknown_relay。**不得按时间相近推测**。同一连接不重复计数，合计 = 落地连接总数。
- 内网地址、IPv6、双栈、域名目标、多级链、循环引用、被删除的目标都不得让接口报错。
- 性能：40 台服务器、80 条链路、2 万连接时聚合 < 300ms（不含等待 Agent），SQL 不得逐条循环查询，给出基准测试数字。
- 不记录用户来源 IP 到新的持久化存储。

## 3. 前端（B）

- 菜单「监控 → 网络拓扑」，路由、权限、命令面板（快速跳转）、面包屑齐全；沿用现有组件和颜色变量，视觉与交互照已确认的原型，去掉原型数据切换。
- 布局计算放到 `web/src/lib/topology/` 纯函数里并写单元测试（分层、合并、避让、循环、标签测宽、地区归类合计）。不加新依赖；遵守 CSP；路由按需加载，不增大首屏体积。
- 5 秒自动刷新：页面隐藏、关闭开关时停止；刷新时保持缩放、滚动、选中项和打开的面板，布局不跳动；请求不重叠。访客来源、目的服务只在打开时请求。
- 出错时保留上次数据并提示；部分服务器未返回要注明。区分空数据、首次加载、全部离线、旧 Agent。
- 「立即检测」：检测中、成功、失败、旧 Agent（按钮禁用并提示升级）、限频都有明确反馈。
- 链接能跳到对应的服务器、转发、入站、用户、实时连接页并带筛选。筛选和选中项写进 URL，可分享和后退；用户名和 IP 不写入 URL，用 ID。
- 复制诊断信息默认脱敏。所有名称按文本渲染，防止注入。键盘可操作，状态不只靠颜色。390 宽用列表版。
- 用词遵守 `web/tests/srvname.test.mjs`（机器叫「服务器」）。

## 4. 测试

- A：聚合、状态判定、归属、限频、缓存合并、旧 Agent、权限的单元测试；`go vet`、`go test -race ./...`；新端到端脚本 `scripts/dev/e2e-topo1.sh`：真实主控 + 入口/中转/落地 Agent + 真实客户端流量，校验链路状态、逐跳路径、用户归属、停掉一跳后的故障原因、立即检测（含新旧 Agent）。只在 `zproxy-` 网络内，禁止 host 网络。
- B：单元测试、lint、build、ui-smoke 加拓扑页（默认、故障详情、访客来源、路径追踪、链路表、立即检测各状态、自动刷新后保持选中、空数据、亮暗、390），自己逐张看截图；ui 日志以 SUMMARY 结尾。
- CHANGELOG：A 写 Agent 和接口相关，B 写页面，各一条（Unreleased）。A 更新 `docs/DESIGN.md` 对应接口与协议说明。
- 示例只用文档保留地址和虚构名称；不提交 git；按 AGENTS.md 第 4 节交付报告。
