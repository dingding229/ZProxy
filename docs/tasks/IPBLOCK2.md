# IPBLOCK2 IP 屏蔽优化

在 IPBLOCK1（docs/tasks/IPBLOCK1.md）基础上优化，IPBLOCK1 的约束全部继续有效。尚未发布，不需要考虑 IPBLOCK1 线上数据兼容，但迁移仍新写 `00040_*.sql`，不改 00039。

## 1. 要解决的问题

1. **nft 规则租约**：Agent 回退/降级到不认识 `inet zproxy_ipblock` 的旧版本后，规则会永久残留、无法解封。
2. **已知用户 IP 不自动封**：`LastOK` 只在 Agent 内存，重启即丢；套餐到期超过 24 小时仍在重连的用户会被误封。
3. **IPv6 按 /64 自动封**：只封 /128 换地址即可绕过。
4. **自动屏蔽试运行模式**：开启前能看到会封谁。
5. **界面说法与计数准确**。

## 2. 契约（只增）

wire（A、B 两线逐字一致）：`IPBlockHit` 增加字段
```go
Packets int64 `json:"packets,omitempty"` // 防火墙丢弃的数据包数；Count 为连接尝试数（近似）
```

REST：
- 条目增加 `hit_packets`（整数）；`hit_count` 语义改为连接尝试数。
- 设置增加：`auto_mode: "off"|"observe"|"enforce"`（默认 off；原 `auto_enabled` 删除，库中旧值 true 视为 enforce）、`known_ip_days`（0–90，默认 30，0 = 不保护）、`ipv6_prefix`（64|128，默认 64）。
- `GET /api/ip-blocks/candidates?page=&page_size=` → `{items,total,page,page_size}`，条目：`{id, prefix, node_id, node_name, verdict:"would_block"|"known_user", fail_count, port_count, trigger_count, users:[{id,name}], reason, first_seen, last_seen}`，`users` 仅 known_user 时有，最多 5 个。
- `DELETE /api/ip-blocks/candidates/{id}`、`DELETE /api/ip-blocks/candidates`（清空）→ 204，写审计日志。

## 3. 分线

### A 线：Agent（工作树 w1）
1. nft 集合加 `timeout` 标志作租约：元素超时 = min(15 分钟, 剩余有效期)，常驻循环每 5 分钟续租；Agent 不再续租（回退旧版、被卸载、崩溃未拉起）时，最迟 15 分钟由内核自动失效。续租过程不得出现拦截空窗（单个 nft 事务），不得丢计数，续租失败按已有退避重试且要赶在过期前多次尝试。用户态拦截不受租约影响。
   另外：查清现有回退路径（升级后崩溃回滚、零停机升级到旧版本），能明确知道正在回退时直接删表。
   若某些内核/nft 版本不支持 interval+timeout+counter 组合，要能探测并退回无租约方式，写一条日志。
2. 计数：`Count` = 连接尝试（用户态拒绝数 + 防火墙拦到的 TCP SYN 与 UDP 新流），`Packets` = 防火墙丢弃的包总数。SYN 重传会使 Count 偏大，可接受，但已有连接被掐断后的后续数据包不得计入 Count。
3. 单测 + `-race`；`regress.sh f2 sna1 ib1` 通过；在 `e2e-ib1.sh` 里补断言：停掉 Agent 后再手动建立同样的短租约表（租约时长可由测试环境变量缩短）会自动失效；续租期间持续探测始终被拦截。

### B 线：主控（工作树 w3）
1. 迁移 00040：`known_client_ips(ip, user_id, last_seen)` 与 `ip_block_candidates`，`ip_blocks.hit_packets`。
2. 已知用户 IP：来自 Agent 的在线 IP 上报（已认证）。同一 (ip,user) 距上次写入超过 1 小时才更新，批量事务写；超过 90 天清理；删除用户级联；不进入配置历史。自动判定时，若前缀内有 `known_ip_days` 天内的记录 → **不封**，记为候选 `known_user`。手动屏蔽不受影响，但手动添加时不提示也不拦截。**订阅拉取 IP 不算已知**（拿到链接即可拉取，不代表用户本人）。
3. IPv6 自动封：按 `ipv6_prefix` 聚合失败次数并封该前缀；保护地址、在线 IP、LastOK、已知 IP 检查都针对整个前缀（段内有任一正常用户就不封）。IPv4 仍按单 IP。
4. 试运行：`observe` 时不写 ip_blocks，只写候选 `would_block`；同一 (prefix,node) 合并累加 trigger_count。保留 7 天，最多 1000 条。`enforce` 时照常封，`known_user` 仍进候选。`auto_watch` = mode != off。observe 不发告警。
5. 单测 + `-race`；ib1 端到端中补：observe 只出候选不封、已知用户 IP 不封、v6 /64（若测试网络支持 IPv6，不支持就用单测覆盖并说明）。**`e2e-ib1.sh` 由 A、B 共同修改，各自只加独立步骤、不改对方的，合并冲突由 Claude 处理。**

### C 线：前端（工作树 w6）
1. 自动屏蔽设置：开关改为三档「关闭 / 试运行 / 启用」，每档一句话说明；增加「保护老用户 IP（天）」「IPv6 屏蔽范围」。
2. 「待确认」卡片：候选列表（IP、归属地、节点、失败次数、判定、最近时间），操作「屏蔽」（打开预填弹窗）、「加入白名单」、「忽略」；`known_user` 显示关联用户并说明为什么没封。模式为关闭且无候选时不显示。
3. 文案修正：「连续认证失败次数」→「窗口内累计认证失败次数」；「端口扫描阈值」→「多端口认证失败阈值」，并说明 Snell 不参与、Xray 入站只按次数；自动屏蔽说明里的「扫描」相应改掉。列表「命中」→「拦截」，显示连接次数，悬停/点按显示数据包数与说明「连接次数为近似值，客户端重试会重复计数」。
4. 单 IP 显示时去掉 `/32`、`/128`。归属地对 203.0.113.0/24 等文档保留段显示「内网」是错的，显示「保留地址」。
5. 切到「IP 屏蔽」标签时，页面标题下的说明改为 IP 屏蔽的说明。
6. UI 冒烟补用例（真实后端尚未合并时可先模拟，合并后 Claude 会要求改回真实后端）。

## 4. 验收
合并后：build / vet / 全仓 -race / web build+lint / ib1 / ui / 全量回归。CHANGELOG 由 Claude 写。
