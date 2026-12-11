# IPBLOCK1 节点来源 IP 屏蔽（手动 + 自动）

用户需求：「增加屏蔽 IP 的功能」，已确认范围 = **节点代理**（入站、Snell、端口转发拒绝名单里的来源 IP），**手动 + 自动**。
不做：主控网站（后台/门户/订阅/状态页）屏蔽；目标 IP 屏蔽（已有 V9C 访问控制规则）。不要改动已有的订阅封禁（sub_ip_bans）与 V9B 每用户在线 IP 策略的行为。

## 1. 行为要求

1. 条目：IP 或 CIDR（IPv4/IPv6，保存前归一化：Unmap + Masked）、备注、作用范围（全部节点 / 指定节点）、到期时间（0 = 永久）、启用开关、来源 manual/auto。
2. 生效点：Agent 的**全部**入站（xray / ss2022 / anytls / socks5 / hysteria2 / Snell / ShadowTLS 外层）和端口转发（TCP、UDP）。新连接拒绝，**已有连接立即断开**（含 UDP 会话），重启 Agent 或零停机升级后继续生效。
3. 不影响 SSH 和节点上的其他服务：内核层规则必须限定 ZProxy 自己的监听端口。
4. 主控断连时**保留**名单继续拦截（与 V9B 的 fail-open 相反，这是管理员显式名单）；带到期时间的条目由 Agent 本地按绝对时间自行失效。名单落盘（0600），Agent 启动监听前先加载。
5. 防误封（主控保存与自动封禁都要检查；Agent 再兜底一次）：
   - 拒绝前缀短于 IPv4 /8、IPv6 /16 的网段，拒绝 0.0.0.0/0、::/0；
   - 永不拦截：回环；主控地址（Agent 取当前控制连接的对端 IP）；本系统任一节点的上报公网 IP（级联/中转会用到）；白名单。手动添加命中这些保护地址（含网段覆盖到）时返回 409 `protected_ip` 并说明冲突的是哪个地址；
   - 自动封禁另外跳过私有/保留地址，以及最近 24 小时内有过成功认证的来源 IP。
6. 节点不支持（旧 Agent，无能力 `ip.block.v1`）时，界面明确提示「需升级 Agent」，不静默失败。

## 2. 契约（A/B/C 三线以此为准，只增不改）

`internal/wire/wire.go`（本任务允许**只增**；A、B 两线按下面逐字写同样的内容，合并时保留一份）：

```go
TypeIPBlockApply  Type = "ip_block.apply"  // M→A 下发来源 IP 屏蔽名单（IPBLOCK1）
TypeIPBlockReport Type = "ip_block.report" // A→M 上报拦截计数与认证失败（IPBLOCK1）
CapIPBlock = "ip.block.v1"                 // 支持来源 IP 屏蔽（IPBLOCK1）

// ---------- 来源 IP 屏蔽（IPBLOCK1） ----------

// IPBlockApply 为某节点当前应生效的全量名单，Agent 收到后整体替换。
type IPBlockApply struct {
	Revision  int64          `json:"revision"`
	Entries   []IPBlockEntry `json:"entries"`
	Allow     []string       `json:"allow,omitempty"`      // 永不拦截的 IP/CIDR（白名单 + 节点公网 IP）
	AutoWatch bool           `json:"auto_watch,omitempty"` // 是否统计并上报认证失败
}

type IPBlockEntry struct {
	ID        int64  `json:"id"`
	Prefix    string `json:"prefix"`               // 归一化 CIDR，单 IP 为 /32 或 /128
	ExpiresAt int64  `json:"expires_at,omitempty"` // unix 秒，0 = 永久
}

// IPBlockReport 每 10 秒聚合上报一次，无内容不发；均为增量。
type IPBlockReport struct {
	Time     int64              `json:"time"`
	Hits     []IPBlockHit       `json:"hits,omitempty"`
	Failures []IPBlockAuthFails `json:"failures,omitempty"` // 最多 500 条，按 Count 降序
}

type IPBlockHit struct {
	EntryID  int64 `json:"entry_id"`
	Count    int64 `json:"count"`
	LastSeen int64 `json:"last_seen"`
}

type IPBlockAuthFails struct {
	IP     string `json:"ip"`
	Count  int    `json:"count"`           // 认证失败次数
	Ports  []int  `json:"ports,omitempty"` // 失败涉及的本机监听端口（去重，最多 32 个）
	LastOK int64  `json:"last_ok,omitempty"` // 该 IP 最近一次成功认证时间，0 = 没有
}
```

REST（管理员鉴权、审计日志、`requestJSON` 风格同 access-rules）：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/ip-blocks?q=&source=&status=active\|expired\|disabled&page=&page_size=` | `{items,total,page,page_size}` |
| POST | `/api/ip-blocks` | `{prefixes:[...], remark, node_ids:[], duration_min}`；`node_ids` 空 = 全部节点，`duration_min` 0 = 永久；最多 500 条/次；已存在则更新。返回 `{items, errors:[{prefix,code,message}]}`，部分失败仍 200，全部失败 400（全部为保护地址时 409 `protected_ip`） |
| PATCH | `/api/ip-blocks/{id}` | `{remark?, node_ids?, expires_at?, enabled?}` |
| DELETE | `/api/ip-blocks/{id}` | 204 |
| POST | `/api/ip-blocks/batch-delete` | `{ids:[]}` → 204 |
| GET/PUT | `/api/ip-blocks/settings` | 见下 |

条目：`{id, prefix, remark, source:"manual"|"auto", reason, all_nodes, node_ids, enabled, expires_at, hit_count, last_hit_at, created_by, created_at, updated_at}`
设置：`{auto_enabled:false, fail_threshold:20, scan_ports:8, window_min:10, ban_min:60, auto_scope:"node"|"all" (默认 node), whitelist:[]}`，取值范围 fail_threshold 5–1000、scan_ports 3–32、window_min 1–60、ban_min 5–43200。
节点是否支持：前端用节点已有的 capabilities 字段判断 `ip.block.v1`；若节点 DTO 没有暴露，B 线在 `GET /api/ip-blocks/settings` 附带 `unsupported_nodes:[{id,name}]`（**固定提供此字段**，C 线只用它）。

## 3. 分线

### A 线：Agent + 内核（`internal/agent/**`、`internal/core/**`、wire 只增）
1. 名单结构 `internal/core/tracker` 或新包 `internal/core/ipblock`：并发安全、前缀查找（不要逐条线性扫描到每个 UDP 包上；按 bit 长度分组哈希即可）、到期判断、白名单优先、命中计数。单测 + `-race`。
2. **两层拦截**：
   - 用户态（始终启用）：所有入站的 TCP accept 后 / UDP 会话建立时 / 端口转发 accept 时检查真实来源。带 PROXY protocol 或可信转发头的 xray 入站要用解析后的真实 IP，这一层是它唯一有效的拦截；不要因此把前置代理的 IP 当成客户端。
   - nftables（可用时）：独立表 `inet zproxy_ipblock`，input hook，interval set（v4/v6），只匹配 ZProxy 监听端口集合（入站、Snell、ShadowTLS 外层、转发；hy2 端口跳跃经 redirect 后 input 看到的是真实端口）。与现有 `inet zproxy` 及 V9B Snell 表互不干扰；增删端口和名单时原子更新（一个 `nft -f` 事务）。Snell 子进程的 TCP/UDP 主要靠这一层；**节点没有 nft 时 Snell 无法拦截，要写日志并在节点自检（DIAG1）里给 warn 项**。命中数从 nft counter 读增量（set element counter）。
   - 正常停止、卸载时删表；零停机升级切换时不能被旧进程删掉新进程的表。
3. 名单生效时立即断开已有连接：内核 Tracker、Snell 连接（复用现有 Kill 机制）、转发 TCP/UDP 会话。
4. 认证失败统计（`auto_watch` 时）：anytls、socks5、ss2022（TCP）、hysteria2、xray（能可靠拿到来源 IP 的用户不存在错误）。**必须避免以下误判**：
   - REALITY 回落到 dest、TLS/HTTP 普通浏览、诱饵站点访问不算失败；
   - UDP 来源可伪造，ss2022 UDP 解密失败**不计**；hy2 只计 QUIC 握手完成后的认证失败；
   - 客户端在未发数据前断开不算失败（健康检查、探测、TCP ping）；中转节点/主控地址不计。
   内存表有上限（如 1 万 IP，淘汰最旧），不会被扫描打爆。拿不到失败信号的协议（如 Snell）在报告中如实列出。
5. Hello 声明 `ip.block.v1`。
6. 测试：单测；e2e 脚本 `scripts/dev/e2e-ib1.sh` 由 **B 线**写，A 线保证单测 + `scripts/dev/regress.sh f2 sna1 e2 f1` 通过。

### B 线：主控（`internal/master/**`、`migrations/sqlite/00039_ip_blocks.sql`、wire 只增）
1. 表 `ip_blocks`（prefix 唯一）+ `ip_block_nodes`（节点删除级联；删光指定节点后条目**不得**变成全部节点，用显式 `all_nodes` 列）；设置放 settings KV。SQL 只在 store 包。
2. 上线时、条目/设置/节点公网 IP 变更时、条目到期时推送给对应节点；短时间多次变更合并推送（约 500ms）。不 bump 节点配置 revision。
3. 自动封禁判定在主控：滑动窗口内，某 IP 失败次数 ≥ `fail_threshold`，或失败涉及的不同端口数 ≥ `scan_ports` → 写入 auto 条目，`ban_min` 后到期；已有手动条目不覆盖。`LastOK` 在 24 小时内的跳过。`reason` 写明次数/端口数/节点名。写 events，并可触发已有告警通道（新告警类型默认关闭）。
4. hit_count 批量累加落库，不要每条一次事务；过期超过 30 天的 auto 条目自动清理。
5. 备份恢复、配置历史：恢复数据库后要重新推送；审计日志动作 `ip_block.create/update/delete/settings`。
6. `scripts/dev/e2e-ib1.sh`（槽位感知，参照 e2e-sp1/v9c 脚本）：至少覆盖 ss2022 或 vless、端口转发、Snell 三种；屏蔽后新连失败且已有长连接断开；删除后恢复；到期自动恢复；主控停掉后仍拦截；Agent 重启后仍拦截；保护地址 409；开启自动封禁后用错误密码触发；旧 revision 不会覆盖新名单。脚本先写好，等三线合并后联调运行。

### C 线：前端（`web/src/**`）
1. 在「访问控制」页 `/access-rules` 增加标签页：「访问规则」（现有内容）和「IP 屏蔽」。遵循现有设计语言和公共组件，深浅色、390 宽度可用。
2. 列表：IP/网段、归属地（复用现有 IP 归属地展示）、来源（手动/自动）、原因/备注、范围、拦截次数 + 最近拦截、剩余时间、启用开关、操作；搜索、筛选、分页、批量删除。
3. 添加弹窗：多行粘贴 IP/网段（即时校验），范围，时长（1 小时 / 1 天 / 7 天 / 30 天 / 永久 / 自定义），备注；部分失败逐条显示原因。
4. 自动屏蔽设置卡片：开关、阈值、时长、范围、白名单；用一句人话解释会封谁、不会封谁。
5. 一键「屏蔽此 IP」：连接页、用户详情的在线 IP、访问记录的**来源 IP** 处，打开预填的添加弹窗（默认 1 天）。注意不要放在目标 IP 上。弹窗里提醒：同一网络（如公司、校园、运营商共享出口）的其他用户也会被一起屏蔽。
6. 有不支持的节点时显示提示条「以下节点需升级 Agent 才能生效：…」。
7. UI 冒烟脚本加入新标签页和弹窗用例。

## 4. 验收
三线合并后：build / vet / 全仓 `-race` / web build + lint / `e2e-ib1` / UI 冒烟 / 全量回归。CHANGELOG 由 Claude 在合并时写，各线不要改 CHANGELOG。
