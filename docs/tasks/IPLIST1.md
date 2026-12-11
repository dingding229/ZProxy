# IPLIST1：IP 名单屏蔽 + 封禁合并管理 + 两处前端修复

三条线：A = Agent（.wt/w1，分支 ipl-agent）、B = 主控（.wt/w3，分支 ipl-master）、C = 前端（.wt/w6，分支 ipl-web）。
硬性规则见 AGENTS.md。本任务允许改 `internal/wire/wire.go`，**只增不改**，A、B 两线照第 3 节原文各自添加，内容必须一致。
不改 CHANGELOG，不提交 git，不引入新依赖。

## 1. 修复（最优先）

### 1.1 用户门户路径与后台页面重名
现象：开启状态页、自定义后台路径后，把用户门户路径设为 `/users`，打开显示「页面不存在」。
原因：前端 `detectCustomAdminSegment` 用 `KNOWN_SPA_SEGMENTS` 猜路径，`users` 等后台路由名被当成根路径后台。后端本身正常。

约定：主控输出 SPA 首页 HTML 时，按请求路径在 `<head>` 注入一个标记，前端以标记为准，不再猜。
```html
<meta name="zproxy-app" content="portal" data-prefix="/users">
<meta name="zproxy-app" content="admin" data-prefix="/my-admin">
```
- 请求命中非根 portal_path（等于它或在它之下）→ portal；命中非根 admin_path → admin。其余不注入。`data-prefix` 不含 base_path。
- B：注入实现、正确转义；这种 HTML 响应不得被缓存（`Cache-Control: no-cache`，ETag 须随内容变化）；单镜像 nginx 路径确认也走主控注入。
- B：admin_path 为 `/` 时，portal_path 首段不得与后台路由重名（名单见 http.ts 的 KNOWN_SPA_SEGMENTS），保存返回 400 和清楚的中文原因；反过来把 admin_path 改回 `/`、配置回滚、`-reset-admin-path` 也要处理：前两者拒绝，CLI 把冲突的 portal_path 一并重置为 `/` 并打印说明。admin_path 为自定义路径时任何合法 portal_path 都允许。
- C：有标记时，`data-prefix` 即前缀，`content` 决定是门户还是后台；没有标记时保持现有逻辑（Vite 开发、旧主控）。门户子路径（登录、刷新、退出、未登录跳转）都要正确。同理 admin_path 设为 `/nodes` 之类也要能用。
- 测试：portal_path=/users 且 admin_path=/my-admin1，以及 admin_path=/nodes，在单镜像 + 状态页开启下端到端可登录、可刷新、可退出。e2e 加进 `e2e-v9h.sh` 或状态页的现有脚本。

### 1.2 出站类型卡片「推荐」标签
`web/src/components/routing/OutboundModeFields.tsx`：标签被挤成竖排两行的圆块。改成不换行、不收缩（`whitespace-nowrap shrink-0`）的小标签；标题过长时标题换行，标签仍为单行并与标题首行对齐。检查其他同类标签有没有同样问题，一并修。

## 2. 名单屏蔽：功能说明

「名单」是成批的 IP 段，与 IPBLOCK1 的单条屏蔽并存、互不影响。三种来源：
- `country`：按国家/地区（可多选），由主控内置 IP 库（ip2region xdb v4/v6）生成。港澳台按现有 `ResolveCountryCode` 单独成项。
- `asn`：按运营商（ASN，可多选，支持按名称或编号搜索），由内置 ASN 库生成。
- `url`：订阅外部黑名单，按 `refresh_hours`（1–168，默认 24）定时拉取。

每个名单有：名称、启用、处理方式 `block`（拦截）/ `observe`（只统计不拦截）、生效节点（空 = 全部）。
优先级：IPBLOCK1 的 Allow（白名单、节点 IP、私网、主控对端）永远不拦。只作用于 ZProxy 的监听端口。

URL 名单要求：
- 格式：每行一个 IP / CIDR / `a-b` 区间，支持 `#`、`;` 注释与行尾说明（Spamhaus DROP、FireHOL netset 能直接用）。
- 仅 http/https；连接时拒绝回环、私网、链路本地等地址（防 SSRF，含重定向，最多 3 跳）；超时 30 秒；正文上限 10 MiB。
- 丢弃私网/保留段及宽于 IPv4 /8、IPv6 /16 的条目。
- 拉取失败、解析结果为空、或比上次少 90% 以上：保留旧内容并记 `last_error`，不清空。
- 日志与错误信息里的 URL 去掉查询串与用户信息。

数量上限：单个名单、单个节点合计各 100000 条（合并相邻/重叠段之后）。超限时拒绝保存（country/asn）或记错误保留旧内容（url）。A 线实测内存与耗时，如果 100000 条会让 nft 用户态超过 256 MiB 或加载超过 30 秒，在报告里给出建议上限。

## 3. 契约

### 3.1 wire（只增）
```go
// 消息
TypeIPListApply  Type = "ip_list.apply"  // M→A 下发 IP 名单清单（IPLIST1）
TypeIPListReport Type = "ip_list.report" // A→M 上报名单状态与命中（IPLIST1）
// 能力
CapIPList = "ip.list.v1" // 支持国家/运营商/订阅名单屏蔽（IPLIST1）

// IPListApply 为某节点当前应生效的全部名单，Agent 整体替换；正文按 SHA256 走 HTTP 下载。
type IPListApply struct {
	Revision int64        `json:"revision"`
	Lists    []IPListSpec `json:"lists"`
}
type IPListSpec struct {
	ID      int64  `json:"id"`
	SHA256  string `json:"sha256"`            // 正文（未压缩）的 hex
	Count   int    `json:"count"`             // 条数
	Observe bool   `json:"observe,omitempty"` // true = 只统计不拦截
}
type IPListReport struct {
	Time     int64          `json:"time"`
	Revision int64          `json:"revision"`           // 已处理的清单版本
	State    string         `json:"state"`              // ok | userspace_only | error
	Error    string         `json:"error,omitempty"`    // 最多 300 字符
	Hits     []IPListHit    `json:"hits,omitempty"`     // 增量
}
type IPListHit struct {
	ListID   int64 `json:"list_id"`
	Count    int64 `json:"count"`   // 连接尝试
	Packets  int64 `json:"packets,omitempty"`
	LastSeen int64 `json:"last_seen"`
}
```
### 3.2 Agent 下载正文
`GET <主控 base>/api/agent/ip-lists/{sha256}`，鉴权与 `/api/agent/ws` 完全相同（同一令牌、同一请求头）。
返回 `text/plain`：每行一个规范化 CIDR，先 v4 后 v6，各自升序、互不重叠，`\n` 结尾；按 Accept-Encoding 可 gzip。
只能下载当前分配给该节点的名单，否则 404。未认证时与 `/api/agent/ws` 一致（状态页开启则伪装 404）。

### 3.3 REST（管理员）
- `GET /api/ip-lists` → `{"items":[IPList]}`
- `POST /api/ip-lists`、`PATCH /api/ip-lists/{id}`、`DELETE /api/ip-lists/{id}`（返回 IPList / 204）
- `POST /api/ip-lists/{id}/refresh` → IPList（url 立即拉取；country/asn 重新生成）
- `POST /api/ip-lists/preview`（body 同新建）→ `{"prefix_count_v4","prefix_count_v6","online_ips","users":[{"id","name"}],"samples":["1.2.3.0/24"]}`：`users` 为近 30 天用过名单内 IP 的用户（最多 20 个，另给 `user_total`），`online_ips` 为当前在线且落在名单内的 IP 数。
- `GET /api/ip-lists/countries` → `{"items":[{"code","name"}]}`；`GET /api/ip-lists/asns?q=` → `{"items":[{"asn","name"}]}`（最多 50）
- `GET /api/ip-lists/nodes` → `{"items":[{"node_id","node_name","online","supported","state","error","revision","target_revision","updated_at"}]}`，state 另有 `pending`、`unsupported`。
```
IPList = {id,name,kind,country_codes[],asns[{asn,name}],url,refresh_hours,action,enabled,node_ids[],
 prefix_count_v4,prefix_count_v6,last_fetch_at,last_success_at,last_error,
 hit_count,hit_packets,last_hit_at,created_at,updated_at}
```
### 3.4 REST（合并管理）
- `GET /api/kicked-ips` → `{"items":[{"user_id","user_name","ip","expires_at"}]}`；`DELETE /api/kicked-ips?user_id=&ip=` → 204，立即对所有节点生效。
- `GET /api/ip-blocks/lookup?ip=` →
 `{"ip","node_blocks":[IPBlock],"lists":[{"id","name","action","enabled"}],"sub_bans":[现有结构],"kicks":[同上],"candidates":[现有结构],"allow":"白名单/节点 IP/私网等命中说明，空=没有","known_users":[{"id","name"}]}`
 输入可为单个 IPv4/IPv6；包含该 IP 的网段都算命中。

## 4. A 线（Agent）
1. 收到 IPListApply 后下载缺失的正文，校验 SHA256 与条数，落盘 `<数据目录>/ip-lists/<sha>.txt`（原子写），清理不再引用的文件；清单本身也落盘，Agent 重启、主控断连时照常生效。下载失败指数退避重试，期间保留旧名单。Revision 处理沿用 IPBLOCK1 的做法（注意主控恢复旧备份导致版本回退）。
2. 用户态：名单编译成有序区间，二分查找，不可变快照 + 原子替换；接入 Blocker 现有检查点，Allow 优先。名单切换后，属于拦截名单的已有连接要断开（observe 不断）。观察名单命中只计数；一个 IP 命中多个名单时，计在第一个 block 名单上，没有则计第一个 observe 名单。
3. nftables：独立表 `inet zproxy_iplist`，与 `zproxy_ipblock` 互不影响；只匹配 ZProxy 监听端口；Allow 在前。
   - 每个名单一组集合，名字带 sha 前缀；名单内容变化只重建该名单的集合：先装入新集合，再一个事务切换规则并删旧集合。未变化的名单不重装。差异 ≤ 2000 条时可直接增删元素。端口变化只更新端口集合，不重装名单。
   - 失效保护：不给几万个元素逐个续租。用一个小集合 `lease`（如 `type inet_proto`，元素 tcp、udp 带 15 分钟超时），所有规则先要求 `meta l4proto @lease`，每 5 分钟在一个事务里刷新。Agent 停止后 15 分钟自动失效。回滚/降级时与 ipblock 表一样删除，零停机升级时交接方式也一致。
   - 无 nft 或加载失败：状态 `userspace_only` / `error`，用户态仍生效。
   - 每个名单独立计数（SYN / UDP 新流计 Count，丢包计 Packets）。用户态与 nft 不能重复计同一次连接。
4. 每 10 秒按增量上报；状态变化立即上报。会话重连后重新上报一次状态。
5. 单测 + `-race`；新写 `scripts/dev/e2e-ipl1.sh` 的 Agent 部分可先用 mock 主控；给出 10 万条的内存/耗时实测，并测 4 核小内存下用户态单次查找耗时。现有 `ib1`、`f2`、`sna1` 回归通过。

## 5. B 线（主控）
1. 1.1 的主控部分（先做）。
2. 迁移 `00041_ip_lists.sql`；store 按领域分文件；命中/抓取状态更新不产生配置变更历史，名单增删改要有审计和变更历史（参照 ip_blocks）。
3. 名单生成：遍历 xdb v4/v6 与 ASN 库得到区间 → 合并 → CIDR。结果放 `<数据目录>/ip-lists/<sha>.txt`，引用计数清理。IP 库更新（`SetOnUpdated`）后自动重新生成 country/asn 名单，内容没变就不下发。生成放后台，不阻塞请求与启动；同一时间只跑一个。数据库恢复（OnDatabaseRestored）后缺文件要能自动重建。
4. 下发：能力门控、按节点范围、防抖、版本持久化且单调，复用 ip_block_manager 的思路；节点上线时补发。
5. 3.3、3.4 全部接口 + URL 拉取的 SSRF 防护（用连接期 IP 校验，不是先解析再连）。
6. 取消踢出：`kicked` 在 Hub 内存里，删除后立即下发策略。
7. 单测 + `-race`；`scripts/dev/e2e-ipl1.sh`（联调时由 B 负责整合）。

## 6. C 线（前端）
1. 1.1 前端部分与 1.2（先做）。
2. 「访问控制 → IP 屏蔽」改成合并管理页。页面结构：
   - 顶部「查 IP」：输入 IP 回车，展示它在各处的状态（节点屏蔽、名单、订阅封禁、踢出、待确认、是否白名单、关联用户），每条可直接解除；都没有时显示「未被任何规则屏蔽」并给「屏蔽」按钮。
   - 二级标签（带数量）：**节点屏蔽**（现有列表）｜**名单**（新）｜**订阅封禁**（从设置页搬来，含手动封禁）｜**踢出的 IP**（新）｜**待确认**（现有卡片）｜**设置**（自动屏蔽设置）。当前标签写进 URL，可刷新、可直达；390px 下标签横向滚动，不撑宽页面。
   - 设置页「订阅安全」只留设置项，列表换成一行「查看封禁列表」链接。
   - 每个标签一句话说明它拦的是什么：节点屏蔽/名单拦「连节点」，订阅封禁拦「拉订阅」，踢出是「某用户的某个 IP 暂时断开」。避免用户混淆。
3. 名单标签：列表（名称、类型、内容摘要、条数、处理方式、生效节点、命中、更新时间/错误、开关、操作）；桌面用表格，手机用卡片。
   新建/编辑弹窗：先选类型（国家/运营商/订阅链接）。国家多选带搜索和国旗；运营商远程搜索多选；订阅链接给两个预设：Spamhaus DROP `https://www.spamhaus.org/drop/drop.txt`、FireHOL Level 1 `https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset`。
   保存前调 preview：显示条数；`users`/`online_ips` 非 0 时明确警告「会影响这些用户」并列名字，要再次确认。
   节点状态：有节点未生效（不支持/出错/等待）时顶部提示，列出节点和原因；`userspace_only` 说明「已生效，但系统没有 nftables，由 Agent 拦截」。
4. 沿用现有设计语言与公共组件，说明文字简短口语，不出现 sha、revision 之类内部词。
5. build / lint / UI 冒烟（新接口可先模拟，联调再改真实后端），给 1440 与 390 宽度截图。

## 7. 验收
- `/users` 场景、「推荐」标签按第 1 节通过。
- 国家/ASN/URL 名单：拦截生效、observe 不拦只计数、白名单优先、停 Agent 后自动失效、断主控后仍生效、名单更新无空窗。
- 合并管理：四处的封禁都能在一个页面查看与解除。
- 现有 ib1、f2、sna1、sec1、ui 回归不退化。

## 8. 补充：ASN 屏蔽
- 名单类型「运营商」在界面上叫「ASN / 运营商」。除搜索外，可直接粘贴编号：`AS13335`、`13335`，逗号/空格/换行分隔，批量识别。库里没有的编号提示「没有查到对应的 IP 段」，不加入。
- 「查 IP」结果显示该 IP 的 ASN 与名称，并给「屏蔽整个 ASN」按钮：打开新建名单弹窗，类型、编号、名称已填好，照常走 preview 与影响确认。已有名单包含该 ASN 时改为显示「已在名单 xxx 中」。
- 契约补充：`GET /api/ip-blocks/lookup` 增加 `"asn":{"asn":13335,"name":"..."}|null`；`GET /api/ip-lists/asns?asns=13335,4134` 按编号批量精确查询，返回同结构，另加 `prefix_count`。
- 名单列表里 ASN 显示为「AS13335 Cloudflare」。
