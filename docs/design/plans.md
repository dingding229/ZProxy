# 套餐、限额、服务器额度、流量明细、订阅安全（PK / SQ / TD / SEC）

> 状态：已确认（2026-12-07），推翻 DESIGN.md §1「不做：套餐、限额、到期、续费」。
> 参照对象：妙妙屋X 的套餐管理、用户管理、流量明细、系统设置 → 安全。
> 契约改动已由 Claude 完成：`wire.UserCred` 增加 `RateUpBps / RateDownBps / MaxConns`，
> `wire.TrafficItem` 增加 `PeakUpBps / PeakDownBps`，`core.User` 增加同名限速字段。

## 1. 概念

| 名称 | 表 | 说明 |
|---|---|---|
| 套餐模板 | `plans` | 额度、周期、计量方式、限速、包含哪些入站 |
| 用户套餐 | `user_plans` | 某用户持有的一份套餐实例。**一个用户可以持有多份**（同一模板也可多份） |
| 周期用量 | `user_plan_usage` | 每份用户套餐每个计量周期一行：已用字节、周期起止 |
| 服务器额度 | `nodes` 新列 + `node_quota_periods` | 每台服务器的月流量上限、重置日、计量方式 |

### 1.1 套餐模板 `plans`

| 字段 | 说明 |
|---|---|
| name | 唯一 |
| quota_bytes | 每周期额度，0 = 不限量 |
| period_kind | `monthly`（按重置日，每月）/ `days`（每 N 天）/ `none`（不重置，一次性总量） |
| period_days | `days` 时的 N |
| reset_day | `monthly` 时 1–31，0 = 绑定日（以用户套餐开始日为准）；当月没有该日按当月最后一天 |
| count_mode | `both`（上+下）/ `down`（只计下行）/ `up` / `max`（取较大）；另有 `multiplier`（倍率，默认 1.0，如双向 ×2 即 both + 2.0） |
| rate_mbps | 每用户每入站限速，0 = 不限（下发时换算为 byte/s，上下行相同） |
| max_conns | 每用户每入站并发上限，0 = 不限 |
| duration_days | 新开通时默认有效天数，0 = 永久 |
| inbounds | `plan_inbounds(plan_id, inbound_id)`；转发中转入口按其落地入站计（与 F1b 一致） |
| sort、note | |

### 1.2 用户套餐 `user_plans`

| 字段 | 说明 |
|---|---|
| user_id、plan_id | 模板删除前必须先解除所有用户套餐（或提供「迁移到另一模板」） |
| 快照字段 | 开通时从模板复制 quota_bytes、period_*、reset_day、count_mode、multiplier、rate_mbps、max_conns；模板改动**不**自动影响已开通实例，提供「同步到全部实例」操作 |
| starts_at、expires_at | expires_at = 0 表示永久 |
| priority | 同一入站被多份套餐覆盖时，按 priority 升序、再按 id 升序扣费 |
| status | `active` / `exhausted`（本周期用完）/ `expired` / `disabled`（手动停用） |
| warned_80 / warned_100 | 本周期是否已产生 80% / 100% 事件，周期重置时清零 |
| note | |

### 1.3 访问与扣费规则（核心）

1. **有套餐的用户**（存在任意 user_plans 行，不论状态）：能用的入站 = 所有 `active` 套餐的 inbounds 并集。旧的 `inbounds.all_users` / `inbound_users` 对他不再生效。
2. **没有套餐的用户**：保持现有行为（all_users / inbound_users），不限量。这保证升级后现有数据零变化。
3. 流量入库时（`traffic.report` 的每个 TrafficItem），找到该用户覆盖此入站的 `active` 套餐，按 priority 取第一份扣费；按其 count_mode × multiplier 折算后累加到当前周期的 `user_plan_usage`。`traffic_hourly/daily` 原样保留原始上下行（不乘倍率），并新增 `plan_id` 维度？——**不加**：扣费结果只进 usage 表，明细按原始值展示，避免改动现有大表主键。
4. 找不到 active 套餐（如在途连接在套餐刚失效时产生的尾流量）：记到该用户最近失效的那份套餐上，不丢。
5. 下发限速：每个 (用户, 入站) 取第 3 条规则选出的套餐的 rate/max_conns 填入 UserCred。

### 1.4 状态机与定时任务（主控，每分钟 + 每次流量入库后对相关用户）

- `active` → `exhausted`：本周期折算用量 ≥ quota_bytes（quota>0）。
- `active|exhausted` → `expired`：now ≥ expires_at（expires_at>0）。
- `exhausted` → `active`：进入新周期（重置），或管理员加流量 / 重置用量。
- `expired` → `active`：续期（expires_at 延长到未来）。
- 状态变化 → 重新计算受影响节点的期望配置（revision+1）→ 下发后该用户在相关入站上被移除；同时向这些节点发 `conn.kill{user_id}` 断开该用户现有连接（只有当该用户在该节点上已没有任何可用入站时才整用户断开；否则需要按入站断开——见 §5 契约备注）。
- 80% / 100% / 到期前 N 天 / 已到期 → 写 `events` 表（为将来通知推送预留：type、user_id、user_plan_id、node_id、payload_json、created_at）。

### 1.5 续费与调整

管理员操作：续期 N 天 / 按模板默认时长续期、加流量（本周期临时增加额度，记 `extra_bytes`）、重置本周期用量、改到期日、停用/启用、调整 priority、删除。全部写审计日志。

### 1.6 订阅

- `subscription-userinfo` 响应头：upload/download = 用户所有 active 套餐本周期折算用量之和（按 down/up 拆分时用原始值近似即可，写明），total = 有限额套餐额度之和（任一不限量则省略 total），expire = 所有 active 套餐中最晚的到期时间（全部永久则省略）。
- 订阅节点只包含用户当前可用的入站（§1.3 第 1、2 条）。
- 可选（设置项）：节点名追加「剩余流量 / 到期日」信息节点。

## 2. 服务器流量额度（SQ）

- `nodes` 新增：`quota_bytes`（0 = 不限）、`quota_reset_day`（1–31）、`quota_mode`（`both`/`max`/`up`/`down`，默认 both）、`quota_calib_bytes`（校准：本周期起始时已用的偏移，用于接入时对齐服务商面板）、`quota_action`（`none` / `disable_inbounds`）、`renew_price`、`renew_at`（可选，只展示）。
- 数据源：心跳里的网卡累计 `NetRxTotal/NetTxTotal`（开机以来）。主控按相邻两次差值累计到 `node_traffic_daily`（如已有则复用，注意 Agent 重启/机器重启导致计数回绕：差值为负时以新值为增量）。
- 周期用量 = 本周期内 node_traffic_daily 按 quota_mode 合计 + 校准值。`node_quota_periods` 保存往期结余（周期起止、已用、额度）。
- 预测：按近 7 天日均推算到重置日的用量，标出「重置前会用完」与预计用完日期。
- 超额动作 `disable_inbounds`：该节点全部入站暂停下发（revision+1），重置后自动恢复；写 events。

## 3. 流量明细维度（TD）

页面 `/traffic` 重做为多页签，每个页签都支持：本月 / 近 30 天 / 上月 / 自定义区间，节点与用户筛选。

| 页签 | 数据 |
|---|---|
| 按服务器 | 网卡总量（node_traffic_daily）、其中代理流量（traffic_daily 按入站所在节点）、转发流量（forward_traffic_hourly）、出站流量、其他（= 网卡 − 已归属，下限 0）；每日堆叠图；额度与预测（§2） |
| 按用户 | 原始上下行、各套餐本周期折算用量与剩余；每日图；点开看按入站拆分 |
| 按节点（入站） | 每个入站的上下行、用户排行 |
| 连接 IP | 用户 × IP × 天：来源 IP、归属地/运营商（F4 ipgeo）、首次/最后出现、连接数峰值。数据来自 TrafficReport.Online[].IPs（每次上报做去重聚合，表 `user_ip_daily`） |
| 网速峰值 | 用户 × 入站 × 小时的峰值速率（TrafficItem.Peak*，表 `traffic_peak_hourly` 取 max）；节点网卡峰值来自心跳 NetRx/TxBps（按小时取 max，表 `node_peak_hourly`） |
| 转发 | 每条转发规则的流量 |
| 未归属 | 每节点「其他」流量的每日趋势 |

保留策略：小时级 90 天、天级 2 年、user_ip_daily 180 天（设置项可调），由现有清理任务执行。

## 4. 订阅安全（SEC）

| 项 | 说明 |
|---|---|
| 短链接 | 每用户可生成短码 `/s/<code>`（6–10 位 base62，随机，可重置），与长令牌并存；可在设置中关闭长链接 |
| 令牌重置 | 用户级「重置订阅链接」：长令牌、短码一并更换，旧的立即失效 |
| 暴力防护 | 同一 IP 在窗口内无效令牌/短码访问达到 N 次 → 封禁 M 分钟（默认 10 次 / 10 分钟 / 60 分钟），返回 404 与正常不存在无差别；记 events |
| 频率限制 | 同一 IP 窗口内最多 N 次订阅请求（默认 60 次 / 10 分钟），超出 429 |
| 不封禁内网 IP | 开关，默认开：回环 / 私有网段跳过封禁与限频 |
| 仅限代理客户端 | 开关，默认关：UA 不能识别为代理客户端（浏览器、聊天软件预览、空 UA）时返回 403 |
| 封禁列表 | 设置页可查看、手动解封、手动添加 |
| 来源 IP | 一律使用已有的「信任代理头」逻辑取真实 IP |

所有阈值存 settings，修改即时生效。封禁与计数存内存 + 持久化封禁表（重启后封禁仍有效）。

## 5. 契约备注

- 限速在 Agent 内按「用户 × 入站」实现：自研协议（socks5、ss2022、anytls）在 router 层包装 conn；Xray 承载的协议、Hysteria2、Snell（独立进程 / 独立端口）各自找可行方式，实现不了的在报告里列出并在 UI 上标注「该协议不支持限速」。
- `conn.kill` 目前只支持按连接 ID 或整用户。按入站断开可以通过「先下发移除该用户的新配置 → Agent 应用配置时断开被移除用户在该入站上的现有连接」实现——这是 Agent 应用配置时的通用行为要求（用户从入站移除 = 断开其在该入站的连接），不需要新消息类型。PK3 负责确认并补齐所有协议的这一行为。
