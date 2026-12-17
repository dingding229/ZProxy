# ZProxy 数据库结构文档（v0.0.1）

ZProxy 主控使用 SQLite（WAL 模式、`PRAGMA foreign_keys = ON`、`busy_timeout = 5000`），通过 `goose` 管理迁移（`migrations/sqlite/00001_init.sql` 至 `00024_indexes.sql`）。

全局约定：
- 所有时间戳均存 Unix 秒（`INTEGER`），日期对齐字段（`day`/`hour`）按约定存 UTC 整点或配置时区零点 Unix 秒（仅 `outbound_traffic_daily.day` 为 `YYYY-MM-DD` 文本）。
- 布尔值存 `0` / `1`，结构化扩展配置存 `TEXT`（JSON）。
- 敏感凭据（管理员 TOTP 密钥、ACME 私钥、DNS 凭据、证书私钥、出站/WARP 密钥）以 `*_enc` 字段使用主控 `secret.key`（AES-256-GCM）加密存储。

---

## 1. 表清单与用途

### 1.1 管理员与认证

| 表名 | 迁移 | 主键 | 用途 |
|---|---|---|---|
| `admins` | 00001, 00008 | `id` | 管理员账号、bcrypt 密码哈希及 TOTP 两步验证配置 |
| `sessions` | 00001, 00002 | `token_hash` | 管理员登录会话（SHA-256 令牌哈希、来源 IP、过期时间） |
| `admin_recovery_codes` | 00008 | `id` | 管理员 TOTP 一次性恢复码哈希与使用状态 |
| `audit_logs` | 00001 | `id` | 管理操作审计日志（actor、action、target、detail_json、ip） |
| `access_rules` | 00001, 00006 | `id` | 访问控制与审计规则（`match_type` 含 `domain_regex` Go RE2 域名正则；迁移 `00006_default_audit_rules.sql` 幂等内置 5 条全局正则审计规则与 1 条 `protocol=bittorrent` 规则，优先级 1000 起，用户可自由编辑/停用/删除） |
| `settings` | 00001 | `key` | 全局键值设置（时区、面板/订阅地址、备份、保留天数、订阅安全等） |

### 1.2 节点、入站与用户

| 表名 | 迁移 | 主键 | 用途 |
|---|---|---|---|
| `nodes` | 00001, 00002 | `id` | 被控端节点信息、令牌哈希、配置版本（revision/applied_rev）、中转专用地址（`relay_address`）、手工出口 IP（`egress_ips`）、检测到的出口 IP（`reported_ipv4`/`reported_ipv6`）、路由方案、服务器流量额度与网卡计数状态 |
| `inbounds` | 00001, 00002, 00003 | `id` | 节点上的代理入站配置（protocol、listen、port、对外映射端口 `public_port`、settings_json、cert_id） |
| `users` | 00001 | `id` | 代理用户凭据（UUID、ss_key、anytls_pass、socks、snell_psk）、订阅令牌与活跃时间 |
| `sub_nodes` | 00003 / 00005 | `id` | 订阅节点实体：每个入站对应 1 条 `direct` 记录，每条中转转发对应 1 条 `relay` 记录（解析至最终落地 `inbound_id`），含 `name`（自定义名称，空表示使用全局模板，迁移 `00005` 新增）、`visible` 与 `sort` |
| `user_ports` | 00001 | `(inbound_id, user_id)` | 独占端口协议（Snell、SS2022 chacha20）按 `(node_id, port)` 唯一分配的用户端口 |
| `inbound_xhttp_splits` | 00017 | `inbound_id` | `#12` XHTTP 上下行分离绑定关系（明文 XHTTP 入站 → 下行 REALITY 入站） |

### 1.3 套餐与额度

| 表名 | 迁移 | 主键 | 用途 |
|---|---|---|---|
| `plans` | 00001 | `id` | 套餐模板（额度、重置周期、计量模式/倍率、限速、并发上限、默认时长） |
| `plan_sub_nodes` | 00003 | `(plan_id, sub_node_id)` | 套餐模板勾选的订阅节点集合（取代原 `plan_inbounds`；用户仅通过 `active` 套餐获得订阅与节点凭据） |
| `user_plans` | 00020 | `id` | 用户持有的套餐实例（开通时快照模板参数，支持多份、优先级与状态机） |
| `user_plan_usage` | 00020 | `(user_plan_id, period_start)` | 每份用户套餐各计量周期的折算用量与临时加流量（`extra_bytes`） |
| `node_quota_periods` | 00021 | `id` | 服务器流量额度往期结算归档（`UNIQUE(node_id, period_start)`） |
| `events` | 00020, 00021, 00023 | `id` | 系统事件表（套餐/节点额度 80%/100%、到期预警、订阅 IP 封禁等，供未来通知推送） |

### 1.4 端口转发与中转

| 表名 | 迁移 | 主键 | 用途 |
|---|---|---|---|
| `forwards` | 00001, 00002, 00012 | `id` | 节点中转与端口转发规则（`listen`、`send_through` 出口源 IP、`port`、`public_port` 对外映射端口、`port_span`、`relay_inbound_id`、`relay_forward_id`） |
| `forward_traffic_hourly` | 00006 | `(forward_id, hour_ts)` | 转发规则按小时聚合的上下行流量 |
| `forward_conn_logs` | 00006 | `id` | 开启 `conn_log` 的转发规则新连接来源记录 |

### 1.5 出站与分流（E2）

| 表名 | 迁移 | 主键 | 用途 |
|---|---|---|---|
| `outbounds` | 00014 | `id` | 命名出站定义（direct / socks5 / http / node / wireguard，可全局或绑定单节点） |
| `route_sets` | 00014 | `id` | 全局路由方案（默认出站、domain_strategy、sniffing） |
| `route_rules` | 00014 | `id` | 路由方案内的有序分流规则及命中统计（`hit_count`、`last_hit_at`） |
| `warp_accounts` | 00014 | `(outbound_id, node_id)` | WARP 自动注册/导入的节点级账户状态与加密凭据 |
| `geodata` | 00014 | `kind` | `geosite` / `geoip` 数据文件元信息（sha256、size、source_url、fetched_at） |
| `outbound_traffic_daily` | 00014 | `(node_id, outbound_tag, day)` | 按节点、出站标签、日期（`YYYY-MM-DD`）汇总的出站流量 |

### 1.6 证书管理（E4）

| 表名 | 迁移 | 主键 | 用途 |
|---|---|---|---|
| `dns_credentials` | 00011 | `id` | DNS-01 验证凭据（如 Cloudflare API Token 密文） |
| `acme_accounts` | 00011 | `id` | ACME 账户信息与加密私钥（`UNIQUE(directory_url, email)`） |
| `certificates` | 00011 | `id` | 托管 TLS 证书（ACME/上传/自签）、加密私钥、续期状态与下次续期时间 |

### 1.7 订阅与安全（M7 / SEC1）

| 表名 | 迁移 | 主键 | 用途 |
|---|---|---|---|
| `sub_fetches` | 00013 | `id` | 用户订阅拉取历史（每用户自动裁剪保留最近 20 条） |
| `sub_short_codes` | 00023 | `user_id` | 用户订阅短链接码（`/s/<code>`，`code` 唯一） |
| `sub_ip_bans` | 00023 | `id` | 订阅防暴力破解的持久化 IP 封禁表（自动/手动、临时/永久） |

### 1.8 流量、峰值、IP 明细、探测与升级

| 表名 | 迁移 | 主键 | 用途 |
|---|---|---|---|
| `traffic_hourly` | 00001 | `(user_id, inbound_id, hour)` | 代理流量小时聚合表（原始上下行字节） |
| `traffic_daily` | 00001 | `(user_id, inbound_id, day)` | 代理流量天级聚合表（大区间查询主表） |
| `node_traffic_daily` | 00001 | `(node_id, day)` | 节点网卡天级累计流量（来自心跳 `NetRxTotal/NetTxTotal` 差值） |
| `user_ip_daily` | 00022 | `(user_id, day, ip)` | 用户连接来源 IP 天级聚合（首次/最后出现时间、最大并发数） |
| `traffic_peak_hourly` | 00022 | `(user_id, inbound_id, hour)` | 用户 × 入站小时峰值速率（byte/s，max 合并） |
| `node_peak_hourly` | 00022 | `(node_id, hour)` | 节点网卡小时峰值速率（byte/s，max 合并） |
| `probe_targets` | 00009 | `id` | 周期延迟探测目标（节点或自定义 `host:port`） |
| `probe_results` | 00009 | `(node_id, target_id, ts)` | 周期延迟探测结果（丢包、min/avg/max/jitter） |
| `agent_upgrades` | 00012 | `id` | Agent 灰度升级任务状态与结果记录 |

---

## 2. 保留与清理策略

主控 `cmd/master/main.go` 中的每日定时任务及各模块自带清理机制覆盖如下：

| 表名 | 保留期 | 清理机制 / 配置项 |
|---|---|---|
| `traffic_hourly` | 默认 90 天 | `CleanupTrafficDimensions`（设置项 `traffic_hourly_keep_days`，7–3650） |
| `forward_traffic_hourly` | 默认 90 天 | 同上（`traffic_hourly_keep_days`） |
| `traffic_peak_hourly` | 默认 90 天 | 同上（`traffic_hourly_keep_days`） |
| `node_peak_hourly` | 默认 90 天 | 同上（`traffic_hourly_keep_days`） |
| `traffic_daily` | 默认 730 天（2 年） | `CleanupTrafficDimensions`（设置项 `traffic_daily_keep_days`，30–3650） |
| `node_traffic_daily` | 默认 730 天（2 年） | 同上（`traffic_daily_keep_days`） |
| `outbound_traffic_daily` | 默认 730 天（2 年） | 同上（`traffic_daily_keep_days`） |
| `user_ip_daily` | 默认 180 天 | `CleanupTrafficDimensions`（设置项 `user_ip_daily_keep_days`，7–3650） |
| `forward_conn_logs` | 默认 7 天 | `CleanupOldForwardConnLogs`（设置项 `access_log_keep_days`） |
| `probe_results` | 30 天 | `CleanupOldProbeResults` |
| `sessions` | 过期即清 | `authSvc.StartSessionCleanup`（`DeleteExpiredSessions`） |
| `sub_fetches` | 每用户最近 20 条 | `RecordSubFetch` 写入时事务内自动裁剪 |
| `sub_ip_bans` | 临时封禁过期即清 | `PruneExpiredSubIPBans`（永久封禁 `expires_at = 0` 保留） |
| `events` | 当前永久保留 | store 已提供 `CleanupOldEvents(ctx, cutoff)`，待主控定时任务按需接入 |
| `audit_logs` | 当前永久保留 | 审计记录默认不自动删除 |

---

## 3. ER 关系（文字版）

```text
admins (1) ──< sessions (N)                     [ON DELETE CASCADE]
admins (1) ──< admin_recovery_codes (N)         [ON DELETE CASCADE]

route_sets (1) ──< route_rules (N)              [ON DELETE CASCADE]
route_sets (1) ──< nodes (N)                    [ON DELETE SET NULL]

nodes (1) ──< inbounds (N)                      [ON DELETE CASCADE]
nodes (1) ──< forwards (N)                      [ON DELETE CASCADE]
nodes (1) ──< user_ports (N)                    [ON DELETE CASCADE]
nodes (1) ──< outbounds (N, nullable)           [ON DELETE CASCADE]
nodes (1) ──< warp_accounts (N)                 [ON DELETE CASCADE]
nodes (1) ──< outbound_traffic_daily (N)        [ON DELETE CASCADE]
nodes (1) ──< probe_targets (N, nullable)       [ON DELETE CASCADE]
nodes (1) ──< probe_results (N)                 [ON DELETE CASCADE]
nodes (1) ──< agent_upgrades (N)                [ON DELETE CASCADE]
nodes (1) ──< node_quota_periods (N)            [ON DELETE CASCADE]

certificates (1) ──< inbounds (N, cert_id)      [RESTRICT / NO ACTION]
acme_accounts (1) ──< certificates (N)          [ON DELETE SET NULL]
dns_credentials (1) ──< certificates (N)        [ON DELETE SET NULL]

inbounds (1) ──< sub_nodes (N)                  [ON DELETE CASCADE]
inbounds (1) ──< user_ports (N)                 [ON DELETE CASCADE]
inbounds (1) ──< forwards (N, relay_inbound_id) [ON DELETE CASCADE]
inbounds (1) ──< outbounds (N, target_inbound)  [ON DELETE SET NULL]
inbounds (1) ─── inbound_xhttp_splits (0..1)    [inbound_id: CASCADE; download_inbound_id: RESTRICT]

forwards (1) ──< sub_nodes (0..1, forward_id)   [ON DELETE CASCADE]
forwards (1) ──< forward_traffic_hourly (N)     [ON DELETE CASCADE]
forwards (1) ──< forward_conn_logs (N)          [ON DELETE CASCADE]

outbounds (1) ──< warp_accounts (N)             [ON DELETE CASCADE]
probe_targets (1) ──< probe_results (N)         [ON DELETE CASCADE]

plans (1) ──< plan_sub_nodes (N)                [ON DELETE CASCADE]
sub_nodes (1) ──< plan_sub_nodes (N)            [ON DELETE CASCADE]
plans (1) ──< user_plans (N)                    [ON DELETE RESTRICT]

users (1) ──< user_ports (N)                    [ON DELETE CASCADE]
users (1) ──< user_plans (N)                    [ON DELETE CASCADE]
users (1) ──< sub_fetches (N)                   [ON DELETE CASCADE]
users (1) ─── sub_short_codes (0..1)            [ON DELETE CASCADE]
users (1) ──< outbounds (N, via_user_id)        [ON DELETE SET NULL]

user_plans (1) ──< user_plan_usage (N)          [ON DELETE CASCADE]
```

> **无外键历史表**（故意不加外键约束，避免删除用户/入站/节点时误删历史账单与审计）：
> `traffic_hourly`、`traffic_daily`、`node_traffic_daily`、`user_ip_daily`、`traffic_peak_hourly`、`node_peak_hourly`、`audit_logs`、`events`。

---

## 迁移 00009：用户外部代理来源与缓存（`00009_user_ext_sources.sql`）

- **`user_ext_sources`**：存储用户门户配置的外部代理来源（`id`, `user_id` FK `ON DELETE CASCADE`, `kind` `'url'|'manual'`, `name`, `url_enc`, `content_enc`, `ua_mode`, `enabled`, `sort`, `options_json`, `refresh_interval_min`, `last_fetch_at`, `last_status`, `last_error`, `node_count`, `skipped_count`, `created_at`, `updated_at`）。其中 `url_enc` 与 `content_enc` 使用主控 `secret.key` 派生子密钥（`ext-sources`）经 AES-256-GCM 加密。索引 `idx_user_ext_sources_user_sort (user_id, sort ASC, id ASC)`。
- **`user_ext_cache`**：`source_id` 为主键（FK `user_ext_sources(id) ON DELETE CASCADE`），存储 `fetched_at`、`parsed_json_enc`（加密后的解析节点与跳过节点 JSON）与 `etag`。
- **`users` 新增列**：
  - `ext_sources_allowed TEXT NOT NULL DEFAULT 'inherit'`（`inherit` / `allow` / `deny`）
  - `ext_merge_enabled INTEGER NOT NULL DEFAULT 0`
  - `ext_merge_position TEXT NOT NULL DEFAULT 'after'`（`before` / `after`）

### `user_sub_order`（迁移 `00011_user_sub_order.sql`）
- `user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE`
- `item_key TEXT NOT NULL`（稳定节点键：ZProxy 直连 `zp:d:<inbound_id>`、中转 `zp:r:<inbound_id>:<forward_id>`；外部节点 `ext:<source_id>:<fingerprint>`）
- `position INTEGER NOT NULL`
- 主键 `(user_id, item_key)`，索引 `idx_user_sub_order_user_pos(user_id, position ASC)`。

---

## 迁移 00014 & 00015：外部入口与单用户绑定（`00014_ext_entries.sql`、`00015_ext_entry_user.sql`）

- **`ext_entries`**：存储未安装 Agent 的外部服务器转发入口。
  - `id INTEGER PRIMARY KEY AUTOINCREMENT`
  - `inbound_id INTEGER NULL REFERENCES inbounds(id) ON DELETE CASCADE`
  - `forward_id INTEGER NULL REFERENCES forwards(id) ON DELETE CASCADE`（与 `inbound_id` 二选一非空）
  - `user_id INTEGER NULL REFERENCES users(id) ON DELETE CASCADE`（迁移 `00015` 新增；`NULL` 表示整段转发，非空表示仅转发该用户在端口段落地入站上的独占端口；删除用户时级联删除）
  - `name`、`host`、`port`（`1..65535`）、`source_ips`、`enabled`、`remark`、`created_at`、`updated_at`
  - 索引：`idx_ext_entries_inbound_host_port`、`idx_ext_entries_forward_host_port`、`idx_ext_entries_inbound_id`、`idx_ext_entries_forward_id`、`idx_ext_entries_user_id (user_id) WHERE user_id IS NOT NULL`。
- **`sub_nodes`**：扩展 `kind` 支持 `'external'` 并新增 `ext_entry_id INTEGER NULL REFERENCES ext_entries(id) ON DELETE CASCADE` 与唯一索引 `idx_sub_nodes_external_entry`。
