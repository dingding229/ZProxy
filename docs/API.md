# ZProxy HTTP API 文档（v0.0.1）

本文档汇总 ZProxy 主控（`zproxy-master`）对外提供的全部 HTTP 接口，按业务领域分节，并合并了原有分散的专题 API 文档（`plans`、`sec`、`sq`、`td`、`e2`、`rel2`）。

---

## 目录

1. [通用约定](#1-通用约定)
2. [健康检查与元信息](#2-健康检查与元信息)
3. [管理员认证、会话与两步验证](#3-管理员认证会话与两步验证)
4. [节点与服务器流量额度](#4-节点与服务器流量额度)
5. [入站管理与密钥工具](#5-入站管理与密钥工具)
6. [端口转发与中转入口](#6-端口转发与中转入口)
7. [用户管理](#7-用户管理)
8. [套餐、用户套餐与事件](#8-套餐用户套餐与事件)
9. [订阅输出与订阅安全](#9-订阅输出与订阅安全)
10. [证书管理、DNS 凭据与 ACME](#10-证书管理dns-凭据与-acme)
11. [出站、分流路由方案与 GeoData](#11-出站分流路由方案与-geodata)
12. [实时连接、统计概览与多维度流量明细](#12-实时连接统计概览与多维度流量明细)
13. [延迟探测与 REALITY 探测](#13-延迟探测与-reality-探测)
14. [系统设置、审计日志、备份与 IP 归属地](#14-系统设置审计日志备份与-ip-归属地)
15. [Agent 发布源、升级、安装脚本与 WebSocket](#15-agent-发布源升级安装脚本与-websocket)

---

## 1. 通用约定

### 1.1 路由根路径与反代
主控内部所有路由一律以 `/` 为根；若部署在子路径（`base_path`）下，由前置反向代理（如 Nginx）剥离 `base_path` 后转发。真实客户端 IP 仅当直连来源位于 `trusted_proxies` 中时才采信 `X-Forwarded-For`（取最右侧不可信地址）或 `X-Real-IP`。

### 1.2 认证与 CSRF 防护
- **管理接口**（`/api/*`，除 `/api/auth/login`、`/api/auth/login/totp`、`/api/agent/ws` 外）：必须携带管理员会话 Cookie（`zproxy_session`，`HttpOnly`、`SameSite=Lax`）。未登录或会话过期返回 `401 unauthorized`。
- **写操作 Content-Type**：所有 `POST` / `PUT` / `DELETE` 管理接口必须携带 `Content-Type: application/json`，否则返回 `415 unsupported_media_type`。
- **备份上传恢复例外**：`POST /api/backups/restore` 支持 `multipart/form-data`，此时必须额外携带请求头 `X-ZProxy-Request: 1`，否则返回 `403 csrf_required`。
- **公开接口**：`/healthz`、`/sub/{token}`、`/s/{code}`、`/dl/*` 免管理员登录；`/api/agent/ws` 使用节点令牌认证。

### 1.3 统一错误响应格式
除下载/流式接口外，所有 API 均返回 JSON。错误响应统一为：

```json
{
  "error": {
    "code": "bad_request",
    "message": "human-readable error message"
  }
}
```

常见状态码与错误码：
- `400 bad_request` / `outbound_loop` / `incompatible_release` / `needs_reentry`：参数校验或业务前置条件失败
- `401 unauthorized`：未登录或会话失效
- `403 forbidden` / `csrf_required`：权限或策略拒绝
- `404 not_found`：资源不存在
- `409 conflict` / `port_conflict` / `plan_in_use` / `outbound_in_use` / `route_set_in_use` / `cert_in_use` / `inbound_in_use` / `node_offline` / `agent_upgrade_required`：状态或引用冲突（部分 `409` 响应会在顶层附带冲突引用详情，如 `refs`、`inbounds`、`node_ids`）
- `415 unsupported_media_type`：缺少 `application/json`
- `429 rate_limited`：触发频率限制
- `500 internal_error` / `503 unavailable`：服务内部或依赖未就绪错误

### 1.4 分页与时间格式
- 所有时间戳均为 Unix 秒（`int64`）。
- **游标分页**（审计日志、登录历史、转发连接日志）：`?limit=<int>&before_id=<int64>`，按 `id DESC` 返回。
- **偏移分页**（事件列表、用户来源 IP 明细）：`?limit=<int>&offset=<int>`，响应附带 `total`。

### 1.5 敏感字段与审计
- 私钥、密码、密钥等敏感字段在所有 `GET` 响应中脱敏或省略（仅在一次性生成/创建接口返回明文，如节点令牌、密钥对生成、自签证书）；编辑接口未提交新密钥时保留原值。
- 所有改变系统状态的管理写操作均记录审计日志（`GET /api/audit-logs`）。

---

## 2. 健康检查与元信息

### `GET /healthz`（公开）
健康检查，返回 `200 OK`：
```json
{ "ok": true }
```

### `GET /api/meta`
返回主控版本、通信协议版本与内置 Agent 版本（用于侧栏与「关于」页展示）。

响应 `200 OK`：
```json
{
  "version": "v0.0.1",
  "commit": "abc1234",
  "protocol_version": 1,
  "bundled_agent_version": "v0.0.1",
  "build_time": "2026-12-08T00:00:00Z"
}
```
> `commit` 在未注入（`"unknown"`）时省略；`build_time` 为 UTC RFC3339 构建时间（未注入时省略）；无内置 Agent 时 `bundled_agent_version` 为 `""`。

---

## 3. 管理员认证、会话与两步验证

| 方法与路径 | 说明 |
|---|---|
| `POST /api/auth/login` | 用户名密码登录（公开）。未启用 TOTP 直接下发会话 Cookie 并返回用户信息；已启用 TOTP 返回 `{"totp_required": true, "challenge_token": "..."}`。 |
| `POST /api/auth/login/totp` | 两步验证第二步登录（公开），提交 `{"challenge_token": "...", "code": "123456"}`（支持 6 位 TOTP 码或 8 位恢复码）。 |
| `POST /api/auth/logout` | 退出当前会话并清除 Cookie。 |
| `GET /api/auth/me` | 获取当前登录管理员信息（`username`、`must_change_password`、`totp_enabled` 等）。 |
| `PUT /api/auth/password` | 修改密码：`{"old_password": "...", "new_password": "..."}`（长度 ≥ 8）。 |
| `GET /api/auth/sessions` | 列出当前管理员的所有活跃会话（标注 `current: true`）。 |
| `DELETE /api/auth/sessions/{id}` | 吊销指定会话。 |
| `POST /api/auth/sessions/revoke-others` | 吊销除当前会话外的全部其他会话。 |
| `POST /api/auth/totp/setup` | 生成新的 TOTP 密钥与 `otpauth://` URI（尚未启用）。 |
| `POST /api/auth/totp/enable` | 校验一次性验证码并启用 TOTP，返回一次性恢复码列表 `recovery_codes`。 |
| `POST /api/auth/totp/disable` | 校验当前密码（与验证码）后关闭 TOTP。 |
| `POST /api/auth/totp/recovery-codes` | 重新生成恢复码（旧恢复码立即失效）。 |
| `GET /api/auth/login-history` | 查询管理员登录历史，支持 `?limit=50&before_id=<id>`。 |

登录示例：
```json
// POST /api/auth/login 请求
{ "username": "admin", "password": "your-password" }

// 200 OK（未开启 TOTP）
{
  "admin": {
    "id": 1,
    "username": "admin",
    "must_change_password": false,
    "totp_enabled": false
  }
}
```

---

## 4. 节点与服务器流量额度

| 方法与路径 | 说明 |
|---|---|
| `GET /api/nodes` | 列出全部节点（含在线状态、心跳摘要、转发数、升级状态、额度摘要 `quota`、`route_set_id`、`capabilities`、`local_addrs`（Agent 上报的本机可用出口 IPv4/IPv6 列表，含 `ip`/`iface`/`family`/`scope`）、`warp_statuses`、中转地址 `relay_address`、手工出口 IP `egress_ips`、检测到的出口 IP `reported_ipv4`/`reported_ipv6`、手动地区 `country_code` 与只读生效地区 `effective_country_code`）。 |
| `POST /api/nodes` | 创建节点（`201 Created`），可选 `egress_ips`（逗号/换行分隔 IPv4/IPv6，逐项校验合法性并自动规范化去重排序，非法返回 `400 invalid_egress_ips`）、`country_code`（空串=自动按 IP 归属地，否则为两位 ISO 3166-1 alpha-2 代码，大小写不敏感存大写，非法返回 `400 invalid_country_code`）；返回节点详情及**一次性明文** `token`、`install_command`、`install_command_insecure`、`uninstall_command`、`install_command_openwrt`、`install_command_openwrt_insecure`、`uninstall_command_openwrt`。 |
| `GET /api/nodes/{id}` | 获取单个节点详情（含 `install_command*` / `install_command_openwrt*` / `uninstall_command*`、`relay_address`、`egress_ips`、`local_addrs`、`reported_ipv4`/`reported_ipv6`、`country_code` 与只读 `effective_country_code`：手动优先，否则按 IP 归属地，查不到为空）。 |
| `PUT /api/nodes/reorder` | 批量调整全部服务器节点的面板显示顺序（`{"ids":[3,1,2]}`）。`ids` 必须为当前全部节点 ID 的排列（空、重复、非正数返回 `400`；期间节点集合已变化返回 `409`，不写入数据）；单事务仅更新 `sort` 变化行（`1..N`），不动 `revision`/`applied_rev`，不下发配置，不写逐节点配置历史，有变更时写一条 `node.reorder` 审计日志（含 `count`）；不影响订阅内容与订阅节点顺序。 |
| `PUT /api/nodes/{id}` | 更新节点名称、地址、`relay_address`、`egress_ips`（支持逗号/换行分隔的多个 IPv4/IPv6，自动去重排序，非法返回 `400 invalid_egress_ips`；变更后自动向全节点推送更新后的 IP 封禁白名单）、备注、`country_code`（空串恢复自动，两位 ISO 3166-1 alpha-2 覆盖地区；非法返回 `400 invalid_country_code`；变更地区或节点名时同事务自动更新该节点下仍为自动格式的入站名称并记录配置历史）、启用状态、额度配置、续费信息、`route_set_id`（`null` 解绑；旧 Agent 返回 `409 agent_upgrade_required`；成环返回 `400 outbound_loop`）。 |
| `DELETE /api/nodes/{id}` | 删除节点（级联清理入站、转发与状态，并断开在线 Agent）。 |
| `POST /api/nodes/{id}/token` | 重置节点令牌，返回新的一次性明文 `token` 与 Linux / OpenWrt 安装及卸载命令，并踢出旧连接。 |
| `GET /api/nodes/{id}/status` | 获取节点最近一次心跳与 `config.result` 应用结果。 |
| `GET /api/nodes/{id}/metrics` | 获取节点最近 60 分钟心跳指标序列（CPU、内存、连接数、网卡速率）。 |
| `POST /api/nodes/{id}/resync` | 强制递增 `revision` 并立即向在线节点重新下发配置。 |
| `GET /api/nodes/{id}/conns` | 实时拉取该节点当前活跃连接列表（向 Agent 发起 `conn.list`）。 |
| `POST /api/nodes/{id}/conns/kill` | 断开该节点上的连接：`{"user_id": 2}` 或 `{"conn_id": "..."}`。 |
| `GET /api/nodes/{id}/logs` | SSE 实时日志流（`text/event-stream`），查询参数 `?source=agent|access&lines=200`（`lines` 上限 1000）；节点离线返回 `409 node_offline`。 |
| `GET /api/nodes/{id}/quota` | 获取节点服务器流量额度详情（配置、本周期统计、每日明细、耗尽预测、往期归档）。 |
| `POST /api/nodes/{id}/quota/reset` | 通过调整 `quota_calib_bytes` 清零本周期计量用量（保留每日历史明细）；若此前因超额暂停入站，自动恢复并推送配置。 |
| `POST /api/nodes/{id}/diag` | 触发节点一键只读自检（DIAG1，同步向 Agent 发起 `diag.run`，超时 25 秒；可选 body `{"checks":["env.uid"]}`）。返回 `node_id`、`checked_at`、`duration_ms`、`summary`（`ok`/`warn`/`fail`/`skip`）与 `items`，并在主控内存缓存最近一次结果同时记 `node.diag` 审计日志；Agent 未声明 `diag.v1` 返回 `409 agent_upgrade_required`，节点离线返回 `409 node_offline`。 |
| `GET /api/nodes/{id}/diag` | 读取该节点在主控内存缓存的最近一次自检结果（`{"cached": true|false, "result": ...|null}`）。 |

### 服务器最近一次 Agent 升级

`GET /api/nodes` 的每个服务器对象和 `GET /api/nodes/{id}` 返回同一条最近升级任务的 `upgrade_id`（整数）、`upgrade_target_version`（目标版本）和 `upgrade_state`（状态）。无任务时省略这三个字段。`upgrade_available` 独立表示是否有可升级版本。终态 `succeeded`、`failed`、`rolled_back` 只描述对应目标版本；同版本重试时，用任务 ID 区分新旧记录。`installed` 仍为已安装待确认，不是成功终态。列表顶层 `batch_upgrade_active`（布尔值）表示主控是否仍在执行批量升级；批次提前停止时，尚未创建新任务的服务器不再显示排队中。

### 节点额度字段（`POST /api/nodes` & `PUT /api/nodes/{id}`）
| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `quota_bytes` | int64 | `0` | 本周期服务器流量上限（字节），`0` 不限量 |
| `quota_reset_day` | int | `1` | 每月重置日（`1`–`31`；当月无该日取月末） |
| `quota_mode` | string | `"both"` | `both`（rx+tx）/ `max` / `up`（tx）/ `down`（rx） |
| `quota_calib_bytes` | int64 | `0` | 本周期校准偏移（字节，可正可负；跨周期归零） |
| `quota_action` | string | `"none"` | `none`（仅告警）/ `disable_inbounds`（暂停全部入站，重置或调额后自动恢复） |
| `renew_price` | string | `""` | 续费价格展示文本（最长 64 字符） |
| `renew_at` | int64 | `0` | 下次续费 Unix 时间戳（秒） |

`GET /api/nodes/{id}/quota` 响应示例：
```json
{
  "node_id": 1,
  "config": {
    "quota_bytes": 1099511627776,
    "quota_reset_day": 15,
    "quota_mode": "both",
    "quota_calib_bytes": 0,
    "quota_action": "disable_inbounds",
    "renew_price": "$5/mo",
    "renew_at": 1798761600
  },
  "current": {
    "period_start": 1794700800,
    "period_end": 1797292800,
    "rx_bytes": 120000000000,
    "tx_bytes": 150000000000,
    "used_bytes": 270000000000,
    "remaining_bytes": 829511627776,
    "percent": 24.56,
    "exceeded": false,
    "exceeded_reason": "",
    "will_exceed_before_reset": false,
    "estimated_exhausted_at": 0
  },
  "daily": [
    { "day": 1794700800, "rx_bytes": 40000000000, "tx_bytes": 50000000000, "used_bytes": 90000000000 }
  ],
  "forecast": {
    "avg_daily_bytes": 90000000000,
    "window_days": 3,
    "projected_bytes": 2700000000000,
    "will_exceed_before_reset": true,
    "estimated_exhausted_at": 1795651200
  },
  "periods": []
}
```

---

## 5. 入站管理与密钥工具

支持协议：`vless`、`vmess`、`trojan`、`shadowsocks`（含 SS2022）、`hysteria2`、`anytls`、`snell`。

- **ShadowTLS v3 外层封装（V9E）**：`ss2022`、`shadowsocks`、`snell` 入站的 `settings` 支持可选字段 `shadowtls: { enabled: bool, version?: 3, handshake?: "www.microsoft.com:443", strict_mode?: bool }`（启用 Snell ShadowTLS 时 `obfs` 须为 `off`）。密码按用户独立存储于 `users.shadowtls_pass`（用户详情返回，随 `reset-credentials` 一并轮换）。订阅支持 Surge / mihomo / sing-box，不支持的格式跳过并在预览诊断中返回原因。
- **TLS 节点域名（`server_name`）**：支持 TLS 证书的入站（`vless` / `trojan` / `vmess` 位于 `settings.security.server_name`；`anytls` / `hysteria2` 位于 `settings.server_name`）支持选填节点域名。保存时按 RFC 6125 校验合法域名且必须被所选证书（证书库、自签或粘贴 PEM）覆盖（通配符仅匹配一级子域）。填写后：直连订阅的服务器地址、SNI 及未显式设置的 WS/XHTTP Host 均使用该域名；中转订阅保持中转入口地址，同时保留该域名作为 SNI/Host（不被落地地址脱敏逻辑清除）；节点链式出站亦使用该域名作为 TLS SNI。留空时，若节点地址本身是被证书覆盖的域名则 SNI 优先使用节点地址，否则回退证书首选域名。

| 方法与路径 | 说明 |
|---|---|
| `GET /api/inbounds` | 列出全部节点的入站（附带中转摘要 `relays`、XHTTP 分离绑定 `xhttp_split`、证书信息）。 |
| `GET /api/nodes/{id}/inbounds` | 列出指定节点的入站（按 `sort ASC, id ASC` 排序）。 |
| `GET /api/nodes/{id}/random-port` | 只读接口：在该节点上随机查找一段连续可用端口（范围 `10000–32767`，避开常见服务端口、已用入站/用户端口/Hysteria2 跳跃段/转发端口），并经在线节点实时确认真正空闲（最多 5 轮、总超时 8 秒）。查询参数：`network`（`tcp`\|`udp`\|`tcp+udp`，默认 `tcp`）、`listen`（监听地址，可选）、`count`（`1–1000`，默认 `1`）、`exclude_inbound_id` / `exclude_forward_id`（编辑时排除自身占用）。返回 `{"port": 18234, "end_port": 18234, "count": 1, "network": "tcp", "checked": "bind"|"scan"|"none", "warning"?: "..."}`；无可用区间返回 `409`。 |
| `GET /api/nodes/{id}/check-port` | 只读接口：检查指定端口（或区间 `port`..`end_port`，最多 1000 个）在数据库与目标节点上是否真正空闲。查询参数：`network`、`listen`、`port`、`end_port`、`exclude_inbound_id`、`exclude_forward_id`。返回 `{"available": bool, "checked": "bind"|"scan"|"none"|"db", "message": "...", "warning"?: "...", "conflicts": [...]}`。 |
| `PUT /api/inbounds/reorder` | 调整指定节点下入站的保存顺序。请求体 `{"node_id": 1, "ids": [3, 1, 2]}`（`ids` 须为该节点全部入站 ID 的一个排列；参数无效 `400`，入站集合已变化 `409`）。单事务写入 `sort = 1..N`，顺序未变时不写库；记录审计 `inbound.reorder`，不递增节点 `revision`、不触发配置下发与监听重启。 |
| `POST /api/nodes/{id}/inbounds` | 在指定节点创建入站（`201 Created`，默认 `sort` 取该节点内 `max+1` 排到末尾）。可选 `public_port`（对外映射端口，`0` 表示与监听端口相同，`1–65535` 用于 IPLC/NAT 端口映射，订阅与未配置 `relay_address` 的上游中转使用该端口，Agent 仍监听 `port`）、`name`（显示名称，去首尾空白最长 64 字符，允许 emoji/空格/`|`；不传或为空时按 `<国旗> <节点名> \| <协议显示名>` 自动生成，同节点自动重名依次追加 ` 2`、` 3`…）。端口与同节点其他入站、转发或用户独享端口范围冲突时返回 `409 port_conflict`。 |
| `GET /api/inbounds/{id}` | 获取单个入站详情（含 `port`、`public_port`、显示名称 `name` 与内部标识 `tag`；私钥脱敏，REALITY 自动附带推导的 `public_key`）。 |
| `GET /api/inbounds/{id}/socks-accounts` | 列出指定 Socks5 入站下当前有权使用的用户及其 Socks5 账号（`accounts: [{user_id, user_name, enabled, socks_user, socks_pass}]`）；非 Socks5 入站返回 `400`。 |
| `PUT /api/inbounds/{id}` | 更新入站（支持更新 `public_port`、`name`，传空字符串将重新自动生成；未提交新私钥时保留原值），成功后递增节点 `revision` 并下发配置（同时自动同步指向该入站的中转目标）。 |
| `DELETE /api/inbounds/{id}` | 删除入站。若被中转、XHTTP 分离或出站引用，返回 `409 inbound_in_use`（含引用详情）。 |
| `POST /api/inbounds/reality-keypair` | 生成一对 x25519 REALITY 密钥：`{"private_key": "...", "public_key": "..."}`。 |
| `POST /api/inbounds/vless-enc-keypair` | 生成 VLESS Encryption 服务端/客户端密钥串：`{"decryption": "...", "encryption": "..."}`。 |
| `POST /api/inbounds/anytls-selfsigned` | 生成 AnyTLS 自签证书（`{"common_name": "..."}`），一次性返回 `cert_pem` 与 `key_pem`。 |

创建入站示例（`POST /api/nodes/{id}/inbounds`）：
```json
{
  "tag": "vless-reality-443",
  "protocol": "vless",
  "listen": "::",
  "port": 443,
  "enabled": true,
  "settings": {
    "flow": "xtls-rprx-vision",
    "transport": { "type": "raw" },
    "security": {
      "type": "reality",
      "reality": {
        "dest": "www.microsoft.com:443",
        "server_names": ["www.microsoft.com"],
        "private_key": "<x25519-private-key>",
        "short_ids": ["0123456789abcdef"]
      }
    }
  }
}
```

REALITY 诱饵站点与回落目标说明（DCY1）：
- **非偷自己模式**：`reality.dest` 接受任意合法 `host:port`（含本机回环地址，如 `127.0.0.1:8443` 或 `[::1]:8443`，用于指向用户自装的本机 TLS 1.3 + h2 站点）。
- **偷自己模式**（`security.cert_id > 0` 或 AnyTLS `cert_id > 0`）：`reality` 额外支持可选内容字段（需 Agent 声明能力 `decoy.v2`，旧版 Agent 忽略并回退默认行为）：
  - `decoy_mode`：`"default"`（默认，Caddy v2 空站点风格：`200 OK`、`Server: Caddy`、空响应体）| `"static"`（只读托管节点本地静态目录）| `"proxy"`（反向代理本机或外部站点）。
  - `decoy_static_dir`：`decoy_mode="static"` 时必填，须为以 `/` 开头的绝对路径且不含 `..`；Agent 使用 `os.Root` 防止路径与符号链接逃逸，关闭目录列表，优先返回 `index.html`。
  - `decoy_upstream`：`decoy_mode="proxy"` 时必填，须为合法 `http://` 或 `https://` URL；改写 `Host`/SNI、不附加 `X-Forwarded-For`/`Via`、统一响应头为 `Server: Caddy` 并剥离 `Alt-Svc`，超时 10 秒失败返回 Caddy 风格 `502`。

---

## 6. 端口转发与中转入口

| 方法与路径 | 说明 |
|---|---|
| `GET /api/forwards` | 列出全部端口转发（支持 `?node_id=<id>`）；每条转发包含 `listen`（入口监听 IP，默认 `"::"`）、`send_through`（可选出口源 IP）、`send_through_status`（`applied` / `stripped`，配置了 `send_through` 时返回；旧 Agent 无 `forward.send_through.v1` 能力时自动剥离并显示 `stripped`）、`port`、`public_port`（对外映射端口，`0` 表示与监听端口相同）、`port_end`、以及中转链路字段 `relay_forward_id` 与 `chain`（`{hops: [{forward_id, node_id, node_name, port, port_end}], inbound: {...}}`）。 |
| `POST /api/forwards` | 创建端口转发（`201 Created`），可选 `listen`（入口监听 IP，空串默认 `"::"`，拒绝组播/广播/zone）、`send_through`（出口源 IP，空串为系统默认，拒绝 `0.0.0.0`/`::`/组播/广播/zone；不在节点 `local_addrs` 时允许保存并返回非阻断 `warnings`）、`public_port`（`0` 或 `1–65535`，对外端口映射）；传 `relay_inbound_id` 或 `relay_forward_id`（二选一）可创建单跳或多层中转转发（总跳数 ≤ 5，超限返回 `400 forward_chain_too_long`，成环返回 `400`，`network` 须为上游子集）；端口冲突返回 `409 port_conflict`。 |
| `GET /api/forwards/{id}` | 获取单条转发详情（含 `listen`、`send_through`、`send_through_status`、`port_end`、`relay_forward_id`、`chain`）。 |
| `PUT /api/forwards/{id}` | 更新转发规则并级联重建下游转发；支持修改 `listen`、`send_through`（不在节点 `local_addrs` 时返回 `warnings`）、`port`、`network` 及目标（`relay_inbound_id` / `relay_forward_id`），`port_span` / `targets` / `balance` 锁定（`400 relay_locked`）。 |
| `DELETE /api/forwards/{id}` | 删除转发规则并推送配置；若被下游多层转发引用返回 `409 forward_in_use`（`error.details.downstreams` 列出引用它的下游转发 `id` / `name` / `node_id` / `node_name`）。 |
| `POST /api/forwards/{id}/enable` | 启用转发规则并级联恢复下游转发下发。 |
| `POST /api/forwards/{id}/disable` | 停用转发规则并级联暂停下游转发下发。 |
| `POST /api/forwards/{id}/relays` | 批量创建指向该上游转发的下游多层中转入口（`201 Created`；校验相邻不同节点、无环、总跳数 ≤ 5、`network` 子集、端口段同跨度）。每项支持可选 `name`（留空自动生成，≤100 字）、`port`、`public_port`、`listen`、`send_through`、`relay_target_host`、`network`、`health_check`（默认 `true`）、`conn_log`（默认 `false`）、`enabled`（默认 `true`；为 `false` 时创建后不下发且不进订阅）、`remark`。 |
| `GET /api/forwards/{id}/relays/port-suggest` | 为指向该上游转发的多层中转建议空闲端口/端口块（`?node_ids=3,4&network=tcp`）。 |
| `POST /api/forwards/{id}/convert-to-relay` | 将独立转发转换为指定落地入站的中转入口：`{"inbound_id": 5}`（仅单端口入站）。 |
| `GET /api/forwards/{id}/traffic` | 查询单条转发的历史流量（`?from=&to=&granularity=hour|day`）。 |
| `GET /api/forwards/{id}/conn-logs` | 查询单条转发的连接日志，支持 `?limit=50&before_id=<id>`。 |
| `GET /api/forward-conn-logs` | 全局转发连接日志，支持 `?node_id=&forward_id=&ip=&limit=&before_id=`。 |
| `GET /api/inbounds/{id}/relays` | 列出指向该落地入站的全部中转入口（含 `port_end`）。 |
| `POST /api/inbounds/{id}/relays` | 批量为落地入站创建中转入口（`201 Created`）；支持单端口入站及端口范围类入站（Snell、SS2022 ChaCha20）。每项支持可选 `name`（留空自动生成，≤100 字）、`port`、`public_port`、`listen`、`send_through`、`network`（`tcp` \| `tcp_udp` \| `tcp+udp` \| `udp`；默认 `tcp`，Hysteria2 落地强制且默认为 `udp`，其余协议仅允许 `tcp` 或 `tcp_udp`/`tcp+udp`；响应规范化为 `tcp`/`tcp+udp`/`udp`）、`health_check`（默认 `true`）、`conn_log`（默认 `false`）、`enabled`（默认 `true`；为 `false` 时创建后不下发且不进订阅）、`remark`。范围类入站的 `port` 表示块起点 `B`（为空时优先取落地起点 `S`，冲突时自动顺延至第一段连续空闲块），返回含 `port_end`。 |
| `GET /api/inbounds/{id}/relays/port-suggest` | 为指定中转节点建议空闲端口/端口块（`?node_ids=2,3&network=tcp`），返回 `port` 与 `port_end` 及 `conflict_avoided`。 |

> **说明（端口范围中转）**：当落地入站修改端口范围（`PUT /api/inbounds/{id}`）导致关联中转节点端口块发生冲突或越界时，接口返回 `409 relay_port_conflict` 并附带冲突的中转节点与端口区间。入站详情的 `relays` 摘要与节点详情的 `relays_hosted` / `relays_inbound` 均包含 `port_end`。

---

## 7. 用户管理

| 方法与路径 | 说明 |
|---|---|
| `GET /api/users` | 列出全部用户（含总流量、在线连接数、最近活跃时间、套餐摘要 `plans`、订阅令牌）。 |
| `POST /api/users` | 创建用户（`201 Created`），自动生成全套协议凭据（UUID、密码、SS2022/Snell 密钥）与订阅令牌；支持可选 `socks_user` / `socks_pass` 自定义 Socks5 账号（留空自动生成，用户名全局不区分大小写唯一）。 |
| `GET /api/users/{id}` | 获取用户详情（含 `plans` 与授权入站信息）。 |
| `PUT /api/users/{id}` | 更新用户名称、备注、启用状态（停用时对关联节点下发 `conn.kill`）。 |
| `DELETE /api/users/{id}` | 删除用户，向所有关联节点推送配置并断开其在线连接。 |
| `PUT /api/users/{id}/socks-credentials` | 自定义用户的 Socks5 用户名和密码（`{"username"?, "password"?}`，省略任一项保持不变）。用户名 1–64 位 `[A-Za-z0-9._@-]` 且全局不区分大小写唯一（冲突返回 `409 socks_user_conflict`）；密码 8–128 位可见 ASCII（不含空白、逗号、引号、反斜杠，拒绝弱口令及与用户名相同）。单事务更新，仅递增并下发该用户有权使用且已启用 Socks5 入站的节点；值未变化时不写库不下发。审计日志与服务端日志不记录明文。 |
| `POST /api/users/{id}/reset-credentials` | 重置用户全部协议凭据（含自定义的 Socks5 用户名和密码）并推送配置，同时断开旧连接。 |
| `POST /api/users/{id}/reset-sub-token` | 更换用户的 `sub_token`，旧订阅链接立即失效。 |

`POST /api/users` 与 `PUT /api/users/{id}` 均接受可选 `portal_password`（至少 8 个字符、UTF-8 最多 72 字节，与门户密码设置接口一致）。新建时提供非空密码会同时开启门户登录；编辑时提供非空密码会重置密码、递增凭据版本并注销已有门户会话，不改变门户登录开关。省略或传空字符串时不设置或不修改。密码只保存 bcrypt 哈希，门户密码及哈希均不回传；审计仅以 `password_set` / `password_reset` 标记密码操作。该字段独立于代理协议密码。长度不合规返回 `400 weak_password`（不足 8 个字符）或 `400 password_too_long`（超过 72 字节）。

创建用户示例（`POST /api/users`）：
```json
// 请求
{ "name": "alice", "note": "VIP" }

// 201 Created
{
  "id": 1,
  "name": "alice",
  "enabled": true,
  "sub_token": "...",
  "note": "VIP",
  "plans": [],
  "created_at": 1796600000,
  "updated_at": 1796600000
}
```

---

## 8. 套餐、用户套餐与事件

### 8.1 套餐模板 `/api/plans`

| 方法与路径 | 说明 |
|---|---|
| `GET /api/plans` | 列出全部套餐模板及绑定的用户套餐数量 `user_count`。 |
| `POST /api/plans` | 创建套餐模板（`201 Created`）。`quota_bytes=0` 不限量；`period_kind`：`monthly\|days\|none`；`reset_day=0` 表示绑定日（1–31 按自然月）；`count_mode`：`both\|down\|up\|max`；`rate_mbps` 换算为 `rate_mbps × 125000` byte/s；`duration_days=0` 永久。 |
| `GET /api/plans/{id}` | 获取模板详情。 |
| `PUT /api/plans/{id}` | 更新模板（修改 `sub_node_ids` 立即推送受影响节点；快照字段不自动覆写已有用户套餐，需调 `sync`）。 |
| `DELETE /api/plans/{id}` | 删除模板。若仍有用户套餐引用且未传 `?migrate_to=<plan_id>`，返回 `409 plan_in_use`。 |
| `POST /api/plans/{id}/sync` | 将模板快照字段同步到其下全部用户套餐并重新评估状态机，返回 `{"ok": true, "synced_count": 3}`。 |

### 8.1b 订阅节点管理 `/api/sub-nodes`

每个入站的直连入口（`kind=direct`）与每条中转转发（`kind=relay`）在创建入站/转发时自动生成对应的订阅节点，删除时级联清理。用户必须绑定 `status=active` 的套餐才能获得订阅输出与节点凭据。

| 方法与路径 | 说明 |
|---|---|
| `GET /api/sub-nodes` | 列出全部订阅节点（按 `sort ASC, id ASC`），支持 `?node_id=&inbound_id=&kind=direct\|relay&visible=true\|false` 筛选，返回落地/中转元数据、自定义名 `name`、按当前全局模板渲染的 `default_name`、最终展示名 `display_name`（自定义名优先并展开占位符）与关联 `plan_ids`。 |
| `PUT /api/sub-nodes/{id}` | 更新单个订阅节点的显示开关 `visible`、排序值 `sort` 和/或自定义名称 `name`（自动去首尾空白，上限 64 字符，禁止换行与控制字符，空字符串表示恢复默认模板；支持与命名模板相同的占位符；返回包含 `default_name` 与 `display_name`；`visible=false` 对所有用户隐藏订阅输出，但只要套餐包含该入站任一订阅节点，落地节点仍保留用户凭据）。 |
| `PUT /api/sub-nodes/reorder` | 批量更新订阅节点排序：`{"items": [{"id": 1, "sort": 10}, ...]}`。 |
| `PUT /api/sub-nodes/batch-visible` | 批量设置订阅节点显示开关：`{"ids": [1, 2], "visible": false}`。 |
| `POST /api/sub-nodes/regenerate-names` | 一键重新生成订阅节点名称：`{"dry_run": true}` 返回全部订阅节点的变更预览（`items` 含 `id, kind, inbound_id, old_name, new_name, changed, custom, inbound_name_custom` 及 `changed_count / custom_count / inbound_custom_count`）；`{"dry_run": false, "ids": [...]}` 在单个事务内清空所选节点的自定义 `sub_nodes.name` 并按当前节点生效地区、节点名与协议重生成自动格式的 `inbounds.name`（自定义入站名永不改；同入站多节点连带变化列于 `cascaded_items`；空数组/重复/不存在 ID 返回 `400` 且不做部分修改；不触发节点配置下发）。 |
| `GET /api/users/{id}/sub-nodes` | 列出指定用户所有 `active` 套餐勾选的订阅节点并集（含 `name`、`default_name`、`display_name` 与全局隐藏状态，供管理端详情展示）。 |

### 8.2 用户套餐 `/api/users/{id}/plans` & `/api/user-plans/{id}`

| 方法与路径 | 说明 |
|---|---|
| `GET /api/users/{id}/plans` | 列出指定用户持有的全部套餐实例（按 `priority ASC, id ASC`），含当前周期 `period_start`/`period_end`/`used_bytes`/`extra_bytes`。 |
| `POST /api/users/{id}/plans` | 为用户开通一份套餐（`201 Created`，可多份并存）：`{"plan_id": 1, "duration_days": 30, "priority": 0, "note": ""}`，也支持显式 `starts_at`/`expires_at`。`expires_at` 为 Unix 秒，优先于 `duration_days`，须晚于当前时间或为 `0`（永久）。 |
| `GET /api/user-plans/{id}` | 获取单个用户套餐详情。 |
| `PUT /api/user-plans/{id}` | 修改单个用户套餐（`quota_bytes`/`rate_mbps`/`max_conns`/`expires_at`/`priority`/`note` 等）。 |
| `DELETE /api/user-plans/{id}` | 删除单个用户套餐并重新评估节点配置。 |
| `POST /api/user-plans/{id}/renew` | 续期：可传 `expires_at` 指定新的绝对到期时间（Unix 秒，必须晚于当前时间；`0` 为永久）。保留 `{"days": 30}`，`days=0` 或未指定时按模板默认天数；不可同时传入两个参数。若当前为 `expired` 自动恢复 `active`。管理页面开通和续期均以管理员浏览器本地日期的 23:59:59 换算 Unix 秒，两者均不得超过 2100-12-31 23:59:59 UTC。 |
| `POST /api/user-plans/{id}/add-traffic` | 本周期临时追加额度：`{"bytes": 1073741824}`；若当前为 `exhausted` 且加额后未超额自动恢复 `active`。 |
| `POST /api/user-plans/{id}/reset-usage` | 清零当前周期 `used_bytes` 并重置 80%/100% 告警标记；若当前为 `exhausted` 自动恢复 `active`。 |
| `POST /api/user-plans/{id}/enable` | 启用该用户套餐。 |
| `POST /api/user-plans/{id}/disable` | 停用该用户套餐；若该用户在受影响节点已无其他可用入站，主控同时下发 `conn.kill`。 |
| `GET /api/user-plans/{id}/periods` | 返回往期周期用量（按 `period_start DESC`）。 |

### 8.3 事件接口 `GET /api/events`
查询系统与套餐事件，支持 `?type=&user_id=&node_id=&limit=50&offset=0`（`limit` 上限 200）。

常见事件类型：
- 套餐：`plan.quota_80`、`plan.quota_100`、`plan.expiring_soon`、`plan.expired`、`plan.status_changed`
- 服务器额度：`node.quota_80`、`node.quota_100`、`node.quota_exceeded`、`node.quota_reset`
- 订阅安全：`sub.ip_banned`
- 发布源校验：`agent_release.verify_failed`

响应示例：
```json
{
  "events": [
    {
      "id": 1,
      "type": "plan.status_changed",
      "user_id": 2,
      "user_plan_id": 10,
      "node_id": 0,
      "payload": { "from": "active", "plan_id": 1, "plan_name": "轻量 1GB", "to": "exhausted" },
      "created_at": 1796603600
    }
  ],
  "total": 1
}
```

---

## 9. 订阅输出与订阅安全

### 9.1 公开订阅入口（免管理员登录）

| 方法与路径 | 说明 |
|---|---|
| `GET /sub/{token}` | 订阅输出（可选 `?target=<format>` 或 `?flag=<format>`，支持 `uri`/`v2ray`/`shadowrocket`/`clash`/`mihomo`/`stash`/`singbox`/`surge`/`qx`/`loon`/`egern`，默认按 `User-Agent` 自动识别；已下线的旧链接参数 `target=meowx` / `target=hiddify` 自动回退通用 `uri` 不报错）。（短链接 `/s/{code}` 已移除，访问返回 404） |

安全检查顺序：
1. 按 IP 频率限制（超出返回 `429 rate_limited`）
2. 单令牌限流（每分钟 30 次，超出返回 `429 rate_limited`）
3. `only_proxy_clients=true` 时校验 `User-Agent`（不匹配返回 `403 forbidden`）
4. IP 封禁检查（命中返回 `404`，与令牌不存在无差别）
5. 凭据校验与暴力防护（滑动窗口内失败达到阈值后写入 `sub_ip_bans` 并记录 `sub.ip_banned` 事件）

`subscription-userinfo` 响应头：
- 无套餐用户：`upload=<rawUp>; download=<rawDown>; total=0`
- 有套餐用户：仅汇总 `status=active` 的套餐折算用量（`upload` + `download` = `sum(used_bytes)`）、限额之和 `total`（任一不限量则省略）与最晚 `expire`（全部永久则省略）。

### 9.2 订阅管理与安全配置（需管理员登录）

| 方法与路径 | 说明 |
|---|---|
| `GET /api/users/{id}/subscription` | 获取用户订阅链接（`url`、各客户端目标链接 `targets`、最近拉取记录 `fetches`），响应带 `Cache-Control: no-store`；传 `?preview=1&target=surge` 可预览输出内容，其中每个支持的非信息节点在 `nodes[]` 中附带 `link`（单节点专属配置行，支持 `uri` / `v2ray` / `shadowrocket` / `surge` / `loon` / `qx` / `clash` / `mihomo` / `stash`，`singbox` 与 `egern` 留空）。（短链接接口 `POST /api/users/{id}/sub-short-code` 已移除） |
| `GET /api/subscription/targets` | 返回主控支持的全部订阅客户端目标格式清单。节点命名模板支持 `{name}`（入站显示名称）、`{node}`、`{relay}`、`{protocol}`、`{inbound}`、`{port}`，默认直连模板为 `{name}`、默认中转模板为 `{relay} → {name}`。 |
| `GET /api/settings/sub-security` | 获取订阅安全配置（暴力防护阈值、限流阈值、跳过内网 IP、仅限代理客户端）。 |
| `PUT /api/settings/sub-security` | 更新订阅安全配置（支持部分字段更新，立即生效）。 |
| `GET /api/sub-security/bans` | 查看当前生效中的订阅 IP 封禁列表（自动清理过期项）。 |
| `POST /api/sub-security/bans` | 手动封禁 IP（`201 Created`）：`{"ip": "203.0.113.77", "duration_min": 60, "reason": "abuse"}`（`duration_min=0` 永久）。 |
| `DELETE /api/sub-security/bans/{id}` | 按记录 ID 解封 IP。 |
| `DELETE /api/sub-security/bans` | 按查询参数 `?ip=<addr>` 解封 IP。 |

---

## 10. 证书管理、DNS 凭据与 ACME

### 10.1 证书 `/api/certificates`

| 方法与路径 | 说明 |
|---|---|
| `GET /api/certificates` | 列出全部证书（不含私钥，含域名 SAN、颁发者、到期时间、引用入站数）。 |
| `POST /api/certificates/upload` | 上传已有证书与私钥 PEM（`201 Created`）。 |
| `POST /api/certificates/selfsigned` | 签发自签名证书并入库（`201 Created`）。 |
| `POST /api/certificates/acme` | 发起异步 ACME DNS-01 签发任务（`202 Accepted`，返回 `{"task_id": "...", "status": "pending"}`）。 |
| `GET /api/certificates/tasks/{id}` | 轮询异步签发/续期任务状态与日志。 |
| `GET /api/certificates/{id}` | 获取单张证书详情（含引用入站列表，不返回私钥）。 |
| `PUT /api/certificates/{id}` | 更新证书名称、自动续期开关，或替换证书与私钥内容（替换后自动通知关联节点热重载）。 |
| `DELETE /api/certificates/{id}` | 删除证书；若仍被入站引用，返回 `409 cert_in_use`（附 `inbounds` 列表）。 |
| `POST /api/certificates/{id}/renew` | 手动发起 ACME 续期任务（`202 Accepted`）；正在续期返回 `409 cert_busy`。 |

### 10.2 DNS 凭据与 ACME 设置

| 方法与路径 | 说明 |
|---|---|
| `GET /api/dns-credentials` | 列出全部 DNS API 凭据（密钥字段已脱敏）。 |
| `POST /api/dns-credentials` | 新增 DNS 凭据（`201 Created`，如 Cloudflare）。 |
| `PUT /api/dns-credentials/{id}` | 更新 DNS 凭据（未提交的敏感字段保留原值）。 |
| `DELETE /api/dns-credentials/{id}` | 删除 DNS 凭据（被证书引用返回 `409`）。 |
| `POST /api/dns-credentials/{id}/verify` | 实时校验 DNS 凭据是否有效。 |
| `GET /api/acme-settings` | 获取 ACME 目录地址、默认邮箱、EAB 配置状态。 |
| `PUT /api/acme-settings` | 更新 ACME 设置。 |

---

## 11. 出站、分流路由方案与 GeoData

### 11.1 出站 `/api/outbounds`

| 方法与路径 | 说明 |
|---|---|
| `GET /api/outbounds` | 列出全部自定义出站（`tag: "out-<id>"`，密码/密钥已脱敏并附 `has_password` / `has_secret_key`）。 |
| `POST /api/outbounds` | 创建出站（`201 Created`，支持 `direct`/`socks5`/`http`/`wireguard`/`node` 等）。`direct`/`socks5`/`http` 的 `settings` 支持可选 `send_through_v4`（仅合法 IPv4）与 `send_through_v6`（仅合法 IPv6）分别指定本机 IPv4/IPv6 出口源地址（`direct` 兼容旧单字段 `send_through`）；对未声明 `outbound.send_through_dual.v1` 能力的老 Agent 自动降级下发兼容单字段（V4 优先）。 |
| `GET /api/outbounds/{id}` | 获取出站详情。 |
| `PUT /api/outbounds/{id}` | 更新出站（未提交新密钥保留原值）并推送受影响节点。 |
| `DELETE /api/outbounds/{id}` | 删除出站；被路由方案引用时返回 `409 outbound_in_use`（附 `refs`）。 |
| `GET /api/outbounds/{id}/nodes` | 查看该出站在各节点的绑定状态、WARP 注册状态与健康检查延迟。 |
| `POST /api/outbounds/{id}/test` | 经指定节点测试出站连通性：`{"node_id": 1, "url": "...", "timeout_sec": 10}` → `{"tag", "ok", "status", "latency_ms", "exit_ip", "exit_loc", "error"}`。 |
| `POST /api/outbounds/warp/register` | 注册 Cloudflare WARP 出站（省略 `node_id` 为每节点自动注册全局 WARP；传 `node_id` 为单节点立即注册）。 |
| `POST /api/outbounds/warp/import` | 导入已有 WireGuard/WARP 配置并绑定到单节点。 |

### 11.2 路由方案 `/api/route-sets`

| 方法与路径 | 说明 |
|---|---|
| `GET /api/route-sets` | 列出全部路由方案（含绑定节点数与规则数）。 |
| `POST /api/route-sets` | 创建路由方案（`201 Created`）。 |
| `GET /api/route-sets/{id}` | 获取路由方案详情（含完整 `rules`、命中统计与跨节点可用性 `warnings`）。 |
| `PUT /api/route-sets/{id}` | 全量更新路由方案与规则顺序，校验无环后推送绑定节点。 |
| `DELETE /api/route-sets/{id}` | 删除路由方案；被节点绑定时返回 `409 route_set_in_use`（附 `node_ids`）。 |
| `POST /api/route-sets/{id}/templates/{name}` | 追加预设分流模板：`block_private`、`block_bt`、`block_cn`、`streaming_warp`（需传 `{"outbound_id": <id>}`）。 |

### 11.3 GeoData `/api/geodata`

| 方法与路径 | 说明 |
|---|---|
| `GET /api/geodata` | 获取 `geoip.dat` / `geosite.dat` 当前版本、SHA-256、更新时间与下载源配置。 |
| `PUT /api/geodata/settings` | 更新 GeoData 下载源（`v2fly`/`loyalsoldier`/自定义 URL）、`auto_update` 与 `warp_api_version`。 |
| `POST /api/geodata/update` | 立即在线更新 GeoData 文件并通知启用了分流的节点同步。 |
| `GET /api/geodata/categories` | 查询内置分类自动补全列表：`?kind=geosite|geoip&q=<prefix>`。 |
| `GET /dl/geodata/{filename}` | 供 Agent 下载 `geoip.dat` / `geosite.dat`（免管理员登录）。 |

---

## 12. 实时连接、统计概览与多维度流量明细

### 12.1 实时连接与概览

| 方法与路径 | 说明 |
|---|---|
| `GET /api/conns` | 汇总在线服务器的活跃连接，精确匹配的中转链路只显示一行（支持 `?node_id=&user_id=`）。 |
| `GET /api/stats/overview` | 仪表盘总览（在线节点数、用户数、今日/本月流量、实时总速率；含 `yesterday_same_time`、`last_month_same_time` 同期对比与 `today_peak_bps` 今日峰值速率）。 |
| `GET /api/stats/sub-nodes` | 订阅节点维度去重流量排行：`?range=today\|7d\|month`。中转节点扣除指向自身的下跳中转流量，直连节点扣除直接指向该入站的中转流量（结果截断为 ≥0）；发生扣减的条目以 `estimated: true` 标记，有用量的已隐藏/已停用节点亦会返回并标记 `visible`/`disabled`。 |
| `GET /api/stats/traffic` | 通用流量时间序列查询：`?user_id=&node_id=&inbound_id=&group_by=&from=&to=&granularity=hour|day`。 |

**实时连接的路径与断开**

- `GET /api/conns` 返回 `{conns, partial_nodes}`。落地行的 `node_id`、`id`、`user_id`、`inbound_tag`、`network`、`destination`、`up`、`down` 保持落地值，`source` 和 `start` 来自最前面已确认的一跳。可选 `via` 按入口到落地的顺序列出折叠的中转，不重复包含落地。例如 `"via":[{"node_id":2,"id":"c-7","node_name":"Demo GZ","forward_id":8,"forward_name":"Demo HK"}]`。`node_id` 筛选匹配路径中任一服务器，`user_id` 匹配落地用户；未合并的独占端口转发仍支持原 `resolved_user_id` 筛选。相关服务器离线或超时时可能只返回部分路径，查询失败的服务器见 `partial_nodes`。
- Agent `conn.list` 的转发行可附 `upstream_local`（下一跳套接字的本地 `IP:端口`，IPv6 带方括号）。主控核对实际选中目标、配置、服务器、入站或转发标签、端口段偏移、网络、对端源端口和已知出口 IP，双向唯一才合并。未合并转发行的可选 `merge_reason`：`legacy` 缺少套接字信息，`ambiguous` 匹配冲突，`unmatched` 未确认到落地的路径。`GET /api/nodes/{id}/conns` 始终只列本机连接。Linux 转发 TCP 字节数可用 TCP_INFO 补足尚未累计的部分，仅用于展示，不参与计费。
- 断开合并行时，将顶层与 `via` 的 `(node_id, id)` 按服务器分组去重，并发调用 `POST /api/nodes/{id}/conns/kill`（`{"ids":["c-7"]}`）。每台独立返回下发结果，成功代表已发出指令，不是对端已关闭的确认。单台失败不撤销其他请求。
- Snell 的空 `destination` 不推断目标。点击「最近目标」时请求 `GET /api/users/{id}/access?node_id=2&group_by=none&limit=1000`，客户端按 `inbound` 精确过滤，在这批记录中按目标去重、统计次数，按最近时间倒序取前 10 个。按用户和服务器缓存 30 秒，不随连接轮询刷新。

**来源识别与升级排空（SRCFIX）**

- `GET /api/conns` 先合并链路，再识别最前一跳可见的 `source`；`GET /api/nodes/{id}/conns` 始终识别本机所见对端。原 `source` 字段保留，不代表一定是访客。连接、用户访问记录和转发日志新增 `source_kind`：`visitor` 为未命中已知中转地址的来源，`relay_server` 为自有服务器，`ext_entry` 为外部入口，`unknown` 为来源索引暂不可用。可选 `source_name` 是来源名称，能唯一确认自有服务器时附 `source_node_id`。共享地址不猜测具体服务器。
- 已知地址包括服务器地址、中转专用地址、配置出口、转发和出站绑定地址、心跳上报地址、会话地址和外部入口的主机及来源 IP。域名共用拓扑异步 DNS 缓存，未解析成功前无法凭域名确认实际 IP。未能对应到真实访客时，不展示访客地理位置或屏蔽操作；在线设备、访客来源和按 IP 统计排除已识别的基础设施地址。来源 IP 屏蔽拒绝包含保护地址的前缀，单项返回 `409 protected_ip`，批量请求按原逐项错误返回。屏蔽候选及查询结果可带 `protected: true`。
- Linux 平滑升级时，支持该功能的父子 Agent 通过独立继承的私有套接字传送旧 Tracker 的 TCP 快照和断开指令，不落盘。排空中的行及对应 `via` 跳带 `draining: true`，任一跳排空时合并行也带此标志。使用返回的原样 `id` 调用现有断开接口，不解析或去掉代次前缀。快照每 2 秒刷新，超过 6 秒或通道关闭后不再使用；排空默认最长 10 分钟。此快照不用于计费或重复登记由新进程接管的 Snell socket。旧版父进程、非 FD 交接或通道不可用时，仅显示能确认的部分路径和来源类别。

**Snell 当前目标（`GET /api/conns` 和 `GET /api/nodes/{id}/conns`）**

Snell 的访客连接与进程出站 socket 并非一一对应。顶层 `destination` 仍为空；当前目标不从访问日志推断，也不影响在线人数、计费和断开连接的 ID。主控在中转合并和筛选之前，按落地 `node_id`、`inbound_tag`、`user_id` 统计完整访客快照：

- 支持 `snell.live_targets.v1` 的 Linux Agent：只有一条访客连接时，行上有 `target_scope: "conn"`，可选 `targets` 列出此进程当前的出站目标。该范围只表示当前唯一访客，不保证历史对应关系。
- 同组有多条访客连接时，行上只有 `target_scope: "user"` 和可选的不完整标记，**不带具体目标**。响应顶层的可选 `target_groups` 每组只返回一次，元素为 `{node_id, inbound_tag, user_id, targets}`。仅返回筛选结果涉及的组；即使筛选后仅显示其中一行也不改变范围。经中转时使用落地服务器而非 `via` 的服务器匹配。
- 有范围但没有列表或列表为空，表示未观察到活动目标。`targets_truncated: true` 表示该服务器采样不完整或超过上限，不能据此断定无目标。旧 Agent 没有 `target_scope`，可继续使用「最近目标」。

`targets` 元素示例：

```json
{"inbound_tag":"demo","user_id":7,"network":"tcp","destination":"192.0.2.10:443","domain":"example.com","start":1797552000,"up":1024,"down":4096}
```

Agent `conn.list.resp` 新增可选 `targets`、`targets_truncated`。每个入站与用户组合最多 200 条，每台服务器最多 2000 条。TCP 按托管 PID 与 socket inode 采集已建立的出站连接，排除访客侧、回环及 DNS。相同地址上的不同 socket 可分别出现。`start` 为首次观察时间（Unix 秒），`up`、`down` 为展示用字节数，取不到时可省略。`domain` 仅在启用审计且该槽位 DNS 缓存命中时提供，不代表已验证的请求域名。UDP 仅补充审计槽位匹配、未丢事件的 conntrack 活跃记录，持续时间从跟踪到流开始计算；无此条件时不报告 UDP。目标快照默认缓存 5 秒，访客集合变化时重新采样。

### 12.2 多维度流量明细 `/api/traffic/*`

通用查询参数：`range`（`today` / `last_7d` / `last_30d` / `this_month` / `last_month`，默认 `last_30d`，`/peaks` 默认 `last_7d`）、`from`、`to`（Unix 秒，覆盖 `range`）、`node_id`、`user_id`、`inbound_id`（仅 `/inbounds` 与 `/peaks`）。

| 方法与路径 | 说明 |
|---|---|
| `GET /api/traffic/servers` | 按服务器维度返回网卡总量、代理 / 转发 / 出站 / 其他（未归属）拆分及每日序列。 |
| `GET /api/traffic/users` | 按用户维度返回上下行总量、按入站拆分及每日序列。 |
| `GET /api/traffic/inbounds` | 按入站维度返回上下行总量、每入站用户排行（Top 20）及每日序列。 |
| `GET /api/traffic/ips` | 按「用户 × IP × 天」返回来源 IP 记录（附 IP 归属地 `geo`），支持 `?user_id=&ip=<prefix>&limit=100&offset=0`（`limit` 最大 500）。 |
| `GET /api/traffic/peaks` | 返回「用户 × 入站」与「节点网卡」小时峰值速率（byte/s，最大跨度 91 天）。 |
| `GET /api/traffic/forwards` | 按端口转发规则返回区间流量汇总及每日序列。 |
| `GET /api/traffic/unattributed` | 返回各节点「其他（未归属）」流量的每日趋势与汇总。 |

---

## 13. 延迟探测与 REALITY 探测

| 方法与路径 | 说明 |
|---|---|
| `POST /api/nodes/{id}/probe/reality` | 让指定在线节点对目标域名执行 TLS/REALITY 握手探测（`{"targets": ["www.microsoft.com:443"]}`）。 |
| `POST /api/nodes/{id}/relay-address/detect` | 自动识别节点的中转专用地址（需管理员权限及 Agent 1.0.4+ `probe.relay_path.v1` 能力）。可选入参 `{"from_node_ids":[...],"extra_addresses":["..."]}`（`extra_addresses` 最多 3 个）；主控先令落地节点启动临时 HMAC-SHA256 挑战应答监听，再由转发节点（默认指向本节点的启用转发所在节点，无转发则取其余在线节点，最多 16 个）直连实测各候选地址（≤16 个），返回候选状态（`verified`/`partial`/`reachable`/`mismatch`/`unreachable`）、各来源节点延迟与错误分类及推荐结论 `recommended`（含 `leave_empty`）。同一节点并发检测返回 `409 Conflict`；写 `node.relay_address_detect` 审计日志（不含 nonce），不自动保存配置。 |
| `GET /api/probe/reality-candidates` | 获取内置 REALITY 伪装目标推荐列表。 |
| `GET /api/probe-targets` | 列出全局定时延迟探测目标（每项附 `self_node_ids` 标明匹配自身地址而被跳过的节点 ID）。 |
| `POST /api/probe-targets` | 新增单条探测目标（`201 Created`，兼容 `custom` 与旧版 `node` 类型），并推送全部节点。 |
| `POST /api/probe-targets/batch` | 批量新增自定义 TCPing 探测目标（`{"targets":[{"name","addr"}],"enabled":true}`，单次 1–64 条，单事务全成功或全回滚，校验行内/库内重复与启用总数上限 `64`，仅触发一次全局下发与一条审计，`201 Created`）。 |
| `PUT /api/probe-targets/{id}` | 更新探测目标。 |
| `DELETE /api/probe-targets/{id}` | 删除探测目标。 |
| `GET /api/probe-settings` | 获取探测周期 `interval_sec` 与单次发包数 `count`。 |
| `PUT /api/probe-settings` | 更新探测全局配置并推送全部节点。 |
| `GET /api/nodes/{id}/probes` | 查询单个节点对各目标的延迟历史序列（支持 `?from=&to=`）。 |
| `GET /api/probe-matrix` | 返回所有节点 × 所有探测目标的最新延迟与丢包率矩阵（`targets[].self_node_ids` 与下发口径一致，自定义目标命中节点配置/上报 IP 时标为自身跳过、域名不解析照常探测）。 |

---

## 14. 系统设置、审计日志、备份与 IP 归属地

### 14.1 系统设置
- `GET /api/settings`：获取系统设置（含 `panel_url`、`timezone`、`block_private_ip`、`trusted_proxies`、`access_log_keep_days`、`traffic_hourly_keep_days`、`traffic_daily_keep_days`、`user_ip_daily_keep_days`、`events_retention_days`、`plan_expiring_warn_days`、`sub_show_plan_info`、`trusted_proxies_auto`、`trusted_proxies_detected`（只读）、`agent_release_proxy`、`ipgeo_auto_update` 等）。
  - `events_retention_days`：事件表（`events`）每日清理保留天数，默认 `90`，允许范围 `7–3650`。
- `PUT /api/settings`：更新系统设置（部分字段更新；修改 `block_private_ip` 会自动通知所有节点更新配置）。

### 14.2 审计日志
- `GET /api/audit-logs`：查询管理员操作审计日志，支持 `?limit=50&before_id=<id>`。

### 14.3 备份与恢复 `/api/backups`

| 方法与路径 | 说明 |
|---|---|
| `GET /api/backups` | 列出本地备份文件及自动备份配置。 |
| `PUT /api/backups/settings` | 更新定时备份开关、周期与保留份数。 |
| `POST /api/backups` | 立即生成一份 SQLite 一致性快照备份（`201 Created`）。 |
| `GET /api/backups/{name}/download` | 下载指定备份文件（`application/octet-stream`）。 |
| `DELETE /api/backups/{name}` | 删除指定备份文件。 |
| `POST /api/backups/restore` | 从已有备份名（JSON `{"name": "..."}`）或上传文件（`multipart/form-data` + `X-ZProxy-Request: 1`）恢复数据库，恢复后自动踢出全部 Agent 连接并重载会话状态。 |
| `PUT /api/backups/remote/settings` | 更新远程异地备份存储配置（S3 兼容 / WebDAV，含强制加密口令与远程保留份数）；响应中 `secret_key` 与 `passphrase` 固定脱敏为 `***`，提交 `***` 表示保留原值不修改。 |
| `POST /api/backups/remote/test` | 测试远程存储连接（写入并删除临时探测文件，支持传入未保存的表单配置或空对象测试已保存配置）。 |
| `GET /api/backups/remote/files` | 列出远程存储中所有合法 ZProxy 加密备份文件（`*.db.gz.zenc`）。 |
| `POST /api/backups/remote/upload` | 手动将指定本地备份文件流式加密（AES-256-GCM + scrypt）并上传至远程存储，同时按保留份数清理远程旧备份。 |
| `POST /api/backups/remote/restore` | 从远程存储下载加密备份、流式解密并恢复数据库（需管理员密码与 TOTP 二次确认，可选 `passphrase` 覆盖已保存解密口令）。 |

### 14.4 IP 归属地 `/api/ipgeo`

| 方法与路径 | 说明 |
|---|---|
| `POST /api/ipgeo/lookup` | 批量查询 IP 归属地与 ASN：`{"ips": ["1.1.1.1", "8.8.8.8"]}`。国家归属以 DB-IP Country Lite 为准（未命中时回退 ip2region），仅当 ip2region 国家码一致时保留其省/市/运营商；ASN 来自 DB-IP IP to ASN Lite。 |
| `GET /api/ipgeo/info` | 查看本地 IP 归属地库版本、数据源列表（`dbip_country` DB-IP Country Lite、`ip2region`、`dbip_asn` DB-IP IP to ASN Lite）、加载状态与自动更新开关。 |
| `POST /api/ipgeo/update` | 立即在线更新本地 IP 归属地库（同步拉取 ip2region v4/v6 与同 commit 的 DB-IP Country/ASN v4/v6）。 |

---

## 15. Agent 发布源、升级、安装脚本与 WebSocket

### 15.1 发布源与节点升级

| 方法与路径 | 说明 |
|---|---|
| `GET /api/agent-releases` | 列出全部本地可用 Agent 版本（含 `source: "downloaded"\|"bundled"`、`signed`、`protocol_version`、`min_master_version`、`compatible`、`incompat_reason`、`files`）及最新兼容版本号 `latest`。 |
| `POST /api/agent-releases/check` | 立即从 GitHub Releases 检查并拉取新版本，执行 Ed25519 验签与 SHA-256 校验，返回 `checked`/`downloaded`/`skipped`/`rejected`/`releases`/`latest`。 |
| `POST /api/nodes/{id}/upgrade` | 对单个在线节点触发升级：`{"version": "v0.0.2"}`（不兼容版本返回 `400 incompatible_release`）。 |
| `GET /api/nodes/{id}/upgrade` | 查询该节点最近一次升级任务状态与进度。 |
| `POST /api/nodes/upgrade` | 批量升级多个节点：`{"node_ids": [1, 2], "version": "v0.0.2"}`。 |

### 15.2 公开下载与 Agent 长连接

| 方法与路径 | 说明 |
|---|---|
| `GET /dl/install-agent.sh` | 动态渲染 Agent 一键安装脚本（依赖已配置的 `public_url` 或 `panel_url`，未配置返回 `503 public_url_not_configured`）。 |
| `GET /dl/agent/latest/{file}` | 下载最新兼容版本的 `manifest.json` 或对应架构 Agent 二进制。 |
| `GET /dl/agent/{version}/{file}` | 下载指定版本的 `manifest.json` 或二进制文件。 |
| `GET /api/agent/ws` | Agent 双向 WebSocket 控制通道（使用节点令牌鉴权，传输心跳、配置下发、流量上报、连接管理与日志流）。 |

## 13. 按用户访问审计（NF3）

### 13.1 查询用户访问记录

`GET /api/users/{id}/access?from=&to=&node_id=&keyword=&group_by=domain|none&limit=&cursor=`

- `from` / `to`：Unix 秒时间戳闭区间（可选）。
- `node_id`：限定单个节点（可选；不传时并发查询该用户可用入站所在的全部节点）。
- `keyword`：按域名 / 目标 IP / 入站 tag 子串筛选（忽略大小写）。
- `group_by`：`domain`（默认，按注册域 `eTLD+1` 聚合）或 `none`（连接明细，按时间倒序）。
- `limit`：单次返回条数上限（默认 200，最大 1000）；`cursor`：分页游标。
- 响应字段：
  - `domains`（`group_by=domain`）：`[{ domain, count, up, down, first, last }]`
  - `entries`（`group_by=none`）：`[{ time, node_id, node_name, inbound, inbound_name, user_id, source, destination, dest_ip, network, up, down, duration_ms }]`
  - `partial_nodes`：离线或查询失败的节点 ID 列表
  - `truncated`：任一节点触达单次扫描上限（200 MB 或 5 秒）时为 `true`
  - `next_cursor`：下一页游标（无更多数据时为空）
- 审计：每次查询均写入审计日志（`user.access_query`）。

### 13.2 导出用户访问明细 CSV

`GET /api/users/{id}/access/export.csv?from=&to=&node_id=&keyword=`

- 返回 `text/csv; charset=utf-8` 附件（列：`time,node_id,node_name,inbound,inbound_name,user_id,source,destination,dest_ip,network,up,down,duration_ms`），最多导出 1000 条。
- 审计：每次导出写入审计日志（`user.access_export`）。

### 13.3 访问日志保留天数设置

`GET/PUT /api/settings` 支持 `access_log_keep_days`（整数，范围 `1–90`，默认 `7`），修改后立即通过 `config.apply` 下发到所有在线 Agent。

## 14. 告警通知（V9A）

### 14.1 通知渠道

- `GET /api/alerts/channels`：列出全部渠道（`secret` 仅返回 `has_secret` 与脱敏字段 `secret_masked: "***"`）。
- `POST /api/alerts/channels`：新增渠道（`type`: `telegram` | `webhook`，`config`: `{ chat_id, api_base_url? }` 或 `{ url }`，`secret`: Bot Token 或可选 Webhook Secret，使用主密钥派生子密钥加密存储）。
- `PUT /api/alerts/channels/{id}`：更新渠道（`secret` 留空保持不变；Webhook 支持 `clear_secret: true` 清除签名密钥）。
- `DELETE /api/alerts/channels/{id}`：删除渠道。
- `POST /api/alerts/channels/{id}/test`：同步发送测试消息并记录发送历史；Webhook 携带 `X-ZProxy-Signature: sha256=<HMAC-SHA256>` 签名头。

### 14.2 告警事件规则

- `GET /api/alerts/rules`：返回全部 15 类事件（节点离线/恢复、配置下发失败、内核异常退出、用户流量/即将到期/已到期、节点月流量额度、证书即将到期/续期失败、探测连续失败、V9B `online_ip_exceeded`、V9C `access_rule_hit`、管理员新 IP 登录/登录失败多次）的当前配置与阈值。
- `PUT /api/alerts/rules/{eventType}`：更新单类事件的开关、`channel_ids`（空数组表示全部已启用渠道）、`threshold` 与 `cooldown_minutes`（默认 30 分钟；恢复类事件免冷却）。

### 14.3 发送历史

- `GET /api/alerts/deliveries?event_type=&channel_id=&status=&limit=&offset=`：分页查询近 30 天告警发送历史（包含重试次数与脱敏后的错误信息）。

---

## 配置变更历史与回滚（V9D）

覆盖对象：入站（`inbound`）、转发（`forward`）、出站（`outbound`）、分流规则（`route_set`）、套餐（`plan`）、节点（`node`）、系统设置（`setting`），支持可插拔对象类型注册（`Server.RegisterHistoryType`）。每次创建/修改/删除在同一事务内写入 `config_history`，敏感字段以确定性哈希占位符 `[redacted:sha256:...]` 存储，回滚时保留当前值不回写明文。

- `GET /api/config-history/types`：返回已注册的对象类型列表 `{"types": [{"type", "label", "can_rollback"}]}`。
- `GET /api/config-history`：分页筛选历史列表。查询参数：`object_type`、`object_id`、`action`（`create|update|delete|rollback`）、`actor`、`from`、`to`（unix 秒）、`before_id`、`limit`（默认 50，最大 200）。返回 `{"items": [...], "has_more": bool}`。
- `GET /api/config-history/{id}`：返回单条历史详情与 JSON 字段级差异 `{"item": {...}, "diff": [{"path", "kind": "added|removed|changed", "before", "after"}]}`。
- `POST /api/config-history/{id}/rollback`：请求体 `{"target": "before" | "after"}`（默认 `"before"`）。执行与正常更新相同的校验（端口冲突、引用关系等），已删除对象自动重建并返回新 ID（`recreated: true`），回滚本身产生一条 `action = "rollback"` 的新历史记录，并向受影响节点下发配置。
- `GET/PUT /api/settings` 新增保留策略字段：`config_history_max_per_object`（10–1000，默认 100）、`config_history_max_days`（7–3650，默认 180）。
## V9B 在线 IP / 设备数限制
### 1. 用户与套餐上限字段
- `POST/PUT /api/plans` 及套餐响应新增：
  - `max_online_ips`（整数，默认 `0` 表示不限）
  - `online_ip_action`（`"alert"` | `"reject"`，默认 `"alert"`）
- `PUT /api/users/{id}` 及用户响应新增：
  - `max_online_ips`（`*int`：`null` 表示继承生效中最高优先级套餐，显式 `0` 表示强制不限，正整数表示自定义上限）
  - `online_ip_action`（`""` 表示继承套餐，`"alert"` 仅告警，`"reject"` 拒绝新来源 IP）
- `GET/PUT /api/settings` 新增 `online_ip_window_sec`（整数，范围 `60–3600`，默认 `300`），控制统计活跃来源 IP 的滑动窗口秒数。
### 2. 查询用户在线 IP 列表
`GET /api/users/{id}/online-ips`
响应示例：
```json
{
  "user_id": 1,
  "max_online_ips": 2,
  "online_ip_action": "reject",
  "window_sec": 300,
  "count": 1,
  "exceeded": false,
  "ips": [
    {
      "ip": "203.0.113.10",
      "country": "JP",
      "city": "Tokyo",
      "nodes": [1],
      "conns": 3,
      "last_seen": 1730000120,
      "kicked_until": 0
    }
  ]
}
```
### 3. 踢出指定来源 IP
`POST /api/users/{id}/online-ips/kick`
请求体：
```json
{
  "ip": "203.0.113.10"
}
```
向全部在线节点下发 `online_ip.kick`（立即断开该用户来自该 IP 的已有连接，并在 10 分钟内拒绝该 IP 的新连接），响应 `{ "ok": true, "ip": "203.0.113.10", "blocked_until": 1730000720 }`。
## V9C 访问控制规则
### 1. 规则 CRUD
- `GET /api/access-rules`：列出所有规则（按 `priority ASC, id ASC`），响应 `{ "rules": [...], "unsupported_regex_nodes": [{ "id", "name", "agent_version", "online" }] }`；当存在已连接过但未上报 `access_rule.domain_regex.v1` 能力的旧版节点时，在 `unsupported_regex_nodes` 中返回供前端提示。
- `POST /api/access-rules`：新建规则（`name`, `enabled`, `priority`, `action`: `"block"`|`"log"`, `scope_type`: `"global"`|`"plan"`|`"user"`, `scope_id`, `match_type`: `"domain"`|`"domain_suffix"`|`"domain_keyword"`|`"domain_regex"`|`"ip_cidr"`|`"port"`|`"protocol"`, `pattern`, `remark`）。其中 `domain_regex` 使用 Go RE2 语法（不区分大小写，匹配小写且去末尾点的目标域名），长度上限 2048，主控保存时编译校验；保存后自动下发 `access_rules.apply` 到所有在线节点（对不支持 `access_rule.domain_regex.v1` 的老版本 Agent 自动过滤掉 `domain_regex` 规则）。
- `PUT /api/access-rules/{id}`：更新规则并下发。
- `DELETE /api/access-rules/{id}`：删除规则并下发。
- `POST /api/access-rules/reorder`：请求 `{ "ids": [3, 1, 2] }`，按顺序重写优先级（步长 10）并下发。
### 2. 规则命中测试
`POST /api/access-rules/test`
请求体：
```json
{
  "user_id": 1,
  "target": "ads.example.com:443",
  "protocol": "tcp"
}
```
响应：
```json
{
  "matched": true,
  "rule": { "id": 1, "name": "屏蔽广告", "action": "block", "match_type": "domain_suffix", "match_value": "example.com" }
}
```
### 3. 查询用户生效规则
`GET /api/users/{id}/access-rules`：返回对该用户生效的全部启用规则（全局 + 生效中套餐 + 该用户专属，按优先级排序），响应 `{ "rules": [...] }`。
### 4. 访问记录命中字段
`GET /api/users/{id}/access`（`group_by=none`）的明细项新增可选字段：`rule_id`（命中的规则 ID）、`action`（`"block"` 或 `"log"`）。

---

## 16. 管理后台路径自定义（V9H）

- `GET/PUT /api/settings` 新增 `admin_path`（默认 `/`；允许 `/` 或 `/[A-Za-z0-9_-]{4,64}`，拒绝 `/api`、`/sub`、`/dl`、`/ws`、`/assets`、`/healthz`、`/portal`、`/login` 等保留路径）。
- 设为非根路径后，管理页面与管理 API 仅在 `<admin_path>/` 与 `<admin_path>/api/...` 可访问，原根路径与旧路径一律返回 `404`（不重定向）；会话 Cookie Path 动态跟随 `base_path + admin_path`。
- `/healthz`、`/sub/*`、`/dl/*`、`/api/agent/ws`、`/api/portal/*` 始终在根路径可用。
- 忘记路径时可执行 `zproxy-master reset-admin-path` 重置为 `/`。

---

## 17. 用户登录门户（V9G）

面向终端用户的独立自助门户（`admin_path="/"` 时位于 `/portal`，`admin_path!="/"` 时位于 `/`），使用独立会话 Cookie `zproxy_portal_session`。用户会话与管理员会话完全隔离：携带门户会话访问任意管理 API（含 `/api/users/{id}/access*`）一律返回 `404`，且门户不提供任何访问记录接口。

### 17.1 管理员配置用户门户

| 方法与路径 | 说明 |
|---|---|
| `PUT /api/users/{id}/portal` | 管理员开关 `login_enabled`、设置/重置用户门户密码 `password`（至少 8 位）或重置 TOTP `reset_totp: true`。关闭登录或修改密码时自动吊销该用户全部门户会话。 |

### 17.2 用户门户接口（`/api/portal/*`）

| 方法与路径 | 说明 |
|---|---|
| `GET /api/portal/config` | 公开接口，返回 `{ admin_path_custom, portal_base }`（不泄露实际 `admin_path`）。 |
| `POST /api/portal/auth/login` | 用户登录（支持防暴力锁定与限频，写审计日志 `portal.login`）；若开启 TOTP 返回 `{ totp_required: true, pending_token }`。 |
| `POST /api/portal/auth/login/totp` | TOTP 两步验证或一次性恢复码登录。 |
| `POST /api/portal/auth/logout` | 退出当前门户会话。 |
| `GET /api/portal/me` | 获取当前登录用户信息。 |
| `PUT /api/portal/password` | 修改门户密码（`old_password`、`new_password`），自动注销其他设备会话。 |
| `GET /api/portal/sessions` | 查看当前用户的门户登录会话列表。 |
| `DELETE /api/portal/sessions/{id}` | 注销指定门户会话。 |
| `POST /api/portal/sessions/revoke-others` | 注销除当前设备外的所有门户会话。 |
| `POST /api/portal/totp/setup` | 校验当前密码，生成 TOTP 密钥与 `otpauth_uri`。 |
| `POST /api/portal/totp/confirm` | 校验 6 位验证码并启用 TOTP，返回一次性恢复码。 |
| `POST /api/portal/totp/disable` | 校验密码与验证码/恢复码并关闭 TOTP。 |
| `GET /api/portal/overview` | 获取套餐列表（已用/剩余/到期/下次重置）、累计流量与近 30 天按天流量趋势。 |
| `GET /api/portal/subscription` | 获取订阅链接与各客户端目标链接。 |
| `POST /api/portal/subscription/reset` | 校验当前密码后重置订阅令牌（旧订阅链接立即失效）。 |
| `GET /api/portal/online-devices` | 获取当前登录用户的在线设备列表（已接入 V9B 在线 IP 数据，`available: true`，不暴露踢出等管理操作）。 |

---

## 18. 主控新版本检查与批量升级（UPD1）

| 方法与路径 | 说明 |
|---|---|
| `GET /api/system/update` | 获取主控版本更新检查状态（`current_version`、`latest_version`、`has_update`、`ignored`、`ignored_version`、`enabled`、`summary`、`release_url`、`published_at`、`last_checked_at`）。 |
| `POST /api/system/update/check` | 立即检查 GitHub Releases `master-v*` 新版本（30 秒内限流返回 `429 rate_limited`；网络失败仅记日志不报错）。 |
| `PUT /api/system/update/ignore` | 忽略指定版本提示：`{"version": "0.0.15"}`（传空串取消忽略）。 |
| `POST /api/nodes/upgrade-batch` | 批量升级节点 Agent：`{"node_ids": [1, 2], "version": ""}`（`version` 留空自动取最新兼容版本；后台最多 2 个并发，离线或未连过线的节点自动跳过并在 `skipped` 中说明原因）。 |

- `GET/PUT /api/settings` 新增 `master_update_check_enabled`（布尔值，默认 `true`），控制每 6 小时定时主控版本检查（复用 `agent_release_proxy`）。
- 告警事件新增 `master_update_available`（每个新版本仅发送一次通知）。
## 18. 订阅泄露检测（SUBL1）

订阅拉取时按 `(user_id, ip)` 聚合记录至 `sub_fetch_ips`（保留 30 天，定时清理），自动识别来源 IP 是否等于任一节点的 `address` / `reported_ipv4` / `reported_ipv6` / `relay_address`（含域名解析结果）并标记 `via_node = true`（不计入风险）。

| 方法与路径 | 说明 |
|---|---|
| `GET /api/users/{id}/sub-ips?window=24h\|7d\|30d` | 返回指定窗口内的订阅拉取来源 IP 列表（`ip`, `country_code`, `first_seen`, `last_seen`, `count`, `last_ua`, `via_node`）及按全局风控窗口计算的风险汇总 `risk`（`risk: "none"\|"warn"`, `distinct_ips`, `distinct_countries`, `countries`, `via_node_count`, `window_hours`, `ip_threshold`, `country_threshold`）。 |
| `POST /api/users/{id}/subscription/reset` | 重置用户订阅令牌（与 `POST /api/users/{id}/reset-sub-token` 等价），记审计日志并清除该用户 24 小时泄露告警冷却。 |

- `GET /api/users` 与 `GET /api/users/{id}` 新增 `sub_risk`（`"none"` | `"warn"`）字段。
- `GET/PUT /api/settings` 新增：`sub_leak_window_hours`（1–720，默认 24）、`sub_leak_ip_threshold`（1–1000，默认 5）、`sub_leak_country_threshold`（1–100，默认 3）。
- 告警规则新增 `subscription_leak`（默认启用，同一用户 24 小时内最多触发一次）。
## 18. 访问记录统计视图（ALS1）

### 18.1 访问记录聚合统计

`GET /api/access-stats?user_id=&node_id=&from=&to=&tz_offset=`

- `user_id`：用户 ID（可选；省略或 `0` 表示全部用户）。
- `node_id`：限定单个节点（可选；省略或 `0` 表示全部相关节点）。
- `from` / `to`：Unix 秒时间戳闭区间（可选）。
- `tz_offset`：相对 UTC 的时区偏移秒数（可选，范围 `-50400` 至 `50400`，即 `-14h..+14h`，如东八区为 `28800`；超出范围或非法返回 `400`；省略时使用主控本地时区偏移；前端自动传入浏览器当前时区偏移）。
- 仅向声明了 `access.stats.v1` 能力的 Agent 并发下发 `group_by=day` 与 `group_by=domain` 流式聚合查询；旧版 Agent 在 `unsupported_nodes` 中标注「需升级 Agent」，离线或失败节点在 `failed_nodes` 中列出，其余节点数据正常合并返回。
- 响应字段：
  - `summary`：`{ count, up, down, domains }`（其中 `domains` 为跨节点去重注册域总数）
  - `daily`：`[{ day: "YYYY-MM-DD", count, up, down, domains }]`
  - `top_domains_by_count` / `top_domains_by_traffic`：Top 20 注册域（`eTLD+1`）列表，分别按访问次数与总流量降序排列
  - `nodes`：`[{ node_id, node_name, count, up, down, domains }]`（按节点分布）
  - `failed_nodes`：`[{ node_id, node_name, reason }]`
  - `unsupported_nodes`：`[{ node_id, node_name, agent_version }]`
  - `truncated`：任一节点触达单次扫描上限（200 MB 或 5 秒）时为 `true`
- 审计：每次查询写入审计日志（`access.stats_query`）。

### 18.2 访问日志占用统计

- Agent 心跳新增 `access_log_bytes`（目录总大小，byte）与 `access_log_days`（日志文件天数），每 10 分钟缓存重算一次，随 `GET /api/nodes` / `GET /api/nodes/{id}` 的 `status` 返回。
- `GET /api/settings` 新增 `access_log_total_bytes` 与 `access_log_nodes_reporting`，汇总所有在线节点当前的访问日志总占用。


---

## 19. 用户门户外部代理来源与订阅合并（EXTSUB）

> 全局开关 `portal.ext_sources_enabled` 默认关闭（`false`），语义为默认权限：`ext_sources_allowed = allow` 可在全局关闭时单独允许该用户，`deny` 可在全局开启时单独禁止，`inherit` 跟随全局开关。管理端订阅预览（`GET /api/users/{id}/subscription?preview=1`）仅输出 ZProxy 自身节点，不合并用户个人外部节点。

### 19.1 管理端控制接口

- `GET /api/settings` / `PUT /api/settings` 新增字段：
  - `portal_ext_sources_enabled`（bool，默认 `false`）
  - `portal_ext_sources_max_sources`（int，默认 `10`，范围 `1–100`）
  - `portal_ext_sources_max_nodes`（int，默认 `500`，范围 `10–5000`）
  - `portal_ext_sources_max_bytes`（int，默认 `2097152`，范围 `65536–10485760`）
  - `portal_ext_sources_fetch_timeout_sec`（int，默认 `15`，范围 `3–60`）
  - `portal_ext_sources_min_refresh_min`（int，默认 `30`，范围 `5–1440`）
  - `portal_ext_sources_default_refresh_min`（int，默认 `360`，范围 `min_refresh_min–10080`）
- `PUT /api/users/{id}` 支持可选字段 `ext_sources_allowed`（`inherit` / `allow` / `deny`）；`GET /api/users/{id}` 返回 `ext_sources_allowed`、`ext_merge_enabled`、`ext_merge_position`。
- `GET /api/users/{id}/ext-sources`：只读返回该用户的外部来源摘要列表（`removed_count` 为已移除数量，不返回排除键或恢复内容；`url` 仅返回脱敏主机名 `url_host`，不暴露路径或 token）。

### 19.2 门户接口（需门户会话 `withPortalAuth`）

- `GET /api/portal/ext-settings`：始终返回 `200` 与 `{feature_enabled, allowed, merge_enabled, merge_position, limits}`（其中 `allowed` 已按全局开关与用户覆写统一计算）。
- 其余接口在 `!allowed` 时一律返回 `403`（`error.code = "feature_disabled"`）；访问他人资源 `id` 一律返回 `404`；创建/更新/预览接口的请求体上限为 `clamp(portal_ext_sources_max_bytes * 1.5, 1 MiB, 16 MiB)`：
  - `PUT /api/portal/ext-settings`：更新 `{merge_enabled?, merge_position?}`（`before` / `after`）。
  - `GET /api/portal/ext-sources`：列出本人全部外部来源（含 `url_host`、有效节点数 `node_count`、已移除数量 `removed_count`、跳过数、最近状态与错误）。
  - `POST /api/portal/ext-sources`：新建 `url` 或 `manual` 来源（`url` 类型创建后异步拉取，`manual` 同步解析）。
  - `GET /api/portal/ext-sources/{id}`：获取单条来源详情（含完整 `url` 或 `content`，仅本人可见）。
  - `PUT /api/portal/ext-sources/{id}`：更新来源配置。
  - `DELETE /api/portal/ext-sources/{id}`：删除来源及缓存。
  - `POST /api/portal/ext-sources/reorder`：按 `{ids: [...]}` 调整顺序。
  - `POST /api/portal/ext-sources/{id}/refresh`：手动立即刷新（单来源每 5 分钟最多 1 次，超限返回 `429`）。
  - `GET /api/portal/ext-sources/{id}/nodes`：返回已缓存的解析节点预览 `[{name, type, server, port, supported_targets[], skipped_reason?}]`。
  - `GET /api/portal/ext-sources/{id}/nodes?manage=1`：本人管理视图，仍返回预览数组。有效节点附不透明 `key`；已移除项另标 `removed: true`。跳过行无键，不可删除。键按原始连接配置摘要（不含展示名称）和相同配置的出现次序生成，不含明文凭据。
  - `POST /api/portal/ext-sources/{id}/nodes/remove`、`POST /api/portal/ext-sources/{id}/nodes/restore`：本人单个或批量删除、恢复，JSON 请求 `{"keys":["<key>"]}`，成功 `200 {"ok":true}`。单次及单来源排除上限均为 2000 个。无权限 `403`，非本人来源 `404`，参数或数量错误 `400`，缓存或节点已变化 `409`。一次操作原子更新配置代次和缓存，立即影响个人订阅与节点排序；审计只记操作、用户、来源 ID 和数量，不记录键及内容。
    - 链接来源刷新、改名或选项重处理后继续排除；若上游已撤下节点，该键不影响其他节点，可通过恢复清理。手动来源直接改写内容，保留一份加密原稿用于按原位置恢复。全部恢复、更换来源类型、链接或重新编辑手动内容时清空对应恢复数据。删除节点不会删除来源。
  - `POST /api/portal/ext-sources/preview`：不落库直接预览拉取/解析与流水线结果（每用户每分钟最多 6 次，超限返回 `429`）。

### 19.3 门户订阅节点统一排序（SUBORDER）

- `GET /api/portal/sub-order`（`withPortalAuth`，即使外部订阅功能未开启仍可用）：返回 `{items: [{key, source: "zproxy"|"external", source_name, name, type, server_host?}], customized: bool}`，已按当前生效顺序排好且不返回任何凭据。
- `PUT /api/portal/sub-order`（`withPortalAuth`）：请求体 `{keys: [...]}`（最多 2000 条），校验每个键均属于当前用户且无重复（未知键返回 `400 invalid_key`），保存后订阅输出（URI、Clash/Mihomo/Stash 各代理组、sing-box、Surge/Loon/QX/Egern）均按此顺序输出，新节点按原默认顺序（沿用 `ext_merge_position`）追加至末尾，信息节点不参与排序。
- `DELETE /api/portal/sub-order`（`withPortalAuth`）：清除自定义排序，恢复默认顺序。
- 管理端 `GET /api/users/{id}` 新增只读字段 `sub_order_customized: bool`。

---

## 20. 外部入口（EXTENTRY / EXTUSER）

- `GET /api/inbounds/{id}/ext-entries` / `POST /api/inbounds/{id}/ext-entries`：列出/创建指向指定入站的外部入口（管理员）。
- `GET /api/forwards/{id}/ext-entries` / `POST /api/forwards/{id}/ext-entries`：列出/创建指向指定中转转发的外部入口（管理员）。
- `PUT /api/ext-entries/{id}` / `DELETE /api/ext-entries/{id}`：更新/删除外部入口（管理员）。
- 请求字段：`name`、`host`、`port`、`source_ips`、`enabled`、`remark`、`user_id`（可选；创建时省略/`null`/`0` 表示整段，`>0` 表示仅转发该用户的端口；`PUT` 区分省略=保持不变与 `null`/`0`=切回整段）。
- 响应 `ext_entry` 新增字段：`user_id`（可选）、`user_name`（可选）、`user_port`（该用户在落地入站的当前端口，未分配为 `0`）、`user_port_unassigned`（bool）。绑定用户时 `port_span = 1`、`port_end = port`，`target_listen_port` / `target_public_port` 自动换算为该用户在直接目标上的端口。
- 校验规则：仅端口段入站（或落地为端口段入站的转发）支持绑定用户（否则 `400`）；用户不存在返回 `404 user_not_found`；用户在该落地入站尚未分配端口返回 `400`（「该用户尚未分配到此入站的端口」）；同一目标+同一 `host` 下整段与单端口或单端口之间端口重叠返回 `409 duplicate_ext_entry`。
- `GET /api/sub-nodes` 与 `GET /api/users/{id}/sub-nodes` 的订阅节点对象新增 `ext_entry_user_id`、`ext_entry_user_name`；`/api/users/{id}/sub-nodes` 自动过滤绑定给其他用户的外部入口，且绑定用户入口的 `mapped_port` 直接等于 `ext_entry_port`（不加偏移）。
