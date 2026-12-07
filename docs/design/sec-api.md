> 已合并至 docs/API.md，以 API.md 为准

# 订阅安全 API 文档（SEC1）

> 对应任务单：`docs/tasks/SEC1-subscription-security.md`（第一部分 & 第二部分）
> 设计依据：`docs/design/plans.md` §4 与 §1.6

---

## 1. 公开订阅入口

所有公开订阅入口均免管理员登录，真实来源 IP 统一使用主控「信任代理头（`trusted_proxies`）」逻辑解析；请求日志中 `/sub/<token>` 与 `/s/<code>` 均自动脱敏为 `/sub/***` 与 `/s/***`。

### 1.1 长链接订阅
`GET /sub/{token}`（可附带 `?target=...` 或 `?flag=...`）
- 当设置 `disable_long_link = true` 时，返回与令牌不存在完全一致的 `404`。

### 1.2 短链接订阅
`GET /s/{code}`（可附带 `?target=...` 或 `?flag=...`）
- `code` 为 6–10 位 base62 随机串（默认 8 位），与长令牌并存。
- 响应头与输出格式与 `/sub/{token}` 完全一致。

### 1.3 安全检查顺序与响应码

| 顺序 | 检查项 | 触发条件 | 响应 |
|---|---|---|---|
| 1 | 按 IP 频率限制 | `rate_limit_enabled=true` 且（非内网 IP 或 `skip_private_ip=false`）超出 `rate_limit_max / rate_limit_window_sec` | `429 Too Many Requests` (`rate_limited`) |
| 2 | 单令牌/短码限流 | 单凭据 1 分钟内超过 30 次 | `429 Too Many Requests` (`rate_limited`) |
| 3 | 仅限代理客户端 | `only_proxy_clients=true` 且 `User-Agent` 无法识别为已知代理客户端（复用 M7 UA 规则：MeowX/Stash/Hiddify/Surge/QX/Loon/Egern/Shadowrocket/sing-box/SFI/SFA/SFM/v2rayN/v2rayNG/Clash/mihomo/FlClash） | `403 Forbidden` (`forbidden`) |
| 4 | IP 封禁检查 | IP 在活跃封禁列表中（自动封禁受 `skip_private_ip` 控制；手动封禁始终生效） | `404 Not Found`（响应体、状态码与时间均与令牌不存在无差别） |
| 5 | 关闭长链接 | 访问 `/sub/{token}` 且 `disable_long_link=true` | `404 Not Found`（与令牌不存在一致） |
| 6 | 令牌/短码校验与暴力防护 | 凭据不存在或用户已停用：计入内存滑动窗口，窗口内达到 `brute_force_max_attempts` 后持久化写入 `sub_ip_bans` 并写 `events`（`type = "sub.ip_banned"`） | `404 Not Found` |

---

## 2. 用户订阅链接管理（需管理员登录）

### 2.1 获取用户订阅信息
`GET /api/users/{id}/subscription`（可选 `?preview=1&target=clash`）

在 M7 响应基础上新增字段：
```json
{
  "url": "https://panel.example.com/sub/<token>",
  "short_code": "aB3xK9mQ",
  "short_url": "https://panel.example.com/s/aB3xK9mQ",
  "disable_long_link": false,
  "sub_entries": "both",
  "targets": [...],
  "fetches": [...]
}
```
> 当 `disable_long_link=true` 且用户已生成短码时，`targets[].url` 自动使用 `short_url`。

### 2.2 生成 / 更换用户短码
`POST /api/users/{id}/sub-short-code`

- 请求体：`{}`
- 响应 `200 OK`：
```json
{
  "short_code": "aB3xK9mQ",
  "short_url": "https://panel.example.com/s/aB3xK9mQ"
}
```
- 写审计日志 `user.reset_sub_short_code`。

### 2.3 重置用户订阅链接（长令牌 + 短码一起换）
`POST /api/users/{id}/reset-sub-token`

- 请求体：`{}`
- 单事务同时更换 `sub_token` 与 `sub_short_code`，旧长链与旧短链立即失效。
- 响应 `200 OK`：返回用户详情 DTO（含新的 `sub_token` 与 `sub_short_code`）。
- 写审计日志 `user.reset_sub_token`。

---

## 3. 订阅安全设置（需管理员登录，修改即时生效）

### 3.1 获取设置
`GET /api/settings/sub-security`

响应 `200 OK`（默认值）：
```json
{
  "disable_long_link": false,
  "brute_force_enabled": true,
  "brute_force_max_attempts": 10,
  "brute_force_window_sec": 600,
  "brute_force_ban_min": 60,
  "rate_limit_enabled": true,
  "rate_limit_max": 60,
  "rate_limit_window_sec": 600,
  "skip_private_ip": true,
  "only_proxy_clients": false
}
```

### 3.2 更新设置
`PUT /api/settings/sub-security`

- 支持部分字段更新（仅传需修改的字段）；参数范围校验：
  - `brute_force_max_attempts`: `1..1000`
  - `brute_force_window_sec`: `10..86400`
  - `brute_force_ban_min`: `1..525600`
  - `rate_limit_max`: `1..10000`
  - `rate_limit_window_sec`: `10..86400`
- 持久化至 `settings`（key=`sub.security`），内存配置与限流器阈值即时生效。
- 写审计日志 `settings.sub_security_update`。

---

## 4. IP 封禁管理（需管理员登录）

### 4.1 查看生效中的封禁列表
`GET /api/sub-security/bans`

响应 `200 OK`：
```json
{
  "items": [
    {
      "id": 1,
      "ip": "203.0.113.50",
      "reason": "brute_force_token",
      "source": "auto",
      "attempts": 10,
      "banned_at": 1700000000,
      "expires_at": 1700003600,
      "created_by": ""
    }
  ]
}
```
> `expires_at = 0` 表示永久封禁；已过期记录在查询时自动清理。

### 4.2 手动封禁 IP
`POST /api/sub-security/bans`

- 请求体：
```json
{
  "ip": "203.0.113.77",
  "duration_min": 60,
  "reason": "abuse"
}
```
  - `duration_min = 0` 表示永久封禁（范围 `0..525600`）；`reason` 最长 256 字符。
- 响应 `201 Created`：返回新建的 `SubIPBan` 对象。
- 写审计日志 `sub_security.ban_add`。

### 4.3 手动解封 IP
- 按 ID 解封：`DELETE /api/sub-security/bans/{id}`
- 按 IP 解封：`DELETE /api/sub-security/bans?ip=203.0.113.50`
- 响应 `200 OK`：`{"ok": true}`（不存在返回 `404`）。
- 写审计日志 `sub_security.ban_remove`。

---

## 5. 安全事件（`events` 表）

自动触发暴力防护封禁时写入 `events` 表：
- `type`: `"sub.ip_banned"`
- `payload_json`: `{"ip":"...","kind":"token|short_code","attempts":10,"ban_minutes":60,"expires_at":1700003600}`

---

## 6. 订阅套餐信息与入站过滤（SEC1 第二部分）

### 6.1 `subscription-userinfo` 响应头
- **无套餐用户**（`user_plans` 无记录）：保持原有 M7 行为，`upload=<rawUp>; download=<rawDown>; total=0`。
- **有套餐用户**（存在任意 `user_plans` 记录）：仅统计 `status = active` 的套餐：
  - `upload` / `download`：所有 `active` 套餐本周期折算用量（`used_bytes`）之和；按用户原始上/下行流量比例近似拆分（保证 `upload + download == sum(used_bytes)`；原始上下行均为 0 时全部计入 `download`）。
  - `total`：所有有限额（`quota_bytes > 0`）的 `active` 套餐 `(quota_bytes + extra_bytes)` 之和；**任一 `active` 套餐不限量（`quota_bytes == 0`）则省略 `total`**。
  - `expire`：所有 `active` 套餐中最晚的 `expires_at`（Unix 秒）；**全部永久（或无 `active` 套餐）则省略 `expire`**。

### 6.2 可用入站过滤
- **有套餐用户**：订阅与预览仅输出其所有 `active` 套餐的 `plan_inbounds` 并集（且所属节点与入站均启用）；当套餐变为 `exhausted` / `expired` / `disabled` 时对应入站立即从订阅消失，且不会回退到 `inbounds.all_users` / `inbound_users`。
- **无套餐用户**：保持原有 `all_users` / `inbound_users` 行为。
- **中转入口**：严格跟随其落地入站是否可用。

### 6.3 可选「剩余流量 / 到期日」信息节点设置
在系统设置 `GET/PUT /api/settings` 新增布尔字段：
- `sub_show_plan_info`（存储键 `sub.show_plan_info`，默认 `false`）。
- 开启后，对有套餐用户在订阅节点末尾追加不可连接的占位节点（`127.0.0.1:1`，Shadowsocks 占位，不进入 `Auto` / `url-test` 测速组）：
  - 有可用套餐：`剩余流量：<值或「不限量」>` 与 `到期时间：<YYYY-MM-DD 或「永久有效」>`（日期按系统设置 `timezone` 格式化）；
  - 无可用套餐：`剩余流量：0 B（无可用套餐）`。
- 支持 `clash` / `mihomo` / `stash` / `meowx` / `singbox` / `hiddify` / `surge` / `uri` / `v2ray` / `shadowrocket`；不支持信息节点的格式自动跳过。
