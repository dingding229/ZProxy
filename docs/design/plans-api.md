> 已合并至 docs/API.md，以 API.md 为准

# 套餐与用户套餐 API 文档（PK1）

所有写接口（`POST`/`PUT`/`DELETE`）均需携带 `Content-Type: application/json` 与管理员会话 Cookie。

## 1. 套餐模板 `/api/plans`

### `GET /api/plans`
返回所有套餐模板及各模板当前绑定的用户套餐数量 `user_count`。

```json
{
  "plans": [
    {
      "id": 1,
      "name": "标准月付 100GB",
      "quota_bytes": 107374182400,
      "period_kind": "monthly",
      "period_days": 30,
      "reset_day": 0,
      "count_mode": "both",
      "multiplier": 1.0,
      "rate_mbps": 100,
      "max_conns": 64,
      "duration_days": 30,
      "sort": 0,
      "note": "",
      "inbound_ids": [1, 2],
      "user_count": 3,
      "created_at": 1796600000,
      "updated_at": 1796600000
    }
  ]
}
```

### `POST /api/plans` → `201`
创建套餐模板。`quota_bytes=0` 不限量；`period_kind` 支持 `monthly|days|none`；`reset_day=0` 表示绑定日（1–31 按自然月，无该日取月末）；`count_mode` 支持 `both|down|up|max`；`rate_mbps` 下发时换算为 `rate_mbps × 125000` byte/s；`duration_days=0` 表示永久。

请求示例：
```json
{
  "name": "轻量 1GB",
  "quota_bytes": 1073741824,
  "period_kind": "monthly",
  "reset_day": 1,
  "count_mode": "both",
  "multiplier": 1.0,
  "rate_mbps": 50,
  "max_conns": 32,
  "duration_days": 30,
  "inbound_ids": [1]
}
```

### `GET /api/plans/{id}` / `PUT /api/plans/{id}`
查询或更新模板（部分字段更新）。修改 `inbound_ids` 会对受影响节点立即推送配置；其他快照字段不会自动覆写已有用户套餐，需调用 `sync`。

### `DELETE /api/plans/{id}[?migrate_to=<plan_id>]`
删除模板。若仍有用户套餐引用且未传 `migrate_to`，返回 `409 plan_in_use`；传 `?migrate_to=<目标模板ID>` 则先迁移再删除。

### `POST /api/plans/{id}/sync` → `200`
将模板的快照字段（`quota_bytes`/`period_*`/`reset_day`/`count_mode`/`multiplier`/`rate_mbps`/`max_conns`）同步到该模板下的全部用户套餐，并重新评估状态机与推送节点配置。
响应：`{"ok": true, "synced_count": 3}`

---

## 2. 用户套餐 `/api/users/{id}/plans` & `/api/user-plans/{id}`

### `GET /api/users/{id}/plans`
返回指定用户持有的全部套餐实例（按 `priority ASC, id ASC`），包含当前周期 `period_start`/`period_end`/`used_bytes`/`extra_bytes`。

```json
{
  "user_plans": [
    {
      "id": 10,
      "user_id": 2,
      "plan_id": 1,
      "plan_name": "标准月付 100GB",
      "quota_bytes": 107374182400,
      "period_kind": "monthly",
      "period_days": 30,
      "reset_day": 0,
      "count_mode": "both",
      "multiplier": 1.0,
      "rate_mbps": 100,
      "max_conns": 64,
      "starts_at": 1796600000,
      "expires_at": 1799192000,
      "priority": 0,
      "status": "active",
      "warned_80": false,
      "warned_100": false,
      "warned_expiring": false,
      "note": "",
      "period_start": 1796600000,
      "period_end": 1799192000,
      "used_bytes": 5242880,
      "extra_bytes": 0,
      "created_at": 1796600000,
      "updated_at": 1796600000
    }
  ]
}
```

### `POST /api/users/{id}/plans` → `201`
为用户开通一份套餐（可多份并存）。
```json
{
  "plan_id": 1,
  "duration_days": 30,
  "priority": 0,
  "note": "首购"
}
```
也支持直接传 `starts_at` / `expires_at`（`expires_at: 0` 表示永久）。

### `GET /api/user-plans/{id}` / `PUT /api/user-plans/{id}` / `DELETE /api/user-plans/{id}`
查询、修改单个用户套餐（可改 `quota_bytes`/`rate_mbps`/`max_conns`/`expires_at`/`priority`/`note` 等）或删除。

### `POST /api/user-plans/{id}/renew`
续期：`{"days": 30}`；传 `{}` 或 `{"days": 0}` 时按模板默认 `duration_days` 续期。若当前为 `expired` 将自动恢复 `active` 并推送配置。

### `POST /api/user-plans/{id}/add-traffic`
本周期临时追加流量额度（累加到 `extra_bytes`）：`{"bytes": 1073741824}`。若当前为 `exhausted` 且加流量后未超额，自动恢复 `active`。

### `POST /api/user-plans/{id}/reset-usage`
将当前周期 `used_bytes` 清零并重置 80%/100% 告警标记；若当前为 `exhausted` 自动恢复 `active`。

### `POST /api/user-plans/{id}/enable` & `POST /api/user-plans/{id}/disable`
手动启用或停用该用户套餐。停用后若该用户在受影响节点上已无任何可用入站，主控同时下发 `conn.kill`。

### `GET /api/user-plans/{id}/periods`
返回该用户套餐的往期周期用量（按 `period_start DESC`）：
```json
{
  "periods": [
    {
      "user_plan_id": 10,
      "period_start": 1796600000,
      "period_end": 1799192000,
      "used_bytes": 5242880,
      "extra_bytes": 0,
      "updated_at": 1796603600
    }
  ]
}
```

---

## 3. 用户列表与用户详情新增字段

`GET /api/users` 与 `GET /api/users/{id}` 每个用户新增 `plans` 数组（无套餐用户为空数组 `[]`）：
```json
"plans": [
  {
    "id": 10,
    "plan_id": 1,
    "plan_name": "标准月付 100GB",
    "used_bytes": 5242880,
    "quota_bytes": 107374182400,
    "extra_bytes": 0,
    "expires_at": 1799192000,
    "status": "active",
    "priority": 0,
    "period_start": 1796600000,
    "period_end": 1799192000
  }
]
```

---

## 4. 事件接口 `GET /api/events`

支持查询参数：`type`、`user_id`、`node_id`、`limit`（默认 50，最大 200）、`offset`。
事件类型：`plan.quota_80`、`plan.quota_100`、`plan.expiring_soon`（阈值由设置项 `plan_expiring_warn_days` 控制，默认 3 天）、`plan.expired`、`plan.status_changed`。

```json
{
  "events": [
    {
      "id": 1,
      "type": "plan.status_changed",
      "user_id": 2,
      "user_plan_id": 10,
      "node_id": 0,
      "payload": {"from": "active", "plan_id": 1, "plan_name": "轻量 1GB", "to": "exhausted"},
      "created_at": 1796603600
    }
  ],
  "total": 1
}
```
