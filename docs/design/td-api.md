> 已合并至 docs/API.md，以 API.md 为准

# TD1 流量明细多维度接口文档

所有接口均挂载在 `/api/traffic/*` 下，需要管理员登录会话（Cookie）。

## 通用查询参数

| 参数 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `range` | string | `last_30d`（`/peaks` 为 `last_7d`） | 快捷时间区间：`today` / `last_7d` / `last_30d` / `this_month` / `last_month`（按系统设置时区计算） |
| `from` | int64 | — | 自定义起点（unix 秒，闭区间）；传入 `from` 或 `to` 时覆盖 `range` |
| `to` | int64 | 当前时间 | 自定义终点（unix 秒，闭区间）；天表接口最大跨度 731 天，`/peaks` 小时表最大跨度 91 天 |
| `node_id` | int64 | 0（全部） | 按节点筛选 |
| `user_id` | int64 | 0（全部） | 按用户筛选 |
| `inbound_id` | int64 | 0（全部） | 按入站筛选（仅 `/inbounds`、`/peaks`） |

> 大区间性能约定：`/servers`、`/users`、`/inbounds`、`/unattributed` 均基于天表（`traffic_daily`、`node_traffic_daily`、`outbound_traffic_daily`）聚合，不扫 `traffic_hourly`。

---

## 1. `GET /api/traffic/servers`

按服务器维度返回网卡总量、代理 / 转发 / 出站 / 其他（未归属）拆分及每日堆叠序列。

- **筛选**：`range` / `from` / `to`、`node_id`、`user_id`
- **未归属计算**：每节点每日 `other = max(0, nic_total - (max(proxy_total, outbound_total) + forward_total))`
- **响应示例**：
```json
{
  "from": 1731000000,
  "to": 1733592000,
  "summary": {
    "nic_rx": 1000000, "nic_tx": 2000000, "nic_total": 3000000,
    "proxy_up": 400000, "proxy_down": 1200000, "proxy_total": 1600000,
    "forward_up": 100000, "forward_down": 200000, "forward_total": 300000,
    "outbound_up": 400000, "outbound_down": 1200000, "outbound_total": 1600000,
    "other": 1100000
  },
  "servers": [
    {
      "node_id": 1, "node_name": "hk-1",
      "nic_rx": 1000000, "nic_tx": 2000000, "nic_total": 3000000,
      "proxy_up": 400000, "proxy_down": 1200000, "proxy_total": 1600000,
      "forward_up": 100000, "forward_down": 200000, "forward_total": 300000,
      "outbound_up": 400000, "outbound_down": 1200000, "outbound_total": 1600000,
      "other": 1100000,
      "outbounds": [
        {"outbound_tag": "direct", "up": 400000, "down": 1200000, "total": 1600000}
      ]
    }
  ],
  "daily": [
    {
      "day": 1733500800,
      "nic_rx": 1000000, "nic_tx": 2000000, "nic_total": 3000000,
      "proxy_up": 400000, "proxy_down": 1200000, "proxy_total": 1600000,
      "forward_up": 100000, "forward_down": 200000, "forward_total": 300000,
      "outbound_up": 400000, "outbound_down": 1200000, "outbound_total": 1600000,
      "other": 1100000
    }
  ]
}
```

---

## 2. `GET /api/traffic/users`

按用户维度返回原始上下行、按入站拆分及每日序列。

- **筛选**：`range` / `from` / `to`、`node_id`、`user_id`
- **响应**：
```json
{
  "from": 1731000000,
  "to": 1733592000,
  "users": [
    {
      "user_id": 1, "user_name": "alice",
      "up": 1000, "down": 5000, "total": 6000,
      "inbounds": [
        {
          "inbound_id": 2, "inbound_tag": "vless-1",
          "node_id": 1, "node_name": "hk-1", "protocol": "vless",
          "up": 1000, "down": 5000, "total": 6000
        }
      ]
    }
  ],
  "daily": [
    {"day": 1733500800, "up": 1000, "down": 5000, "total": 6000}
  ]
}
```

---

## 3. `GET /api/traffic/inbounds`

按入站维度返回上下行、每入站用户排行（前 20 名）及每日序列。

- **筛选**：`range` / `from` / `to`、`node_id`、`user_id`、`inbound_id`
- **响应**：
```json
{
  "from": 1731000000,
  "to": 1733592000,
  "inbounds": [
    {
      "inbound_id": 2, "inbound_tag": "vless-1",
      "node_id": 1, "node_name": "hk-1", "protocol": "vless", "port": 443,
      "up": 1000, "down": 5000, "total": 6000,
      "top_users": [
        {"user_id": 1, "user_name": "alice", "up": 1000, "down": 5000, "total": 6000}
      ]
    }
  ],
  "daily": [
    {"day": 1733500800, "up": 1000, "down": 5000, "total": 6000}
  ]
}
```

---

## 4. `GET /api/traffic/ips`

按「用户 × IP × 天」返回来源 IP 记录，批量复用 F4 `ipgeo.LookupBatch` 补充归属地与运营商信息（ipgeo 库不可用时省略 `geo` 字段，不报错）。

- **筛选与分页**：`range` / `from` / `to`、`user_id`、`ip`（前缀匹配）、`limit`（默认 100，最大 500）、`offset`（默认 0）
- **响应**：
```json
{
  "from": 1731000000,
  "to": 1733592000,
  "total": 1,
  "limit": 100,
  "offset": 0,
  "items": [
    {
      "user_id": 1, "user_name": "alice",
      "day": 1733500800,
      "ip": "172.27.0.5",
      "first_seen": 1733510000,
      "last_seen": 1733510300,
      "max_conns": 3,
      "geo": {
        "country": "", "region": "", "city": "", "isp": "",
        "asn": 0, "as_org": "", "private": true
      }
    }
  ]
}
```

---

## 5. `GET /api/traffic/peaks`

返回「用户 × 入站」小时峰值速率（来自 `TrafficItem.PeakUpBps / PeakDownBps`，单位 byte/s）与「节点网卡」小时峰值速率（来自心跳 `NetRxBps / NetTxBps`，单位 byte/s）。旧 Agent 峰值为 0 时不写库，接口返回空列表兼容。

- **筛选**：`range` / `from` / `to`（默认 `last_7d`，最大 91 天）、`node_id`、`user_id`、`inbound_id`
- **响应**：
```json
{
  "from": 1732982400,
  "to": 1733592000,
  "user_inbounds": [
    {
      "user_id": 1, "user_name": "alice",
      "inbound_id": 2, "inbound_tag": "vless-1",
      "node_id": 1, "node_name": "hk-1",
      "peak_up": 125000, "peak_down": 2500000,
      "peak_up_at": 1733508000, "peak_down_at": 1733508000
    }
  ],
  "user_inbound_series": [
    {
      "hour": 1733508000,
      "user_id": 1, "user_name": "alice",
      "inbound_id": 2, "inbound_tag": "vless-1",
      "node_id": 1, "node_name": "hk-1",
      "peak_up": 125000, "peak_down": 2500000
    }
  ],
  "nodes": [
    {
      "node_id": 1, "node_name": "hk-1",
      "peak_rx": 3000000, "peak_tx": 3100000,
      "peak_rx_at": 1733508000, "peak_tx_at": 1733508000
    }
  ],
  "node_series": [
    {
      "hour": 1733508000,
      "node_id": 1, "node_name": "hk-1",
      "peak_rx": 3000000, "peak_tx": 3100000
    }
  ]
}
```

---

## 6. `GET /api/traffic/forwards`

按转发规则返回区间流量合计及每日序列。

- **筛选**：`range` / `from` / `to`、`node_id`
- **响应**：
```json
{
  "from": 1731000000,
  "to": 1733592000,
  "forwards": [
    {
      "forward_id": 1, "name": "fwd-hk",
      "node_id": 1, "node_name": "hk-1",
      "listen": "::", "port": 10000, "network": "tcp",
      "up": 100000, "down": 200000, "total": 300000
    }
  ],
  "daily": [
    {"day": 1733500800, "up": 100000, "down": 200000, "total": 300000}
  ]
}
```

---

## 7. `GET /api/traffic/unattributed`

返回每节点「其他（未归属）」流量的每日趋势与汇总。

- **筛选**：`range` / `from` / `to`、`node_id`
- **响应**：
```json
{
  "from": 1731000000,
  "to": 1733592000,
  "nodes": [
    {
      "node_id": 1, "node_name": "hk-1",
      "nic_total": 3000000, "attributed": 1900000, "other": 1100000,
      "daily": [
        {"day": 1733500800, "nic_total": 3000000, "attributed": 1900000, "other": 1100000}
      ]
    }
  ],
  "daily": [
    {"day": 1733500800, "nic_total": 3000000, "attributed": 1900000, "other": 1100000}
  ]
}
```

---

## 保留策略设置（`GET / PUT /api/settings`）

| 字段 | 默认值（天） | 允许范围 | 清理范围 |
|---|---|---|---|
| `traffic_hourly_keep_days` | `90` | `7–3650` | `traffic_hourly`、`forward_traffic_hourly`、`traffic_peak_hourly`、`node_peak_hourly` |
| `traffic_daily_keep_days` | `730` | `30–3650` | `traffic_daily`、`node_traffic_daily`、`outbound_traffic_daily` |
| `user_ip_daily_keep_days` | `180` | `7–3650` | `user_ip_daily` |
