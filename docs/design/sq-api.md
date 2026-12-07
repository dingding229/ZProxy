> 已合并至 docs/API.md，以 API.md 为准

# 服务器流量额度 API 文档（SQ1）

> 本节用于合并到 `docs/design/plans-api.md` 的「服务器额度」章节。

## 1. 节点创建与更新（额度字段）

`POST /api/nodes` 与 `PUT /api/nodes/{id}` 均支持以下可选额度与续费展示字段：

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `quota_bytes` | int64 | `0` | 本周期服务器流量上限（字节），`0` 表示不限量 |
| `quota_reset_day` | int | `1` | 每月重置日（`1`–`31`）；当月无该日时按当月最后一天处理 |
| `quota_mode` | string | `"both"` | 计量方式：`both`（rx+tx）/ `max`（取 rx 与 tx 较大值）/ `up`（仅计 tx 上行）/ `down`（仅计 rx 下行） |
| `quota_calib_bytes` | int64 | `0` | 本周期校准偏移（字节，可正可负，用于接入时对齐服务商面板）；跨周期自动归零 |
| `quota_action` | string | `"none"` | 超额动作：`none`（仅记录告警与事件）/ `disable_inbounds`（暂停该节点全部入站，重置或调额后自动恢复） |
| `renew_price` | string | `""` | 续费价格展示文本（最长 64 字符，可选） |
| `renew_at` | int64 | `0` | 下次续费 Unix 时间戳（秒，可选，仅展示） |

## 2. 节点列表与节点详情中的额度摘要

`GET /api/nodes` 与 `GET /api/nodes/{id}` 返回的每个节点对象包含：

- 顶层配置与状态字段：`quota_bytes`、`quota_reset_day`、`quota_mode`、`quota_calib_bytes`、`quota_action`、`quota_exceeded`、`quota_exceeded_reason`（超额时的中文原因文案）、`renew_price`、`renew_at`；
- 摘要对象 `quota`：

```json
{
  "quota_bytes": 1099511627776,
  "quota_reset_day": 15,
  "quota_mode": "both",
  "quota_calib_bytes": 0,
  "quota_action": "disable_inbounds",
  "renew_price": "$5/mo",
  "renew_at": 1798761600,
  "period_start": 1794700800,
  "period_end": 1797292800,
  "rx_bytes": 120000000000,
  "tx_bytes": 150000000000,
  "used_bytes": 270000000000,
  "remaining_bytes": 829511627776,
  "percent": 24.56,
  "exceeded": false,
  "will_exceed_before_reset": false,
  "estimated_exhausted_at": 0
}
```

## 3. 获取节点额度详情（本周期、预测、往期归档）

`GET /api/nodes/{id}/quota`

响应 `200 OK`：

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
    "quota_bytes": 1099511627776,
    "quota_reset_day": 15,
    "quota_mode": "both",
    "quota_calib_bytes": 0,
    "quota_action": "disable_inbounds",
    "renew_price": "$5/mo",
    "renew_at": 1798761600,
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
  "periods": [
    {
      "id": 1,
      "node_id": 1,
      "period_start": 1792022400,
      "period_end": 1794700800,
      "used_bytes": 850000000000,
      "rx_bytes": 400000000000,
      "tx_bytes": 450000000000,
      "calib_bytes": 0,
      "quota_bytes": 1099511627776,
      "quota_mode": "both",
      "created_at": 1794700860
    }
  ]
}
```

## 4. 清零本周期计量用量（恢复超额暂停）

`POST /api/nodes/{id}/quota/reset`

- 通过将 `quota_calib_bytes` 调整为 `-raw_used` 将本周期计量用量归零（保留 `node_traffic_daily` 历史明细不丢失），并立即重新评估超额状态；若之前因 `disable_inbounds` 暂停了入站，则自动递增节点 `revision` 并恢复入站下发。
- 写审计日志 `node.quota_reset`。
- 返回更新后的完整 `GET /api/nodes/{id}/quota` 结构。

## 5. 事件类型（`events` 表）

| 事件 `type` | 触发时机 |
|---|---|
| `node.quota_80` | 本周期用量首次达到 80% |
| `node.quota_100` | 本周期用量首次达到 100% |
| `node.quota_exceeded` | 节点进入超额状态（含 `quota_action`） |
| `node.quota_reset` | 周期滚动归档完成并进入新周期 |
