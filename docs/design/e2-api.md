> 已合并至 docs/API.md，以 API.md 为准

# E2 出站与分流接口速查（来自 T7 的 E2 交付报告）


| 接口 | 说明与关键字段 |
|---|---|
| `GET/POST /api/outbounds`、`GET/PUT/DELETE /api/outbounds/{id}` | 出站 CRUD；返回 `{id, tag:"out-<id>", name, type, node_id, target_inbound_id, via_user_id, settings, needs_reentry, created_at, updated_at}`；密码/密钥已脱敏并附 `has_password` / `has_secret_key`；被引用时删除返回 `409 outbound_in_use` + `refs`。 |
| `POST /api/outbounds/warp/register` | `{name, node_id?, mtu?, domain_strategy?}`：`node_id` 省略为「每节点自动注册」全局 WARP 出站；传 `node_id` 为单节点立即注册。 |
| `POST /api/outbounds/warp/import` | `{node_id, name, secret_key, peer_public_key, endpoint, address[], reserved?, mtu?, domain_strategy?}`（单节点绑定）。 |
| `GET /api/outbounds/{id}/nodes` | 返回 `{outbound_id, tag, type, node_id, nodes: [{node_id, node_name, online, bound, available, warp_status, warp_error, health_ok, latency_ms, health_error, checked_at}]}`。 |
| `POST /api/outbounds/{id}/test` | `{node_id, url?, timeout_sec?}` → `{tag, ok, status, latency_ms, exit_ip, exit_loc, error}`。 |
| `GET/POST /api/route-sets`、`GET/PUT/DELETE /api/route-sets/{id}` | 路由方案 CRUD；`GET`/`PUT` 返回含 `rules: [{id, position, enabled, outbound, conditions, remark, hit_count, last_hit_at}]` 与 `warnings: [{node_id, rule_id, reason:"outbound_unavailable_on_node"}]`；被节点引用时删除返回 `409 route_set_in_use` + `node_ids`。 |
| `POST /api/route-sets/{id}/templates/{name}` | 预设模板追加（以 `internal/master/server/routing.go` 为准）：`block_private`、`block_bt`、`block_cn`（geosite:cn + geoip:cn → block）、`streaming_warp`（需传 `{"outbound_id": <id>}`，netflix/disney/openai/anthropic/google-gemini → 该出站）。 |
| `PUT /api/nodes/{id}` | 新增可选 `route_set_id`（`null` 解绑）；旧 Agent 返回 `409 agent_upgrade_required`；成环返回 `400 outbound_loop`；节点详情 `nodeDTO` 新增 `route_set_id`、`capabilities`、`warp_statuses: [{outbound_id, outbound_tag, outbound_name, status, error}]`。 |
| `GET /api/geodata`、`PUT /api/geodata/settings`、`POST /api/geodata/update`、`GET /api/geodata/categories?kind=geosite\|geoip` | GeoData 状态、源设置（`v2fly`/`loyalsoldier`/HTTP URL + `auto_update` + `warp_api_version`）、手动更新与分类自动补全。 |

---
