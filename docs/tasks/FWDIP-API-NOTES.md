# FWDIP API 契约说明（后端 → 前端同步）

本文档记录 FWDIP 任务中后端已定稿的 API 字段、校验规则与旧 Agent 兼容行为，供并行前端开发直接对接。

## 1. 数据路径与 IP 归属说明

每条转发记录（`forwards` 表的一行，无论是直连落地入站的单跳中转，还是指向另一条上游转发的多跳中转）都作为一条 `wire.ForwardSpec` 运行在其自身的 `node_id` 节点上：
- `listen`：该转发在 `node_id` 上监听的入口本机 IP（默认 `"::"`）。
- `send_through`：该转发在 `node_id` 上连接下一跳目标（`targets`）时绑定的出口源 IP（空串表示由系统默认路由决定）。
- 在多跳链路 `A -> B -> C` 中，A 的转发规则使用 A 节点的 `local_addrs`，B 的转发规则使用 B 节点的 `local_addrs`。因此前端的入口监听 IP 和出口源 IP 下拉选项统一取当前转发所属节点（`node_id`）的 `node.local_addrs`。

## 2. 转发 DTO 新增字段（`forwardDTO`）

所有返回转发对象的接口（`GET /api/forwards`、`GET /api/forwards/{id}`、`POST /api/forwards`、`PUT /api/forwards/{id}`、`GET /api/inbounds/{id}/relays`、`POST /api/inbounds/{id}/relays`、`POST /api/forwards/{id}/relays`）：

```json
{
  "listen": "::",
  "send_through": "203.0.113.2",
  "send_through_status": "applied",
  "warnings": [
    "出口源地址 203.0.113.99 不在节点 relay-1 当前上报的本机地址列表中，转发连接目标时可能绑定失败"
  ]
}
```

字段说明：
- `listen` (`string`)：规范化后的监听 IP，空值默认保存为 `"::"`。
- `send_through` (`string`, `omitempty`)：出口源 IP；未设置时省略（空串）。
- `send_through_status` (`"applied" | "stripped"`, `omitempty`)：
  - `send_through` 为空时省略。
  - 当该节点能力列表包含 `forward.send_through.v1` 时为 `"applied"`。
  - 当该节点为旧 Agent（无 `forward.send_through.v1`）时为 `"stripped"`（下发配置时主控自动剥离，不发给旧 Agent）。
  - 前端可在列表/详情中对 `send_through_status === "stripped"` 显示「需升级 Agent 才生效」提示，与出站 `egress_delivery` 保持一致。
- `warnings` (`string[]`, `omitempty`)：
  - 仅在创建/更新响应中返回（当 `listen` 为非 `"::"`/`"0.0.0.0"` 的具体 IP，或 `send_through` 非空，且该 IP 不在节点上报的 `local_addrs` 列表中时）。
  - **不阻断保存**（HTTP 200/201 正常返回）。
  - 批量创建接口 `POST /api/inbounds/{id}/relays` 和 `POST /api/forwards/{id}/relays` 既在每条 `relays[i].warnings` 上返回，也在顶层 `warnings` 返回合并后的列表（非空时出现）。

## 3. 请求参数

以下接口均已支持 `listen` 和 `send_through`（均为可选字符串）：
- `POST /api/forwards`：顶层字段 `listen`、`send_through`
- `PUT /api/forwards/{id}`：顶层指针字段 `listen`、`send_through`（传 `""` 清空 `send_through`，`listen` 传 `""` 恢复为 `"::"`）
- `POST /api/inbounds/{id}/relays`：`items[i].listen`、`items[i].send_through`
- `POST /api/forwards/{id}/relays`：`items[i].listen`、`items[i].send_through`

## 4. 校验规则（非法输入返回 HTTP 400 `bad_request`）

- `listen`：空串默认 `"::"`；非空必须是合法 IPv4/IPv6（禁止 zone 如 `fe80::1%eth0`）；拒绝组播与 IPv4 广播 `255.255.255.255`；允许 `"::"`、`0.0.0.0` 及回环地址。
- `send_through`：空串合法；非空必须是合法 IPv4/IPv6（禁止 zone）；拒绝未指定地址（`0.0.0.0`、`::`）、组播与 IPv4 广播 `255.255.255.255`。

## 5. 节点 `egress_ips` 与 `capabilities`

- `PUT /api/nodes/{id}` / `POST /api/nodes` 的 `egress_ips`：仍为逗号分隔字符串（兼容逗号、中文逗号、分号、空白、换行输入），后端逐项校验合法 IP（拒绝回环/未指定/组播/广播/zone），保存时自动去重并**按字典序排序**。
- 节点能力常量：`"forward.send_through.v1"`（由 Agent 1.0.3+ 上报）。
