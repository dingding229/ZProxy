# 任务单 F1b：中转入口（转发与入站一体化，E1 后端）

前置：F1 已验收。先完整读 `docs/design/extensions.md` §2（**以它为准**）和 F1 的交付报告。

规则：
- **不改 `internal/wire/`**：中转入口对 Agent 来说就是普通的 `ForwardSpec`，Agent 不需要任何改动。
- **不改 `web/`**。
- 订阅生成不在本任务里（M7 做），但要提供 M7 需要的查询函数。

## 1. 数据与迁移
- 新迁移（编号用当时下一个空闲编号，并在报告里写明）：
  - `forwards` 加 `kind TEXT NOT NULL DEFAULT 'generic'`、`relay_inbound_id INTEGER REFERENCES inbounds(id) ON DELETE CASCADE`；
  - `nodes` 加 `relay_address TEXT NOT NULL DEFAULT ''`。
- CHECK：`kind='relay'` 当且仅当 `relay_inbound_id` 非空。

## 2. 主控
- **派生规则**：写一个纯函数 `relayForwardSpec(inbound, landingNode) (targets, network, error)`，按 §2.2 推导 network。端口范围类入站返回 `relay_unsupported`。单元测试覆盖所有协议。
- **接口**：
  - `GET /api/inbounds/{id}/relays`：该入站的中转入口，带状态、健康、今日流量；
  - `POST /api/inbounds/{id}/relays` `{items: [{node_id, port?, listen?}]}`：批量创建，全部成功或全部失败。port 为空时取入站端口，被占用就从它往上找第一个空闲端口（用 `NodePortUsage`）；
  - `GET /api/inbounds/{id}/relays/port-suggest?node_ids=1,2`：给对话框预览每个节点会用的端口。
  - relay 类型通过 `PUT /api/forwards/{id}` 只能改 `listen`、`port`、`enabled`、`name`、`remark`、`health_check`、`conn_log`。提交 targets、balance、network 时返回 400 `relay_locked`。
  - `POST /api/forwards` 只能创建 generic。
  - `POST /api/forwards/{id}/convert-to-relay` `{inbound_id}`：generic 转为 relay。要求该转发只有一个目标，且目标与入站的落地地址（`relay_address` 或 `address`）和端口一致，否则返回 400。
- **自动跟随**（与触发它的修改在同一个事务里，并递增受影响中转节点的 revision）：
  - 入站端口、协议、UDP 设置变化，或者落地节点的 `address`、`relay_address` 变化 → 重新生成 targets 和 network；
  - 入站停用或启用 → 中转入口的有效状态跟随。不修改它自己的 `enabled`：下发时用「自身 enabled 且入站 enabled 且落地节点 enabled」判断。列表里的状态显示 `landing_disabled`；
  - 入站删除 → 级联删除中转入口。`DELETE /api/inbounds/{id}` 的响应带上被删除的中转入口列表，审计里也记一条。
- **列表和详情附加字段**：
  - 入站的列表和详情加 `relay_count` 和 `relays`（简要：`forward_id`、`node_id`、`node_name`、`port`、`status`）；
  - 转发的列表和详情加 `kind`、`relay_inbound`（`id`、`node_id`、`node_name`、`protocol`、`port`、`name`）；
  - `GET /api/forwards` 支持 `?kind=`；
  - 节点详情加 `relays_hosted`（本节点承载的）和 `relays_inbound`（指向本节点入站的）。
- **给 M7 的查询**：`store.ListRelayEntriesForInbounds(ctx, inboundIDs)`，返回 M7 生成节点需要的全部信息（中转节点的 `address`、监听端口、有效启用状态）。

## 3. 测试
- 单元测试（`-race`）：
  - 派生函数覆盖全部协议；
  - 自动跟随的五种触发：端口、协议、UDP、节点地址、启停；
  - 级联删除；
  - 锁定字段被拒；
  - 端口建议遇到冲突时顺延；
  - 批量创建的原子性；
  - convert-to-relay 的成功和失败分支。
- `scripts/dev/e2e-f1b.sh`（测试环境有锁）：
  - dev compose 里需要**两个 Agent**（落地、中转）。只在 dev compose 加第二个 agent 服务 `zproxy-dev-agent2`，不影响现有脚本。
  - 用例：
    1. 在落地节点建一个 VLESS + REALITY 入站和一个 Hysteria2 入站；
    2. 从入站接口分别给它们在中转节点创建中转入口；
    3. 客户端连中转节点的地址和端口：VLESS 用 sing-box 跑 TCP 5MB，Hysteria2 用官方客户端跑 UDP DNS；
    4. 改入站端口，中转自动跟随，客户端改用新端口后仍然能通；
    5. 停用入站后中转端口不再监听，启用后恢复；
    6. 删除入站后中转入口消失；
    7. 对 SS2022 chacha20 入站创建中转返回 400。
  - `e2e-m1` 到 `e2e-m5`、`e2e-f1` 必须仍然通过。

## 4. 交付
按 AGENTS.md §4 格式交付，附上：
- 新增和变化的接口及示例；
- 给 T2 的字段说明；
- 给 M7 的查询函数说明。
