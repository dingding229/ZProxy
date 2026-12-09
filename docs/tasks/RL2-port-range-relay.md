# 任务单 RL2：端口范围类入站支持中转入口

背景：F1b 的中转入口只支持单端口入站。Snell、SS2022 ChaCha20 是「端口范围类」入站：入站配置一个端口范围（如 30000–30100），每个用户分到范围内一个独立端口（`user_ports` 表）。目前这类入站创建中转返回 400 `relay_unsupported`，UI 提示「第一版不支持中转入口」。本任务补上这一能力。

先读：`docs/design/extensions.md` §2、`docs/tasks/F1b-relay-entries.md`、`internal/master/server/relays.go`、`internal/agent/forward/manager.go`。

## 0. 约束

- **不改 `internal/wire/`，不改 Agent。** Agent 的转发管理器按 `ForwardSpec.Tag` 做差异，所以主控可以把一条中转入口展开成多条 `ForwardSpec`。本版只发主控，Agent 保持 0.0.4。
- 若 T3 确认 Agent 侧在「多个 ForwardSpec 共用同一个 `ID`」时流量统计或其它逻辑有问题，先在报告里说明，由 Claude 决定是否改 Agent，不要自行改。
- 新迁移编号用下一个空闲号。

## 1. 映射规则（以此为准）

- 落地入站范围 `[S, E]`，长度 `N = E - S + 1`。
- 中转入口占用中转节点上一段**同样长度**的连续端口块 `[B, B+N-1]`，`B` 存在 `forwards.port`。
- 用户 `u` 在落地节点的端口为 `p_u`，则其中转端口为 `B + (p_u - S)`。
- 中转节点只为**落地节点实际在监听的用户端口**生成转发（与落地下发的用户集合一致：用户启用、未超额、属于入站用户范围等，复用现有判断，不要另写一套）。

## 2. 主控（T3）

### 2.1 数据
- 迁移：`forwards` 加 `port_span INTEGER NOT NULL DEFAULT 1`（单端口入站为 1，范围类为 N）。
- 端口占用（`NodePortUsage` 及所有冲突检查）要把 `[port, port+port_span-1]` 整段视为占用；同时普通转发、入站、范围入站建/改时也要检查是否撞到中转端口块。

### 2.2 派生与下发
- `relayForwardSpec` 对范围类入站不再返回 `relay_unsupported`，network：SS2022 按入站 UDP 设置为 `tcp+udp` 或 `tcp`；Snell 按其实际协议（TCP，如 Snell 开了 UDP 则 `tcp+udp`），在报告说明依据。
- 下发时一条范围中转展开为多条 `ForwardSpec`：`ID` 同一个 forward id，`Tag = fwd-<id>-<offset>`（offset = p_u - S），`Port = B+offset`，`Targets = [{落地地址:p_u}]`。单端口中转的 Tag 保持 `fwd-<id>` 不变（避免现网重建监听）。
- 流量：Agent 上报同一 `forward_id` 的多条增量时主控要累加，确认现有入库逻辑满足；连接日志/健康检查按条目正常工作。

### 2.3 自动跟随（同一事务内，递增受影响中转节点 revision）
- 现有 F1b 触发全部保留；另加：
  - 入站端口范围变化：`N` 变化时重新校验中转节点端口块是否仍空闲；不空闲返回 409 `relay_port_conflict`（附冲突的中转节点和端口），不得静默改坏；
  - 用户端口分配变化（新增/删除用户、用户启停、改入站用户范围、重新分配端口、套餐到期/超额导致落地不再监听）→ 中转节点 revision 递增，展开结果随之变化。

### 2.4 接口
- `POST /api/inbounds/{id}/relays`：范围类入站的 `port` 表示块起点 `B`；为空时优先用 `S`（与落地同范围），被占用则往上找第一段长度 N 的连续空闲块。
- `GET /api/inbounds/{id}/relays/port-suggest`：范围类返回 `port` 与 `port_end`。
- 中转入口相关的所有响应（入站 `relays` 摘要、`/api/forwards` 列表与详情、节点详情 `relays_hosted` / `relays_inbound`）加 `port_end`（= port + port_span - 1，单端口时等于 port）。
- `PUT /api/forwards/{id}`：范围中转可改 `port`（块起点），`port_span` 锁定。
- 更新 `docs/API.md`。

### 2.5 订阅
- 用户订阅里，该用户经范围类中转入口的节点端口 = `B + (p_u - S)`；用户在落地无端口（未分配）时不输出这条中转节点。所有订阅格式（Clash/Surge/sing-box/链接等现有格式）都要覆盖。
- `ListRelayEntriesForInbounds` 等查询按需扩展。

### 2.6 测试
- 单测（-race）：映射计算、端口块冲突（与入站/转发/其它中转块双向）、端口建议顺延、展开生成的 Tag/Port/Target、用户增删后展开变化、范围改变冲突返回 409、订阅端口计算。
- e2e：扩展 `scripts/dev/e2e-f1b.sh` 或新建 `scripts/dev/e2e-rl2.sh`（并加入 `regress.sh`）：
  1. 落地节点建 SS2022 chacha20 范围入站和 Snell 范围入站，两个用户；
  2. 在中转节点为两入站创建中转入口；
  3. 两个用户分别经中转端口连通（SS2022 用 sing-box TCP + UDP DNS，Snell 用现有 Snell 客户端方式）；
  4. 新增第三个用户，中转节点自动出现其端口并连通；删除后端口消失；
  5. 订阅里中转节点端口与映射一致；
  6. 原 F1b 用例里「chacha20 创建中转返回 400」改为成功路径。

## 3. 前端（T2）

后端字段：中转入口新增 `port_end`；范围类入站可创建中转。

- 去掉「端口范围类入站第一版不支持中转入口」的置灰与提示（`web/src/lib/relays.ts`、`InboundsPage.tsx`、`NodeInboundsTab.tsx`、入站详情页等所有出现处）。
- `AddRelayDialog`：范围类入站显示每个中转节点将占用的端口段「30000–30100（共 101 个）」，可改起点，终点自动计算；说明「每个用户的中转端口 = 起点 + (用户落地端口 − 落地起点)」。
- 所有展示中转端口的地方：`port_end > port` 时显示 `port–port_end`（节点详情两处中转表、入站列表/详情、转发列表/详情、删除确认文案）。
- 编辑范围中转：只能改起点，显示终点。
- 用户详情页（若有展示每个入站的用户端口）对经中转的条目显示该用户的中转端口。
- 更新 `smoke.mjs`：种子数据里加一个范围入站 + 中转，断言列表显示端口段且无溢出。

## 4. 交付

各自按 AGENTS.md 格式报告；不得 commit。T3 报告需附：迁移编号、接口示例、多 ForwardSpec 同 ID 的流量累加确认。
