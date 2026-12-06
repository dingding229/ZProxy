# 任务单 F1：端口转发（合并 Forward-Go）

先完整读三份文档：
- `docs/design/forward-merge.md`（合并方案）；
- `internal/wire/wire.go` 的「端口转发（F1）」一节，以及 `ConfigApply`、`Heartbeat`、`TrafficReport` 的新字段；
- `docs/design/protocol-contract.md` §2.1（多会话文件约定）。

规则：
- **不得修改 wire.go，不改 web/。**
- 参考实现可以 clone `https://github.com/dingding229/Forward-Go` 到 `/tmp` 下阅读，尤其是 `backend/internal/agent/health.go`、`merged.go`、`backend/internal/proto/validate.go`。**不得**复制进仓库，也不要引入 realm 或 Rust。

其他会话正在并行：
- T1：X1（会删除 `internal/core/proto/vless`）；
- T3：H1（`internal/agent/nft`）；
- backend 会话：A1（迁移 00004、`user_ports`）、M6（迁移 00005）。

## 1. Agent：`internal/agent/forward`（新包）
- **生命周期**：`Manager.Apply` 收到 `ConfigApply.Forwards` 后，按 `Tag` 做差量：
  - 新增的规则启动，删除的规则停止；
  - 只改了 Targets、Balance、HealthCheck、ConnLog 的规则**原地更新，不断开现有连接、不重新监听**；
  - 改了 Listen、Port、Network 的规则重建。
  - 应用失败（端口被占用等）写进 `ConfigResult.Errors`（Tag = `fwd-<id>`），不影响其他规则和入站。
- **TCP 转发**：
  - 双向拷贝，半关闭正确传递（CloseWrite）；
  - 拨号超时 5 秒；拨号失败时按 Balance 换下一个候选目标，同一连接最多尝试 3 个；
  - Linux 上用 `io.Copy` 让 `*net.TCPConn` 走 splice（不要包装成非 TCPConn 而丢掉零拷贝）。流量计数在拷贝完成的回调里累加，或用不妨碍 splice 的方式计数，并在报告里说明做法。
- **UDP 转发**：
  - 按来源地址建立会话，每个会话一个上游 socket；
  - 空闲 `UDPIdleSec`（默认 60 秒）后回收；
  - 每条规则最多 4096 个会话，超出时丢弃新来源的包并计数；
  - 读缓冲 64 KiB。
- **负载均衡**：
  - `roundrobin`：加权平滑轮询；
  - `iphash`：按来源 IP 做加权一致性选择，目标集合变化时尽量少迁移；
  - `failover`：按顺序选第一个健康的目标，主目标恢复健康后新连接切回主目标。
  - 只有 1 个目标时三者等价。
- **健康检查**（`HealthCheck=true`）：
  - 每 10 秒探测一次每个目标：TCP 建连，超时 3 秒；纯 udp 规则只做 DNS 解析检查。
  - 连续 2 次失败判为不健康，1 次成功恢复。
  - 全部不健康时退回使用全部目标。
  - 结果放进 `Heartbeat.ForwardHealth`，Error 只用契约里的 5 个固定取值。
- **DNS**：域名目标用带 TTL 的缓存（最短 30 秒、最长 5 分钟），解析失败时沿用上一次结果。
  - 遵守 `OutboundSpec.DisableIPv6`。
  - **不**套用 `BlockPrivateIP`：转发本来就常指向内网，在报告里说明。
- **统计与日志**：
  - 按规则累计 Up / Down，接入现有 `internal/agent/traffic` 的持久化和 Seq 机制（`TrafficReport.Forwards`）；
  - `ConnLog=true` 时每个新 TCP 连接、每个新 UDP 会话记一条 `ConnEvent`，每份报告上限 1000 条，超出计入 `ConnEventsDropped`；
  - 在线连接接入现有 `conn.list` / `conn.kill`（InboundTag = Tag，UserID = 0）；`Heartbeat.ProxyConns` 包含转发连接。
- **资源上限**：每条规则 TCP 并发连接上限 8192，超出直接关闭新连接并计数。日志里不出现目标以外的敏感信息。

## 2. 主控
- **迁移 `migrations/sqlite/00006_forwards.sql`**：
  - `forwards(id, node_id, name, listen, port, network, targets(JSON), balance, health_check, conn_log, udp_idle_sec, enabled, remark, created_at, updated_at)`；
  - `forward_traffic_hourly(forward_id, hour_ts, up, down)`，保留 90 天；
  - `forward_conn_logs(id, ts, forward_id, network, source, target)`，按 `access_log_keep_days` 清理；
  - 删除规则级联删除。
  - 编号故意跳过 00004 和 00005（A1、M6 会用）：在 store 的 goose Provider 上加 `goose.WithAllowOutofOrder(true)`，并写测试，证明 00006 先于 00004 应用后，后者仍能补上。
- **SQL** 只放在 `internal/master/store/forwards.go`。
- **API**（风格、错误格式、审计与现有入站接口一致）：
  - `GET/POST /api/forwards`、`GET/PUT/DELETE /api/forwards/{id}`、`POST /api/forwards/{id}/enable|disable`；列表支持 `?node_id=`。
  - 列表和详情附带：
    - `status`：最近一次 `config.result`：`ok` / `error` + 消息，节点离线时 `offline`；
    - `health`：最近一次心跳的 `ForwardHealth`，只存在内存里，节点离线时清空；
    - 今日 / 本月 Up / Down。
  - `GET /api/forwards/{id}/traffic?from=&to=&granularity=hour|day`，返回格式与现有的用户 / 节点流量接口一致。
  - `GET /api/forwards/{id}/conn-logs?before_id=&limit=`，以及跨规则的 `GET /api/forward-conn-logs?node_id=&forward_id=&ip=&before_id=&limit=`。
  - 节点删除时级联删除转发；节点详情返回 `forward_count`。
- **校验**写在 `internal/master/server/forward_validate.go`：
  - `listen` 是合法 IP，空值存 `::`；`port` 1–65535；
  - `network` 三选一；
  - `targets` 1–16 个，每个都是合法 `host:port`（规则参照 Forward-Go 的 `validRemote`）；`weight` 0–100；
  - `balance` 三选一；`failover` 要求开启健康检查且至少 2 个目标；
  - `udp_idle_sec` 为 0 或 10–3600。
  - 目标不得是本节点上同一转发自身的监听地址（防止自环）。
- **节点端口占用**：新建 `store.NodePortUsage(ctx, nodeID)`（或同等函数），返回该节点按 tcp / udp 区分的已占用端口和端口区间，覆盖：
  - 入站端口；
  - `snell_ports` 或 A1 落地后的 `user_ports` 范围（以当时仓库里实际存在的为准）；
  - Hysteria2 跳跃范围；
  - 转发规则。
  - 转发校验用它判冲突，返回 400 `port_conflict`，并说明和谁冲突。
  - 入站的创建 / 更新也要加一条：不得与转发冲突。只在 `inbounds.go` 里加一个调用，不改其他协议的校验文件。
- **configbuild**：`ConfigApply.Forwards` 只包含 `enabled` 的规则，Tag = `fwd-<id>`；规则变化时 revision 递增并下发。
- **入库**：
  - `TrafficReport.Forwards` 和 `ConnEvents` 与现有流量在同一个事务里，按 `(node, seq)` 去重；
  - `ConnEventsDropped` 记一条 warn 日志；
  - 节点日流量统计 `node_traffic_daily` 包含转发流量。
- **审计**：创建、修改、删除、启用、停用都写审计。

## 3. 测试
- **单元测试**（必须 `CGO_ENABLED=1 scripts/dev/go.sh test -race ./...` 通过）：
  - 三种负载均衡的选择分布：权重比例误差 < 5%，iphash 稳定；
  - failover 的切换与回切；
  - 健康检查状态机；
  - UDP 会话表的并发、回收和上限；
  - TCP 半关闭；
  - 原地更新时现有连接不断；
  - DNS 缓存；
  - 校验函数的表驱动测试；
  - 端口冲突矩阵（tcp 与 udp 可以同端口共存）；
  - 迁移乱序测试。
- **`scripts/dev/e2e-f1.sh`**：测试环境有锁，会自动排队；容器名用 `zproxy-f1-*`。
  - 目标服务用两个容器（例如一个 HTTP + 回显服务，一个 UDP 回显服务）。
  - 用例：
    - TCP 5,000,000 字节上下行，统计比值在 1.0–1.05；
    - UDP 回显；
    - roundrobin 权重 3:1 时 100 个请求的分布；
    - 停掉一个目标后 failover 在 30 秒内切换，恢复后切回；
    - 修改目标时，已有的长连接（持续传输中）不中断；
    - 连接日志可以查询到；
    - 停用规则后端口不再监听；
    - 端口与入站冲突时返回 400。
  - `e2e-m1` 到 `e2e-m5` 全部仍然通过，以及当时已存在的 `e2e-x1`、`e2e-h1`、`e2e-a1`。
- **性能**：在 agent 容器内用 iperf3（或同等工具）测一次单连接 TCP 吞吐和 CPU 占用，与 Forward-Go 的 realm 不必比较，只写数字。

## 4. 交付
按 AGENTS.md §4 的格式交付，并附上：
- API 列表与示例响应；
- 迁移内容；
- `NodePortUsage` 的接口说明（给 A1、H1、M6 用）；
- 前端需要的字段说明（交给 T2）；
- 性能数字。
