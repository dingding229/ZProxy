# 任务单 P1：Agent 探测——REALITY 伪装目标检测（E5）与节点延迟探测（E6）

先读：
- `AGENTS.md`；
- `docs/design/extensions.md` §5；
- `internal/wire/wire.go` 的「探测（E5 / E6）」一节，以及 `TypeProbeRun`、`TypeProbeRunResp`、`TypeProbeReport` 和 `ConfigApply.Probes`。

规则：
- **不得修改 wire.go，不改 web/。**
- 只动以下位置：
  - 新包 `internal/agent/probe/`；
  - Agent 消息分发处的接线；
  - `internal/master/server/probes.go`；
  - `internal/master/store/probes.go`；
  - configbuild 里填 `Probes` 的一处；
  - 新迁移 `00009_probes.sql`（goose AllowOutofOrder 由 F1 提供，交付时它还没落地的话在报告里说明）；
  - 测试和 `scripts/dev/e2e-p1.sh`。

## 1. E5 REALITY 伪装目标检测
- **Agent** 收到 `probe.run`（kind=`reality_dest`）后，对每个目标：
  1. 解析 DNS，遵守 `OutboundSpec.DisableIPv6`；
  2. TCP 建连；
  3. TLS 握手，客户端只提供 TLS 1.3、只提供 X25519 曲线，ALPN 为 `h2,http/1.1`，SNI 取目标域名，**按正常方式校验证书**；
  4. 填写 `RealityCheck` 的各个字段；
  5. 再用同一个连接发 `GET /`（HTTP/2 或 1.1 都行），记录 3xx 的 Location。
- 并发上限 8，总超时按契约。
- Error 只用契约里的 6 个固定取值，不透传原始错误文本。
- **主控** `POST /api/nodes/{id}/probe/reality` `{targets: [...]}`：
  - 节点不在线返回 409 `node_offline`，超时返回 504。
  - 每个节点同一时刻只允许一个探测，其他请求返回 429。
  - 结果原样返回，并写审计。
  - `GET /api/probe/reality-candidates` 返回一份内置的常用候选列表：大约 30 个常见的、支持 TLS 1.3 和 H2 的大站域名，写在代码里，注明来源和日期。

## 2. E6 节点延迟探测
- **数据**：
  - `probe_targets(id, name, kind: node|custom, node_id(当 kind=node), addr, enabled, created_at)`；
  - `probe_settings`：放在 settings 表里，`interval_sec` 默认 60，`count` 默认 5；
  - `probe_results(node_id, target_id, ts, sent, lost, min_ms, avg_ms, max_ms, jitter_ms, error)`，主键 `(node_id, target_id, ts)`，保留 30 天，每天清理一次。
- **kind=node 的目标**：地址取目标节点的订阅地址（节点表里已有的公网地址字段，以实际字段为准），端口由用户选择该节点上一个入站或转发的 TCP 端口。节点探测自己时跳过。
- **下发**：configbuild 在 `ConfigApply.Probes` 里填所有启用的目标。目标变化时 revision 递增。
- **Agent**：
  - 按 `ProbeSpec` 调度，每个目标的 Count 次探测均匀分布在一个间隔内，不同目标之间错开；
  - TCP 建连计时，超时 3 秒；
  - 每个间隔结束发一条 `probe.report`；
  - 断线期间的结果直接丢弃。
- **主控 API**：
  - `GET/POST /api/probe-targets`、`PUT/DELETE /api/probe-targets/{id}`；
  - `GET/PUT /api/probe-settings`；
  - `GET /api/nodes/{id}/probes?target_id=&from=&to=`：超过 2 天的区间按 1 小时聚合（avg 取平均，lost 和 sent 求和）；
  - `GET /api/probe-matrix`：每个「节点 × 目标」最近 15 分钟的平均延迟和丢包率，给矩阵页用。
- 全部写审计。

## 3. 测试
- 单元测试（`-race`）：
  - REALITY 检测：用本地 `httptest` TLS 服务器分别构造不支持 TLS 1.3、不支持 h2、证书不匹配、3xx 跳转、超时等情况；
  - 探测调度：注入时钟，检查样本分布和汇总计算（jitter）；
  - 聚合查询；
  - 目标变化时增量调整，不重启所有探测。
- `scripts/dev/e2e-p1.sh`（测试环境有锁）：
  1. 对 `www.microsoft.com`、`www.apple.com` 和一个故意不合格的目标（例如只支持 TLS 1.2 的本地容器）做 REALITY 检测，验证结果字段合理；
  2. 加一个自定义目标（测试网络里的一个容器）和一个 node 目标，等两个间隔后查询曲线和矩阵；
  3. 停掉目标容器，检查丢包显示为 100%。
  - `e2e-m1` 必须仍然通过。

## 4. 交付
按 AGENTS.md §4 格式交付，附上接口示例和给前端的字段说明，交给 T2。
