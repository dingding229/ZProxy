# 扩展功能设计（2026-12-06 用户确认）

用户从建议清单里选了 6 项，编号 E1–E6：

| 编号 | 功能 | 说明 |
|---|---|---|
| E1 | 中转入口进订阅 | 转发规则可以关联一个代理入站，订阅里自动生成「中转 → 落地」节点 |
| E2 | 出站与分流 | 出站链（另一台节点 / WARP / socks 上游）、路由规则（按域名、IP、端口选出站或屏蔽） |
| E3 | 管理员安全 | TOTP 两步验证、恢复码、登录历史（限速和会话列表已有） |
| E4 | 证书管理 | 证书库、Cloudflare DNS-01 ACME 自动签发和续期、到期提醒。**推翻了 DESIGN.md 原来「不做 ACME」的决定** |
| E5 | REALITY 伪装目标检测 | 从节点上实测候选 dest：TLS 1.3、H2、X25519、握手延迟、证书匹配 |
| E6 | 节点延迟探测 | 节点之间、节点到自定义目标的周期性 TCP 延迟和丢包曲线 |

不做：通知告警（建议 4）、批量部署（6）、API 令牌（9）、Prometheus（10）。

## 1. 排期与依赖

| 顺序 | 任务 | 依赖 | 执行 |
|---|---|---|---|
| 现在 | E3 后端 | 无 | 新会话 T6 |
| 有会话空出来就做 | P1 = E5 + E6（Agent 探测框架，契约已定，见 §5） | 无 | 先空出来的会话 |
| X1、H1、A1 都交付后 | E4 证书管理 | 各协议的证书字段已稳定 | 待定 |
| X1、A1 交付后 | E2 出站与分流（先写契约） | Xray 内嵌稳定，内核出站层确定 | 待定 |
| F1 交付后 | E1 后端字段 | F1 | 跟 M7 一起做 |
| 上面都完成后 | M7 订阅 | E1、E4 | — |

各项的 UI 都由 T2 在后端交付后接上。

## 2. E1 中转入口
- `forwards` 表加 `relay_inbound_id`（可空）。关联后，校验目标列表里至少有一个目标指向该入站所在节点的地址和端口；只提示不强制，因为落地节点可能有多个地址。
- 订阅生成时：
  - 对每个用户有权限的入站，除了原节点，再为每条关联它的启用中转规则生成一个节点。
  - 地址取中转节点的公网地址（节点设置里的「订阅地址」），端口取转发的监听端口。
  - 协议参数、SNI、REALITY 参数沿用落地入站。
  - 名称用模板，默认 `{中转节点} → {落地节点} {协议}`。
- 只有 network 覆盖入站所需的 tcp / udp 时才生成；Hysteria2 需要 udp。
- 用户侧的开关：用户可以选「只要直连 / 只要中转 / 都要」，默认都要。

## 3. E2 出站与分流（契约待定）
- 所有引擎（自研协议、Xray、Hysteria2）的流量最终都经过我们内核的出站层（X0 的自定义 Dispatcher、H0 的 Outbound 都汇到 `internal/core`），**分流在这一层统一实现**，不用 Xray 自带的路由。
- 出站类型：
  - `direct`；
  - `block`；
  - `socks5`、`http`（上游代理）；
  - `node`（链到另一个 ZProxy 入站，主控展开成具体的协议参数）；
  - `wireguard`（WARP，用于解锁）。
  - 拨号实现：`node` 和 `wireguard` 借用 Xray 的 outbound handler 当拨号器，不自己实现客户端协议。
- 路由规则：按顺序匹配，第一条命中即生效。条件：
  - inbound tag、user id、network、目标端口；
  - 域名：full、suffix、keyword、regexp；
  - IP CIDR；
  - geoip、geosite（数据文件由主控统一下载，按版本推送给 Agent）。
  - 动作：选一个出站，或 block。
- 默认规则模板（可以一键加上）：
  - 屏蔽 BT；
  - 屏蔽私有地址（取代现在的 `BlockPrivateIP`）；
  - 回国流量走 block；
  - 指定流媒体走 WARP。
- 写契约前先做一个小 spike：Xray 的 wireguard 和 vless outbound 能否在我们的出站层里当拨号器用，以及二进制体积增加多少。

## 4. E3 管理员安全、E4 证书管理
- E3 见 `docs/tasks/E3-admin-security.md`。
- E4 要点（任务单之后写）：
  - `certificates` 表：名称、域名列表、来源（upload / acme / selfsigned）、PEM、私钥、到期时间、ACME 账户和 DNS 凭据。DNS 凭据加密存储，用主控密钥派生的密钥。
  - 入站的 `security` 可以写 `cert_id`，代替内联 PEM；configbuild 下发时展开成 `CertPEM` / `KeyPEM`，**wire 不变**。
  - ACME 用 `golang.org/x/crypto/acme`（已批准的依赖）；只做 DNS-01，第一版只支持 Cloudflare API Token。
  - 到期前 30 天自动续期，续期成功后重新下发相关节点。
  - 面板上显示即将到期（< 14 天）和续期失败。

## 5. E5 + E6：Agent 探测（P1，契约已写进 wire.go）
- 一次性探测 `probe.run`（M→A，按 Envelope.ID 对应 `probe.run.resp`）：
  - 现在只有 `kind=reality_dest` 一种，对每个候选域名做 TLS 握手并给出检测结果。
  - 主控接口：`POST /api/nodes/{id}/probe/reality`，超时 30 秒。
  - 面板上给出推荐候选（内置一份常用列表），用户也可以自己输入。
- 周期探测（E6）：
  - `ConfigApply.Probes` 下发目标列表和间隔；
  - Agent 每个间隔对每个目标做若干次 TCP 建连计时，用 `probe.report` 上报汇总结果；丢失可以容忍，不持久化。
  - 主控存 `probe_results(node_id, target_id, ts, sent, lost, min, avg, max, jitter)`，保留 30 天。
  - 目标有两种：其他节点（自动：每个节点的订阅地址 + 一个开放端口，用户可以选），以及自定义 `host:port`。
  - 面板：节点详情里的延迟曲线，以及一个「节点 × 节点」延迟矩阵页。
